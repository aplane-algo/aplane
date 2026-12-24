// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/authz"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// applyNode is a signer node in this process, vault, and an agent enrolled
// there over SSH, for the tests of what apply makes of a real node's answers.
type applyNode struct {
	t      *testing.T
	server *Signer
	agent  *apdeployapp.Agent
	dir    string
	// loseFilings is how many of the next filings the node carries out and
	// does not answer.
	loseFilings int
	// afterFiling, when set, runs once the node carried a filing out.
	afterFiling func()
	filings     int
}

func startApplyNode(t *testing.T) *applyNode {
	t.Helper()
	server, cleanup := setupTestNode(t, noderole.RoleSigner, testSignerPolicy)
	t.Cleanup(cleanup)
	server.authorizer = authz.NewProductSingleAuthorizer()
	serveAlgod(server, &algodAssets{})
	n := &applyNode{t: t, server: server, dir: t.TempDir()}

	httpServer := buildHTTPServer(server, 0)
	routes := httpServer.Handler
	httpServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/changes" {
			routes.ServeHTTP(w, r)
			return
		}
		n.filings++
		lose := n.loseFilings > 0
		if lose {
			n.loseFilings--
			w = httptest.NewRecorder()
		}
		routes.ServeHTTP(w, r)
		if n.afterFiling != nil {
			n.afterFiling()
		}
		if lose {
			panic(http.ErrAbortHandler)
		}
	})
	port := serveTestSSH(t, server, httpServer)

	clientData := filepath.Join(n.dir, "apclient")
	key, err := apdeployapp.Init(clientData)
	if err != nil {
		t.Fatal(err)
	}
	if n.agent, err = apdeployapp.Open(clientData); err != nil {
		t.Fatal(err)
	}
	plan, err := config.PlanStoredClientEndpointUpsert(clientData, "vault",
		config.ClientEndpointConfig{Role: config.ClientEndpointRoleSigner, URL: fmt.Sprintf("ssh://127.0.0.1:%d", port)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.SaveStoredClientEndpointRegistry(clientData, plan.Registry); err != nil {
		t.Fatal(err)
	}
	pin := func(string, string) (bool, error) { return true, nil }
	if _, err := n.agent.Enroll(t.Context(), apdeployapp.EnrollRequest{Node: "vault", Label: "builder"}, pin); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := server.productRuntime().ApproveEnrollment(key.Fingerprint, auth.RoleAgent, "builder", ""); err != nil {
		t.Fatal(err)
	}
	return n
}

// file writes a deployment on vault, with declares after its node, and a
// policy file of each name in policies.
func (n *applyNode) file(name, node, declares string, policies map[string]string) string {
	n.t.Helper()
	workspace := filepath.Join(n.dir, name)
	if err := os.Mkdir(workspace, 0o700); err != nil {
		n.t.Fatal(err)
	}
	files := map[string]string{"deployment.yaml": "schema: aplane.deployment.v1\nnodes:\n  vault: {endpoint: vault, role: signer" + node + "}\n" + declares}
	for path, content := range policies {
		files[path] = content
	}
	for path, content := range files {
		if err := os.WriteFile(filepath.Join(workspace, path), []byte(content), 0o600); err != nil {
			n.t.Fatal(err)
		}
	}
	return filepath.Join(workspace, "deployment.yaml")
}

// apply runs one apply and requires what it sent.
func (n *applyNode) apply(file string, want ...string) apdeployapp.ApplyResult {
	n.t.Helper()
	result, err := n.agent.Apply(n.t.Context(), apdeployapp.ApplyRequest{File: file})
	if err != nil {
		n.t.Fatalf("apply: %v", err)
	}
	n.requireSent(result, want...)
	return result
}

func (n *applyNode) requireSent(result apdeployapp.ApplyResult, want ...string) {
	n.t.Helper()
	var sent []string
	for _, w := range result.Writes {
		sent = append(sent, fmt.Sprintf("%s %s: %s", w.Kind, w.Op, w.Result))
	}
	if !slices.Equal(sent, want) {
		n.t.Fatalf("the apply sent\n  %s\nwant\n  %s\nops %+v", strings.Join(sent, "\n  "), strings.Join(want, "\n  "), result.Plan.Ops)
	}
}

// requireOp requires one operation's status and code.
func (n *applyNode) requireOp(result apdeployapp.ApplyResult, id string, status apdeployapp.OpStatus, code apdeployapp.OpCode) apdeployapp.Op {
	n.t.Helper()
	i := slices.IndexFunc(result.Plan.Ops, func(op apdeployapp.Op) bool { return op.ID == id })
	if i < 0 || result.Plan.Ops[i].Status != status || result.Plan.Ops[i].Code != code {
		n.t.Fatalf("want %s %s %s: %+v", id, status, code, result.Plan.Ops)
	}
	return result.Plan.Ops[i]
}

func (n *applyNode) requireInPlace(result apdeployapp.ApplyResult) {
	n.t.Helper()
	if len(result.Next) != 0 {
		n.t.Fatalf("not in place: next %+v, ops %+v", result.Next, result.Plan.Ops)
	}
}

func (n *applyNode) changes() []changequeue.Record {
	n.t.Helper()
	queue, err := n.server.productRuntime().Changes(time.Now())
	if err != nil {
		n.t.Fatal(err)
	}
	return queue.Records()
}

// requireChanges requires the states of the changes the node holds, oldest
// first.
func (n *applyNode) requireChanges(want ...changequeue.State) {
	n.t.Helper()
	var states []changequeue.State
	for _, rec := range n.changes() {
		states = append(states, rec.State)
	}
	if !slices.Equal(states, want) {
		n.t.Fatalf("the node holds changes %v, want %v", states, want)
	}
}

// approvePending approves the agent's oldest pending change, as the operator.
func (n *applyNode) approvePending() {
	n.t.Helper()
	for _, rec := range n.changes() {
		if rec.State == changequeue.StatePending {
			digest := operatorSummary(n.t, n.server, rec.ID).ContentSHA256
			if result := approve(n.server, signerapi.Change{ID: rec.ID, ContentSHA256: digest}); !result.Success {
				n.t.Fatalf("approve: %+v", result)
			}
			return
		}
	}
	n.t.Fatal("nothing is pending")
}

const keyedDeployment = "keys:\n  vault.%[1]s: {key_type: native.ed25519, policy: %[1]s.json}\n"

// Two deployments that give different keys of a node their policies share it:
// neither withdraws the other's change, however often they are applied in
// turn, and the node takes both.
func TestApplyTwoDeploymentsOnOneNode(t *testing.T) {
	n := startApplyNode(t)
	files := map[string]string{}
	for _, name := range []string{"a", "b"} {
		files[name] = n.file(name, "", fmt.Sprintf(keyedDeployment, name), map[string]string{name + ".json": policytest.Signer(t, "@vault."+name, "")})
		n.apply(files[name], "generate gen:vault."+name+": created", "file pol:vault: pending")
	}
	for _, name := range []string{"a", "b", "a", "b"} {
		result := n.apply(files[name])
		n.requireOp(result, "pol:vault", apdeployapp.StatusWaiting, apdeployapp.CodeChangePending)
		if other := result.Plan.Ops[len(result.Plan.Ops)-1]; other.Kind != apdeployapp.OpOpenChange || other.Code != apdeployapp.CodeChangeUnwanted {
			t.Fatalf("the other deployment's change = %+v", other)
		}
	}
	n.requireChanges(changequeue.StatePending, changequeue.StatePending)

	// Approving one moves the policy the other was written against.
	n.approvePending()
	n.apply(files["a"])
	n.apply(files["b"], "file pol:vault: pending")
	n.approvePending()
	for _, file := range files {
		n.requireInPlace(n.apply(file))
	}
}

const cappedDefault = `{"max_fee_microalgos": "7000"}`

// failRecording has the node fail to record what became of a change: its
// change queue is not durable or, once the store has committed when committed
// is set, not written, until fsutil.TestHook is cleared.
func failRecording(t *testing.T, committed bool) {
	stored, queue := false, false
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename {
			queue = filepath.Base(path) == storepaths.ChangeQueueName
			if committed && stored && queue {
				return errors.New("injected rename failure")
			}
			stored = stored || filepath.Base(path) == "store-root.enc"
		}
		if op == fsutil.OpDirSync && queue && !committed {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
}

// A direct change whose outcome the node could not record is left applying.
// Apply files the same one again, which has the node settle it and answer with
// the change it made, applied or failed: in the same run when the node can
// record again by then, and otherwise in the next. It makes no second change
// but the run's own after one that failed in an earlier run.
func TestApplySettlesAChangeLeftApplying(t *testing.T) {
	const file, again = "file pol:vault: ", "file change:vault/%s: "
	for name, tc := range map[string]struct {
		committed, recovers bool
		first, second       []string
		states              []changequeue.State
	}{
		"applied, settled at once": {true, true, []string{file + "applying", again + "applied"}, nil,
			[]changequeue.State{changequeue.StateApplied}},
		"applied, settled later": {true, false, []string{file + "applying", again + "unknown"}, []string{again + "applied"},
			[]changequeue.State{changequeue.StateApplied}},
		"failed, settled at once": {false, true, []string{file + "unknown", file + "failed"}, []string{file + "applied"},
			[]changequeue.State{changequeue.StateFailed, changequeue.StateApplied}},
		"failed, settled later": {false, false, []string{file + "unknown", file + "unknown"}, []string{file + "failed", file + "applied"},
			[]changequeue.State{changequeue.StateFailed, changequeue.StateApplied}},
	} {
		t.Run(name, func(t *testing.T) {
			n := startApplyNode(t)
			mustSetAgentChanges(t, n.server, "direct")
			deployment := n.file("w", ", default: default.json", "", map[string]string{"default.json": policytest.Signer(t, "default", cappedDefault)})
			failRecording(t, tc.committed)
			if tc.recovers {
				n.afterFiling = func() { fsutil.TestHook = nil }
			}
			result, err := n.agent.Apply(t.Context(), apdeployapp.ApplyRequest{File: deployment})
			fsutil.TestHook = nil
			if err != nil {
				t.Fatal(err)
			}
			id := n.changes()[0].ID
			named := func(writes []string) (out []string) {
				for _, w := range writes {
					out = append(out, strings.ReplaceAll(w, "%s", id))
				}
				return out
			}
			n.requireSent(result, named(tc.first)...)
			if !tc.recovers {
				if i := slices.IndexFunc(result.Plan.Ops, func(op apdeployapp.Op) bool { return op.Code == apdeployapp.CodeNodeUnhealthy }); i < 0 {
					t.Fatalf("ops %+v", result.Plan.Ops)
				}
			}
			n.requireInPlace(n.apply(deployment, named(tc.second)...))
			n.requireChanges(tc.states...)
		})
	}
}

// A commit the node cannot confirm puts it in recovery with the change
// applying, and apply says that, not that the node is locked. The operator's
// reconcile settles the change.
func TestApplyNamesANodeInRecovery(t *testing.T) {
	n := startApplyNode(t)
	mustSetAgentChanges(t, n.server, "direct")
	file := n.file("w", ", default: default.json", "", map[string]string{"default.json": policytest.Signer(t, "default", cappedDefault)})
	failDirSyncAfter(t, "store-root.enc", true)
	result := n.apply(file, "file pol:vault: applying")
	op := n.requireOp(result, "pol:vault", apdeployapp.StatusBlocked, apdeployapp.CodeNodeLocked)
	if !strings.Contains(op.Detail, "in recovery") || strings.Contains(op.Detail, "locked") {
		t.Fatalf("op = %+v", op)
	}
	n.requireChanges(changequeue.StateApplying)
}

// An asset the node's algod cannot read is refused each time; the node's other
// writes go on.
func TestApplyGoesOnPastAnAssetTheNodeCannotRead(t *testing.T) {
	n := startApplyNode(t)
	file := n.file("w", "", "assets:\n  - {node: vault, network: testnet, asset_id: 500}\n  - {node: vault, network: testnet, asset_id: 777}\n", nil)
	for _, want := range [][]string{
		{"file asset:vault/testnet/500: unknown", "file asset:vault/testnet/777: pending", "file asset:vault/testnet/500: unknown"},
		{"file asset:vault/testnet/500: unknown", "file asset:vault/testnet/500: unknown"},
	} {
		result := n.apply(file, want...)
		n.requireOp(result, "asset:vault/testnet/500", apdeployapp.StatusBlocked, apdeployapp.CodeNodeUnavailable)
		n.requireOp(result, "asset:vault/testnet/777", apdeployapp.StatusWaiting, apdeployapp.CodeChangePending)
	}
	n.requireChanges(changequeue.StatePending)
}

// A direct change that failed is not filed again in the run whose filing was
// carried out and never answered.
func TestApplyCountsAFailedFilingItHasNoAnswerTo(t *testing.T) {
	n := startApplyNode(t)
	mustSetAgentChanges(t, n.server, "direct")
	file := n.file("w", ", default: default.json", "", map[string]string{"default.json": policytest.Signer(t, "default", cappedDefault)})
	// The node cannot record that it begins, so it does not.
	failDirSyncAfter(t, storepaths.ChangeQueueName, true)
	n.loseFilings = 1
	result := n.apply(file, "file pol:vault: unknown")
	n.requireOp(result, "pol:vault", apdeployapp.StatusBlocked, apdeployapp.CodeChangeFailed)
	n.requireChanges(changequeue.StateFailed)
	n.requireInPlace(n.apply(file, "file pol:vault: applied"))
	n.requireChanges(changequeue.StateFailed, changequeue.StateApplied)
}
