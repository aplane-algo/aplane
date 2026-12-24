// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// sent are an apply's writes as "kind op: result".
func sent(result ApplyResult) []string {
	var out []string
	for _, w := range result.Writes {
		out = append(out, fmt.Sprintf("%s %s: %s", w.Kind, w.Op, w.Result))
	}
	return out
}

func requireSent(t *testing.T, result ApplyResult, want ...string) {
	t.Helper()
	if got := sent(result); !slices.Equal(got, want) {
		t.Fatalf("the apply sent\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func requireInPlace(t *testing.T, result ApplyResult) {
	t.Helper()
	for _, op := range result.Plan.Ops {
		if op.Status != StatusMatched {
			t.Fatalf("%s = %s %s (%s), want it matched", op.ID, op.Status, op.Code, op.Detail)
		}
	}
	if result.Next != nil {
		t.Fatalf("next = %+v with everything in place", result.Next)
	}
}

// requireOnce requires what a converged planExample holds, each thing once:
// no key, reference or asset was made twice whatever was lost on the way.
func requireOnce(t *testing.T, n *testNet) {
	t.Helper()
	live := map[string]int{}
	for name, node := range n.nodes {
		for _, c := range node.Changes() {
			if c.State == signerapi.ChangeStateApplied {
				live[name+" "+c.Kind]++
			}
			if isOpen(c) {
				t.Errorf("%s still has the open change %+v", name, c)
			}
		}
	}
	want := map[string]int{"vault reference": 1, "vault asset": 1, "vault policies": 1, "control policies": 1}
	if fmt.Sprint(live) != fmt.Sprint(want) {
		t.Errorf("applied changes = %v, want %v", live, want)
	}
	for node, count := range map[string]int{"vault": 2, "control": 1} {
		if held := len(n.nodes[node].Keys()); held != count {
			t.Errorf("%s holds %d keys, want %d", node, held, count)
		}
	}
}

func newExample(t *testing.T, attended bool) *testNet {
	n := newTestNet(t, planExample, planExampleFiles(t))
	for _, node := range n.nodes {
		node.SetAttended(attended)
	}
	return n
}

// twoAssets is a deployment with two independent writes on vault, the assets,
// its policies after them, and one on control.
func twoAssets(t *testing.T, attended bool) *testNet {
	n := newTestNet(t, `schema: aplane.deployment.v1
nodes:
  control: {endpoint: c, role: cosigner}
  vault: {endpoint: v, role: signer}
keys:
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: control.json}
  vault.hot: {key_type: native.ed25519, policy: vault.json}
assets:
  - {node: vault, network: mainnet, asset_id: 1}
  - {node: vault, network: mainnet, asset_id: 2}
`, map[string]string{"vault.json": capped(t, "@vault.hot", "100000"), "control.json": policytest.Cosigner(t, "@control.ops", `{"max_fee_microalgos": "100000"}`)})
	n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["vault"].AddKey(signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	for _, node := range n.nodes {
		node.SetAttended(attended)
		for id := range uint64(2) {
			node.SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: id + 1})
		}
	}
	return n
}

// onePolicy is a deployment of one key, which vault holds, and its policy.
func onePolicy(t *testing.T) *testNet {
	n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nkeys: {vault.hot: {key_type: native.ed25519, policy: d.json}}\n",
		map[string]string{"d.json": capped(t, "@vault.hot", "100000")})
	n.nodes["vault"].AddKey(signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	return n
}

func sameElements(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// countWrites counts an apply's writes for op.
func countWrites(result ApplyResult, op string) (count int) {
	for _, w := range result.Writes {
		if w.Op == op {
			count++
		}
	}
	return count
}

// Under review each run goes as far as the operators' decisions allow, and
// says whose come next.
func TestApplyUnderReview(t *testing.T) {
	n := newExample(t, false)
	first := n.apply()
	requireSent(t, first,
		"generate gen:control.ops: created", "generate gen:vault.hot: created", "file asset:vault/mainnet/1234567: pending",
		"file ref:vault/ops-cosigner: pending")
	requireOp(t, *first.Plan, "gen:vault.treasury", StatusWaiting, CodeDependency)
	pending := func(node string) (ids []string) {
		for _, c := range n.nodes[node].Changes() {
			if c.State == signerapi.ChangeStatePending {
				ids = append(ids, c.ID)
			}
		}
		return ids
	}
	if len(first.Next) != 1 || first.Next[0].Code != NextReviewChanges || first.Next[0].Node != "vault" || !sameElements(first.Next[0].Changes, pending("vault")) {
		t.Fatalf("next = %+v, want vault's operator to review %v", first.Next, pending("vault"))
	}

	// Run again before anyone decides, it sends nothing and says the same.
	again := n.apply()
	requireSent(t, again)
	if fmt.Sprint(again.Next) != fmt.Sprint(first.Next) {
		t.Fatalf("next = %+v, then %+v", first.Next, again.Next)
	}

	n.approve()
	second := n.apply()
	requireSent(t, second, "generate gen:vault.treasury: created", "file pol:control: pending", "file pol:vault: pending")
	if len(second.Next) != 2 {
		t.Fatalf("next = %+v, want both operators", second.Next)
	}
	n.approve()
	last := n.apply()
	requireSent(t, last)
	requireInPlace(t, last)
	requireOnce(t, n)
}

// With an operator who approves each change as it comes, one run does it all.
func TestApplyWithAnOperatorPresent(t *testing.T) {
	n := newExample(t, true)
	result := n.apply()
	requireSent(t, result,
		"generate gen:control.ops: created", "generate gen:vault.hot: created", "file asset:vault/mainnet/1234567: pending",
		"file ref:vault/ops-cosigner: pending",
		"generate gen:vault.treasury: created", "file pol:control: pending", "file pol:vault: pending")
	requireInPlace(t, result)
	requireOnce(t, n)
}

// Whatever answer is lost, and whether the node carried the request out or
// never got it, the run goes on, and nothing is made twice.
func TestApplyLosesAnAnswer(t *testing.T) {
	for _, route := range []string{"POST /admin/generate/prepare", "POST /admin/generate", "POST /changes"} {
		for _, acts := range []bool{false, true} {
			for _, attended := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s acts=%v attended=%v", route, acts, attended), func(t *testing.T) {
					n := newExample(t, attended)
					n.nodes["vault"].Inject(route, fakenode.Fault{Times: 1, Acts: acts})
					result := n.apply()
					unknown := 0
					for _, w := range result.Writes {
						if w.Result == WriteUnknown {
							unknown++
							if w.Detail == "" || w.Code != "" || w.Selector != "" || w.Change != nil && w.Change.ID != "" {
								t.Errorf("an unanswered write = %+v", w)
							}
						}
					}
					// Prepare writes nothing, so it is no write to list.
					if want := map[bool]int{true: 0, false: 1}[strings.HasSuffix(route, "prepare")]; unknown != want {
						t.Fatalf("%d unanswered writes, want %d: %v", unknown, want, sent(result))
					}
					if attended {
						requireInPlace(t, result)
					}
					n.converge()
					requireOnce(t, n)
				})
			}
		}
	}
}

// A node that answers no write is given up after two tries of one, the other
// node's writes go on, and the next run goes on from there. What the node did
// without answering shows when it is read, and is not asked for again.
func TestApplyGivesUpOnASilentNode(t *testing.T) {
	for _, acts := range []bool{false, true} {
		n := twoAssets(t, true)
		n.nodes["vault"].Inject("POST /changes", fakenode.Fault{Times: 100, Acts: acts})
		result := n.apply()
		if acts {
			requireInPlace(t, result)
			requireSent(t, result, "file pol:control: pending", "file asset:vault/mainnet/1: unknown", "file asset:vault/mainnet/2: unknown", "file pol:vault: unknown")
			continue
		}
		requireSent(t, result, "file pol:control: pending", "file asset:vault/mainnet/1: unknown", "file asset:vault/mainnet/1: unknown")
		for _, op := range []string{"asset:vault/mainnet/1", "asset:vault/mainnet/2"} {
			requireOp(t, *result.Plan, op, StatusBlocked, CodeNodeUnavailable)
		}
		if len(result.Next) != 1 || result.Next[0].Code != NextNodeOperator || result.Next[0].Node != "vault" {
			t.Errorf("next = %+v", result.Next)
		}
		n.nodes["vault"].Inject("POST /changes", fakenode.Fault{})
		requireInPlace(t, n.apply())
	}

	// A generation is prepared once more, and then not sent.
	n := newExample(t, true)
	n.nodes["vault"].Inject("POST /admin/generate/prepare", fakenode.Fault{Times: 100})
	result := n.apply()
	if slices.Contains(n.nodes["vault"].Writes(), "POST /admin/generate") {
		t.Fatalf("vault got %v", n.nodes["vault"].Writes())
	}
	requireOp(t, *result.Plan, "gen:vault.hot", StatusBlocked, CodeNodeUnavailable)
}

// A generation the node refuses at prepare, as it does a keyreg ceiling on an
// account that takes no key registrations, is blocked with the node's own
// message, for the file to be fixed, and nothing is generated.
func TestApplyRelaysARefusedGeneration(t *testing.T) {
	const message = `keyreg_max_fee needs keyreg among the spend_effects`
	n := newExample(t, true)
	n.nodes["vault"].Inject("POST /admin/generate/prepare", fakenode.Fault{
		Times: 1, Status: http.StatusBadRequest, Code: signerapi.ErrCodeBadRequest, Message: message,
	})
	result := n.apply()
	if op := requireOp(t, *result.Plan, "gen:vault.hot", StatusBlocked, CodeNodeRefused); !strings.Contains(op.Detail, message) {
		t.Errorf("detail = %q, want the node's message", op.Detail)
	}
	if tries := countWrites(result, "gen:vault.hot"); tries != 0 {
		t.Errorf("generated %d times: %v", tries, sent(result))
	}
	if !slices.ContainsFunc(result.Next, func(s NextStep) bool {
		return s.Code == NextFixDeployment && slices.Contains(s.Ops, "gen:vault.hot")
	}) {
		t.Errorf("next = %+v", result.Next)
	}
}

// What each refusal of a filing comes to, how often it is tried, and whether
// the node takes the run's other writes. The other node goes on, and a run
// after the refusal is over converges.
func TestApplyRefusedFilings(t *testing.T) {
	const op, other = "asset:vault/mainnet/1", "asset:vault/mainnet/2"
	for code, want := range map[string]struct {
		status int
		op     OpStatus
		code   OpCode
		tries  int
		stops  bool
		next   NextCode
	}{
		signerapi.ErrCodeBadRequest:            {http.StatusBadRequest, StatusBlocked, CodeNodeRefused, 1, false, NextFixDeployment},
		signerapi.ErrCodeForbidden:             {http.StatusForbidden, StatusBlocked, CodeNodeRefused, 1, false, NextFixDeployment},
		signerapi.ErrCodeNotFound:              {http.StatusNotFound, StatusBlocked, CodeNodeRefused, 1, false, NextFixDeployment},
		signerapi.ErrCodePolicyInvalid:         {http.StatusUnprocessableEntity, StatusBlocked, CodePolicyInvalid, 1, false, NextFixDeployment},
		signerapi.ErrCodeChangeConflict:        {http.StatusConflict, StatusBlocked, CodeChangeConflict, 1, false, NextFixDeployment},
		signerapi.ErrCodePolicySnapshotChanged: {http.StatusConflict, StatusBlocked, CodeNodeUnsettled, 2, false, NextApplyAgain},
		signerapi.ErrCodeNoChange:              {http.StatusConflict, StatusBlocked, CodeNodeUnsettled, 2, false, NextApplyAgain},
		signerapi.ErrCodeAssetInSet:            {http.StatusConflict, StatusBlocked, CodeNodeUnsettled, 2, false, NextApplyAgain},
		signerapi.ErrCodeRateLimited:           {http.StatusTooManyRequests, StatusWaiting, CodeRateLimited, 1, true, NextApplyAgain},
		signerapi.ErrCodeChangeQueueFull:       {http.StatusTooManyRequests, StatusWaiting, CodeQueueFull, 1, true, NextReviewChanges},
		signerapi.ErrCodeUnavailable:           {http.StatusServiceUnavailable, StatusBlocked, CodeNodeUnavailable, 2, false, NextNodeOperator},
		signerapi.ErrCodeInternal:              {http.StatusInternalServerError, StatusBlocked, CodeNodeUnhealthy, 1, true, NextNodeOperator},
		signerapi.ErrCodeLocked:                {http.StatusForbidden, StatusBlocked, CodeNodeLocked, 1, true, NextNodeOperator},
		signerapi.ErrCodeUnauthorized:          {http.StatusUnauthorized, StatusBlocked, CodeKeyRevoked, 1, true, NextNodeOperator},
		"a_newer_nodes_code":                   {http.StatusConflict, StatusBlocked, CodeNodeRefused, 1, true, NextFixDeployment},
	} {
		t.Run(code, func(t *testing.T) {
			n := twoAssets(t, true)
			filings := 0
			n.nodes["vault"].OnWrite(func(string) {
				// Only the first asset's filings are refused.
				times := 0
				if filings++; filings == 1 || filings == 3 && want.tries == 2 {
					times = 1
				}
				n.nodes["vault"].Inject("POST /changes", fakenode.Fault{Times: times, Status: want.status, Code: code})
			})
			result := n.apply()
			n.nodes["vault"].OnWrite(nil)
			requireOp(t, *result.Plan, op, want.op, want.code)
			requireOp(t, *result.Plan, "pol:control", StatusMatched, "")
			if tries := countWrites(result, op); tries != want.tries {
				t.Errorf("filed %d times, want %d: %v", tries, want.tries, sent(result))
			}
			for _, w := range result.Writes {
				wantResult := WriteRefused
				if want.status >= 500 {
					wantResult = WriteUnknown
				}
				if w.Op == op && (w.Result != wantResult || w.Code != code) {
					t.Errorf("write = %+v, want it %s", w, wantResult)
				}
			}
			if want.stops {
				requireOp(t, *result.Plan, other, want.op, want.code)
			} else {
				requireOp(t, *result.Plan, other, StatusMatched, "")
			}
			if !slices.ContainsFunc(result.Next, func(s NextStep) bool { return s.Code == want.next && slices.Contains(s.Ops, op) }) {
				t.Errorf("next = %+v, want %s", result.Next, want.next)
			}
			requireInPlace(t, n.apply())
		})
	}
}

// Every error code of the node's API is mapped to what it comes to: one added
// to the API fails here until it is.
func TestEveryErrorCodeIsMapped(t *testing.T) {
	known := 0
	for _, suite := range []string{"deployapi", "signerapi"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "test", "contracts", suite, "error_codes.json"))
		if err != nil {
			t.Fatal(err)
		}
		var listed struct{ Codes []string }
		if err := json.Unmarshal(data, &listed); err != nil || len(listed.Codes) == 0 {
			t.Fatalf("%s lists no codes: %v", suite, err)
		}
		known += len(listed.Codes)
		for _, code := range listed.Codes {
			if r, ok := refusals[code]; !ok || r.code == "" || r.status == "" {
				t.Errorf("%s code %s is not mapped", suite, code)
			}
		}
	}
	if len(refusals) != known {
		t.Errorf("%d codes are mapped, and the API has %d", len(refusals), known)
	}
}

// A conflict anywhere stops apply before its first write, on every node, and
// one that appears on the way stops it there.
func TestApplyWritesNothingOnAConflict(t *testing.T) {
	n := newExample(t, true)
	for range 2 {
		n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	}
	result := n.apply()
	requireSent(t, result)
	if all := n.writes(); len(all) != 0 {
		t.Fatalf("the nodes got %v", all)
	}
	requireOp(t, *result.Plan, "gen:vault.hot", StatusCreate, "")
	if result.Next[0].Code != NextResolveConflict || !slices.Contains(result.Next[0].Ops, "gen:control.ops") {
		t.Fatalf("next = %+v", result.Next)
	}

	n = newExample(t, true)
	n.nodes["vault"].OnWrite(func(route string) {
		if route == "POST /admin/generate" && len(n.nodes["vault"].Keys()) == 0 {
			n.nodes["vault"].AddCosigner("ops-cosigner", witness.Ed25519V1, witness.DeriveID(witness.Ed25519V1, make([]byte, 32)))
		}
	})
	result = n.apply()
	requireOp(t, *result.Plan, "ref:vault/ops-cosigner", StatusConflict, CodeReferenceNameTaken)
	requireSent(t, result, "generate gen:control.ops: created", "generate gen:vault.hot: created", "file asset:vault/mainnet/1234567: pending")
}

// interrupt runs an apply whose context ends while a node handles the nth
// write sent to it.
func (n *testNet) interrupt(node string, nth int) (ApplyResult, error) {
	ctx, cancel := context.WithCancel(n.t.Context())
	defer cancel()
	count := 0
	n.nodes[node].OnWrite(func(string) {
		if count++; count == nth {
			cancel()
			// The run hears of the end before any answer.
			time.Sleep(50 * time.Millisecond)
		}
	})
	defer n.nodes[node].OnWrite(nil)
	return applyDeployment(ctx, n.bundle, n.connect)
}

// An interrupted run ends with the context's error, sends nothing more, and
// lists each write a node got, the one under way as unknown. The next run
// converges with nothing made twice.
func TestApplyInterrupted(t *testing.T) {
	for _, node := range []string{"vault", "control"} {
		for nth := 1; nth <= 5; nth++ {
			n := newExample(t, true)
			result, err := n.interrupt(node, nth)
			if node == "control" && nth > 2 {
				if err != nil {
					t.Fatalf("control gets 2 writes, and the run ended with %v", err)
				}
				continue
			}
			if !errors.Is(err, context.Canceled) || result.Plan != nil || result.Next != nil {
				t.Fatalf("%s, write %d: %+v, %v", node, nth, result, err)
			}
			if got := n.writes(); len(got) != len(result.Writes) {
				t.Fatalf("%s, write %d: the nodes got %v, and the result lists %v", node, nth, got, sent(result))
			}
			last := result.Writes[len(result.Writes)-1]
			if last.Node != node || last.Result != WriteUnknown {
				t.Fatalf("%s, write %d: the last write = %+v, want it unknown", node, nth, last)
			}
			requireInPlace(t, n.apply())
			requireOnce(t, n)
		}
	}

	// One interrupted while it reads wrote nothing, and says so.
	n := newExample(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	n.nodes["vault"].OnRead(func(string) { cancel() })
	result, err := applyDeployment(ctx, n.bundle, n.connect)
	if !errors.Is(err, context.Canceled) || result.Writes == nil || len(result.Writes) != 0 || len(n.writes()) != 0 {
		t.Fatalf("result %+v, %v; the nodes got %v", result, err, n.writes())
	}
}

// A change that ended without taking effect is filed again once a run, one an
// operator rejected too.
func TestApplyFilesAnEndedChangeAgainOnceARun(t *testing.T) {
	const op = "asset:vault/mainnet/1"
	for state, want := range map[string]int{
		signerapi.ChangeStateExpired: 1, signerapi.ChangeStateFailed: 1, signerapi.ChangeStateUnknown: 1,
		signerapi.ChangeStateWithdrawn: 1, signerapi.ChangeStateStale: 1, signerapi.ChangeStateRejected: 1,
	} {
		t.Run(state, func(t *testing.T) {
			n := twoAssets(t, false)
			vault := n.nodes["vault"]
			n.apply()
			vault.End(state, "because")
			// The one filed again ends as well, as the next is filed.
			vault.OnWrite(func(string) { vault.End(state, "because") })
			result := n.apply()
			if got := countWrites(result, op); got != want {
				t.Fatalf("filed %d times, want %d: %v", got, want, sent(result))
			}
			ended, code := StatusWaiting, CodeAlreadyTried
			if state == signerapi.ChangeStateFailed {
				ended, code = StatusBlocked, CodeChangeFailed
			}
			tried := requireOp(t, *result.Plan, op, ended, code)
			if tried.Change == nil || !strings.Contains(tried.Detail, tried.Change.ID) {
				t.Fatalf("op = %+v, want it to name the change", tried)
			}
			vault.OnWrite(nil)
			requireOp(t, n.converge(), op, StatusMatched, "")
		})
	}
}

// A change the node could not apply when it was approved is reported with its
// reason, and filed again by the next run only.
func TestApplyReportsAFailedChange(t *testing.T) {
	n := newExample(t, true)
	n.nodes["vault"].FailApplying("no space left")
	result := n.apply()
	stuck := requireOp(t, *result.Plan, "asset:vault/mainnet/1234567", StatusBlocked, CodeChangeFailed)
	if stuck.Change.Reason != "no space left" || settled(*result.Plan) || nextFor(*stuck) != NextNodeOperator {
		t.Fatalf("op = %+v", stuck)
	}
	requireSent(t, result,
		"generate gen:control.ops: created", "generate gen:vault.hot: created", "file asset:vault/mainnet/1234567: pending",
		"file ref:vault/ops-cosigner: pending")
	n.nodes["vault"].FailApplying("")
	requireInPlace(t, n.apply())
	requireOnce(t, n)

	// One whose answer was lost is this run's attempt all the same.
	n = twoAssets(t, true)
	vault := n.nodes["vault"]
	vault.FailApplying("no space left")
	vault.Inject("POST /changes", fakenode.Fault{Times: 1, Acts: true})
	result = n.apply()
	if got := countWrites(result, "asset:vault/mainnet/1"); got != 1 || len(vault.Changes()) != 3 {
		t.Fatalf("filed %d times, and vault has %+v", got, vault.Changes())
	}
	stuck = requireOp(t, *result.Plan, "asset:vault/mainnet/1", StatusBlocked, CodeChangeFailed)
	if stuck.Change.Reason != "no space left" {
		t.Fatalf("op = %+v", stuck)
	}
}

// requireFiledOnce requires want changes of node's, each under a request ID of
// its own: nothing was filed twice.
func requireFiledOnce(t *testing.T, node *fakenode.Node, want int) {
	t.Helper()
	ids := map[string]bool{}
	for _, c := range node.Changes() {
		if ids[c.RequestID] {
			t.Errorf("request %s made two changes", c.RequestID)
		}
		ids[c.RequestID] = true
	}
	if len(ids) != want {
		t.Errorf("the node has %d changes, want %d: %+v", len(ids), want, node.Changes())
	}
}

// leaveApplying has node leave the next change it approves applying, to end in
// outcome, and fail as it answers, which ends the run there.
func leaveApplying(node *fakenode.Node, outcome string) {
	node.LeaveApplying(outcome)
	node.Inject("POST /changes", fakenode.Fault{Times: 1, Acts: true, Status: http.StatusInternalServerError, Code: signerapi.ErrCodeInternal})
}

// A change the node leaves applying is settled by the same filing sent once
// more, however the first was answered, and it makes no second change.
func TestApplySettlesWhatIsLeftApplying(t *testing.T) {
	applied := signerapi.ChangeStateApplied
	for name, fault := range map[string]fakenode.Fault{
		"answered applying":     {},
		"answered not durable":  {Times: 4, Acts: true, Status: http.StatusServiceUnavailable, Code: signerapi.ErrCodeUnavailable},
		"the first answer lost": {Times: 1, Acts: true},
	} {
		t.Run(name, func(t *testing.T) {
			n := newExample(t, true)
			vault := n.nodes["vault"]
			vault.LeaveApplying(applied, applied, applied)
			vault.Inject("POST /changes", fault)
			result := n.apply()
			if fault.Times == 0 {
				requireSent(t, result,
					"generate gen:control.ops: created", "generate gen:vault.hot: created", "file asset:vault/mainnet/1234567: pending",
					"file ref:vault/ops-cosigner: pending",
					"generate gen:vault.treasury: created", "file change:vault/chg_0000000000000002: applied",
					"file pol:control: pending", "file pol:vault: pending", "file change:vault/chg_0000000000000003: applied")
			}
			requireInPlace(t, n.apply())
			requireOnce(t, n)
			requireFiledOnce(t, vault, 3)
		})
	}

	// What the node made of it meanwhile is the answer, and a run files its
	// own change where that ended without effect.
	for kind, nth := range map[string]int{"asset": 1, "reference": 2, "policies": 3} {
		for _, outcome := range []string{applied, signerapi.ChangeStateFailed, signerapi.ChangeStateUnknown} {
			t.Run(kind+" "+outcome, func(t *testing.T) {
				n := newExample(t, true)
				vault := n.nodes["vault"]
				filings := 0
				vault.OnWrite(func(route string) {
					if route != "POST /changes" {
						return
					}
					if filings++; filings == nth {
						leaveApplying(vault, outcome)
					}
				})
				n.apply()
				vault.OnWrite(nil)
				open := vault.Changes()[len(vault.Changes())-1]
				if open.Kind != kind || open.State != signerapi.ChangeStateApplying {
					t.Fatalf("the first run left %+v", open)
				}
				before := len(n.writes())
				result := n.apply()
				requireInPlace(t, result)
				requireOnce(t, n)
				refiled := slices.IndexFunc(result.Writes, func(w Write) bool { return w.Change != nil && w.Change.ID == open.ID })
				if refiled < 0 || result.Writes[refiled].Kind != WriteFile || len(n.writes())-before != len(result.Writes) {
					t.Fatalf("sent %v", sent(result))
				}
				want := 3
				if outcome != applied {
					want = 4
				}
				requireFiledOnce(t, vault, want)
			})
		}
	}
}

// A change the node cannot settle is filed again once a run, and is then its
// operator's to look at; so is one the file does not ask for, which apply does
// not file again.
func TestApplyReportsWhatStaysApplying(t *testing.T) {
	n := twoAssets(t, true)
	vault := n.nodes["vault"]
	vault.LeaveApplying(signerapi.ChangeStateApplying)
	const op = "asset:vault/mainnet/1"
	plans := 0
	vault.OnRead(func(path string) {
		if path == "/changes" {
			plans++
		}
	})
	for _, want := range [][]string{
		{"file asset:vault/mainnet/1: pending", "file asset:vault/mainnet/2: pending", "file asset:vault/mainnet/1: applying"},
		{"file asset:vault/mainnet/1: applying"},
	} {
		plans = 0
		result := n.apply()
		if plans > 4 {
			t.Fatalf("planned %d times", plans)
		}
		got := slices.DeleteFunc(sent(result), func(w string) bool { return strings.Contains(w, "pol:") })
		if !slices.Equal(got, want) {
			t.Fatalf("sent %v, want %v", got, want)
		}
		stuck := requireOp(t, *result.Plan, op, StatusBlocked, CodeNodeUnhealthy)
		if stuck.Change == nil || stuck.Change.State != signerapi.ChangeStateApplying {
			t.Fatalf("op = %+v", stuck)
		}
		if len(result.Next) != 1 || result.Next[0].Code != NextNodeOperator || !slices.Contains(result.Next[0].Ops, op) {
			t.Fatalf("next = %+v", result.Next)
		}
	}
	requireFiledOnce(t, vault, 3)

	// While a conflict holds the run's writes back, it is not its operator's
	// yet.
	second := n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"}).Address
	held := n.apply()
	requireSent(t, held)
	if i := slices.IndexFunc(held.Next, func(s NextStep) bool { return slices.Contains(s.Ops, op) }); i < 0 || held.Next[i].Code != NextApplyAgain {
		t.Fatalf("next = %+v", held.Next)
	}
	n.nodes["control"].EditKey(second, func(k *signerapi.KeyInfo) { k.Label = "spare" })

	n.text = strings.Replace(n.text, "  - {node: vault, network: mainnet, asset_id: 1}\n", "", 1)
	result := n.apply()
	requireSent(t, result)
	requireOp(t, *result.Plan, "change:vault/chg_0000000000000001", StatusWaiting, CodeChangePending)
	if len(result.Next) != 1 || result.Next[0].Code != NextNodeOperator {
		t.Fatalf("next = %+v", result.Next)
	}
}

// The reading that begins a filing made again is tried once more, like any
// request, and what it comes to is reported: nothing was filed.
func TestApplyReadsAgainBeforeItFilesAgain(t *testing.T) {
	const op = "asset:vault/mainnet/1"
	for _, lost := range []bool{false, true} {
		for times, want := range map[int][]string{1: {"file " + op + ": failed", "file " + op + ": pending"}, 2: nil} {
			n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nassets: [{node: vault, network: mainnet, asset_id: 1}]\n", nil)
			vault := n.nodes["vault"]
			vault.SetAttended(true)
			vault.SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 1})
			leaveApplying(vault, signerapi.ChangeStateFailed)
			n.apply()
			path, reads := "/changes/"+vault.Changes()[0].ID, 0
			n.answer("vault", path, func(w http.ResponseWriter, r *http.Request) {
				switch reads++; {
				case reads > times:
					vault.ServeHTTP(w, r)
				case lost:
					// Broken off within the answer, which the transport
					// does not ask for again by itself.
					w.Header().Set("Content-Length", "100")
					w.WriteHeader(http.StatusOK)
				default:
					w.WriteHeader(http.StatusServiceUnavailable)
					_ = json.NewEncoder(w).Encode(signerapi.ErrorResponse{Code: signerapi.ErrCodeUnavailable, Error: "busy"})
				}
			})
			result := n.apply()
			requireSent(t, result, want...)
			if times == 1 {
				requireInPlace(t, result)
				continue
			}
			held := requireOp(t, *result.Plan, op, StatusBlocked, CodeNodeUnavailable)
			if reads != 2 || strings.Contains(held.Detail, "filed it again") || nextFor(*held) != NextNodeOperator {
				t.Fatalf("read %d times, op = %+v", reads, held)
			}
		}
	}
}

// A node that lists ever more changes as being applied has no more of them
// filed again than it could hold.
func TestApplyBoundsWhatItFilesAgain(t *testing.T) {
	n := twoAssets(t, true)
	requireInPlace(t, n.apply())
	vault := n.nodes["vault"]
	for i := range maxOpenChanges + 4 {
		vault.AddChange(assetChange(fmt.Sprintf("chg-%d", i), fmt.Sprintf("by-hand-%d", i), signerapi.ChangeStateApplying, 1))
	}
	vault.LeaveApplying(slices.Repeat([]string{signerapi.ChangeStateApplying}, maxOpenChanges+4)...)
	if result := n.apply(); len(result.Writes) != maxOpenChanges {
		t.Fatalf("sent %d: %v", len(result.Writes), sent(result))
	}
}

// Nothing is filed for a change that the node settled since it was listed, or
// whose base it does not show, and a node that refuses the filing is heard.
func TestApplyFilesAgainOnlyWhatIsStillApplying(t *testing.T) {
	start := func() *testNet {
		n := twoAssets(t, true)
		leaveApplying(n.nodes["vault"], signerapi.ChangeStateApplied)
		n.apply()
		return n
	}
	n := start()
	vault := n.nodes["vault"]
	vault.OnRead(func(path string) {
		if strings.HasPrefix(path, "/changes/") {
			vault.Approve()
		}
	})
	result := n.apply()
	requireInPlace(t, result)
	if sent := sent(result); slices.ContainsFunc(sent, func(w string) bool { return strings.Contains(w, "change:") }) || countWrites(result, "asset:vault/mainnet/1") != 0 {
		t.Fatalf("sent %v", sent)
	}

	// alone leaves nothing else to file on vault.
	alone := func() *testNet {
		n := start()
		n.text = strings.Replace(n.text, "  - {node: vault, network: mainnet, asset_id: 2}\n", "", 1)
		n.text = strings.Replace(n.text, "policy: vault.json", "policy: inherit", 1)
		return n
	}

	// One that the node goes on listing as applying is not asked for again.
	n = alone()
	open := n.nodes["vault"].Changes()[0]
	open.State = signerapi.ChangeStateApplied
	reads := 0
	n.answer("vault", "/changes/"+open.ID, func(w http.ResponseWriter, _ *http.Request) {
		reads++
		_ = json.NewEncoder(w).Encode(signerapi.ChangeResponse{Change: open})
	})
	result = n.apply()
	if op := requireOp(t, *result.Plan, "change:vault/"+open.ID, StatusBlocked, CodeNodeUnsettled); reads != 1 || countWrites(result, op.ID) != 0 {
		t.Fatalf("read %d times, sent %v", reads, sent(result))
	}

	// The file asks for the change, so one the node refuses to take again is
	// its operator's, not the file's.
	n = alone()
	n.nodes["vault"].Inject("POST /changes", fakenode.Fault{Times: 1, Status: http.StatusConflict, Code: signerapi.ErrCodeChangeConflict})
	result = n.apply()
	if op := requireOp(t, *result.Plan, "change:vault/"+open.ID, StatusBlocked, CodeChangeConflict); nextFor(*op) != NextNodeOperator {
		t.Fatalf("next = %+v", result.Next)
	}

	n = alone()
	n.nodes["vault"].Inject("POST /changes", fakenode.Fault{Times: 1, Status: http.StatusTooManyRequests, Code: signerapi.ErrCodeRateLimited})
	result = n.apply()
	stuck := requireOp(t, *result.Plan, "change:vault/chg_0000000000000001", StatusWaiting, CodeRateLimited)
	if countWrites(result, stuck.ID) != 1 || stuck.Change == nil || stuck.Change.State != signerapi.ChangeStateApplying {
		t.Fatalf("op = %+v, sent %v", stuck, sent(result))
	}

	n = onePolicy(t)
	vault = n.nodes["vault"]
	request := requireOp(t, n.plan(), "pol:vault", StatusPropose, "").Change.RequestID
	vault.AddChange(policiesChange("c1", request, signerapi.ChangeStateApplying, n.held("vault.hot")))
	result = n.apply()
	requireSent(t, result)
	requireOp(t, *result.Plan, "pol:vault", StatusBlocked, CodeNodeUnhealthy)
}

// Two files that give different keys of a node their policies stand side by
// side: neither withdraws the other's change, however often each is applied.
func TestApplyLeavesAnotherFilesPolicies(t *testing.T) {
	a := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nkeys:\n  vault.a: {key_type: native.ed25519, policy: a.json}\n",
		map[string]string{"a.json": policytest.Signer(t, "@vault.a", "")})
	b := &testNet{t: t, nodes: a.nodes, urls: a.urls, text: strings.ReplaceAll(strings.ReplaceAll(a.text, "vault.a", "vault.b"), "a.json", "b.json"),
		files: map[string]string{"b.json": policytest.Signer(t, "@vault.b", "")}}
	requireSent(t, a.apply(), "generate gen:vault.a: created", "file pol:vault: pending")
	requireSent(t, b.apply(), "generate gen:vault.b: created", "file pol:vault: pending")
	for _, n := range []*testNet{a, b, a, b} {
		result := n.apply()
		requireSent(t, result)
		requireOp(t, *result.Plan, "pol:vault", StatusWaiting, CodeChangePending)
		other := result.Plan.Ops[len(result.Plan.Ops)-1]
		if other.Kind != OpOpenChange || other.Status != StatusBlocked || other.Code != CodeChangeUnwanted {
			t.Fatalf("the other file's change = %+v", other)
		}
	}
	// One approval moves the base, so the other change is filed again, once.
	a.approve()
	for _, n := range []*testNet{a, b, a, b} {
		n.apply()
	}
	a.approve()
	requireInPlace(t, a.apply())
	requireInPlace(t, b.apply())
}

// A node that always shows something new to write gets no more rounds and no
// more withdrawals than an honest one could need.
func TestApplyBoundsWhatANodeAsksOfIt(t *testing.T) {
	n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {other: {endpoint: o, role: signer}, vault: {endpoint: e, role: signer}}\nkeys: {vault.hot: {key_type: native.ed25519, policy: d.json}}\n", map[string]string{"d.json": capped(t, "@vault.hot", "100000")})
	requireOp(t, n.converge(), "pol:vault", StatusMatched, "")
	n.text += "assets: [{node: other, network: mainnet, asset_id: 1}, {node: other, network: mainnet, asset_id: 2}]\n"
	n.nodes["other"].Inject("POST /changes", fakenode.Fault{Times: 1, Status: http.StatusUnauthorized, Code: signerapi.ErrCodeUnauthorized})
	vault := n.nodes["vault"]
	listed := 0
	vault.OnRead(func(path string) {
		if path == "/changes" {
			listed++
			vault.AddChange(policiesChange(fmt.Sprintf("chg-%d", listed), "", signerapi.ChangeStatePending, n.held("vault.hot")))
		}
	})
	result := n.apply()
	if withdrawn := countWrites(result, "pol:vault"); withdrawn != maxOpenChanges || listed != 26 {
		t.Fatalf("%d readings: %v", listed, sent(result))
	}
	requireOp(t, *result.Plan, "pol:vault", StatusBlocked, CodeNodeUnsettled)
	requireOp(t, *result.Plan, "asset:other/mainnet/2", StatusBlocked, CodeKeyRevoked)
	if len(result.Next) != 2 || result.Next[1].Code != NextApplyAgain || result.Next[1].Node != "vault" {
		t.Fatalf("next = %+v", result.Next)
	}

	n = newExample(t, false)
	n.converge()
	vault = n.nodes["vault"]
	for i := range maxOpenChanges + 4 {
		vault.AddChange(policiesChange(fmt.Sprintf("chg-%d", i), "", signerapi.ChangeStatePending, n.held("vault.hot")))
	}
	// Nothing is filed while the rest are open.
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	result = n.apply()
	if withdrawn := countWrites(result, "pol:vault"); withdrawn != maxOpenChanges || len(result.Writes) != withdrawn || result.Writes[withdrawn-1].Kind != WriteWithdraw {
		t.Fatalf("sent %v", sent(result))
	}
	requireOp(t, *result.Plan, "pol:vault", StatusBlocked, CodeNodeUnsettled)

	// As many as a node holds are all withdrawn, one of them asked for twice.
	n = newExample(t, false)
	n.converge()
	for i := range maxOpenChanges {
		n.nodes["vault"].AddChange(policiesChange(fmt.Sprintf("chg-%d", i), "", signerapi.ChangeStatePending, n.held("vault.hot")))
	}
	n.nodes["vault"].Inject("DELETE /changes/", fakenode.Fault{Times: 1})
	result = n.apply()
	if withdrawn := countWrites(result, "pol:vault"); withdrawn != maxOpenChanges+1 {
		t.Fatalf("%d withdrawals", withdrawn)
	}
	requireInPlace(t, result)
}

// A filing the node answered is not made again in the run, though the node
// lists no change for it.
func TestApplyFilesOnceThoughTheNodeListsNothing(t *testing.T) {
	n := twoAssets(t, false)
	vault := n.nodes["vault"]
	n.answer("vault", "/changes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(signerapi.ChangeListResponse{Changes: []signerapi.Change{}})
			return
		}
		vault.ServeHTTP(w, r)
	})
	result := n.apply()
	if got := countWrites(result, "asset:vault/mainnet/1"); got != 1 {
		t.Fatalf("filed %d times: %v", got, sent(result))
	}
	requireOp(t, *result.Plan, "asset:vault/mainnet/1", StatusWaiting, CodeAlreadyTried)
}

// A change that shows up once the run put the node's policies in place is
// withdrawn in the same run: that the run filed them is no reason to leave it.
func TestApplyWithdrawsAfterItsOwnFiling(t *testing.T) {
	n := newExample(t, true)
	vault := n.nodes["vault"]
	added := false
	vault.OnRead(func(path string) {
		open := vault.Changes()
		if path == "/changes" && !added && len(open) > 0 && open[len(open)-1].Kind == signerapi.ChangeKindPolicies {
			added = true
			vault.AddChange(policiesChange("by-hand", "", signerapi.ChangeStatePending, n.held("vault.hot")))
		}
	})
	result := n.apply()
	if last := result.Writes[len(result.Writes)-1]; !added || last.Kind != WriteWithdraw || last.Result != WriteWithdrawn {
		t.Fatalf("sent %v", sent(result))
	}
	requireInPlace(t, result)
}

// A change the node answers in a state no filing has is not taken for an
// applied one.
func TestApplyDoubtsAnOddAnswer(t *testing.T) {
	n := twoAssets(t, false)
	vault := n.nodes["vault"]
	n.answer("vault", "/changes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(signerapi.ChangeResponse{Change: assetChange("c1", "", signerapi.ChangeStateExpired, 1)})
			return
		}
		vault.ServeHTTP(w, r)
	})
	for _, w := range n.apply().Writes {
		if w.Node == "vault" && (w.Result != WriteUnknown || !strings.Contains(w.Detail, signerapi.ChangeStateExpired)) {
			t.Fatalf("write = %+v", w)
		}
	}
}

// The filing that the run gives up on ends no stale change, and the plan does
// not say it does.
func TestApplyEndsNothingWithoutAFiling(t *testing.T) {
	n := newExample(t, false)
	vault := n.nodes["vault"]
	stale := assetChange("stale", "", signerapi.ChangeStatePending, 1234567)
	stale.Asset.GenesisHash = "another chain"
	vault.AddChange(stale)
	if op := requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusPropose, ""); len(op.Ends) != 1 {
		t.Fatalf("op = %+v", op)
	}
	vault.Inject("POST /changes", fakenode.Fault{Times: 1, Status: http.StatusTooManyRequests, Code: signerapi.ErrCodeRateLimited})
	result := n.apply()
	if op := requireOp(t, *result.Plan, "asset:vault/mainnet/1234567", StatusWaiting, CodeRateLimited); op.Ends != nil {
		t.Fatalf("op = %+v", op)
	}
}

// A policies change of the client's that the file no longer asks for is
// withdrawn before its replacement is filed, so that an operator cannot
// approve it after. While it cannot be withdrawn, nothing replaces it.
func TestApplyWithdrawsWhatItSupersedes(t *testing.T) {
	start := func() *testNet {
		n := newExample(t, false)
		n.converge()
		n.files["hot.json"] = capped(t, "@vault.hot", "100000")
		requireSent(t, n.apply(), "file pol:vault: pending")
		n.files["hot.json"] = capped(t, "@vault.hot", "200000")
		return n
	}
	n := start()
	requireSent(t, n.apply(), "withdraw pol:vault: withdrawn", "file pol:vault: pending")

	// The operator approved it first: it is live, and the replacement is
	// written against that.
	n = start()
	n.nodes["vault"].OnWrite(func(route string) {
		if strings.HasPrefix(route, "DELETE") {
			n.nodes["vault"].Approve()
		}
	})
	result := n.apply()
	requireSent(t, result, "withdraw pol:vault: refused", "file pol:vault: pending")
	if result.Writes[0].Code != signerapi.ErrCodeChangeNotPending {
		t.Fatalf("write = %+v", result.Writes[0])
	}

	for _, acts := range []bool{false, true} {
		n = start()
		n.nodes["vault"].Inject("DELETE /changes/", fakenode.Fault{Times: 1, Acts: acts})
		want := []string{"withdraw pol:vault: unknown", "withdraw pol:vault: withdrawn", "file pol:vault: pending"}
		if acts {
			want = []string{"withdraw pol:vault: unknown", "file pol:vault: pending"}
		}
		requireSent(t, n.apply(), want...)
	}

	n = start()
	n.nodes["vault"].Inject("DELETE /changes/", fakenode.Fault{Times: 2})
	result = n.apply()
	requireSent(t, result, "withdraw pol:vault: unknown", "withdraw pol:vault: unknown")
	requireOp(t, *result.Plan, "pol:vault", StatusBlocked, CodeNodeUnavailable)

	// A node that still lists what it answered as withdrawn is asked once.
	n = start()
	n.files = planExampleFiles(t)
	vault := n.nodes["vault"]
	open := vault.Changes()[len(vault.Changes())-1]
	plans := 0
	vault.OnRead(func(path string) {
		vault.AddChange(open)
		if path == "/changes" {
			plans++
		}
	})
	result = n.apply()
	requireSent(t, result, "withdraw pol:vault: withdrawn")
	requireOp(t, *result.Plan, "pol:vault", StatusBlocked, CodeNodeUnsettled)
	if plans != 2 {
		t.Fatalf("planned %d times", plans)
	}

	// One refused is not asked for again when another is.
	n = start()
	vault = n.nodes["vault"]
	vault.AddChange(policiesChange("by-hand", "", signerapi.ChangeStatePending, n.held("vault.hot")))
	asked := 0
	vault.OnWrite(func(route string) {
		switch asked++; asked {
		case 1:
			vault.Inject("DELETE /changes/", fakenode.Fault{Times: 1, Status: http.StatusForbidden, Code: signerapi.ErrCodeForbidden})
		case 2:
			vault.Inject("DELETE /changes/", fakenode.Fault{Times: 1})
		}
	})
	result = n.apply()
	requireSent(t, result, "withdraw pol:vault: refused", "withdraw pol:vault: unknown", "withdraw pol:vault: withdrawn")
	requireOp(t, *result.Plan, "pol:vault", StatusBlocked, CodeNodeRefused)

	// Nor does one that shows up after the node stopped pass for a wait.
	n = start()
	n.files = planExampleFiles(t)
	n.text += "  - {node: vault, network: mainnet, asset_id: 77}\n"
	vault = n.nodes["vault"]
	vault.OnWrite(func(route string) {
		if route == "POST /changes" {
			vault.AddChange(policiesChange("late", "", signerapi.ChangeStatePending, n.held("vault.hot")))
		}
	})
	vault.Inject("POST /changes", fakenode.Fault{Times: 1, Status: http.StatusTooManyRequests, Code: signerapi.ErrCodeRateLimited})
	result = n.apply()
	requireSent(t, result, "withdraw pol:vault: withdrawn", "file asset:vault/mainnet/77: refused")
	if op := requireOp(t, *result.Plan, "pol:vault", StatusBlocked, CodeRateLimited); !slices.Equal(op.Supersedes, []string{"late"}) || settled(*result.Plan) {
		t.Fatalf("op = %+v", op)
	}

	// It is withdrawn before anything else is written there, so a node that
	// then takes no more writes has nothing left open to approve.
	n = start()
	n.text += "  - {node: vault, network: mainnet, asset_id: 77}\n"
	n.nodes["vault"].Inject("POST /changes", fakenode.Fault{Times: 1, Status: http.StatusTooManyRequests, Code: signerapi.ErrCodeRateLimited})
	result = n.apply()
	requireSent(t, result, "withdraw pol:vault: withdrawn", "file asset:vault/mainnet/77: refused")
	requireOp(t, *result.Plan, "pol:vault", StatusWaiting, CodeDependency)

	// One that could not be withdrawn is named, whatever its operation waits
	// for and however the node refused, and the run is not settled. Another
	// is withdrawn all the same, unless the node takes no more writes.
	for _, files := range []map[string]string{n.files, planExampleFiles(t)} {
		for code, refused := range map[string]struct {
			status int
			plan   OpCode
			next   NextCode
			sent   []string
		}{
			signerapi.ErrCodeForbidden: {http.StatusForbidden, CodeNodeRefused, NextFixDeployment,
				[]string{"withdraw pol:vault: refused", "withdraw pol:vault: withdrawn", "file asset:vault/mainnet/77: pending"}},
			signerapi.ErrCodeRateLimited:     {http.StatusTooManyRequests, CodeRateLimited, NextApplyAgain, []string{"withdraw pol:vault: refused"}},
			signerapi.ErrCodeChangeQueueFull: {http.StatusConflict, CodeQueueFull, NextApplyAgain, []string{"withdraw pol:vault: refused"}},
		} {
			n = start()
			n.text += "  - {node: vault, network: mainnet, asset_id: 77}\n"
			n.files = files
			vault := n.nodes["vault"]
			vault.SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 77})
			vault.AddChange(policiesChange("by-hand", "", signerapi.ChangeStatePending, n.held("vault.hot")))
			vault.Inject("DELETE /changes/", fakenode.Fault{Times: 1, Status: refused.status, Code: code})
			result = n.apply()
			requireSent(t, result, refused.sent...)
			held := requireOp(t, *result.Plan, "pol:vault", StatusBlocked, refused.plan)
			if len(held.Supersedes) == 0 || !strings.Contains(held.Detail, "change "+held.Supersedes[0]+",") || nextFor(*held) != refused.next || settled(*result.Plan) {
				t.Fatalf("op = %+v, next %s", held, nextFor(*held))
			}
		}
	}

	// Back to what is live, it is withdrawn and nothing is filed.
	n = start()
	n.files = planExampleFiles(t)
	result = n.apply()
	requireSent(t, result, "withdraw pol:vault: withdrawn")
	requireInPlace(t, result)
}

// A policies change is written against the policy the node holds when it is
// filed: the run plans once more when that moved, and no more than once.
func TestApplyWhenTheNodesPolicyMoves(t *testing.T) {
	for moves, want := range map[int]OpStatus{1: StatusMatched, 2: StatusBlocked} {
		n := onePolicy(t)
		vault := n.nodes["vault"]
		vault.SetAttended(true)
		moved := 0
		vault.OnWrite(func(string) {
			if moved++; moved <= moves {
				vault.AddAsset("mainnet", uint64(moved), "Other", "OT", 0)
			}
		})
		result := n.apply()
		if op := findOp(*result.Plan, "pol:vault"); op.Status != want || want == StatusBlocked && op.Code != CodeNodeUnsettled {
			t.Fatalf("after %d moves pol:vault = %+v", moves, op)
		}
		if len(result.Writes) != 2 || result.Writes[0].Result != WriteRefused {
			t.Fatalf("after %d moves: %v", moves, sent(result))
		}
	}
}

// Policies wait for every asset the run still adds, named by a document or
// not: an added asset would end them as stale.
func TestApplyFilesPoliciesAfterAssets(t *testing.T) {
	n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nkeys: {vault.hot: {key_type: native.ed25519, policy: d.json}}\nassets:\n  - {node: vault, network: mainnet, asset_id: 1234567}\n",
		map[string]string{"d.json": capped(t, "@vault.hot", "100000")})
	n.nodes["vault"].AddKey(signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	result := n.apply()
	requireSent(t, result, "file asset:vault/mainnet/1234567: pending")
	requireOp(t, *result.Plan, "pol:vault", StatusWaiting, CodeDependency)
	// One the operator rejected is filed again, and waited for.
	n.nodes["vault"].End(signerapi.ChangeStateRejected, "")
	result = n.apply()
	requireSent(t, result, "file asset:vault/mainnet/1234567: pending")
	requireOp(t, *result.Plan, "pol:vault", StatusWaiting, CodeDependency)
}

// What a change that is open already asks of whom: one being applied needs no
// review, and is its operator's to look at when no filing of apply's can settle
// it, and one the file may not ask for is not put forward for approval.
func TestApplyStandsOnOpenChanges(t *testing.T) {
	n := twoAssets(t, false)
	vault := n.nodes["vault"]
	vault.AddChange(assetChange("c1", "", signerapi.ChangeStateApplying, 1))
	vault.AddChange(assetChange("c2", "by-hand-too", signerapi.ChangeStatePending, 2))
	vault.AddChange(policiesChange("c3", "by-hand-three", signerapi.ChangeStatePending, "other"))
	n.nodes["control"].SetAttended(true)
	n.files["vault.json"] = strings.Replace(n.files["vault.json"], "@vault.hot", "@vault.later", 1)
	n.text = strings.Replace(strings.Replace(n.text, "policy: vault.json", "policy: inherit", 1), "assets:", `  control.w: {key_type: aplane.witness-ed25519.v1, policy: inherit}
  vault.later: {key_type: aplane.htlc.v2, policy: vault.json, parameters: {receiver: NOT-AN-ADDRESS}}
assets:`, 1)
	result := n.apply()
	if op := requireOp(t, *result.Plan, "asset:vault/mainnet/1", StatusWaiting, CodeChangePending); !strings.Contains(op.Detail, "being applied") {
		t.Errorf("detail = %q", op.Detail)
	}
	requireOp(t, *result.Plan, "change:vault/c3", StatusWaiting, CodeChangePending)
	want := []NextStep{
		{Code: NextReviewChanges, Node: "vault", Ops: []string{"asset:vault/mainnet/2"}, Changes: []string{"c2"}},
		{Code: NextNodeOperator, Node: "vault", Ops: []string{"asset:vault/mainnet/1"}},
		{Code: NextFixDeployment, Node: "vault", Ops: []string{"gen:vault.later"}},
	}
	if fmt.Sprint(result.Next) != fmt.Sprint(want) {
		t.Fatalf("next = %+v, want %+v", result.Next, want)
	}
}

// Rekeys are a person's: apply sends nothing for them, and names them once
// everything they rely on is in place.
func TestApplyLeavesRekeysToTheirHolders(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	result := n.apply()
	if countWrites(result, "pol:vault") != 1 || countWrites(result, rekeyOp) != 0 {
		t.Fatalf("sent %v", sent(result))
	}
	if len(result.Next) != 1 || result.Next[0].Code != NextReviewChanges {
		t.Fatalf("next = %+v, want the review alone", result.Next)
	}
	n.approve()
	result = n.apply()
	requireSent(t, result)
	requireOp(t, *result.Plan, rekeyOp, StatusWaiting, CodeAuthorizerUnread)
	if len(result.Next) != 1 || result.Next[0].Code != NextStatus || result.Next[0].Node != "" || !slices.Contains(result.Next[0].Ops, rekeyOp) {
		t.Fatalf("next = %+v, want the rekeys", result.Next)
	}

	// One that is ready is still not named while anything else is open.
	n.text += "assets:\n  - {node: vault, network: mainnet, asset_id: 1}\n"
	n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 1})
	result = n.apply()
	requireOp(t, *result.Plan, rekeyOp, StatusWaiting, CodeAuthorizerUnread)
	if len(result.Next) != 1 || result.Next[0].Code != NextReviewChanges {
		t.Fatalf("next = %+v, want the review alone", result.Next)
	}
}

// Filing an asset reads the chain, from the same budget as a lookup, so
// apply looks none up. It files what the node takes, and leaves the rest to
// a later run.
func TestApplyStaysWithinANodesLimits(t *testing.T) {
	files := func(result ApplyResult, want WriteResult) (count int) {
		for _, w := range result.Writes {
			if w.Result == want {
				count++
			}
		}
		return count
	}
	const total = maxChainReads + 5
	n := manyAssets(t, total)
	n.nodes["vault"].OnRead(func(path string) {
		if path == "/assets/lookup" {
			t.Error("an apply looked an asset up")
		}
	})
	result := n.apply()
	if files(result, WritePending) != maxOpenChanges || files(result, WriteRefused) != 1 || result.Next[0].Code != NextReviewChanges || len(result.Next[0].Changes) != maxOpenChanges {
		t.Fatalf("%v, next %+v", sent(result), result.Next)
	}
	requireOp(t, *result.Plan, "asset:vault/mainnet/17", StatusWaiting, CodeQueueFull)
	requireOp(t, *result.Plan, "asset:vault/mainnet/18", StatusWaiting, CodeQueueFull)
	if !settled(*result.Plan) {
		t.Error("a full queue is no failure")
	}
	n.approve()
	if result = n.apply(); files(result, WritePending) != total-maxOpenChanges {
		t.Fatalf("after the review: %v", sent(result))
	}

	n = manyAssets(t, total)
	n.nodes["vault"].SetAttended(true)
	result = n.apply()
	if files(result, WritePending) != maxChainReads || files(result, WriteRefused) != 1 {
		t.Fatalf("attended: %v", sent(result))
	}
	requireOp(t, *result.Plan, "asset:vault/mainnet/25", StatusWaiting, CodeRateLimited)
	if len(result.Next) != 1 || result.Next[0].Code != NextApplyAgain || !settled(*result.Plan) {
		t.Fatalf("next = %+v", result.Next)
	}
	// Within the same minute the node still refuses, and that is no failure.
	if result, err := applyDeployment(t.Context(), n.bundle, n.connect); err != nil || files(result, WriteRefused) != 1 || len(result.Writes) != 1 {
		t.Fatalf("at once again: %v, %v", sent(result), err)
	}
	requireInPlace(t, n.apply())
}

// A value the key type does not take is refused at prepare, and no
// generation is sent.
func TestApplyPreparesAKeyFirst(t *testing.T) {
	n := newTestNet(t, `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.bad: {key_type: aplane.htlc.v2, policy: inherit, parameters: {receiver: NOT-AN-ADDRESS}}
  vault.good: {key_type: native.ed25519, policy: inherit}
`, nil)
	result := n.apply()
	requireSent(t, result, "generate gen:vault.good: created")
	requireOp(t, *result.Plan, "gen:vault.bad", StatusBlocked, CodeNodeRefused)
	if len(result.Next) != 1 || result.Next[0].Code != NextFixDeployment || settled(*result.Plan) {
		t.Fatalf("next = %+v", result.Next)
	}
}

// A generated key is used only once the node lists it as it answered, with
// the contract it prepared.
func TestApplyChecksAGeneratedKey(t *testing.T) {
	for name, tamper := range map[string]func(*signerapi.KeyInfo){
		"another contract": func(k *signerapi.KeyInfo) { k.Host = &signerapi.HostInfo{Rekey: "spending_key"} },
		"another address":  func(k *signerapi.KeyInfo) { k.Address = addressOf(77) },
	} {
		t.Run(name, func(t *testing.T) {
			n := newExample(t, true)
			vault := n.nodes["vault"]
			vault.OnRead(func(path string) {
				if path == "/status" {
					for _, key := range vault.Keys() {
						if key.Label == "hot" && key.Address != addressOf(77) {
							vault.EditKey(key.Address, tamper)
						}
					}
				}
			})
			result := n.apply()
			requireOp(t, *result.Plan, "gen:vault.hot", StatusBlocked, CodeContractMismatch)
			requireOp(t, *result.Plan, "gen:vault.treasury", StatusWaiting, CodeDependency)
			if len(vault.Keys()) != 1 {
				t.Fatalf("keys = %+v", vault.Keys())
			}
			if len(result.Next) != 1 || result.Next[0].Code != NextNodeOperator || result.Next[0].Node != "vault" {
				t.Fatalf("next = %+v", result.Next)
			}
		})
	}

	// So is one whose answer was lost: the node prepared its contract.
	lost := newExample(t, true)
	vault := lost.nodes["vault"]
	vault.Inject("POST /admin/generate", fakenode.Fault{Times: 1, Acts: true})
	vault.OnRead(func(string) {
		for _, key := range vault.Keys() {
			if key.Label == "hot" {
				vault.EditKey(key.Address, func(k *signerapi.KeyInfo) { k.Host = &signerapi.HostInfo{Rekey: "spending_key"} })
			}
		}
	})
	requireOp(t, *lost.apply().Plan, "gen:vault.hot", StatusBlocked, CodeContractMismatch)

	// An account that does not embed the file's witness is in conflict, in
	// any run.
	n := newExample(t, true)
	requireInPlace(t, n.apply())
	for _, key := range n.nodes["vault"].Keys() {
		if key.Label == "treasury" {
			n.nodes["vault"].EditKey(key.Address, func(k *signerapi.KeyInfo) { k.Host.Cosigner.ComponentKeyID = "other" })
		}
	}
	requireOp(t, n.plan(), "gen:vault.treasury", StatusConflict, CodeContractDiffers)
}

// A key an operator deletes as soon as it is made is not made again in the
// same run.
func TestApplyGeneratesAKeyOnceARun(t *testing.T) {
	n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nkeys:\n  vault.a: {key_type: native.ed25519, policy: inherit}\n", nil)
	vault := n.nodes["vault"]
	vault.OnRead(func(path string) {
		for _, key := range vault.Keys() {
			vault.DeleteKey(key.Address)
		}
	})
	result := n.apply()
	requireSent(t, result, "generate gen:vault.a: created")
	requireOp(t, *result.Plan, "gen:vault.a", StatusWaiting, CodeAlreadyTried)
	if result.Next[0].Code != NextApplyAgain {
		t.Fatalf("next = %+v", result.Next)
	}
}

// A generation the node refuses, or made and could not list, is not tried
// again, and the latter ends the run's writes there.
func TestApplyRefusedGenerations(t *testing.T) {
	for code, want := range map[string]struct {
		status int
		op     OpCode
		sent   []string
	}{
		signerapi.ErrCodeLabelInUse:   {http.StatusConflict, CodeNodeRefused, []string{"generate gen:vault.a: refused", "generate gen:vault.b: created"}},
		signerapi.ErrCodeCacheRefresh: {http.StatusInternalServerError, CodeNodeUnhealthy, []string{"generate gen:vault.a: unknown"}},
	} {
		n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nkeys:\n  vault.a: {key_type: native.ed25519, policy: inherit}\n  vault.b: {key_type: native.ed25519, policy: inherit}\n", nil)
		n.nodes["vault"].Inject("POST /admin/generate", fakenode.Fault{Times: 1, Status: want.status, Code: code})
		result := n.apply()
		requireSent(t, result, want.sent...)
		requireOp(t, *result.Plan, "gen:vault.a", StatusBlocked, want.op)
		requireInPlace(t, n.apply())
	}
}

// endsAfter is a transport that ends a run's context once it has passed on the
// whole answer to the request for path.
type endsAfter struct {
	path string
	end  context.CancelFunc
}

func (e endsAfter) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && r.URL.Path == e.path {
		response.Body = &endingBody{response.Body, e.end}
	}
	return response, err
}

type endingBody struct {
	io.ReadCloser
	end context.CancelFunc
}

func (b *endingBody) Close() error {
	defer b.end()
	return b.ReadCloser.Close()
}

// A write for which a node has no time left, or the run has ended, is neither
// sent nor listed as sent.
func TestApplySendsNothingOutOfTime(t *testing.T) {
	n := newExample(t, true)
	run := newApplyRun(n.bundle)
	err := run.ask(t.Context(), "vault", func(context.Context) error { time.Sleep(time.Millisecond); return nil })
	if left := run.left["vault"]; err != nil || left > applyPatience-time.Millisecond {
		t.Fatalf("vault has %v left after a write, %v", left, err)
	}
	run.left["vault"] = 0
	op := findOp(n.plan(), "gen:vault.hot")
	for _, op := range []*Op{op, {ID: "pol:vault", Node: "vault", Status: StatusWithdraw, Supersedes: []string{"c1"}}} {
		if !run.writeNode(t.Context(), nil, []*Op{op}) || len(run.writes) > 0 {
			t.Fatalf("writes = %+v", run.writes)
		}
	}

	// Nor is a change filed again, when the reading before it took the rest.
	applying := twoAssets(t, true)
	leaveApplying(applying.nodes["vault"], signerapi.ChangeStateFailed)
	applying.apply()
	stuck := findOp(applying.plan(), "asset:vault/mainnet/1")
	before := len(applying.writes())
	again, ended := context.WithCancel(t.Context())
	reader := signerclient.NewSignerClient(applying.urls["vault"])
	reader.Client = &http.Client{Transport: endsAfter{"/changes/" + stuck.Change.ID, ended}}
	run = newApplyRun(applying.bundle)
	if run.write(again, reader, stuck) || again.Err() == nil || len(run.writes) > 0 || len(applying.writes()) != before {
		t.Fatalf("%v, writes = %+v", again.Err(), run.writes)
	}

	// Nor is a generation whose key was prepared by then.
	run = newApplyRun(n.bundle)
	ctx, cancel := context.WithCancel(t.Context())
	client := signerclient.NewSignerClient(n.urls["vault"])
	client.Client = &http.Client{Transport: endsAfter{"/admin/generate/prepare", cancel}}
	if run.write(ctx, client, op) || ctx.Err() == nil || len(run.writes) > 0 || len(n.writes()) > 0 {
		t.Fatalf("%v, writes = %+v", ctx.Err(), run.writes)
	}
}

// A node that spent its time gets no more writes and no more reads, and is
// one to ask again later: its operator has nothing to do.
func TestApplyBoundsANodesTime(t *testing.T) {
	requireSlow := func(plan Plan, op string) {
		t.Helper()
		requireOp(t, plan, op, StatusBlocked, CodeNodeSlow)
		steps := nextSteps(plan)
		if i := slices.IndexFunc(steps, func(s NextStep) bool { return slices.Contains(s.Ops, op) }); i < 0 || steps[i].Code != NextApplyAgain {
			t.Fatalf("next = %+v", steps)
		}
	}
	n := newExample(t, true)
	run := newApplyRun(n.bundle)
	run.left["vault"] = 0
	plan, done := run.round(t.Context(), n.bundle, n.connect)
	if done || !strings.Contains(findOp(plan, "gen:vault.hot").Detail, "is spent") {
		t.Fatalf("done %v, %+v", done, findOp(plan, "gen:vault.hot"))
	}
	requireSlow(plan, "gen:vault.hot")
	if got := n.writes(); slices.ContainsFunc(got, func(w string) bool { return strings.HasPrefix(w, "vault") }) || len(got) == 0 {
		t.Fatalf("the nodes got %v", got)
	}

	// Reading the nodes takes of the same time.
	n = newExample(t, true)
	n.apply()
	run = newApplyRun(n.bundle)
	if _, done := run.round(t.Context(), n.bundle, n.connect); !done || run.left["control"] >= applyPatience {
		t.Fatalf("done %v, control has %v left", done, run.left["control"])
	}

	// A write that is not answered takes no more than what is left.
	n = twoAssets(t, true)
	vault := n.nodes["vault"]
	n.answer("vault", "/changes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			hang(w, r)
			return
		}
		vault.ServeHTTP(w, r)
	})
	run = newApplyRun(n.bundle)
	run.left["vault"] = 500 * time.Millisecond
	start := time.Now()
	if _, done := run.round(t.Context(), n.bundle, n.connect); done || time.Since(start) > 5*time.Second {
		t.Fatalf("done %v after %v", done, time.Since(start))
	}
	plan, _ = run.round(t.Context(), n.bundle, n.connect)
	requireSlow(plan, "asset:vault/mainnet/1")
	requireOp(t, plan, "pol:control", StatusMatched, "")
}

// Connecting takes of a node's time, and no more than it has; the others keep
// theirs, and a node with none left is not connected to.
func TestConnectTakesOfANodesTime(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	n := newExample(t, true)
	d := New(t.TempDir())
	addEndpoint(t, d, "slow", endpointOf(config.ClientEndpointRoleOtherSigner, sshtest.Serve(t, nil)))
	nodes, err := d.nodes()
	if err != nil {
		t.Fatal(err)
	}
	slow := nodes["slow"]
	slow.ssh.Port = silent.Addr().(*net.TCPAddr).Port
	job := job{bundle: n.bundle, nodes: map[string]Node{}}
	left := map[string]time.Duration{"vault": 100 * time.Millisecond, "control": 0}
	for _, declared := range n.bundle.Nodes {
		job.nodes[declared.Endpoint] = slow
	}
	start := time.Now()
	targets, closeConnections := job.connect(t.Context(), left)
	defer closeConnections()
	if took := time.Since(start); took < 100*time.Millisecond || took > 5*time.Second {
		t.Fatalf("connecting took %v: %+v", took, targets)
	}
	if left["vault"] > 0 || left["control"] != 0 {
		t.Fatalf("left = %v", left)
	}
	for _, target := range targets {
		if target.err == nil || target.patience > 0 || errors.Is(target.err, errNoTimeLeft) != (target.name == "control") {
			t.Fatalf("target = %+v", target)
		}
	}
}

// oneAccount is a network file with one signer.
const oneAccount = `aplane network v1
network mainnet
signer vault
account till : falcon, bounded
till may send algo to cold
till may never be rekeyed
till fee at most 0.02 algo
`

// deployable is a Deployer with oneAccount as a file, and vault behind SSH.
func deployable(t *testing.T) (*Deployer, string, *fakenode.Node, *sshtest.Node) {
	t.Helper()
	d, file := networkFile(t, oneAccount)
	node := fakenode.New(noderole.RoleSigner)
	for _, info := range testKeyTypes[noderole.RoleSigner] {
		node.AddKeyType(info)
	}
	front := sshtest.Serve(t, node)
	addEndpoint(t, d, "vault", endpointOf(config.ClientEndpointRoleSigner, front))
	return d, file, node, front
}

// An apply shows the file's text, what it means and the plan, writes once that
// is agreed to, and asks nothing once nothing is left to write.
func TestApplyAsksOnceForWhatItWrites(t *testing.T) {
	d, file, node, front := deployable(t)
	asked := 0
	result, err := d.Apply(t.Context(), file, func(p Proposal) bool {
		asked++
		if string(p.Text) != oneAccount || findOp(p.Plan, "gen:vault.till").Status != StatusCreate || len(node.Writes()) != 0 {
			t.Errorf("asked about %+v, with %v written", p, node.Writes())
		}
		return true
	})
	if err != nil || asked != 1 {
		t.Fatalf("Apply() asked %d times: %v", asked, err)
	}
	requireSent(t, result, "generate gen:vault.till: created", "file pol:vault: pending")
	if want := []SuggestedAlias{{Name: "mesh-till", Address: result.Writes[0].Selector}}; !slices.Equal(result.Aliases, want) {
		t.Errorf("aliases = %+v, want %+v", result.Aliases, want)
	}
	never := func(Proposal) bool { t.Error("asked with nothing to write"); return true }
	for _, want := range []NextCode{NextReviewChanges, ""} {
		result, err = d.Apply(t.Context(), file, never)
		if err != nil || len(result.Writes) != 0 || want == "" != (len(result.Next) == 0) || want != "" && result.Next[0].Code != want {
			t.Fatalf("Apply() = %+v, %v, want %q next", result, err, want)
		}
		node.Approve()
	}
	requireInPlace(t, result)
	requireConnectionsClosed(t, front)
	if err := os.WriteFile(file, []byte(strings.Replace(oneAccount, "vault", "elsewhere", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Apply(t.Context(), file, never); !errors.Is(err, ErrEndpoint) {
		t.Errorf("Apply() with an unknown endpoint: %v", err)
	}
}

// What was agreed to is what is applied: a no, or anything that changed
// between the question and the answer, writes nothing.
func TestApplyWritesOnlyWhatWasAgreedTo(t *testing.T) {
	alias := func(address string) func(*testing.T, *Deployer, string) {
		return func(t *testing.T, d *Deployer, _ string) {
			aliases := cache.LoadAliasCacheFromStore(cache.NewStore(d.dataDir))
			aliases.Aliases["cold"] = address
			if err := aliases.SaveCacheLocked(); err != nil {
				t.Fatal(err)
			}
		}
	}
	rewrite := func(old, new string) func(*testing.T, *Deployer, string) {
		return func(t *testing.T, _ *Deployer, file string) {
			if err := os.WriteFile(file, []byte(strings.Replace(oneAccount, old, new, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, tt := range map[string]struct {
		meanwhile func(*testing.T, *Deployer, string)
		yes       bool
		want      error
	}{
		"a no":                 {nil, false, ErrNotAgreed},
		"another amount":       {rewrite("0.02", "2"), true, ErrChangedSincePlan},
		"a comment":            {rewrite("network mainnet", "network mainnet # ours"), true, ErrChangedSincePlan},
		"a file that is wrong": {rewrite("till may send algo to cold", "till may send"), true, ErrChangedSincePlan},
		"no file":              {func(t *testing.T, _ *Deployer, file string) { _ = os.Remove(file) }, true, ErrChangedSincePlan},
		"another cold":         {alias(addressOf(66)), true, ErrChangedSincePlan},
		"an unrelated alias": {func(t *testing.T, d *Deployer, _ string) {
			aliases := cache.LoadAliasCacheFromStore(cache.NewStore(d.dataDir))
			aliases.Aliases["warm"] = addressOf(67)
			if err := aliases.SaveCacheLocked(); err != nil {
				t.Fatal(err)
			}
		}, true, nil},
		"another node": {func(t *testing.T, d *Deployer, _ string) {
			endpoint := signerAt("ssh://elsewhere.example")
			endpoint.Role = config.ClientEndpointRoleSigner
			addEndpoint(t, d, "vault", endpoint)
		}, true, ErrChangedSincePlan},
		"another apply": {func(t *testing.T, d *Deployer, _ string) {
			unlock, err := fsutil.TryLock(filepath.Join(d.dataDir, applyLockFile))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(unlock)
		}, true, ErrApplyRunning},
	} {
		t.Run(name, func(t *testing.T) {
			d, file, node, _ := deployable(t)
			_, err := d.Apply(t.Context(), file, func(Proposal) bool {
				if tt.meanwhile != nil {
					tt.meanwhile(t, d, file)
				}
				return tt.yes
			})
			if !errors.Is(err, tt.want) {
				t.Fatalf("Apply() error = %v, want %v", err, tt.want)
			}
			if wrote := len(node.Writes()) != 0; wrote != (tt.want == nil) {
				t.Fatalf("the node got %v", node.Writes())
			}
		})
	}
}
