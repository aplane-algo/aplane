// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/apdeployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// answer puts handler in front of a test node for one path.
func (n *testNet) answer(node, path string, handler http.HandlerFunc) {
	fake := n.nodes[node]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			handler(w, r)
			return
		}
		fake.ServeHTTP(w, r)
	}))
	n.t.Cleanup(server.Close)
	n.urls[node] = server.URL
}

// hang answers nothing for as long as the client waits, up to ten seconds.
func hang(_ http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body) // the server sees the client leave only past the body
	select {
	case <-r.Context().Done():
	case <-time.After(10 * time.Second):
	}
}

// planWithin plans with each node given patience, and requires that the plan
// ends in much less time than a node hangs for.
func (n *testNet) planWithin(ctx context.Context, patience time.Duration) Plan {
	n.t.Helper()
	var targets []planTarget
	for _, declared := range n.bundle.Nodes {
		targets = append(targets, planTarget{name: declared.Name, client: signerclient.NewSignerClient(n.urls[declared.Name]), patience: patience})
	}
	start := time.Now()
	plan := planDeployment(ctx, n.bundle, testPrincipal, targets, nil, true).plan
	if took := time.Since(start); took > 5*time.Second {
		n.t.Fatalf("the plan took %v", took)
	}
	return plan
}

// A list of changes that does not end is refused for what a node cannot
// hold or a page that leads nowhere, and the other nodes are still planned.
func TestPlanRefusesAnEndlessListOfChanges(t *testing.T) {
	page := func(changes int, cursor string) signerapi.ChangeListResponse {
		response := signerapi.ChangeListResponse{Changes: []signerapi.Change{}, NextCursor: cursor}
		for i := range changes {
			response.Changes = append(response.Changes, signerapi.Change{ID: fmt.Sprintf("chg-%s-%d", cursor, i), Kind: signerapi.ChangeKindAsset, State: signerapi.ChangeStateApplied})
		}
		return response
	}
	for name, tc := range map[string]struct {
		answer func(n int) signerapi.ChangeListResponse
		pages  int
		detail string
	}{
		"the same cursor":      {func(int) signerapi.ChangeListResponse { return page(1, "again") }, 2, "does not advance"},
		"empty pages":          {func(n int) signerapi.ChangeListResponse { return page(0, fmt.Sprint(n)) }, 1, "does not advance"},
		"more than a node has": {func(n int) signerapi.ChangeListResponse { return page(100, fmt.Sprint(n)) }, 2, "more changes than the 144"},
		"one too many":         {func(int) signerapi.ChangeListResponse { return page(maxOpenChanges+maxAgentReceipts+1, "") }, 1, "more changes than the 144"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTestNet(t, planExample, planExampleFiles(t))
			pages := 0
			n.answer("vault", "/changes", func(w http.ResponseWriter, r *http.Request) {
				pages++
				_ = json.NewEncoder(w).Encode(tc.answer(pages))
			})
			plan := n.plan()
			if vault := plan.Nodes[1]; vault.Read != NodeUnavailable || !strings.Contains(vault.Detail, tc.detail) || pages != tc.pages {
				t.Fatalf("vault read %s %q after %d pages", vault.Read, vault.Detail, pages)
			}
			requireOp(t, plan, "gen:vault.hot", StatusBlocked, CodeNodeUnreadable)
			requireOp(t, plan, "gen:control.ops", StatusCreate, CodeUnpinned)
		})
	}

	n := newTestNet(t, planExample, planExampleFiles(t))
	n.answer("vault", "/changes", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(page(maxOpenChanges+maxAgentReceipts, ""))
	})
	if vault := n.plan().Nodes[1]; vault.Read != NodeOK {
		t.Fatalf("a full node reads %s: %s", vault.Read, vault.Detail)
	}
}

// A node that does not answer costs the plan its patience once, over the
// read and every later question, and the other nodes are still planned.
func TestPlanEndsANodeThatDoesNotAnswer(t *testing.T) {
	const patience = 300 * time.Millisecond
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.answer("vault", "/keys", hang)
	plan := n.planWithin(t.Context(), patience)
	if plan.Nodes[1].Read != NodeUnavailable || !strings.Contains(plan.Nodes[1].Detail, "deadline exceeded") {
		t.Fatalf("vault = %+v", plan.Nodes[1])
	}
	requireOp(t, plan, "gen:vault.hot", StatusBlocked, CodeNodeSlow)
	requireOp(t, plan, "gen:control.ops", StatusCreate, CodeUnpinned)

	var keys strings.Builder
	for i := range 40 {
		fmt.Fprintf(&keys, "  vault.k%d: {key_type: native.ed25519, policy: inherit}\n", i)
	}
	n = newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}, control: {endpoint: c, role: cosigner}}\nkeys:\n"+keys.String(), nil)
	for i := range 40 {
		n.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: fmt.Sprintf("k%d", i)})
	}
	n.answer("vault", "/admin/generate/compare", hang)
	plan = n.planWithin(t.Context(), patience)
	requireOp(t, plan, "gen:vault.k0", StatusWaiting, CodeNodeSlow)
	requireOp(t, plan, "gen:vault.k39", StatusWaiting, CodeNodeSlow)
}

// A node whose time runs out among its asset lookups leaves the rest to the
// next plan, as one out of chain reads does: nothing is wrong with them.
func TestPlanIsPartialWhenANodesTimeRunsOutAmongLookups(t *testing.T) {
	n := manyAssets(t, 5)
	var lookups atomic.Int32 // an abandoned request may still be in the handler
	fake := n.nodes["vault"]
	n.answer("vault", "/assets/lookup", func(w http.ResponseWriter, r *http.Request) {
		if lookups.Add(1) > 2 {
			hang(w, r)
			return
		}
		fake.ServeHTTP(w, r)
	})
	plan := n.planWithin(t.Context(), time.Second)
	for i, op := range plan.Ops[:5] {
		if proposed := op.Status == StatusPropose; proposed != (i < 2) || !proposed && (op.Status != StatusWaiting || op.Code != CodeNodeSlow) {
			t.Fatalf("%s = %s %s: %s", op.ID, op.Status, op.Code, op.Detail)
		}
	}
	if lookups.Load() != 3 || len(plan.Unresolved) != 1 || plan.Unresolved[0].Op != "node:vault" || plan.Unresolved[0].Code != UnresolvedPartial || !plan.Settled() {
		t.Fatalf("%d lookups, unresolved %+v", lookups.Load(), plan.Unresolved)
	}
}

// An interrupt ends the question a plan is asking, not only the next one.
func TestPlanEndsWithItsContext(t *testing.T) {
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.answer("vault", "/keys", func(w http.ResponseWriter, r *http.Request) {
		interrupt()
		hang(w, r)
	})
	n.planWithin(ctx, nodePatience)
}

// A node names each key by a selector of its kind, checked where it is
// read: no other text gets into a plan as one.
func TestPlanRefusesAKeyListedByAnythingButASelector(t *testing.T) {
	account, id := addressOf(7), witness.DeriveID(witness.Ed25519V1, make([]byte, 32))
	for name, tc := range map[string]struct{ node, label, listed, kind string }{
		"hostile text":            {"vault", "hot", "\x1b[2J\x1b[HAAAA all matched", "Algorand address"},
		"a checksum off":          {"vault", "hot", account[:20] + "B" + account[21:], "Algorand address"},
		"a witness on a signer":   {"vault", "hot", id, "Algorand address"},
		"an account on a witness": {"control", "ops", account, "Witness Key ID"},
		"space around it":         {"control", "ops", id + "\n", "Witness Key ID"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTestNet(t, planExample, planExampleFiles(t))
			keyType := "native.ed25519"
			if tc.node == "control" {
				keyType = witness.Ed25519V1
			}
			held := n.nodes[tc.node].AddKey("admin", signerapi.AdminGenerateRequest{KeyType: keyType, Label: tc.label})
			n.nodes[tc.node].EditKey(held.Address, func(k *signerapi.KeyInfo) { k.Address = tc.listed })
			plan := n.plan()
			i := slices.IndexFunc(plan.Nodes, func(s NodeSummary) bool { return s.Name == tc.node })
			if node := plan.Nodes[i]; node.Read != NodeUnavailable || !strings.Contains(node.Detail, tc.kind) || strings.ContainsAny(node.Detail, "\x1b\n") {
				t.Fatalf("%s = %+v", tc.node, node)
			}
			requireOp(t, plan, "gen:"+tc.node+"."+tc.label, StatusBlocked, CodeNodeUnreadable)
		})
	}
}

// A node that is locked or in recovery, or holds the agent's key as a
// client's, is asked nothing more than its status, and one that locks while it
// is read says so.
func TestPlanNodesItCannotRead(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*fakenode.Node)
		read   NodeStatusCode
		code   OpCode
		detail string
	}{
		"locked":         {func(n *fakenode.Node) { n.SetLocked(true) }, NodeLocked, CodeNodeLocked, "the node is locked;"},
		"in recovery":    {(*fakenode.Node).SetRecovery, NodeLocked, CodeNodeLocked, "the node is in recovery:"},
		"a client there": {func(n *fakenode.Node) { n.SetHeldAs(auth.RoleClient) }, NodeNotAgent, CodeNodeUnreadable, `in the "client" role`},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTestNet(t, planExample, planExampleFiles(t))
			var asked []string
			n.nodes["vault"].OnRead(func(path string) { asked = append(asked, path) })
			tc.change(n.nodes["vault"])
			plan := n.plan()
			if node := plan.Nodes[1]; node.Read != tc.read || node.NodeRole != "signer" || !slices.Equal(asked, []string{"/status"}) || !strings.Contains(node.Detail, tc.detail) {
				t.Fatalf("vault = %+v, asked %v", node, asked)
			}
			requireOp(t, plan, "gen:vault.hot", StatusBlocked, tc.code)
			requireOp(t, plan, "gen:control.ops", StatusCreate, CodeUnpinned)
		})
	}

	n := newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["vault"].OnRead(func(path string) {
		if path == "/keys" {
			n.nodes["vault"].SetLocked(true)
		}
	})
	if plan := n.plan(); plan.Nodes[1].Read != NodeLocked || !strings.Contains(plan.Nodes[1].Detail, "locked or in recovery") {
		t.Fatalf("vault = %+v", plan.Nodes[1])
	}
}

// A node that settles at the third read is read; the plan asks for no
// policy of another principal's key, and reads each document at the
// snapshot of its context.
func TestPlanReadsPoliciesAtOneSnapshot(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	vault := n.nodes["vault"]
	vault.AddKey("admin", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "theirs"})
	vault.AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "undeclared"})
	vault.AddKey("admin", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "treasury"})
	hot := vault.AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	var asked []string
	vault.OnRead(func(path string) {
		if !strings.HasPrefix(path, "/policy/keys/") {
			return
		}
		if asked = append(asked, path); len(asked) < 3 {
			vault.SetPolicy("default", fmt.Sprintf("document %d", len(asked)))
		}
	})
	plan := n.plan()
	if plan.Nodes[1].Read != NodeOK || len(asked) != 3 || strings.TrimPrefix(asked[0], "/policy/keys/") != hot.Address || slices.ContainsFunc(asked, func(p string) bool { return p != asked[0] }) {
		t.Fatalf("vault = %+v, asked %v", plan.Nodes[1], asked)
	}
}
