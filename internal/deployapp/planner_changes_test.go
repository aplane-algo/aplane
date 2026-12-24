// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/deployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const mainnetGenesis = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="

// capped is another policy for key, which asks for a policies change on a
// converged deployment.
func capped(t *testing.T, key, fee string) string {
	return policytest.Signer(t, key, `{"max_fee_microalgos": "`+fee+`"}`)
}

func policiesChange(id, requestID, state string, selectors ...string) signerapi.Change {
	return signerapi.Change{ID: id, RequestID: requestID, Kind: signerapi.ChangeKindPolicies, State: state, Selectors: selectors}
}

func assetChange(id, requestID, state string, assetID uint64) signerapi.Change {
	return signerapi.Change{ID: id, RequestID: requestID, Kind: signerapi.ChangeKindAsset, State: state,
		Asset: &signerapi.AssetChange{Network: "mainnet", GenesisHash: mainnetGenesis, AssetID: assetID}}
}

func referenceChange(id, requestID, state, name, witnessKeyID string) signerapi.Change {
	return signerapi.Change{ID: id, RequestID: requestID, Kind: signerapi.ChangeKindReference, State: state,
		Reference: &signerapi.ReferenceChange{Name: name, KeyType: witness.Ed25519V1, WitnessKeyID: witnessKeyID}}
}

// The file went back to what is live while this client's change for other
// content is open: its operator could still approve it, so apply withdraws
// it, and the plan is not settled.
func TestPlanWithdrawsAPoliciesChangeThatWouldUndoWhatIsLive(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	original := n.files["hot.json"]
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	op := requireOp(t, n.plan(), "pol:vault", StatusPropose, "")
	vault := n.nodes["vault"]
	vault.AddChange(policiesChange("c-open", op.Change.RequestID, signerapi.ChangeStatePending, n.held("vault.hot")))
	requireOp(t, n.plan(), "pol:vault", StatusWaiting, CodeChangePending)

	n.files["hot.json"] = original
	plan := n.plan()
	op = requireOp(t, plan, "pol:vault", StatusWithdraw, CodeChangeUnwanted)
	if next := n.status().Next; len(next) != 1 || next[0].Code != NextApply || !slices.Equal(next[0].Ops, []string{"pol:vault"}) {
		t.Fatalf("next = %+v, want apply, which withdraws it", next)
	}
	if !slices.Equal(op.Supersedes, []string{"c-open"}) || settled(plan) || len(plan.Ops) != 7 {
		t.Fatalf("pol:vault = %+v, settled %v, ops %s", op, settled(plan), opSummary(plan))
	}

	// Only a pending policies change is withdrawn: one being applied no
	// longer can be, and is shown.
	vault.AddChange(policiesChange("c-open", op.ID, signerapi.ChangeStateApplying, n.held("vault.hot")))
	plan = n.plan()
	requireOp(t, plan, "pol:vault", StatusMatched, "")
	if op := requireOp(t, plan, "change:vault/c-open", StatusWaiting, CodeChangePending); !strings.Contains(op.Detail, "being applied") {
		t.Fatalf("detail = %q", op.Detail)
	}
	vault.AddChange(policiesChange("c-open", op.ID, signerapi.ChangeStateApplied, n.held("vault.hot")))
	if plan = n.plan(); len(plan.Ops) != 7 || !settled(plan) {
		t.Fatalf("ops %s", opSummary(plan))
	}
}

// Going back to content the client withdrew for another files it again, under
// the next attempt. An operator's rejection of it still blocks.
func TestPlanFilesWithdrawnContentAgain(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	vault, live := n.nodes["vault"], n.files["hot.json"]
	filed := map[string]string{} // each change's request
	withdraw := func(op *Op) {
		for _, id := range op.Supersedes {
			vault.AddChange(policiesChange(id, filed[id], signerapi.ChangeStateWithdrawn, n.held("vault.hot")))
		}
	}
	// propose files content as change id, the way apply does, and returns its
	// request's attempt.
	propose := func(id, content string) int {
		t.Helper()
		n.files["hot.json"] = content
		op := requireOp(t, n.plan(), "pol:vault", StatusPropose, "")
		withdraw(op)
		filed[id] = op.Change.RequestID
		vault.AddChange(policiesChange(id, filed[id], signerapi.ChangeStatePending, n.held("vault.hot")))
		requireOp(t, n.plan(), "pol:vault", StatusWaiting, CodeChangePending)
		parsed, _ := parseRequestID(filed[id])
		return parsed.attempt
	}
	a, b := capped(t, "@vault.hot", "100000"), capped(t, "@vault.hot", "200000")
	if first, other, again := propose("a1", a), propose("b1", b), propose("a2", a); first != 1 || other != 1 || again != 2 {
		t.Fatalf("A, B, A are attempts %d, %d, %d", first, other, again)
	}

	// Back to what is live, then B once more.
	n.files["hot.json"] = live
	withdraw(requireOp(t, n.plan(), "pol:vault", StatusWithdraw, CodeChangeUnwanted))
	requireOp(t, n.plan(), "pol:vault", StatusMatched, "")
	if again := propose("b2", b); again != 2 {
		t.Fatalf("B again is attempt %d", again)
	}

	// Content the operator rejected is filed again too, under the next.
	vault.AddChange(policiesChange("b2", filed["b2"], signerapi.ChangeStateRejected, n.held("vault.hot")))
	if again := propose("b3", b); again != 3 {
		t.Fatalf("B after its rejection is attempt %d", again)
	}
}

// Of the changes a node left applying, apply is to file again those whose
// content the file gives that node, and no other.
func TestPlanFilesAgainOnlyWhatTheFileAsksFor(t *testing.T) {
	text := strings.Replace(planExample, "nodes:\n", "nodes:\n  spare: {endpoint: s, role: signer}\n", 1) + "  - {node: vault, network: mainnet, asset_id: 5}\n"
	n := newTestNet(t, text, planExampleFiles(t))
	n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 5})
	plan := n.converge()
	witnessID := findOp(plan, "gen:control.ops").Selector
	live := n.nodes["vault"].Changes()
	policies := live[slices.IndexFunc(live, func(c signerapi.Change) bool { return c.Kind == signerapi.ChangeKindPolicies })]
	elsewhere := assetChange("other-chain", "r5", signerapi.ChangeStateApplying, 5)
	elsewhere.Asset.GenesisHash = "elsewhere"
	for _, tc := range []struct {
		node   string
		change signerapi.Change
		wanted bool
	}{
		{"vault", assetChange("asset", "r1", signerapi.ChangeStateApplying, 5), true},
		{"vault", assetChange("no-request", "", signerapi.ChangeStateApplying, 5), false},
		{"vault", assetChange("other-asset", "r2", signerapi.ChangeStateApplying, 6), false},
		{"vault", elsewhere, false},
		{"spare", assetChange("other-node", "r3", signerapi.ChangeStateApplying, 5), false},
		{"vault", referenceChange("reference", "r6", signerapi.ChangeStateApplying, "ops-cosigner", witnessID), true},
		{"vault", referenceChange("other-witness", "r7", signerapi.ChangeStateApplying, "ops-cosigner", "other"), false},
		{"spare", referenceChange("other-node-reference", "r8", signerapi.ChangeStateApplying, "ops-cosigner", witnessID), false},
		{"vault", policiesChange("policies", policies.RequestID, signerapi.ChangeStateApplying, policies.Selectors...), true},
		{"vault", policiesChange("other-policies", "by-hand", signerapi.ChangeStateApplying, policies.Selectors...), false},
	} {
		n.nodes[tc.node].AddChange(tc.change)
		op := requireOp(t, n.plan(), "change:"+tc.node+"/"+tc.change.ID, StatusWaiting, CodeChangePending)
		if wanted := op.refiling != nil; wanted != tc.wanted || strings.Contains(op.Detail, "apply files it again") != tc.wanted {
			t.Errorf("%s is filed again: %v, want %v (%s)", tc.change.ID, wanted, tc.wanted, op.Detail)
		}
	}
}

// Every pending policies change with other content for a key the file gives a
// policy is withdrawn, whatever filed it, beside a change that is filed, waited
// on or refused; no other kind or state is. One for other keys alone is
// another's, perhaps: the plan lists it, and holds nothing back for it.
func TestPlanSupersedesEveryOtherPendingPoliciesChange(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	vault := n.nodes["vault"]
	treasury := findOp(n.plan(), "gen:vault.treasury").Selector
	vault.AddChange(policiesChange("by-hand", "ticket-42", signerapi.ChangeStatePending, addressOf(3), n.held("vault.hot")))
	vault.AddChange(policiesChange("no-id", "", signerapi.ChangeStatePending, treasury))
	vault.AddChange(policiesChange("ended", "", signerapi.ChangeStateExpired, n.held("vault.hot")))
	vault.AddChange(policiesChange("elsewhere", "", signerapi.ChangeStatePending, addressOf(3)))
	// The file gives a node no default policy.
	vault.AddChange(policiesChange("default", "", signerapi.ChangeStatePending, "default"))
	vault.AddChange(assetChange("an-asset", "", signerapi.ChangeStatePending, 99))
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	others := []string{"no-id", "by-hand"}
	plan := n.plan()
	op := requireOp(t, plan, "pol:vault", StatusPropose, "")
	if !slices.Equal(op.Supersedes, others) {
		t.Fatalf("supersedes %v", op.Supersedes)
	}
	for _, id := range []string{"elsewhere", "default"} {
		if op := requireOp(t, plan, "change:vault/"+id, StatusBlocked, CodeChangeUnwanted); !strings.Contains(op.Detail, "the file has no policy document for what it names") {
			t.Fatalf("detail = %q", op.Detail)
		}
	}
	vault.AddChange(policiesChange("wanted", op.Change.RequestID, signerapi.ChangeStatePending, n.held("vault.hot")))
	if op := requireOp(t, n.plan(), "pol:vault", StatusWaiting, CodeChangePending); !slices.Equal(op.Supersedes, others) {
		t.Fatalf("supersedes %v", op.Supersedes)
	}
	vault.AddChange(policiesChange("wanted", op.Change.RequestID, signerapi.ChangeStateRejected, n.held("vault.hot")))
	if op := requireOp(t, n.plan(), "pol:vault", StatusPropose, ""); !slices.Equal(op.Supersedes, others) {
		t.Fatalf("supersedes %v", op.Supersedes)
	}
}

// While the node's documents are not known yet, whether the file wants a
// pending policies change is not known either: the plan still shows it.
func TestPlanShowsAPoliciesChangeItCannotJudgeYet(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["vault"].AddChange(policiesChange("c1", "", signerapi.ChangeStatePending, addressOf(3)))
	plan := n.plan()
	op := requireOp(t, plan, "change:vault/c1", StatusWaiting, CodeChangePending)
	if !strings.Contains(op.Detail, "a policies change for "+addressOf(3)+" is open") || !strings.Contains(op.Detail, "pol:vault") || !settled(plan) {
		t.Fatalf("op = %+v", op)
	}
}

// An asset or a reference taken out of the file while its change waits for
// the operator is shown as a change to withdraw, and the plan is not
// settled. Apply withdraws only policies changes.
func TestPlanShowsChangesTheFileDropped(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	vault := n.nodes["vault"]
	old := witness.DeriveID(witness.Ed25519V1, make([]byte, 32))
	vault.AddChange(assetChange("c-asset", "", signerapi.ChangeStatePending, 99))
	vault.AddChange(referenceChange("c-ref", "", signerapi.ChangeStatePending, "dropped", old))
	vault.AddChange(signerapi.Change{ID: "c-other", Kind: "later", State: signerapi.ChangeStatePending})
	vault.AddChange(assetChange("c-ended", "", signerapi.ChangeStateExpired, 98))
	plan := n.plan()
	for id, subject := range map[string]string{
		"c-asset": "a change to add asset 99 on mainnet",
		"c-ref":   "a change to import witness key " + old + " as dropped",
		"c-other": "a change of kind later",
	} {
		op := requireOp(t, plan, "change:vault/"+id, StatusBlocked, CodeChangeUnwanted)
		if !strings.HasPrefix(op.Detail, subject+" is open, and the file does not ask for it") || op.Change == nil || op.Change.ID != id || op.Node != "vault" {
			t.Errorf("%s: %+v", id, op)
		}
	}
	if settled(plan) || len(plan.Ops) != 10 {
		t.Fatalf("settled %v, ops %s", settled(plan), opSummary(plan))
	}

	// One for what the node holds already is stale, not open.
	vault.AddChange(assetChange("c-held", "", signerapi.ChangeStatePending, 1234567))
	if plan := n.plan(); findOp(plan, "change:vault/c-held") != nil {
		t.Fatalf("ops %s", opSummary(plan))
	}
}

// The operator did by hand what this client's pending change asks for. The node
// lists that change as stale: nobody can approve it, and the next filing ends
// it, so nothing is left for a person to withdraw.
func TestPlanTakesNoStaleChangeForAnOpenOne(t *testing.T) {
	newNet := func() (*testNet, *fakenode.Node) {
		n := newTestNet(t, planExample, planExampleFiles(t))
		n.converge()
		return n, n.nodes["vault"]
	}
	requireDone := func(plan Plan, id string) {
		t.Helper()
		requireOp(t, plan, id, StatusMatched, "")
		if !settled(plan) || len(plan.Ops) != 7 {
			t.Fatalf("settled %v, ops %s", settled(plan), opSummary(plan))
		}
	}
	n, vault := newNet()
	vault.AddChange(assetChange("c", "", signerapi.ChangeStatePending, 1234567))
	requireDone(n.plan(), "asset:vault/mainnet/1234567")

	n, vault = newNet()
	ops := findOp(n.plan(), "gen:control.ops").Selector
	vault.AddChange(referenceChange("c", "", signerapi.ChangeStatePending, "ops-cosigner", ops))
	requireDone(n.plan(), "ref:vault/ops-cosigner")

	// Under a name of the operator's own.
	n = newTestNet(t, planExample, planExampleFiles(t))
	vault = n.nodes["vault"]
	ops = n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"}).Address
	vault.AddChange(referenceChange("c", "", signerapi.ChangeStatePending, "ops-cosigner", ops))
	requireOp(t, n.plan(), "ref:vault/ops-cosigner", StatusWaiting, CodeChangePending)
	vault.AddCosigner("theirs", witness.Ed25519V1, ops)
	n.converge()
	requireDone(n.plan(), "ref:vault/ops-cosigner")

	n, vault = newNet()
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	plan := n.plan()
	op := requireOp(t, plan, "pol:vault", StatusPropose, "")
	vault.AddChange(policiesChange("c", op.Change.RequestID, signerapi.ChangeStatePending, n.held("vault.hot")))
	live, _, err := n.bundle.Policy("hot.json", resolverOf(plan))
	if err != nil {
		t.Fatal(err)
	}
	vault.SetPolicy(n.held("vault.hot"), string(live))
	requireDone(n.plan(), "pol:vault")

	// With other content to file, the filing ends it, and apply withdraws
	// nothing. A stale change of another kind is not named here.
	vault.AddChange(assetChange("held", "", signerapi.ChangeStatePending, 1234567))
	n.files["hot.json"] = capped(t, "@vault.hot", "200000")
	if op := requireOp(t, n.plan(), "pol:vault", StatusPropose, ""); !slices.Equal(op.Ends, []string{"c"}) || op.Supersedes != nil {
		t.Fatalf("ends %v, supersedes %v", op.Ends, op.Supersedes)
	}
}

// A reference the node holds under another name needs no change, so an open
// one that would import another witness under the declared name is unwanted.
func TestPlanShowsAnOpenChangeForAMatchedReference(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	ops := n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	vault := n.nodes["vault"]
	vault.AddCosigner("theirs", witness.Ed25519V1, ops.Address)
	vault.AddChange(referenceChange("c", "", signerapi.ChangeStatePending, "ops-cosigner", witness.DeriveID(witness.Ed25519V1, make([]byte, 32))))
	plan := n.plan()
	requireOp(t, plan, "ref:vault/ops-cosigner", StatusMatched, "")
	if op := requireOp(t, plan, "change:vault/c", StatusBlocked, CodeChangeUnwanted); !strings.Contains(op.Detail, "vault needs none for it") {
		t.Fatalf("detail = %q", op.Detail)
	}
}

// The client's change for a declared reference whose witness does not exist
// yet may or may not be the one the file asks for.
func TestPlanShowsAReferenceChangeItCannotJudgeYet(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["vault"].AddChange(referenceChange("c1", "", signerapi.ChangeStatePending, "ops-cosigner", witness.DeriveID(witness.Ed25519V1, make([]byte, 32))))
	if op := requireOp(t, n.plan(), "change:vault/c1", StatusWaiting, CodeChangePending); !strings.Contains(op.Detail, "ref:vault/ops-cosigner") || op.Change == nil || op.Change.ID != "c1" {
		t.Fatalf("op = %+v", op)
	}
}

// A change filed by hand for exactly what the file asks is that change: the
// node would refuse a second one.
func TestPlanWaitsOnAChangeFiledByHand(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	ops := n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	vault := n.nodes["vault"]
	vault.AddChange(assetChange("a", "ticket-1", signerapi.ChangeStatePending, 1234567))
	vault.AddChange(referenceChange("r", "", signerapi.ChangeStatePending, "ops-cosigner", ops.Address))
	plan := n.plan()
	if op := requireOp(t, plan, "asset:vault/mainnet/1234567", StatusWaiting, CodeChangePending); op.Change.ID != "a" {
		t.Fatalf("waits on %+v", op.Change)
	}
	if op := requireOp(t, plan, "ref:vault/ops-cosigner", StatusWaiting, CodeChangePending); op.Change.ID != "r" {
		t.Fatalf("waits on %+v", op.Change)
	}

	// The node's own chain decides, not the network's name: a change for
	// another chain is stale, and the new one ends it.
	moved := assetChange("a", "ticket-1", signerapi.ChangeStatePending, 1234567)
	moved.Asset.GenesisHash = "another chain"
	vault.AddChange(moved)
	if op := requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusPropose, ""); !slices.Equal(op.Ends, []string{"a"}) {
		t.Fatalf("ends %v", op.Ends)
	}
}

// The client's open change imports another witness under the declared name:
// the node takes no second change for the name, so the plan does not
// propose one.
func TestPlanReferenceNameHeldByAnOpenChange(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	old := witness.DeriveID(witness.Ed25519V1, make([]byte, 32))
	vault := n.nodes["vault"]
	vault.AddChange(referenceChange("old-ref", requestID(referenceIntent("ops-cosigner", old), noBase, 1), signerapi.ChangeStatePending, "ops-cosigner", old))
	plan := n.plan()
	op := requireOp(t, plan, "ref:vault/ops-cosigner", StatusBlocked, CodeChangeUnwanted)
	if op.Change.ID != "old-ref" || !strings.Contains(op.Detail, old) || findOp(plan, "change:vault/old-ref") != nil {
		t.Fatalf("op = %+v, ops %s", op, opSummary(plan))
	}
	// The operator imported the old witness under another name: the node takes
	// the new change, and ends this one.
	vault.AddCosigner("theirs", witness.Ed25519V1, old)
	if op := requireOp(t, n.plan(), "ref:vault/ops-cosigner", StatusPropose, ""); !slices.Equal(op.Ends, []string{"old-ref"}) {
		t.Fatalf("ends %v", op.Ends)
	}
}

// A reference's request names its name and its witness, and its own kind
// of change is the one it waits on.
func TestPlanReferenceRequest(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	ops := n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["vault"].AddCosigner("ops", witness.Ed25519V1, witness.DeriveID(witness.Ed25519V1, make([]byte, 32)))
	want := requestID(referenceIntent("ops-cosigner", ops.Address), noBase, 1)
	if op := requireOp(t, n.plan(), "ref:vault/ops-cosigner", StatusPropose, ""); op.Change.RequestID != want {
		t.Fatalf("request %s, want %s", op.Change.RequestID, want)
	}
	n.nodes["vault"].AddChange(signerapi.Change{ID: "c1", RequestID: want, Kind: signerapi.ChangeKindReference, State: signerapi.ChangeStateRejected})
	if op := requireOp(t, n.plan(), "ref:vault/ops-cosigner", StatusPropose, ""); op.Change.RequestID != requestID(referenceIntent("ops-cosigner", ops.Address), noBase, 2) {
		t.Fatalf("request %s after a rejection", op.Change.RequestID)
	}
}

// The node's policy moved since the client filed this content: the node ends
// that change when the new one is filed, and the plan names it.
func TestPlanNamesTheStaleChangeAFilingEnds(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	op := requireOp(t, n.plan(), "pol:vault", StatusPropose, "")
	parsed, _ := parseRequestID(op.Change.RequestID)
	old := policiesChange("old-base", requestID(parsed.intent, "0123456789abcdef", 1), signerapi.ChangeStatePending, n.held("vault.hot"))
	old.Policies = &signerapi.PolicyChangeContent{}
	n.nodes["vault"].AddChange(old)
	plan := n.plan()
	op = requireOp(t, plan, "pol:vault", StatusPropose, "")
	if !slices.Equal(op.Ends, []string{"old-base"}) || op.Supersedes != nil || findOp(plan, "change:vault/old-base") != nil {
		t.Fatalf("op = %+v, ops %s", op, opSummary(plan))
	}
}

// A document the operator rejected is filed again, alone or beside another
// document of the node, and the plan says so, naming the change, while it is
// filed and open too; the warning refuses nothing.
func TestPlanWarnsOfARejectedDocumentFiledAgain(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	op := requireOp(t, n.plan(), "pol:vault", StatusPropose, "")
	rejected := policiesChange("c1", op.Change.RequestID, signerapi.ChangeStateRejected, n.held("vault.hot"))
	rejected.Reason = "no fee ceiling"
	n.nodes["vault"].AddChange(rejected)
	want := []Warning{{Subject: "pol:vault", Code: WarningRejectedDocument, Detail: "this document for " + n.held("vault.hot") + " was in change c1, which the operator rejected: no fee ceiling"}}
	if plan := n.plan(); len(requireOp(t, plan, "pol:vault", StatusPropose, "").Documents) != 1 || !slices.Equal(plan.Warnings, want) {
		t.Fatalf("alone: warnings %+v", plan.Warnings)
	}

	n.files["treasury.json"] = strings.Replace(n.files["treasury.json"], `"key":`, `"description": "x", "key":`, 1)
	plan := n.plan()
	if len(requireOp(t, plan, "pol:vault", StatusPropose, "").Documents) != 2 || !settled(plan) || !slices.Equal(plan.Warnings, want) {
		t.Fatalf("with another: warnings %+v", plan.Warnings)
	}
	// An apply files it, and its answer says so while the change is open.
	if result := n.apply(); len(result.Writes) != 1 || !slices.Equal(result.Plan.Warnings, want) {
		t.Fatalf("apply: writes %+v, warnings %+v", result.Writes, result.Plan.Warnings)
	}
	n.approve()
	if plan := n.plan(); len(plan.Warnings) != 0 {
		t.Fatalf("in place: warnings %+v", plan.Warnings)
	}

	// Another content of the rejected document is not the one rejected.
	n = newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	n.files["hot.json"] = capped(t, "@vault.hot", "200000")
	n.nodes["vault"].AddChange(rejected)
	if plan := n.plan(); len(plan.Warnings) != 0 {
		t.Fatalf("other content: warnings %+v", plan.Warnings)
	}
	// Nor does one that was only withdrawn.
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	withdrawn := rejected
	withdrawn.ID, withdrawn.State = "c2", signerapi.ChangeStateWithdrawn
	m := newTestNet(t, planExample, planExampleFiles(t))
	m.converge()
	m.files["hot.json"] = capped(t, "@vault.hot", "100000")
	m.nodes["vault"].AddChange(withdrawn)
	if plan := m.plan(); len(plan.Warnings) != 0 {
		t.Fatalf("withdrawn: warnings %+v", plan.Warnings)
	}
}

// A policies change is written against the policy set and the snapshot the
// node reported, each in its own field, and its request ID names both.
func TestPlanPoliciesRequestNamesItsBase(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	n.files["hot.json"] = capped(t, "@vault.hot", "100000")
	ctx, err := signerclient.NewSignerClient(n.urls["vault"]).PolicyContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	op := requireOp(t, n.plan(), "pol:vault", StatusPropose, "")
	if parsed, _ := parseRequestID(op.Change.RequestID); parsed.base != policiesBase(ctx.PolicySetSHA256, ctx.SnapshotSHA256) {
		t.Fatalf("request %s", op.Change.RequestID)
	}
	request := policiesFiling(ctx, []desiredDocument{{selector: "default", doc: []byte("{}")}})
	if request.Policies.BasePolicySetSHA256 != ctx.PolicySetSHA256 || request.Policies.BaseSnapshotSHA256 != ctx.SnapshotSHA256 {
		t.Fatalf("request = %+v", request.Policies)
	}
	if err := request.Validate(); err != nil {
		t.Fatalf("a node refuses the request: %v", err)
	}
}

// A change ID is one node's: the same on another node is another change.
func TestPlanKeepsNodesChangesApart(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["vault"].AddChange(assetChange("c1", "", signerapi.ChangeStatePending, 1234567))
	n.nodes["control"].AddChange(assetChange("c1", "", signerapi.ChangeStatePending, 1234567))
	plan := n.plan()
	requireOp(t, plan, "asset:vault/mainnet/1234567", StatusWaiting, CodeChangePending)
	requireOp(t, plan, "change:control/c1", StatusBlocked, CodeChangeUnwanted)
}

// An open change that imports the witness under another name is not the one
// the file asks for.
func TestPlanReferenceChangeUnderAnotherName(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	ops := n.nodes["control"].AddKey(signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["vault"].AddChange(referenceChange("r", "", signerapi.ChangeStatePending, "old-name", ops.Address))
	plan := n.plan()
	requireOp(t, plan, "ref:vault/ops-cosigner", StatusPropose, "")
	requireOp(t, plan, "change:vault/r", StatusBlocked, CodeChangeUnwanted)
}
