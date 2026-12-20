// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apagentapp/fakenode"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func TestGenerateKeyTool(t *testing.T) {
	n := newToolNet(t)
	request := args{"node": "finance-signer", "key_type": "aplane.falcon1024.v1", "label": "treasury", "parameters": args{"spend_effects": "pay", "recipients": addressOf(2)}}
	var made GenerateKeyResult
	n.do("generate_key", request, &made)
	if keys := n.vault.Keys(); len(keys) != 1 || keys[0].Address != made.Selector || keys[0].Label != "treasury" || made.Node != "finance-signer" {
		t.Fatalf("generated %+v, the node holds %+v", made, keys)
	}

	// A refusal is the node's, and generates nothing.
	if refusal := n.refused("generate_key", request, ToolNodeRefused); refusal.NodeCode != signerapi.ErrCodeLabelInUse {
		t.Errorf("node_code = %q", refusal.NodeCode)
	}
	n.refused("generate_key", args{"node": "finance-signer", "key_type": "no.such.type", "label": "a"}, ToolNodeRefused)
	n.refused("generate_key", args{"node": "finance-signer", "key_type": "native.ed25519", "label": "a", "parameters": args{"to": "@vault.hot"}}, ToolNodeRefused)
	n.vault.Inject("POST /admin/generate/prepare", fakenode.Fault{Times: 1, Status: http.StatusBadRequest, Code: signerapi.ErrCodeBadRequest})
	writes := len(n.vault.Writes())
	n.refused("generate_key", args{"node": "finance-signer", "key_type": "native.ed25519", "label": "a"}, ToolNodeRefused)
	if len(n.vault.Writes()) != writes || len(n.vault.Keys()) != 1 {
		t.Fatal("a key that could not be prepared was generated")
	}

	// A write that is not answered, or that the node failed at, may have been
	// carried out. One it refused was not.
	for i, fault := range []fakenode.Fault{
		{Times: 1, Acts: true}, {Times: 1}, {Times: 1, Acts: true, Status: http.StatusInternalServerError, Code: signerapi.ErrCodeInternal},
	} {
		n.vault.Inject("POST /admin/generate", fault)
		n.refused("generate_key", args{"node": "finance-signer", "key_type": "native.ed25519", "label": "lost" + string(rune('a'+i))}, ToolOutcomeUnknown)
	}
	n.vault.SetLocked(true)
	n.refused("generate_key", args{"node": "finance-signer", "key_type": "native.ed25519", "label": "b"}, ToolErrorCode(NodeLocked))
}

// A client that goes away while a key is generated is not told that it
// failed.
func TestGenerateKeyToolInterrupted(t *testing.T) {
	n := newToolNet(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The node answers nothing until the call has ended.
	release := make(chan struct{})
	defer close(release)
	n.vault.OnWrite(func(string) { cancel(); <-release })
	n.requireRefusal("generate_key", n.call(ctx, "generate_key", args{"node": "finance-signer", "key_type": "native.ed25519", "label": "a"}), ToolOutcomeUnknown)
}

// file_change files an asset once: the open change answers a second call, and
// a content the operator rejected is not filed again.
func TestFileChangeToolFilesAnAsset(t *testing.T) {
	n := newToolNet(t)
	asset := args{"node": "finance-signer", "asset": args{"network": "mainnet", "asset_id": 1234567}}
	var filed, again FileChangeResult
	n.do("file_change", asset, &filed)
	if filed.AlreadyFiled || filed.Change.State != signerapi.ChangeStatePending || filed.Change.Asset == nil {
		t.Fatalf("file_change = %+v", filed)
	}
	n.do("file_change", asset, &again)
	if !again.AlreadyFiled || again.Change.ID != filed.Change.ID || len(n.vault.Writes()) != 1 {
		t.Fatalf("file_change again = %+v, writes %q", again, n.vault.Writes())
	}

	// A plan takes the change for its own.
	files := planExampleFiles(t)
	files["deployment.yaml"] = planExample
	n.write(files)
	var plan Plan
	n.do("deployment_plan", args{"file": "deployment.yaml"}, &plan)
	if op := requireOp(t, plan, "asset:vault/mainnet/1234567", StatusWaiting, CodeChangePending); op.Change == nil || op.Change.ID != filed.Change.ID {
		t.Fatalf("op = %+v", op)
	}

	n.vault.End(signerapi.ChangeStateRejected, "not this one")
	refusal := n.refused("file_change", asset, ToolChangeRejected)
	if !strings.Contains(refusal.Detail, "not this one") || len(n.vault.Writes()) != 1 {
		t.Fatalf("refusal = %+v, writes %q", refusal, n.vault.Writes())
	}
	n.refused("file_change", args{"node": "finance-signer", "asset": args{"network": "nowhere", "asset_id": 1}}, ToolNodeRefused)

	n.vault.Inject("POST /changes", fakenode.Fault{Times: 1})
	n.vault.SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 5, Name: "Five", UnitName: "FIVE", Decimals: 1, Creator: addressOf(9)})
	n.refused("file_change", args{"node": "finance-signer", "asset": args{"network": "mainnet", "asset_id": 5}}, ToolOutcomeUnknown)
}

// Documents are checked against the node before they are filed, as an apply
// checks them, and refused on this side.
func TestFileChangeToolFilesPolicies(t *testing.T) {
	n := newToolNet(t)
	var hot GenerateKeyResult
	n.do("generate_key", args{"node": "finance-signer", "key_type": "native.ed25519", "label": "hot"}, &hot)
	n.write(map[string]string{
		"default.json": policytest.Signer(t, "default", `{"max_fee_microalgos": "5000"}`),
		"hot.json":     "// the hot key\n" + policytest.Signer(t, hot.Selector, `{"max_fee_microalgos": "6000"}`),
		"other.json":   policytest.Signer(t, addressOf(4), ""),
		"typo.json":    policytest.Signer(t, hot.Selector, `{"limits": {"mainet": {"algo": {"reject_above": "1"}}}}`),
		"named.json":   policytest.Signer(t, "@vault.hot", ""),
		"witness.json": policytest.Cosigner(t, "default", ""),
	})
	writeFile(t, filepath.Join(n.workspace, "broken.json"), "{")
	writes := len(n.vault.Writes())
	file := func(policies ...args) args { return args{"node": "finance-signer", "policies": policies} }
	for name, request := range map[string]args{
		"another key's document":     file(args{"selector": hot.Selector, "path": "other.json"}),
		"a network the node has not": file(args{"selector": hot.Selector, "path": "typo.json"}),
		"a reference":                file(args{"selector": hot.Selector, "path": "named.json"}),
		"no document":                file(args{"selector": hot.Selector, "path": "broken.json"}),
		"the other role's document":  file(args{"selector": "default", "path": "witness.json"}),
		"one good and one bad":       file(args{"selector": "default", "path": "default.json"}, args{"selector": hot.Selector, "path": "typo.json"}),
	} {
		if refusal := n.refused("file_change", request, ToolPolicyInvalid); len(refusal.PolicyProblems) == 0 {
			t.Errorf("%s: no problems: %+v", name, refusal)
		}
	}
	n.refused("file_change", file(args{"selector": "default", "path": "missing.json"}), ToolWorkspaceRefused)
	n.refused("file_change", file(args{"selector": "default", "path": "../default.json"}), ToolWorkspaceRefused)
	writeFile(t, filepath.Join(n.workspace, "default.txt"), policytest.Signer(t, "default", ""))
	n.refused("file_change", file(args{"selector": "default", "path": "default.txt"}), ToolWorkspaceRefused)
	if got := len(n.vault.Writes()); got != writes {
		t.Fatalf("a refused document was sent: %q", n.vault.Writes())
	}

	var filed, again FileChangeResult
	request := file(args{"selector": "default", "path": "default.json"}, args{"selector": hot.Selector, "path": "hot.json"})
	n.do("file_change", request, &filed)
	if filed.Change.Kind != signerapi.ChangeKindPolicies || filed.Unchecked != "" {
		t.Fatalf("file_change = %+v", filed)
	}
	n.do("file_change", request, &again)
	if !again.AlreadyFiled || again.Change.ID != filed.Change.ID {
		t.Fatalf("file_change again = %+v", again)
	}

	// Other content for a key with an open change is the node's to refuse, and
	// no change is withdrawn for it.
	n.write(map[string]string{"hot.json": policytest.Signer(t, hot.Selector, `{"max_fee_microalgos": "8000"}`)})
	if refusal := n.refused("file_change", file(args{"selector": hot.Selector, "path": "hot.json"}), ToolNodeRefused); refusal.NodeCode != signerapi.ErrCodeChangeConflict {
		t.Fatalf("node_code = %q", refusal.NodeCode)
	}
	var withdrawn WithdrawChangeResult
	n.do("withdraw_change", args{"node": "finance-signer", "id": filed.Change.ID}, &withdrawn)
	if withdrawn.Node != "finance-signer" || withdrawn.Change.State != signerapi.ChangeStateWithdrawn {
		t.Fatalf("withdraw_change = %+v", withdrawn)
	}

	// In direct mode the document is in force at once.
	n.vault.SetDirect(true)
	n.do("file_change", file(args{"selector": hot.Selector, "path": "hot.json"}), &filed)
	var policy PolicyResult
	n.do("get_policy", args{"node": "finance-signer", "selector": hot.Selector}, &policy)
	if filed.Change.State != signerapi.ChangeStateApplied || policy.Source != signerapi.PolicySourceOwn || !strings.Contains(policy.Document, "8000") {
		t.Fatalf("file_change direct = %+v, then %+v", filed, policy)
	}
	n.refused("withdraw_change", args{"node": "finance-signer", "id": filed.Change.ID}, ToolChangeNotPending)
}

// A node whose policy rules this apagent does not know has its documents
// checked by itself alone, and the answer says so.
func TestFileChangeToolSaysWhatItCouldNotCheck(t *testing.T) {
	n := newToolNet(t)
	n.vault.EditContext(func(c *signerapi.PolicyContextResponse) { c.ContextSHA256 = strings.Repeat("0", 64) })
	n.write(map[string]string{"default.json": policytest.Signer(t, "default", "")})
	var filed FileChangeResult
	n.do("file_change", args{"node": "finance-signer", "policies": []args{{"selector": "default", "path": "default.json"}}}, &filed)
	if filed.Unchecked == "" {
		t.Fatalf("file_change = %+v", filed)
	}
}

// file_change imports only a witness this agent generated, read from its
// cosigner and not from the caller, as an apply does.
func TestFileChangeToolFilesAReference(t *testing.T) {
	n := newToolNet(t)
	var ours GenerateKeyResult
	n.do("generate_key", args{"node": "finance-cosigner", "key_type": witness.Ed25519V1, "label": "ops"}, &ours)
	theirs := n.control.AddKey("admin", signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "theirs"})
	reference := func(node, id string) args {
		return args{"node": "finance-signer", "reference": args{"name": "ops-cosigner", "witness_node": node, "witness_key_id": id}}
	}
	for name, request := range map[string]args{
		"another's key":   reference("finance-cosigner", theirs.Address),
		"no key":          reference("finance-cosigner", strings.Repeat("A", 52)),
		"the wrong node":  reference("finance-signer", ours.Selector),
		"a raw key given": {"node": "finance-signer", "reference": args{"name": "a", "witness_node": "finance-cosigner", "witness_key_id": ours.Selector, "public_key": "ff"}},
	} {
		if refusal := n.refused("file_change", request, ToolInvalidArgument); refusal.Detail == "" {
			t.Errorf("%s: %+v", name, refusal)
		}
	}
	n.refused("file_change", reference("nobody", ours.Selector), ToolUnknownNode)
	if writes := n.vault.Writes(); len(writes) != 0 {
		t.Fatalf("a refused reference was sent: %q", writes)
	}
	var filed FileChangeResult
	n.do("file_change", reference("finance-cosigner", ours.Selector), &filed)
	if filed.Change.Reference == nil || filed.Change.Reference.WitnessKeyID != ours.Selector {
		t.Fatalf("file_change = %+v", filed)
	}
	var again FileChangeResult
	if n.do("file_change", reference("finance-cosigner", ours.Selector), &again); !again.AlreadyFiled || again.Change.ID != filed.Change.ID {
		t.Fatalf("file_change again = %+v", again)
	}
	n.vault.Approve()
	var held ReferencesResult
	n.do("list_references", args{"node": "finance-signer"}, &held)
	if !slices.ContainsFunc(held.References, func(r signerapi.CosignerReferenceInfo) bool { return r.Name == "ops-cosigner" }) {
		t.Fatalf("references = %+v", held)
	}
}

// No document the operator rejected is filed again, alone or in other company,
// while the node lists the change; another document is.
func TestFileChangeToolFilesNoRejectedDocument(t *testing.T) {
	n := newToolNet(t)
	selectors := map[string]string{}
	for _, label := range []string{"a", "b", "c"} {
		var made GenerateKeyResult
		n.do("generate_key", args{"node": "finance-signer", "key_type": "native.ed25519", "label": label}, &made)
		selectors[label] = made.Selector
		n.write(map[string]string{
			label + ".json":  policytest.Signer(t, made.Selector, `{"max_fee_microalgos": "5000"}`),
			label + "2.json": policytest.Signer(t, made.Selector, `{"max_fee_microalgos": "6000"}`),
		})
	}
	file := func(paths ...string) args {
		var policies []args
		for _, path := range paths {
			policies = append(policies, args{"selector": selectors[path[:1]], "path": path + ".json"})
		}
		return args{"node": "finance-signer", "policies": policies}
	}
	refused := func(want string, paths ...string) {
		t.Helper()
		writes := len(n.vault.Writes())
		if refusal := n.refused("file_change", file(paths...), ToolChangeRejected); !strings.Contains(refusal.Detail, want) || len(n.vault.Writes()) != writes {
			t.Errorf("file_change %q: %s", paths, refusal.Detail)
		}
	}
	filed := func(paths ...string) {
		t.Helper()
		var result FileChangeResult
		if n.do("file_change", file(paths...), &result); result.AlreadyFiled || result.Change.State != signerapi.ChangeStatePending {
			t.Fatalf("file_change %q = %+v", paths, result)
		}
	}

	// One document: that one, in any company, and no other.
	filed("a")
	n.vault.End(signerapi.ChangeStateRejected, "the fee is too high")
	refused("the fee is too high", "a")
	refused("the fee is too high", "a", "b")
	filed("a2", "b")

	// Several: the node does not say what each was, so none for those keys,
	// though a key it does not name is free.
	n.vault.End(signerapi.ChangeStateRejected, "not these")
	refused("not these", "a2", "b")
	refused("held the documents", "a2", "b", "c")
	refused("does not say", "b")
	refused("does not say", "a", "b2", "c")
	refused("does not say", "b2")
	// With the way on, which is a person's to choose.
	refused("for the person you work for to decide. Once they have, put the corrected documents in the deployment file and run deployment_apply, or wait until the node stops listing", "b2")
	filed("c")

	// A change that ended otherwise is no rejection.
	n.vault.End(signerapi.ChangeStateExpired, "")
	filed("c")
}

// A rejected change whose request ID is of another form, filed with this
// agent's key by something else, does not say what it held either.
func TestFileChangeToolTakesAnUnknownRejectionForTheSame(t *testing.T) {
	n := newToolNet(t)
	n.write(map[string]string{"default.json": policytest.Signer(t, "default", "")})
	n.vault.AddChange(signerapi.Change{ID: "chg-x", RequestID: "mine", Kind: signerapi.ChangeKindPolicies, State: signerapi.ChangeStateRejected, Selectors: []string{"default"}, Reason: "no"})
	request := args{"node": "finance-signer", "policies": []args{{"selector": "default", "path": "default.json"}}}
	if refusal := n.refused("file_change", request, ToolChangeRejected); !strings.Contains(refusal.Detail, "chg-x") {
		t.Fatalf("refusal = %+v", refusal)
	}
}

// What a node would refuse for its size is not sent.
func TestFileChangeToolRefusesALargeChange(t *testing.T) {
	n := newToolNet(t)
	var policies []args
	var many []string
	for i := range 14_000 {
		many = append(many, types.Address{byte(i >> 8), byte(i), 1}.String())
	}
	large := `{"address_sets": {"many": ["` + strings.Join(many, `","`) + `"]}}`
	for i := range 6 {
		key, path := addressOf(byte(i+1)), fmt.Sprintf("%d.json", i)
		n.write(map[string]string{path: policytest.Signer(t, key, large)})
		policies = append(policies, args{"selector": key, "path": path})
	}
	n.refused("file_change", args{"node": "finance-signer", "policies": policies}, ToolChangeTooLarge)
	if writes := n.vault.Writes(); len(writes) != 0 {
		t.Fatalf("writes = %q", writes)
	}
}

// A withdrawal that is not answered may have been carried out.
func TestWithdrawChangeToolUnanswered(t *testing.T) {
	n := newToolNet(t)
	var filed FileChangeResult
	n.do("file_change", args{"node": "finance-signer", "asset": args{"network": "mainnet", "asset_id": 1234567}}, &filed)
	n.vault.Inject("DELETE /changes/", fakenode.Fault{Times: 1, Acts: true})
	n.refused("withdraw_change", args{"node": "finance-signer", "id": filed.Change.ID}, ToolOutcomeUnknown)
}
