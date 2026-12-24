// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func stepCodes(status Status) []HumanStepCode {
	var codes []HumanStepCode
	for _, step := range status.HumanSteps {
		codes = append(codes, step.Code)
	}
	return codes
}

func (n *testNet) requireState(want DeploymentState) Status {
	n.t.Helper()
	status := n.status()
	if status.State != want {
		n.t.Fatalf("state %s, want %s: %s, unresolved %+v", status.State, want, opSummary(status.Plan), status.Plan.Unresolved)
	}
	return status
}

// A deployment is converged only when nothing is left for anyone, and the
// rekeys are handed over only once everything they rely on is in place.
func TestDeploymentStateAndSteps(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	vault := n.nodes["vault"]
	if status := n.requireState(StatePending); status.HumanSteps != nil || status.OpenChanges != 0 || len(status.Next) != 1 || status.Next[0].Code != NextApply {
		t.Fatalf("status of an empty node = %+v", status)
	}
	n.apply()
	if status := n.requireState(StatePending); status.HumanSteps != nil || status.OpenChanges != 1 || status.Next[0].Code != NextReviewChanges {
		t.Fatalf("status under review = %+v", status)
	}
	n.converge()

	status := n.requireState(StatePending)
	if !slices.Equal(stepCodes(status), []HumanStepCode{StepInspect, StepBackUp, StepFund, StepRekey, StepCheck}) {
		t.Fatalf("steps = %v", stepCodes(status))
	}
	a, guard := findOp(status.Plan, "gen:vault.a").Selector, findOp(status.Plan, "gen:vault.a-guard").Selector
	rekey := status.HumanSteps[3]
	if rekey.Node != "vault" || rekey.Account != a || rekey.Name != "vault.a" || rekey.Target != "vault.a-guard" || rekey.TargetAddress != guard ||
		!rekey.Finish || rekey.OtherAuthorizer || rekey.Commands != nil || len(rekey.Effect) != 4 || status.Next[0].Code != NextRekey ||
		!slices.Equal(rekey.Refresh, []string{"network mainnet", "rekey refresh " + a}) {
		t.Fatalf("rekey step = %+v", rekey)
	}
	if fund := status.HumanSteps[2]; fund.Account != a || fund.Network != "mainnet" || fund.Op != rekeyOp || fund.Amount != 1_000_000 || fund.Commands != nil {
		t.Fatalf("fund step = %+v", fund)
	}

	// Who signs a rekey decides where it is typed, if anywhere.
	vault.Rekey("mainnet", a, addressOf(7))
	if rekey := n.requireState(StatePending).HumanSteps[3]; rekey.Node != "" || rekey.Finish || rekey.Commands != nil || rekey.Refresh == nil {
		t.Fatalf("rekey step of an external authorizer = %+v", rekey)
	}

	// One whose authorizer was not read, or that is blocked, is not handed
	// over.
	check := []HumanStepCode{StepInspect, StepBackUp, StepCheck}
	vault.Rekey("mainnet", a, "")
	if status := n.requireState(StatePending); !slices.Equal(stepCodes(status), check) || len(status.Next) != 1 || status.Next[0].Code != NextStatus {
		t.Fatalf("steps = %v, next %+v", stepCodes(status), status.Next)
	}
	vault.Rekey("mainnet", a, "no address")
	if status := n.requireState(StateBlocked); !slices.Equal(stepCodes(status), check) {
		t.Fatalf("steps = %v", stepCodes(status))
	}

	vault.Rekey("mainnet", a, guard)
	status = n.requireState(StateConverged)
	if !slices.Equal(stepCodes(status), []HumanStepCode{StepInspect, StepBackUp, StepTestSpend}) || status.Next != nil {
		t.Fatalf("converged with steps %v, next %+v", stepCodes(status), status.Next)
	}

	// Everything matched is not enough: an open change could undo it, and a
	// check not made could have found something.
	vault.AddChange(assetChange("chg-9", "other", signerapi.ChangeStatePending, 9))
	status = n.requireState(StateBlocked)
	if advice := findOp(status.Plan, "change:vault/chg-9").Detail; status.OpenChanges != 1 || status.HumanSteps != nil || !strings.Contains(advice, "vault's operator rejects it in apadmin, or the file asks for it") {
		t.Fatalf("status with a change open = %+v", status)
	}
	change := assetChange("chg-9", "other", signerapi.ChangeStateWithdrawn, 9)
	vault.AddChange(change)
	n.requireState(StateConverged)
	vault.EditContext(func(c *signerapi.PolicyContextResponse) { c.RulesVersion++ })
	if status := n.requireState(StatePending); status.Plan.Unresolved[0].Code != UnresolvedContextSkew {
		t.Fatalf("unresolved = %+v", status.Plan.Unresolved)
	}
	vault.EditContext(func(*signerapi.PolicyContextResponse) {})
	vault.SetLocked(true)
	if status := n.requireState(StateBlocked); len(status.Handoff) != 1 || status.Handoff[0].Keys != nil {
		t.Fatalf("handoff of a locked node = %+v", status.Handoff)
	}
	vault.SetLocked(false)
	vault.EditKey(a, func(k *signerapi.KeyInfo) { k.KeyType = "aplane.falcon1024.v1" })
	n.requireState(StateConflict)
}

// The handoff says what each node lists of the keys, and which nodes hold an
// account's cosigner.
func TestDeploymentHandoff(t *testing.T) {
	n := newTestNet(t, strings.Replace(planExample, "keys:\n", `keys:
  vault.z: {key_type: aplane.falcon1024.v1, policy: inherit, parameters: {spend_effects: pay, recipients: ["@vault.hot"], rekey_authority: refused, cosigner: "@control.ops"}}
`, 1), planExampleFiles(t))
	n.text = strings.Replace(n.text, "policy: hot.json", "policy: inherit", 1)
	plan := n.converge()
	status := n.requireState(StateConverged)
	ops, hot := findOp(plan, "gen:control.ops").Selector, findOp(plan, "gen:vault.hot").Selector
	control, vault := status.Handoff[0], status.Handoff[1]
	if control.Node != "control" || len(control.Keys) != 1 || control.Keys[0].Selector != ops || control.Keys[0].PolicySource != signerapi.PolicySourceOwn {
		t.Fatalf("control = %+v", control)
	}
	treasury := vault.Keys[1]
	if vault.Keys[0].PolicySource != signerapi.PolicySourceDefault || vault.Keys[0].PolicySHA256 != plan.Nodes[1].DefaultSHA256 ||
		treasury.Key != "vault.treasury" || treasury.Cosigner != ops || !slices.Equal(treasury.CosignerNodes, []string{"control"}) || treasury.Rekey != "refused" ||
		!slices.Equal(treasury.Recipients, []string{hot}) || !slices.Equal(treasury.SpendEffects, []string{"pay"}) || treasury.MaxFee == nil || *treasury.MaxFee == 0 {
		t.Fatalf("vault = %+v", vault)
	}
	if want := []HumanStepCode{StepInspect, StepBackUp, StepTestSpend}; !slices.Equal(stepCodes(status), want) {
		t.Fatalf("steps = %+v", status.HumanSteps)
	}

	// A template names its recipient list as it likes.
	info := testKeyTypes[noderole.RoleSigner][slices.IndexFunc(testKeyTypes[noderole.RoleSigner], func(i signerapi.KeyTypeInfo) bool { return i.KeyType == treasury.KeyType })]
	info.CreationParams = append(slices.Clone(info.CreationParams), signerapi.CreationParamInfo{Name: "payees", Type: "address[]"})
	n.nodes["vault"].AddKeyType(info)
	n.nodes["vault"].EditKey(treasury.Selector, func(k *signerapi.KeyInfo) {
		k.Parameters = map[string]string{"payees": addressOf(1) + "," + addressOf(2), "cosigner_public_key": "00"}
	})
	if got := n.requireState(StateConverged).Handoff[1].Keys[1].Recipients; !slices.Equal(got, []string{addressOf(1), addressOf(2)}) {
		t.Fatalf("recipients = %v", got)
	}
	for _, none := range []func(map[string]string){func(p map[string]string) { p["payees"] = "" }, func(p map[string]string) { delete(p, "payees") }} {
		n.nodes["vault"].EditKey(treasury.Selector, func(k *signerapi.KeyInfo) { none(k.Parameters) })
		if got := n.requireState(StateConverged).Handoff[1].Keys[1].Recipients; got != nil {
			t.Fatalf("recipients = %q of a key that lists none", got)
		}
	}

	// A program whose terms the node does not list is not taken for none.
	if control.Keys[0].ProgramUnlisted || vault.Keys[0].ProgramUnlisted || treasury.ProgramUnlisted {
		t.Fatalf("handoff = %+v", status.Handoff)
	}
	n.nodes["vault"].EditKey(hot, func(k *signerapi.KeyInfo) { k.AuthorizationKind = "logic_sig" })
	if !n.requireState(StateConverged).Handoff[1].Keys[0].ProgramUnlisted {
		t.Fatal("a LogicSig without terms is taken for no program")
	}

	// A status asks no node to look an asset up: one not there is proposed.
	n.text = strings.Replace(n.text, "asset_id: 1234567", "asset_id: 8", 1)
	n.nodes["vault"].OnRead(func(path string) {
		if path == "/assets/lookup" {
			t.Error("the status looked an asset up")
		}
	})
	requireOp(t, n.status().Plan, "asset:vault/mainnet/8", StatusPropose, "")
}

// A node gives a list's rekey authority as it gives one without: the handoff
// says which it is, as the file does.
func TestHandoffNamesARekeyToList(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	n.converge()
	guard := n.status().Handoff[0].Keys[1]
	if guard.Key != "vault.a-guard" || guard.Rekey != "only_these" || !slices.Equal(guard.RekeyTo, []string{addressOf(5)}) {
		t.Fatalf("guard = %+v", guard)
	}
	n.nodes["vault"].EditKey(guard.Selector, func(k *signerapi.KeyInfo) { k.Host.Rekey = "spending_key" })
	if got := n.status().Handoff[0].Keys[1].Rekey; got != "plus_cosigned" {
		t.Fatalf("rekey = %s", got)
	}
}

// A rekey whose signer is on another node than its target is typed at the
// signer's.
func TestDeploymentHandoffAcrossNodes(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, "nodes:\n", "nodes:\n  hold: {endpoint: holder, role: signer}\n", 1)
	text = strings.NewReplacer("vault.a: {", "hold.a: {", `account: "@vault.a"`, `account: "@hold.a"`).Replace(text)
	files["a.json"] = selfRoutes(t, "@hold.a", "allow_rekeys")
	n := newTestNet(t, text, files)
	n.converge()
	status := n.requireState(StatePending)
	if want := []HumanStepCode{StepInspect, StepBackUp, StepFund, StepRekey, StepCheck}; !slices.Equal(stepCodes(status), want) {
		t.Fatalf("steps = %v, want %v", stepCodes(status), want)
	}
	if rekey := status.HumanSteps[3]; rekey.Node != "hold" || rekey.Target != "vault.a-guard" || rekey.Finish || rekey.Commands == nil {
		t.Fatalf("rekey step = %+v", rekey)
	}
}

// A key list or an authorizer that holds more than a selector is refused, so
// that no command can.
func TestNoNodeTextReachesACommand(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	address := findOp(n.converge(), "gen:vault.a").Selector
	n.nodes["vault"].EditKey(address, func(k *signerapi.KeyInfo) { k.Address = address[:20] + "\n" + address[20:] })
	if status := n.requireState(StateBlocked); status.Plan.Nodes[0].Read != NodeUnavailable || !strings.Contains(status.Plan.Nodes[0].Detail, "not an Algorand address") {
		t.Fatalf("nodes = %+v", status.Plan.Nodes)
	}

	n = newTestNet(t, text, files)
	n.nodes["vault"].AddChange(assetChange("x; rm -rf ~", "other", signerapi.ChangeStatePending, 9))
	if status := n.requireState(StateBlocked); !strings.Contains(status.Plan.Nodes[0].Detail, "which is no change ID") {
		t.Fatalf("nodes = %+v", status.Plan.Nodes)
	}
}
