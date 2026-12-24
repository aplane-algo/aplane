package apdeployapp

import (
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/policy/policytest"
)

// recoveryMesh is two anchors rekeyed to guards that list one recovery key,
// d, with d's policy: a sparse document, or "" to follow the node default.
func recoveryMesh(t *testing.T, d string) (string, map[string]string) {
	t.Helper()
	guard := func(name, other string) string {
		return policytest.Signer(t, "@vault."+name+"-guard", `{"transfer_policy": {"on_no_route": "reject", "routes": [
			{"id": "pay", "networks": ["mainnet"], "sources": ["@vault.`+name+`"], "assets": ["algo", "asa:31566704"], "destinations": ["@vault.`+other+`"]},
			{"id": "self", "networks": ["mainnet"], "sources": ["@vault.`+name+`"], "assets": ["algo"], "destinations": ["self"]}]}}`)
	}
	files := map[string]string{"a-guard.json": guard("a", "b"), "b-guard.json": guard("b", "a")}
	policy := "inherit"
	if d != "" {
		policy, files["d.json"] = "d.json", policytest.Signer(t, "@vault.d", d)
	}
	return `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: native.ed25519, policy: inherit}
  vault.d: {key_type: native.ed25519, policy: ` + policy + `}
  vault.a-guard:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: "pay,axfer", recipients: ["@vault.b"], rekey_authority: only_these, rekey_to: ["@vault.d"]}
    policy: a-guard.json
  vault.b-guard:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: "pay,axfer", recipients: ["@vault.a"], rekey_authority: only_these, rekey_to: ["@vault.d"]}
    policy: b-guard.json
rekeys:
  - {network: mainnet, account: "@vault.a", to: "@vault.a-guard"}
  - {network: mainnet, account: "@vault.b", to: "@vault.b-guard"}
`, files
}

// selfOnly is the policy a model gave a mesh's recovery key: the key pays only
// itself, so what is rekeyed to it can never leave.
const selfOnly = `{"rekeys": "reject_all_rekeys", "transfer_policy": {"on_no_route": "reject", "routes": [
	{"id": "self", "networks": ["mainnet"], "sources": ["@vault.d"], "assets": ["*"], "destinations": ["self"]}]}}`

func TestPlanWarnsOfARecoveryKeyThatFreesNothing(t *testing.T) {
	text, files := recoveryMesh(t, selfOnly)
	n := newTestNet(t, text, files)
	want := []Warning{{Subject: "gen:vault.d", Code: WarningRecoveryKeyShut,
		Detail: "vault.d's policy governs @vault.a, @vault.b once rekeyed to @vault.d for recovery, and on mainnet it refuses, for each: " +
			"to pay ALGO to an address the file does not name (rule transfer_policy:route_miss); to send asset 31566704 to one (rule transfer_policy:route_miss); " +
			"to rekey back to its own key (rule reject_all_rekeys). What is recovered would stay shut in. It may be meant: ask the person before changing anything"}}
	for when, plan := range map[string]Plan{"before the keys exist": n.plan(), "in place": n.converge(), "in a status": n.status().Plan} {
		if !slices.Equal(plan.Warnings, want) {
			t.Errorf("%s: warnings %+v\nwant %+v", when, plan.Warnings, want)
		}
	}
}

func TestPlanRecoveryKeyThatFreesWhatItRecovers(t *testing.T) {
	for name, d := range map[string]string{
		"the node default":                        "",
		"a policy that leaves it to the operator": `{"transfer_policy": {"on_no_route": "operator_default", "routes": []}}`,
		// Algorand's lowest fee is the one tried.
		"a cap at the lowest fee": `{"max_fee_microalgos": "1000", "transfer_policy": {"on_no_route": "operator_default", "routes": []}}`,
		// What it holds can leave, so a refused rekey back shuts nothing in.
		"no rekeys": `{"rekeys": "reject_all_rekeys", "transfer_policy": {"on_no_route": "operator_default", "routes": []}}`,
	} {
		text, files := recoveryMesh(t, d)
		if plan := newTestNet(t, text, files).plan(); len(plan.Warnings) != 0 {
			t.Errorf("%s: warnings = %+v", name, plan.Warnings)
		}
	}
}

// Each asset an account's policy names is tried, and a rekey back that is let
// through is not listed.
func TestPlanWarnsOfARecoveryKeyThatKeepsAnAsset(t *testing.T) {
	text, files := recoveryMesh(t, `{"transfer_policy": {"on_no_route": "reject", "routes": [
		{"id": "algo", "networks": ["*"], "sources": ["*"], "assets": ["algo"], "destinations": ["*"]}]}}`)
	plan := newTestNet(t, text, files).plan()
	if !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryKeyShut}) ||
		!strings.Contains(plan.Warnings[0].Detail, "for each: to send asset 31566704 to one (rule transfer_policy:route_miss). What") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// Accounts a policy treats differently are named apart.
func TestPlanNamesOnlyTheAccountsARecoveryKeyShutsIn(t *testing.T) {
	text, files := recoveryMesh(t, `{"transfer_policy": {"on_no_route": "reject", "routes": [
		{"id": "a", "networks": ["mainnet"], "sources": ["@vault.a"], "assets": ["*"], "destinations": ["*"]}]}}`)
	plan := newTestNet(t, text, files).plan()
	if !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryKeyShut}) || !strings.HasPrefix(plan.Warnings[0].Detail, "vault.d's policy governs @vault.b once") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// What it refuses each account is said apart, and an asset the account's
// policy names on another network is not tried.
func TestPlanSaysWhatEachRecoveredAccountIsRefused(t *testing.T) {
	text, files := recoveryMesh(t, `{"transfer_policy": {"on_no_route": "reject", "routes": [
		{"id": "a", "networks": ["mainnet"], "sources": ["@vault.a"], "assets": ["algo"], "destinations": ["*"]}]}}`)
	files["b-guard.json"] = policytest.Signer(t, "@vault.b-guard", `{"transfer_policy": {"on_no_route": "reject", "routes": [
		{"id": "self", "networks": ["mainnet"], "sources": ["@vault.b"], "assets": ["algo"], "destinations": ["self"]},
		{"id": "test", "networks": ["testnet"], "sources": ["@vault.b"], "assets": ["asa:10458941"], "destinations": ["@vault.a"]}]}}`)
	plan := newTestNet(t, text, files).plan()
	if !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryKeyShut, WarningRecoveryKeyShut}) ||
		!strings.Contains(plan.Warnings[0].Detail, "governs @vault.a once") || !strings.Contains(plan.Warnings[0].Detail, "for each: to send asset 31566704 to one (rule transfer_policy:route_miss). What") ||
		!strings.Contains(plan.Warnings[1].Detail, "governs @vault.b once") || !strings.Contains(plan.Warnings[1].Detail, "for each: to pay ALGO to an address the file does not name (rule transfer_policy:route_miss); to rekey") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// A recovery key that follows a default is tried against it, and an account
// no rekey names on every network its policy is for.
func TestPlanWarnsOfADefaultThatShutsRecoveryIn(t *testing.T) {
	text, files := recoveryNetwork(t, "@vault.acct", payHot+","+paySelf)
	files["default.json"] = policytest.Signer(t, "default", `{"transfer_policy": {"on_no_route": "reject", "routes": []}}`)
	text = strings.Replace(text, "role: signer}", "role: signer, default: default.json}", 1)
	plan := newTestNet(t, text, files).plan()
	if !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryKeyShut}) || plan.Warnings[0].Subject != "gen:vault.next" ||
		!strings.HasPrefix(plan.Warnings[0].Detail, "vault's default policy, which vault.next follows, governs @vault.acct once rekeyed to @vault.next for recovery, and on localnet, mainnet it refuses") ||
		!strings.Contains(plan.Warnings[0].Detail, "give vault.next a policy of its own, never a changed default") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// A policy file that is no document is refused where it is filed, and a node
// the plan cannot work on is tried for nothing.
func TestPlanTriesNoRecoveryKeyItCannotRead(t *testing.T) {
	text, files := recoveryMesh(t, selfOnly)
	files["d.json"] = `{"format": "aplane.policy.v1", "role": `
	if plan := newTestNet(t, text, files).plan(); slices.Contains(warningCodes(plan), WarningRecoveryKeyShut) {
		t.Fatalf("broken policy: warnings = %+v", plan.Warnings)
	}

	// The recovery key is on a node of its own, which is locked.
	text, files = recoveryMesh(t, selfOnly)
	files["d.json"] = strings.ReplaceAll(files["d.json"], "@vault.d", "@cold.d")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "@vault.d", "@cold.d"), "  vault.d:", "  cold.d:")
	text = strings.Replace(text, "nodes:\n", "nodes:\n  cold: {endpoint: other-signer, role: signer}\n", 1)
	n := newTestNet(t, text, files)
	if plan := n.plan(); !slices.Contains(warningCodes(plan), WarningRecoveryKeyShut) {
		t.Fatalf("on its own node: warnings = %+v", plan.Warnings)
	}
	n.nodes["cold"].SetLocked(true)
	if plan := n.plan(); slices.Contains(warningCodes(plan), WarningRecoveryKeyShut) {
		t.Fatalf("locked: warnings = %+v", plan.Warnings)
	}
}
