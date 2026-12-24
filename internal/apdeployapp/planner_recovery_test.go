// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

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
			"to rekey back to its own key (rule reject_all_rekeys, transfer_policy:route_miss). What is recovered can then leave only where that policy lets it, if anywhere. It may be meant: ask the person before changing anything"}}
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

// onlyDetail is the one recovery key warning's detail.
func onlyDetail(t *testing.T, plan Plan) string {
	t.Helper()
	if !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryKeyShut}) {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	return plan.Warnings[0].Detail
}

// Two accounts under one guard are each tried with the assets of their own
// routes, whether a route names them, a set of them, or every source, on its
// networks or on all.
func TestPlanTriesARecoveredAccountsOwnAssets(t *testing.T) {
	for source, want := range map[string]string{
		`"@vault.b"`: "governs @vault.b once", `"@bs"`: "governs @vault.b once", `"@nets"`: "governs @vault.b once",
		`"*"`: "governs @vault.a, @vault.b once",
	} {
		text, files := recoveryMesh(t, `{"transfer_policy": {"on_no_route": "reject", "routes": [
			{"id": "algo", "networks": ["*"], "sources": ["*"], "assets": ["algo"], "destinations": ["*"]}]}}`)
		text = strings.Replace(text, `to: "@vault.b-guard"`, `to: "@vault.a-guard"`, 1)
		files["b-guard.json"] = policytest.Signer(t, "@vault.b-guard", `{"transfer_policy": {"on_no_route": "operator_default", "routes": []}}`)
		files["a-guard.json"] = policytest.Signer(t, "@vault.a-guard", `{"address_sets": {"bs": ["@vault.b"], "nets": {"mainnet": ["@vault.b"], "testnet": ["@vault.a"]}},
			"transfer_policy": {"on_no_route": "reject", "routes": [
			{"id": "self", "networks": ["*"], "sources": ["@vault.a", "@vault.b"], "assets": ["algo"], "destinations": ["self"]},
			{"id": "asset", "networks": [`+map[bool]string{true: `"*"`, false: `"mainnet"`}[source == `"*"`]+`], "sources": [`+source+`], "assets": ["asa:31566704"], "destinations": ["@vault.a"]}]}}`)
		if detail := onlyDetail(t, newTestNet(t, text, files).plan()); !strings.Contains(detail, want) {
			t.Errorf("source %s: %s", source, detail)
		}
	}
}

// Every rule that refuses is named, and the fee tried is the lowest one.
func TestPlanNamesEveryRuleThatShutsRecoveryIn(t *testing.T) {
	text, files := recoveryMesh(t, `{"max_fee_microalgos": "999", "transfer_policy": {"on_no_route": "reject", "routes": []}}`)
	if detail := onlyDetail(t, newTestNet(t, text, files).plan()); !strings.Contains(detail, "does not name (rule max_fee_exceeded, transfer_policy:route_miss);") {
		t.Fatal(detail)
	}
}

// Different accounts refused alike on different networks stay apart.
func TestPlanKeepsRecoveredAccountsWithTheirNetworks(t *testing.T) {
	text, files := recoveryMesh(t, `{"transfer_policy": {"on_no_route": "reject", "routes": []}}`)
	text = strings.Replace(text, `{network: mainnet, account: "@vault.b"`, `{network: testnet, account: "@vault.b"`, 1)
	for _, name := range []string{"a", "b"} {
		files[name+"-guard.json"] = policytest.Signer(t, "@vault."+name+"-guard", `{"transfer_policy": {"on_no_route": "operator_default", "routes": []}}`)
	}
	plan := newTestNet(t, text, files).plan()
	if len(plan.Warnings) != 2 || !strings.Contains(plan.Warnings[0].Detail, "governs @vault.a once") || !strings.Contains(plan.Warnings[0].Detail, "on mainnet it") ||
		!strings.Contains(plan.Warnings[1].Detail, "governs @vault.b once") || !strings.Contains(plan.Warnings[1].Detail, "on testnet it") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// The rekey back is foreign to a node that does not hold the account's key,
// unless the recovery key's own list has it.
func TestPlanTriesTheRekeyBackAsTheSignerWould(t *testing.T) {
	const foreign = `{"rekeys": "reject_foreign_rekey", "transfer_policy": {"on_no_route": "reject", "routes": [
		{"id": "self", "networks": ["*"], "sources": ["*"], "assets": ["algo"], "destinations": ["self"]}]}}`
	const back = "to rekey back to its own key (rule reject_foreign_rekey)"
	text, files := recoveryMesh(t, foreign)
	if detail := onlyDetail(t, newTestNet(t, text, files).plan()); strings.Contains(detail, "rekey back") {
		t.Errorf("on the accounts' node: %s", detail)
	}
	files["d.json"] = strings.ReplaceAll(files["d.json"], "@vault.d", "@cold.d")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "@vault.d", "@cold.d"), "  vault.d:", "  cold.d:")
	text = strings.Replace(text, "nodes:\n", "nodes:\n  cold: {endpoint: other-signer, role: signer}\n", 1)
	if detail := onlyDetail(t, newTestNet(t, text, files).plan()); !strings.Contains(detail, back) {
		t.Errorf("on another node: %s", detail)
	}
	text = strings.Replace(text, "cold.d: {key_type: native.ed25519,", `cold.d: {key_type: aplane.falcon1024.v1, parameters: {spend_effects: "pay,axfer", rekey_authority: only_these, rekey_to: ["@vault.a", "@vault.b"]},`, 1)
	if detail := onlyDetail(t, newTestNet(t, text, files).plan()); strings.Contains(detail, "rekey back") {
		t.Errorf("listed by the recovery key: %s", detail)
	}
}

// An account that recovers to its own key has no rekey back.
func TestPlanSaysNoRekeyBackFromAnAccountsOwnKey(t *testing.T) {
	text, files := recoveryMesh(t, "")
	text = strings.ReplaceAll(text, `rekey_to: ["@vault.d"]`, `rekey_to: ["@vault.a"]`)
	text = strings.Replace(text, "vault.a: {key_type: native.ed25519, policy: inherit}", "vault.a: {key_type: native.ed25519, policy: own.json}", 1)
	text = strings.Replace(text, `  - {network: mainnet, account: "@vault.b", to: "@vault.b-guard"}\n`, "", 1)
	files["own.json"] = policytest.Signer(t, "@vault.a", strings.ReplaceAll(selfOnly, "@vault.d", "@vault.a"))
	for _, warning := range newTestNet(t, text, files).plan().Warnings {
		if warning.Code == WarningRecoveryKeyShut && strings.Contains(warning.Detail, "governs @vault.a once") {
			if strings.Contains(warning.Detail, "rekey back") {
				t.Fatal(warning.Detail)
			}
			return
		}
	}
	t.Fatal("no warning for @vault.a")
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
