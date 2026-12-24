// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

var updateDeployGolden = flag.Bool("update-deploy-golden", false, "rewrite testdata/deploy_*.golden")

func requireDeployGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "deploy_"+name+".golden")
	if *updateDeployGolden {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update-deploy-golden)", err)
	}
	if got != string(want) {
		t.Fatalf("%s differs:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

// hostile is text a node or a file may send, which would clear a terminal
// and reverse what follows it.
const hostile = "\x1b[2J\u202e\r"

// Every section of a plan, with the text a node or a file sent escaped,
// wherever it appears.
func TestRenderPlan(t *testing.T) {
	plan := deployapp.Plan{
		Nodes: []deployapp.NodeSummary{
			{Name: "control", Endpoint: "control", URL: "ssh://c:22", Role: "cosigner", Read: deployapp.NodeOK, NodeRole: "cosigner", State: "un" + hostile + "locked"},
			{Name: "vault", Endpoint: "vault", URL: "ssh://v:22", Role: "signer", Read: deployapp.NodeLocked, Detail: "the node is " + hostile + "locked", NodeRole: "signer", State: "locked", Rounds: 2},
		},
		Networks: []deployapp.NetworkSummary{{Name: "mainnet", GenesisHash: "wGHE2Pwdvd7S" + hostile, Nodes: []string{"control", "vault"}}},
		Ops: []deployapp.Op{
			{ID: "net:localnet", Kind: deployapp.OpNetwork, Status: deployapp.StatusConflict, Code: deployapp.CodeNetworkGenesisDiffers, Detail: "localnet names different chains"},
			{ID: "gen:control.ops", Kind: deployapp.OpGenerate, Status: deployapp.StatusCreate, Detail: "creates a new key"},
			{ID: "gen:vault.hot", Kind: deployapp.OpGenerate, Status: deployapp.StatusMatched, Selector: "HOT" + hostile + "ADDRESS"},
			{ID: "gen:vault.treasury", Kind: deployapp.OpGenerate, Status: deployapp.StatusWaiting, Code: deployapp.CodeDependency, DependsOn: []string{"gen:control.ops", "ref:vault/ops"}},
			{ID: "asset:vault/mainnet/5", Kind: deployapp.OpAsset, Status: deployapp.StatusPropose, Detail: "add Ex" + hostile + "ample (EX), 6 decimals", Change: &deployapp.OpChange{RequestID: "dp1:abc:-:1"}, Ends: []string{"c5" + hostile}},
			{ID: "ref:vault/ops", Kind: deployapp.OpReference, Status: deployapp.StatusBlocked, Code: deployapp.CodeChangeFailed, Detail: "change c1 failed",
				Change: &deployapp.OpChange{ID: "c1" + hostile, RequestID: "dp1:def:-:1", State: "failed" + hostile, Reason: "not" + hostile + "now"}},
			{ID: "change:vault/c2" + hostile, Kind: deployapp.OpOpenChange, Status: deployapp.StatusBlocked, Code: deployapp.CodeChangeUnwanted, Detail: "a change of kind " + hostile + " is open",
				Change: &deployapp.OpChange{ID: "c2", State: "pending"}},
			{ID: "pol:control", Kind: deployapp.OpPolicies, Status: deployapp.StatusWithdraw, Code: deployapp.CodeChangeUnwanted, Detail: "every document is in place", Supersedes: []string{"c8"}},
			{ID: "pol:vault", Kind: deployapp.OpPolicies, Status: deployapp.StatusPropose, Detail: "replace 1 documents: default", Documents: []string{"default"},
				Change: &deployapp.OpChange{RequestID: "dp1:123:456:1"}, Supersedes: []string{"c9" + hostile},
				Problems: []policyauthor.Problem{
					{Path: "treasury.json", Pointer: "/key", Severity: policyauthor.SeverityError, Message: "the wrong key"},
					{Path: "treasury.json" + hostile, Pointer: "/max_fee_microalgos" + hostile, Severity: policyauthor.SeverityWarning, Message: "no fee " + hostile + "ceiling"},
				}},
			{ID: "rekey:mainnet/@vault.hot", Kind: deployapp.OpRekey, Status: deployapp.StatusWaiting, Code: deployapp.CodeRekeyPending,
				Detail: "@vault.hot's holder rekeys it"},
		},
		Warnings:   []deployapp.Warning{{Subject: "keys.vault.a" + hostile, Code: deployapp.WarningNamesAuthorizer, Detail: "names @vault.g, an authorizer" + hostile}},
		Unresolved: []deployapp.Unresolved{{Op: "pol:vault", Code: deployapp.UnresolvedPlaceholders, Detail: "checked with " + hostile + "placeholders"}},
	}
	var out bytes.Buffer
	renderPlan(&out, plan)
	if strings.ContainsAny(out.String(), hostile[:1]+"\r\u202e") {
		t.Fatalf("hostile text printed: %q", out.String())
	}
	requireDeployGolden(t, "plan_sections", out.String())
}

// A problem quotes the file, whose author may not be the reader.
func TestDeployErrorIsEscaped(t *testing.T) {
	err := deployError(&deployment.Error{Problems: []deployment.Problem{{Path: "a" + hostile, Code: deployment.CodeName, Detail: "b" + hostile}}})
	if strings.ContainsAny(err.Error(), hostile[:1]+"\r\u202e") {
		t.Fatalf("%q", err)
	}
}

// Every kind of write and next step, with the text a node sent escaped,
// wherever it appears.
func TestRenderApply(t *testing.T) {
	result := deployapp.ApplyResult{
		Writes: []deployapp.Write{
			{Op: "gen:vault.hot", Node: "vault", Kind: deployapp.WriteGenerate, Result: deployapp.WriteCreated, Selector: "HOT" + hostile, Warnings: []string{"a fee " + hostile + "ceiling"}},
			{Op: "pol:vault", Node: "vault", Kind: deployapp.WriteWithdraw, Result: deployapp.WriteWithdrawn, Change: &deployapp.OpChange{ID: "c1" + hostile}},
			{Op: "pol:vault", Node: "vault", Kind: deployapp.WriteFile, Result: deployapp.WriteFailed, Change: &deployapp.OpChange{ID: "c2", Reason: "no " + hostile + "space"}},
			{Op: "asset:vault/mainnet/5", Node: "vault", Kind: deployapp.WriteFile, Result: deployapp.WriteUnknown, Change: &deployapp.OpChange{RequestID: "dp1:abc:-:1"}, Detail: "connection " + hostile + "lost"},
		},
		Plan: &deployapp.Plan{
			Nodes: []deployapp.NodeSummary{{Name: "vault", Endpoint: "vault", URL: "ssh://v:22", Role: "signer", Read: deployapp.NodeOK, State: "un" + hostile + "locked"}},
			Ops:   []deployapp.Op{{ID: "asset:vault/mainnet/5", Kind: deployapp.OpAsset, Status: deployapp.StatusBlocked, Code: deployapp.CodeNodeRefused, Detail: "vault: " + hostile}},
		},
		Next: []deployapp.NextStep{
			{Code: deployapp.NextResolveConflict, Node: "vault", Ops: []string{"gen:vault.a"}},
			{Code: deployapp.NextReviewChanges, Node: "vault", Ops: []string{"pol:vault"}, Changes: []string{"c3" + hostile, "c4"}},
			{Code: deployapp.NextReviewChanges, Node: "control", Ops: []string{"pol:control"}},
			{Code: deployapp.NextAllowDeploy, Node: "vault", Ops: []string{"gen:vault.c"}},
			{Code: deployapp.NextNodeOperator, Node: "vault", Ops: []string{"gen:vault.b"}},
			{Code: deployapp.NextFixDeployment, Node: "vault", Ops: []string{"change:vault/c5" + hostile}},
			{Code: deployapp.NextApplyAgain, Node: "vault", Ops: []string{"asset:vault/mainnet/5"}},
			{Code: deployapp.NextRekey, Ops: []string{"rekey:mainnet/@vault.a", "rekey:mainnet/@vault.b"}},
		},
	}
	var out bytes.Buffer
	renderApply(&out, result)
	if strings.ContainsAny(out.String(), hostile[:1]+"\r\u202e") {
		t.Fatalf("hostile text printed: %q", out.String())
	}
	requireDeployGolden(t, "apply_sections", out.String())

	// A run interrupted before any write says so, and one after some does not.
	out.Reset()
	renderApply(&out, deployapp.ApplyResult{Writes: []deployapp.Write{}})
	if got := out.String(); !strings.Contains(got, "0 writes sent") || !strings.Contains(got, "Interrupted before the first write.") {
		t.Fatalf("interrupted at once: %q", got)
	}
	out.Reset()
	renderApply(&out, deployapp.ApplyResult{Writes: result.Writes})
	if got := out.String(); !strings.Contains(got, "The nodes were not read after these writes") {
		t.Fatalf("interrupted: %q", got)
	}
}

// Text a node or a file sent is escaped wherever a status shows it.
func TestRenderDeployStatus(t *testing.T) {
	other := types.Address{2}.String()
	padding := strings.Repeat(" ", 200) + "Forged row"
	digest := strings.Repeat("ab", 32)
	status := deployapp.Status{
		State: deployapp.StatePending, OpenChanges: 1,
		Plan: deployapp.Plan{
			Nodes: []deployapp.NodeSummary{{Name: "vault", Endpoint: "v", URL: "ssh://v:22", Role: "signer", Read: deployapp.NodeOK}},
			Ops: []deployapp.Op{{ID: "rekey:mainnet/@vault.a", Node: "vault", Kind: deployapp.OpRekey, Status: deployapp.StatusWaiting, Code: deployapp.CodeRekeyPending},
				{ID: "rekey:mainnet/@vault.b", Node: "vault", Kind: deployapp.OpRekey, Status: deployapp.StatusMatched, Code: deployapp.CodeRecovered, Detail: "left" + hostile}},
		},
		Handoff: []deployapp.NodeHandoff{{Node: "vault", HostKeys: []string{"SHA256:k"}, Keys: []deployapp.KeyHandoff{
			{Key: "vault.g", Selector: hostile, KeyType: hostile + padding, SpendEffects: []string{hostile}, Recipients: []string{hostile}, Rekey: "refused", Cosigner: hostile, PolicySource: hostile + padding, PolicySHA256: hostile + padding},
			{Key: "vault.h", Selector: "H", KeyType: "t", SpendEffects: []string{"pay"}, MaxFee: new(uint64(1000)), Rekey: "plus_cosigned", RekeyTo: []string{other}, PolicySource: "own", PolicySHA256: digest},
			{Key: "vault.i", Selector: "I", KeyType: "t", Rekey: "spending_key", Cosigner: strings.Repeat("A", 52), CosignerNodes: []string{"c1", "c2"}, PolicySource: "own", PolicySHA256: digest},
			{Key: "vault.j", Selector: "J", KeyType: "t", ProgramUnlisted: true, PolicySource: "own", PolicySHA256: digest},
			{Key: "vault.k", Selector: "K", KeyType: "t", PolicySource: "own", PolicySHA256: digest},
		}}},
		HumanSteps: []deployapp.HumanStep{{Text: []string{"First", "    a command", "more"}}, {Text: []string{"Second"}}},
		StepNotes:  []string{"A note.", "Another."},
	}
	var out bytes.Buffer
	renderDeployStatus(&out, status)
	if strings.Contains(out.String(), "Forged row") {
		t.Error("padding in a node's text reads as a row")
	}
	requireDeployGolden(t, "status_sections", out.String())
}
