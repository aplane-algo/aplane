// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

// offlineNet is a toolset whose nodes answer nothing, over the workspace of
// planExample.
func offlineNet(t *testing.T) *toolNet {
	t.Helper()
	n := newToolNet(t)
	files := planExampleFiles(t)
	files["deployment.yaml"] = planExample
	files["treasury.json"] = policytest.Signer(t, "@vault.treasury", `{"transaction_types": {"*": "reject", "pay": "allow"}, "limits": {"mainnet": {"algo": {"reject_above": "1000"}}},
		"transfer_policy": {"routes": [{"id": "to-hot", "networks": ["mainnet"], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@vault.hot"]}]}}`)
	n.write(files)
	for _, node := range n.served {
		_ = node.Server.Stop()
	}
	return n
}

func TestOfflineToolsReadADeploymentsPolicy(t *testing.T) {
	n := offlineNet(t)
	file := args{"path": "treasury.json", "deployment": "deployment.yaml"}
	var report policyauthor.CheckReport
	n.do("check_policy", file, &report)
	if report.Errors != 0 || len(report.Files) != 1 || report.Files[0].Key != "@vault.treasury" {
		t.Fatalf("check_policy = %+v", report)
	}
	// Alone the document names keys nothing gives a meaning to.
	n.do("check_policy", args{"path": "treasury.json"}, &report)
	if report.Errors == 0 {
		t.Fatalf("check_policy without the deployment = %+v", report)
	}

	var explained PolicyExplanation
	n.do("explain_policy", file, &explained)
	if explained.Path != "treasury.json" || !strings.Contains(explained.Explanation, "@vault.hot") {
		t.Fatalf("explain_policy = %+v", explained)
	}
	if refusal := n.refused("explain_policy", args{"path": "treasury.json"}, ToolPolicyInvalid); len(refusal.PolicyProblems) == 0 {
		t.Fatalf("explain_policy without the deployment = %+v", refusal)
	}

	try := func(more args) args {
		request := args{"path": "treasury.json", "deployment": "deployment.yaml", "network": "mainnet", "from": "@vault.treasury", "to": "@vault.hot"}
		for name, value := range more {
			request[name] = value
		}
		return request
	}
	for _, test := range []struct {
		name    string
		request args
		outcome string
	}{
		{"within the limit", try(args{"amount": "1000"}), "default"},
		{"over it", try(args{"amount": "1001"}), "reject"},
		{"no route", try(args{"to": addressOf(7)}), "reject"},
		{"to itself", try(args{"to": "self"}), "reject"},
		{"another type", try(args{"asset_id": 31566704}), "reject"},
		{"a close-out", try(args{"close_to": addressOf(7)}), "reject"},
		{"a rekey", try(args{"rekey_to": addressOf(7)}), "reject"},
	} {
		var tried policyauthor.TryReport
		n.do("try_policy", test.request, &tried)
		if tried.Outcome != test.outcome {
			t.Errorf("%s = %s %s, want %s", test.name, tried.Outcome, tried.Summary, test.outcome)
		}
	}
	for name, request := range map[string]args{
		"a number with a point":    try(args{"amount": "1.5"}),
		"a number below zero":      try(args{"amount": "-1"}),
		"a number over 64 bits":    try(args{"amount": "18446744073709551616"}),
		"no address":               try(args{"to": "alice"}),
		"no key of the deployment": try(args{"to": "@vault.nobody"}),
		"no network's name":        try(args{"network": "Local Net"}),
		"held without a rekey":     try(args{"rekey_held": true}),
		"an answer to no check":    try(args{"answers": args{"nothing": "{}"}}),
		"a file of no deployment":  {"path": "deployment.yaml", "deployment": "deployment.yaml"},
	} {
		if refusal := n.refused(map[bool]string{true: "check_policy", false: "try_policy"}[request["from"] == nil], request, ToolInvalidArgument); strings.Contains(refusal.Detail, addressOf(0)[:10]) {
			t.Errorf("%s: %s", name, refusal.Detail)
		}
	}
}

// Each answer is given as its source would give it.
func TestTryPolicyToolAnswersExternalChecks(t *testing.T) {
	n := offlineNet(t)
	n.write(map[string]string{
		"guard.json": policytest.Cosigner(t, "default", `{"transaction_types": {"*": "reject", "pay": "allow"},
			"transfer_policy": {"routes": [{"id": "any", "networks": ["mainnet"], "sources": ["*"], "assets": ["algo"], "destinations": ["*"]}]},
			"external_sources": {"ops": {"base_url": "https://ops.example.com"}},
			"external_checks": [{"id": "switch", "source": "ops", "scope": "request", "networks": ["*"], "path": "/on", "require": [{"pointer": "/on", "op": "eq", "bool": true}]}]}`),
	})
	for answer, outcome := range map[string]string{"": "conditional_approve", `{"on": true}`: "approve", `{"on": false}`: "reject"} {
		request := args{"path": "guard.json", "network": "mainnet", "from": addressOf(1), "to": addressOf(2)}
		if answer != "" {
			request["answers"] = args{"switch": answer}
		}
		var tried policyauthor.TryReport
		n.do("try_policy", request, &tried)
		if tried.Outcome != outcome {
			t.Errorf("with the answer %q: %s, want %s", answer, tried.Outcome, outcome)
		}
	}
	n.refused("try_policy", args{"path": "guard.json", "network": "mainnet", "from": addressOf(1), "to": addressOf(2), "answers": args{"switch": strings.Repeat(" ", policy.MaxExternalResponseBytes+1)}}, ToolInvalidArgument)
}

// A pinned key is its selector in an offline tool, as everywhere.
func TestOfflineToolsUseAPin(t *testing.T) {
	n := offlineNet(t)
	n.write(map[string]string{"deployment.yaml": strings.Replace(planExample, "vault.hot: {", "vault.hot: {expected_selector: "+addressOf(8)+", ", 1)})
	for _, to := range []string{addressOf(8), "@vault.hot"} {
		var tried policyauthor.TryReport
		n.do("try_policy", args{"path": "treasury.json", "deployment": "deployment.yaml", "network": "mainnet", "from": "@vault.treasury", "to": to}, &tried)
		if tried.Outcome != "default" {
			t.Fatalf("a payment to %s = %s: %s", to, tried.Outcome, tried.Summary)
		}
	}
}

// What an offline tool says of a key that is not there yet names its
// reference, and not the placeholder it was judged with.
func TestOfflineToolsShowNoPlaceholder(t *testing.T) {
	n := offlineNet(t)
	bundle, err := loadDeployment(n.set.workspace.forTool(), "deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	placeholder := bundle.Placeholder(deployment.KeyID{Node: "vault", Label: "hot"})
	file := func(more args) args {
		request := args{"path": "treasury.json", "deployment": "deployment.yaml"}
		for name, value := range more {
			request[name] = value
		}
		return request
	}
	try := args{"network": "mainnet", "from": "@vault.treasury", "to": "@vault.hot"}
	requireNamed := func(tool string, request args, code ToolErrorCode) {
		t.Helper()
		answer := n.call(t.Context(), tool, request)
		if code != "" {
			n.requireRefusal(tool, answer, code)
		}
		if strings.Contains(answer.Text, placeholder) || !strings.Contains(answer.Text, "@vault.hot") {
			t.Errorf("%s = %s", tool, answer.Text)
		}
	}
	// A witness is no account, and its placeholder no address.
	if refusal := n.refused("try_policy", file(args{"network": "mainnet", "from": "@control.ops", "to": "self"}), ToolInvalidArgument); !strings.Contains(refusal.Detail, `"@control.ops" is not an Algorand address`) {
		t.Errorf("try_policy from a witness: %s", refusal.Detail)
	}
	// A document of another key's.
	n.write(map[string]string{"treasury.json": policytest.Signer(t, "@vault.hot", "")})
	requireNamed("check_policy", file(nil), "")
	n.write(map[string]string{"treasury.json": policytest.Signer(t, "@vault.hot", `{"max_fee_microalgos": "x", "rekey_policy": {"allowed": [{"sender": "@vault.hot", "targets": ["*"]}, {"sender": "@vault.hot", "targets": ["*"]}]}}`)})
	for _, tool := range []string{"explain_policy", "try_policy"} {
		request := file(nil)
		if tool == "try_policy" {
			request = file(try)
		}
		if answer := n.call(t.Context(), tool, request); !answer.Failed || strings.Contains(answer.Text, placeholder) {
			t.Errorf("%s = %s", tool, answer.Text)
		}
	}
}

// With a deployment, a document keyed to another key than the one the file
// gives it to is an error.
func TestCheckPolicyToolComparesTheKey(t *testing.T) {
	n := offlineNet(t)
	check := func(path string) policyauthor.CheckReport {
		var report policyauthor.CheckReport
		n.do("check_policy", args{"path": path, "deployment": "deployment.yaml"}, &report)
		return report
	}
	for _, path := range []string{"treasury.json", "signer-default.json"} {
		if report := check(path); report.Errors != 0 {
			t.Fatalf("%s: %+v", path, report)
		}
	}
	n.write(map[string]string{"treasury.json": policytest.Signer(t, "@vault.hot", ""), "signer-default.json": policytest.Signer(t, "@vault.hot", "")})
	for path, owner := range map[string]string{"treasury.json": "@vault.treasury", "signer-default.json": "default"} {
		report := check(path)
		if report.Errors != 1 || report.Problems[0].Pointer != "/key" || report.Problems[0].Message != `the document's key is "@vault.hot", but it is for `+owner {
			t.Errorf("%s: %+v", path, report)
		}
	}

	// On its own, a file says whether it has comments.
	n.write(map[string]string{"treasury.json": "// mine\n" + policytest.Signer(t, "default", "")})
	for path, want := range map[string]bool{"treasury.json": true, "signer-default.json": false} {
		var report policyauthor.CheckReport
		if n.do("check_policy", args{"path": path}, &report); report.Files[0].HadComments != want {
			t.Errorf("%s alone = %+v", path, report)
		}
	}
}

// The answer names the document's key, and the fee that was taken when none
// was given.
func TestTryPolicyToolSaysWhatItTried(t *testing.T) {
	n := offlineNet(t)
	request := args{"path": "treasury.json", "deployment": "deployment.yaml", "network": "mainnet", "from": "@vault.treasury", "to": "@vault.hot"}
	for fee, want := range map[any]string{nil: "fee as entered: 1000 microAlgos", 7: "fee as entered: 7 microAlgos", 0: "fee as entered: 0 microAlgos"} {
		if fee != nil {
			request["fee"] = fee
		}
		var tried policyauthor.TryReport
		n.do("try_policy", request, &tried)
		if tried.Key != "@vault.treasury" || !slices.Contains(tried.Assumes, want) {
			t.Errorf("with the fee %v: %+v", fee, tried)
		}
		delete(request, "fee")
	}
}

// No node is asked, so a network that is not built in is taken as one the
// node maps where the document or the deployment file names it, and what the
// document says of it by name holds. Another name is refused, a misspelt one
// above all.
func TestTryPolicyOnANetworkNotBuiltIn(t *testing.T) {
	n := offlineNet(t)
	n.write(map[string]string{"treasury.json": policytest.Signer(t, "@vault.treasury", `{"limits": {"localnet": {"algo": {"reject_above": "1000"}, "asa:77": {"reject_above": "5"}}},
		"asset_sets": {"coins": {"localnet": ["asa:77"], "mainnet": ["asa:31566704"]}},
		"transfer_policy": {"on_no_route": "reject", "routes": [{"id": "to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"], "assets": ["algo", "@coins"], "destinations": ["@vault.hot"]}]}}`),
		"deployment.yaml": planExample + "  - {node: vault, network: fnet, asset_id: 9}\nrekeys:\n  - {network: rnet, account: " + addressOf(7) + ", to: \"@vault.hot\"}\n"})
	try := func(network string, more args) args {
		request := args{"path": "treasury.json", "deployment": "deployment.yaml", "network": network, "from": "@vault.treasury", "to": "@vault.hot"}
		for name, value := range more {
			request[name] = value
		}
		return request
	}
	for _, test := range []struct {
		name, network string
		more          args
		outcome       string
	}{
		{"within the limit", "localnet", args{"amount": "1000"}, "default"},
		{"over it", "localnet", args{"amount": "1001"}, "reject"},
		{"an asset of the set", "localnet", args{"asset_id": 77, "amount": "5"}, "default"},
		{"over the asset's limit", "localnet", args{"asset_id": 77, "amount": "6"}, "reject"},
		{"the set's asset of another network", "localnet", args{"asset_id": 31566704}, "reject"},
		{"a built-in network", "mainnet", args{"amount": "1"}, "reject"},
		{"a network the deployment's assets name", "fnet", args{"amount": "1"}, "reject"},
		{"a network its rekeys name", "rnet", args{"amount": "1"}, "reject"},
	} {
		var tried policyauthor.TryReport
		n.do("try_policy", try(test.network, test.more), &tried)
		if tried.Outcome != test.outcome {
			t.Errorf("%s = %s %+v, want %s", test.name, tried.Outcome, tried.Violations, test.outcome)
		}
		if assumed := strings.Contains(strings.Join(tried.Assumes, "\n"), test.network+" as if the node maps it: no node was asked"); assumed != (test.network != "mainnet") {
			t.Errorf("%s assumes %q", test.name, tried.Assumes)
		}
	}
	for network, want := range map[string]string{
		"locanet":   "one of betanet, fnet, localnet, mainnet, rnet, testnet",
		"Local Net": "one of betanet, fnet, localnet, mainnet, rnet, testnet",
	} {
		if refusal := n.refused("try_policy", try(network, nil), ToolInvalidArgument); !strings.Contains(refusal.Detail, want) || strings.Contains(refusal.Detail, "=") {
			t.Errorf("%s: %s", network, refusal.Detail)
		}
	}
}

// A document that names no network but "*" decides alike on every one, so
// any name is tried, as an assumption.
func TestTryPolicyOfADocumentForEveryNetwork(t *testing.T) {
	n := newToolNet(t)
	n.write(map[string]string{"wild.json": policytest.Signer(t, "default", `{"transfer_policy": {"on_no_route": "reject", "routes": [{"id": "r", "networks": ["*"], "sources": ["*"], "assets": ["algo"], "destinations": ["self"]}]}}`)})
	for _, network := range []string{"localnet", "devnet"} {
		var tried policyauthor.TryReport
		n.do("try_policy", args{"path": "wild.json", "network": network, "from": addressOf(1), "to": "self"}, &tried)
		if tried.Outcome != "default" || !slices.Contains(tried.Assumes, "built-in networks only, and "+network+" as if the node maps it: no node was asked") {
			t.Errorf("%s: %s %q", network, tried.Outcome, tried.Assumes)
		}
	}
	n.refused("try_policy", args{"path": "wild.json", "network": "Local Net", "from": addressOf(1), "to": "self"}, ToolInvalidArgument)
}

// The zero address in these fields is none on Algorand, so a try of it would
// try something else than was meant.
func TestTryPolicyRefusesTheZeroAddress(t *testing.T) {
	n := offlineNet(t)
	zero := types.Address{}.String()
	for _, field := range []string{"rekey_to", "close_to", "clawback_from"} {
		request := args{"path": "treasury.json", "deployment": "deployment.yaml", "network": "mainnet", "from": "@vault.treasury", "to": "self", field: zero}
		if field == "clawback_from" {
			request["asset_id"] = 31566704
		}
		if refusal := n.refused("try_policy", request, ToolInvalidArgument); !strings.Contains(refusal.Detail, "("+field+", --") || !strings.Contains(refusal.Detail, "zero address") {
			t.Errorf("%s: %s", field, refusal.Detail)
		}
	}
}
