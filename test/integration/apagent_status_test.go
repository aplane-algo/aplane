// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// status reads the workspace's deployment, and requires its state.
func (w *planWorld) status(want apagentapp.DeploymentState, file, writeResolved string) apagentapp.DeploymentStatus {
	w.t.Helper()
	status, err := w.agent.DeploymentStatus(w.t.Context(), apagentapp.DeploymentStatusRequest{File: filepath.Join(w.workspace, file), WriteResolved: writeResolved})
	if err != nil || status.State != want {
		w.t.Fatalf("status = %s, %v; want %s: %+v %+v", status.State, err, want, status.Plan.Ops, status.Plan.Unresolved)
	}
	return status
}

// rekeyAsHandedOver adds an account and the key it is rekeyed to to the
// deployment text describes, which is in place, and takes the rekey from the
// handoff to the chain: it funds the account and gives apshell the commands
// the status names. The deployment is converged once vault's algod says so.
func (w *planWorld) rekeyAsHandedOver(text string) {
	w.t.Helper()
	chain, err := harness.NewTestnetConfig()
	if err != nil {
		w.t.Fatal(err)
	}
	funder, err := harness.NewFundTestAccount(chain.Client)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, label := range []string{"account", "authorizer"} {
		w.write(label+".json", policytest.Signer(w.t, "@vault."+label, fmt.Sprintf(`{"rekeys": "allow_rekeys", "transfer_policy": {"routes": [
			{"id": "self", "networks": [%[1]q], "sources": ["*"], "assets": ["algo"], "destinations": ["self"]},
			{"id": "home", "networks": [%[1]q], "sources": ["*"], "assets": ["algo"], "destinations": [%[2]q], "allow_close": true}]}}`, w.network, funder.GetAddress())))
	}
	w.write("deployment.yaml", strings.Replace(text, "references:\n", `  vault.account: {key_type: aplane.falcon1024.v1, policy: account.json, parameters: {spend_effects: pay, recipients: ["@vault.hot"], rekey_authority: spending_key}}
  vault.authorizer: {key_type: native.ed25519, policy: authorizer.json}
`+"rekeys: [{network: "+w.network+", account: \"@vault.account\", to: \"@vault.authorizer\"}]\nreferences:\n", 1))
	result := w.apply()
	w.requireWrites(result, "generate gen:vault.account created", "generate gen:vault.authorizer created", "file pol:vault applied")
	if len(result.Next) != 1 || result.Next[0].Code != apagentapp.NextStatus {
		w.t.Fatalf("next = %+v, want the status", result.Next)
	}

	status := w.status(apagentapp.StatePending, "deployment.yaml", "")
	step := func(code apagentapp.HumanStepCode) apagentapp.HumanStep {
		i := slices.IndexFunc(status.HumanSteps, func(s apagentapp.HumanStep) bool { return s.Code == code })
		if i < 0 {
			w.t.Fatalf("no step %s in %+v", code, status.HumanSteps)
		}
		return status.HumanSteps[i]
	}
	fund, rekey := step(apagentapp.StepFund), step(apagentapp.StepRekey)
	account := fund.Account
	if rekey.Node != "vault" || rekey.Account != account {
		w.t.Fatalf("rekey step = %+v", rekey)
	}
	// What the step says is enough, though a Falcon key's rekey costs more
	// than one minimum fee.
	if err := funder.FundMicroAlgosAndWait(account, fund.Amount); err != nil {
		w.t.Fatal(err)
	}

	apshell := w.spender("vault")
	run := func(commands ...string) string {
		output, err := apshell.RunWithInput(strings.Join(commands, "\n") + "\nquit\n")
		if err != nil {
			w.t.Fatalf("apshell %q: %v\n%s", commands, err, output)
		}
		return output
	}
	if output := run(rekey.Commands...); strings.Contains(output, "Cannot Sign For") || authAddress(w.t, chain, account) != rekey.TargetAddress {
		w.t.Fatalf("the rekey is not made, or apshell warned:\n%s", output)
	}
	w.t.Cleanup(func() {
		if output, err := apshell.RunWithInput("close " + account + " to " + funder.GetAddress() + "\nquit\n"); err != nil {
			w.t.Logf("cleanup: close the rekeyed account: %v\n%s", err, output)
		}
	})

	status = w.status(apagentapp.StateConverged, "deployment.yaml", filepath.Join(w.workspace, "deployment.resolved.yaml"))
	if status.Resolved == nil || len(status.Resolved.Files) != 8 {
		w.t.Fatalf("resolved = %+v", status.Resolved)
	}
	w.status(apagentapp.StateConverged, "deployment.resolved.yaml", "")
	// What the status says to run in any other apshell is a command it knows.
	if output := run(rekey.Refresh...); !strings.Contains(output, rekey.TargetAddress) {
		w.t.Fatalf("the refresh does not name the new authorizer:\n%s", output)
	}
}

// spender is an apshell enrolled as a client of a node.
func (w *planWorld) spender(node string) *harness.ApshellHarness {
	w.t.Helper()
	w.t.Setenv("APCLIENT_DATA", w.nodes[node].clientData)
	apshell := harness.NewApshellHarness(w.t)
	if output, err := apshell.RunWithInput("enroll --label spender\nquit\n"); err != nil {
		w.t.Fatalf("enroll apshell: %v\n%s", err, output)
	}
	fingerprint := mustClientKeyFingerprint(w.t, filepath.Join(w.nodes[node].clientData, ".ssh", "id_ed25519.pub"))
	if approved := approveEnrollmentViaIPC(w.t, w.nodes[node].ipc, fingerprint, "client", "", ""); !approved.Success {
		w.t.Fatalf("approve apshell at %s: %+v", node, approved)
	}
	return apshell
}
