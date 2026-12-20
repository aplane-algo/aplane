// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
)

func (n *applyNode) status(file, writeResolved string, want apagentapp.DeploymentState) apagentapp.DeploymentStatus {
	n.t.Helper()
	status, err := n.agent.DeploymentStatus(n.t.Context(), apagentapp.DeploymentStatusRequest{File: file, WriteResolved: writeResolved})
	if err != nil || status.State != want {
		n.t.Fatalf("status = %s, %v; want %s: %+v", status.State, err, want, status.Plan.Ops)
	}
	return status
}

// A status follows a real node from the first filing to the last rekey, as
// its algod tells it.
func TestDeploymentStatusFollowsARekey(t *testing.T) {
	n := startApplyNode(t)
	chain := &algodAccounts{authAddrs: map[string]string{}}
	serveAlgod(n.server, chain)
	policies := map[string]string{"a.json": policytest.Signer(t, "@vault.a", `{"transfer_policy": {"routes": [
		{"id": "self", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["self"]}]}, "rekeys": "allow_rekeys"}`)}
	rekey := func(network string) string {
		return "rekeys:\n  - {network: " + network + ", account: \"@vault.a\", to: \"@vault.guard\"}\n"
	}
	keys := "keys:\n  vault.a: {key_type: native.ed25519, policy: a.json}\n  vault.guard: {key_type: native.ed25519, policy: inherit}\n"
	file := n.file("rekey", "", keys+rekey("testnet"), policies)

	if status := n.status(file, "", apagentapp.StatePending); status.HumanSteps != nil || len(n.changes()) != 0 {
		t.Fatalf("status of an empty node = %+v", status)
	}
	n.apply(file, "generate gen:vault.a: created", "generate gen:vault.guard: created", "file pol:vault: pending")
	if status := n.status(file, "", apagentapp.StatePending); status.OpenChanges != 1 {
		t.Fatalf("%d changes open under review", status.OpenChanges)
	}
	n.approvePending()
	if reads := chain.readCount(); reads != 0 {
		t.Fatalf("%d accounts read before the rekey was ready", reads)
	}

	status := n.status(file, "", apagentapp.StatePending)
	op := n.requireOp(apagentapp.ApplyResult{Plan: &status.Plan}, "rekey:testnet/@vault.a", apagentapp.StatusWaiting, apagentapp.CodeRekeyPending)
	account := status.Handoff[0].Keys[0].Selector
	guard := status.Handoff[0].Keys[1].Selector
	if !reflect.DeepEqual(*op.Authorizer, apagentapp.RekeyAuthorizer{Address: account, Round: 1000, Node: "vault", Label: "a"}) {
		t.Fatalf("authorizer = %+v", op.Authorizer)
	}
	i := slices.IndexFunc(status.HumanSteps, func(s apagentapp.HumanStep) bool { return s.Code == apagentapp.StepRekey })
	if want := []string{"network testnet", "rekey " + account + " to " + guard}; !slices.Equal(status.HumanSteps[i].Commands, want) {
		t.Fatalf("commands = %q, want %q", status.HumanSteps[i].Commands, want)
	}

	chain.set(func(a *algodAccounts) { a.failing = map[string]bool{account: true} })
	unread := n.status(file, "", apagentapp.StatePending)
	op = n.requireOp(apagentapp.ApplyResult{Plan: &unread.Plan}, "rekey:testnet/@vault.a", apagentapp.StatusWaiting, apagentapp.CodeAuthorizerUnread)
	if strings.Contains(op.Detail, "SECRET") || len(unread.Next) != 1 || unread.Next[0].Code != apagentapp.NextStatus {
		t.Fatalf("detail = %q, next %+v", op.Detail, unread.Next)
	}
	// An apply asks nothing of the chain, so it is finished all the same, and
	// leaves the rekey to the status, made or not.
	finished := func(file string) {
		t.Helper()
		reads := chain.readCount()
		if result := n.apply(file); !result.Plan.Settled() || len(result.Next) != 1 || result.Next[0].Code != apagentapp.NextStatus || chain.readCount() != reads {
			t.Fatalf("plan %+v, next %+v, %d reads", result.Plan.Ops, result.Next, chain.readCount()-reads)
		}
	}
	finished(file)

	resolved := filepath.Join(filepath.Dir(file), "rekey.resolved.yaml")
	chain.set(func(a *algodAccounts) { a.failing, a.authAddrs[account] = nil, guard })
	status = n.status(file, resolved, apagentapp.StateConverged)
	if status.Resolved == nil || len(status.Resolved.Files) != 2 || status.Resolved.Path != "rekey.resolved.yaml" {
		t.Fatalf("resolved = %+v", status.Resolved)
	}
	finished(file)
	finished(resolved)
	n.status(resolved, "", apagentapp.StateConverged)

	// Nor does a node say of a network that it has no algod for it.
	other := n.file("elsewhere", "", keys+rekey("mainnet"), policies)
	status = n.status(other, "", apagentapp.StatePending)
	n.requireOp(apagentapp.ApplyResult{Plan: &status.Plan}, "rekey:mainnet/@vault.a", apagentapp.StatusWaiting, apagentapp.CodeAuthorizerUnread)
}

// A status reads the chain within what the node answers in a minute, and
// waits when that is spent.
func TestDeploymentStatusWaitsForChainReads(t *testing.T) {
	n := startApplyNode(t)
	serveAlgod(n.server, &algodAccounts{})
	declares := "keys:\n  vault.guard: {key_type: native.ed25519, policy: inherit}\nrekeys:\n"
	for _, account := range testAccounts(11) {
		declares += "  - {network: testnet, account: " + account + ", to: \"@vault.guard\"}\n"
	}
	file := n.file("many", "", declares, nil)
	n.apply(file, "generate gen:vault.guard: created")
	// The apply leaves the minute's reads to the status after it.
	for _, want := range []apagentapp.OpCode{apagentapp.CodeRekeyPending, apagentapp.CodeRateLimited} {
		status := n.status(file, "", apagentapp.StatePending)
		for _, op := range status.Plan.Ops {
			if op.Kind == apagentapp.OpRekey && (op.Status != apagentapp.StatusWaiting || op.Code != want) {
				t.Fatalf("op = %+v, want %s", op, want)
			}
		}
	}
}

// An agent withdraws its own pending change, and no other.
func TestWithdrawChange(t *testing.T) {
	n := startApplyNode(t)
	asset := n.file("asset", "", "assets:\n  - {node: vault, network: testnet, asset_id: 12345}\n", nil)
	policies := n.file("policies", "", "keys:\n  vault.a: {key_type: native.ed25519, policy: a.json}\n",
		map[string]string{"a.json": policytest.Signer(t, "@vault.a", "")})
	n.apply(asset, "file asset:vault/testnet/12345: pending")
	n.apply(policies, "generate gen:vault.a: created", "file pol:vault: pending")
	for i, want := range []string{"a change to add asset 12345 on testnet", "a policies change for "} {
		id := n.changes()[i].ID
		result, err := n.agent.WithdrawChange(t.Context(), apagentapp.WithdrawChangeRequest{Node: "vault", ID: id})
		if err != nil || result.Change.ID != id || result.Change.State != "withdrawn" || !strings.HasPrefix(result.Subject, want) {
			t.Fatalf("withdraw %s = %+v, %v", id, result, err)
		}
	}
	n.requireChanges(changequeue.StateWithdrawn, changequeue.StateWithdrawn)
	if result, err := n.agent.WithdrawChange(t.Context(), apagentapp.WithdrawChangeRequest{Node: "vault", ID: n.changes()[0].ID}); err != nil || result.Change.State != "withdrawn" {
		t.Fatalf("withdraw again = %+v, %v", result, err)
	}

	n.apply(asset, "file asset:vault/testnet/12345: pending")
	n.approvePending()
	changes := n.changes()
	if _, err := n.agent.WithdrawChange(t.Context(), apagentapp.WithdrawChangeRequest{Node: "vault", ID: changes[len(changes)-1].ID}); !errors.Is(err, apagentapp.ErrChangeNotPending) || !strings.HasSuffix(err.Error(), " is applied") {
		t.Fatalf("withdraw an applied change: %v", err)
	}
}
