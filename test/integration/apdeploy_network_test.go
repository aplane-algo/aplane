// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
)

// nameNetworkAndHome gives apdeploy's client data what a network file here
// names: the network, and the funder as home.
func (w *planWorld) nameNetworkAndHome() {
	w.t.Helper()
	aliases := cache.LoadAliasCacheFromStore(cache.NewStore(w.clientData))
	aliases.Aliases["home"] = w.funder.GetAddress()
	if err := aliases.SaveCacheLocked(); err != nil {
		w.t.Fatal(err)
	}
	// What apshell has for a network that is not built in. Nothing dials it.
	if !config.IsReservedNetworkID(w.network) {
		settings := fmt.Sprintf("network: %[1]s\nnetworks:\n  %[1]s: {algod: {server: \"http://localhost:4001\"}}\n", w.network)
		if err := os.WriteFile(filepath.Join(w.clientData, "config.yaml"), []byte(settings), 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
}

// A network file takes an empty signer to a mesh that pays within itself and
// nobody else, and recovers to the account the file names.
func TestApdeployBuildsANetworkFile(t *testing.T) {
	w := newPlanWorld(t)
	w.addNode("vault", "signer")
	w.approveAgent("vault")
	w.nameNetworkAndHome()
	w.write("mesh.net", fmt.Sprintf(`aplane network v1
network %s
signer  vault-node
account a, b : ed25519 anchor, guarded by falcon
account d    : falcon, unrestricted
a, b may send algo to each other
a, b may be rekeyed only to d, home
a, b fee at most 0.02 algo
`, w.network))

	result := w.settle("mesh.net")
	if len(result.Writes) != 6 || !result.Plan.Settled() || len(result.Plan.Warnings) != 0 || len(result.Plan.Names) != 1 {
		t.Fatalf("writes %+v, warnings %+v, names %+v", result.Writes, result.Plan.Warnings, result.Plan.Names)
	}
	if again := w.applyFile("mesh.net"); len(again.Writes) != 0 {
		t.Fatalf("a second apply wrote %+v", again.Writes)
	}
	a, b, d := w.heldSelector("vault", "a"), w.heldSelector("vault", "b"), w.heldSelector("vault", "d")
	want := []apdeployapp.SuggestedAlias{{Name: "mesh-a", Address: a}, {Name: "mesh-b", Address: b}, {Name: "mesh-d", Address: d}}
	if !slices.Equal(result.Aliases, want) {
		t.Fatalf("suggested aliases %+v, want %+v", result.Aliases, want)
	}
	w.fund(2_000_000, a, b)
	spender := w.newSpendingClient("vault")
	spender.ownsListed(a, b)

	status := w.status(apdeployapp.StatePending, "mesh.net", "")
	for _, label := range []string{"a", "b"} {
		op := "rekey:" + w.network + "/@vault-node." + label
		i := slices.IndexFunc(status.HumanSteps, func(step apdeployapp.HumanStep) bool { return step.Code == apdeployapp.StepRekey && step.Op == op })
		if i < 0 {
			t.Fatalf("no rekey of %s in %+v", label, status.HumanSteps)
		}
		spender.run(status.HumanSteps[i].Commands...)
	}
	w.status(apdeployapp.StateConverged, "mesh.net", "")

	before := w.balance(b)
	spender.run("send 0.25 algo from " + a + " to " + b)
	if got := w.balance(b); got != before+250_000 {
		t.Fatalf("b holds %d after 250000 came on top of %d", got, before)
	}
	for _, outside := range []string{d, w.funder.GetAddress()} {
		before := w.balance(a)
		if output, err := spender.script("send 0.1 algo from " + a + " to " + outside); err == nil {
			t.Fatalf("a paid %s, outside the mesh:\n%s", outside, output)
		}
		if got := w.balance(a); got != before {
			t.Fatalf("a holds %d after a refused payment, not %d", got, before)
		}
	}
	// The way out: rekeyed to d, a is d's to spend.
	spender.run("rekey " + b + " to " + d)
	spender.owns(b)
	if got := authAddress(t, w.chain, b); got != d {
		t.Fatalf("b answers to %s, not d", got)
	}
	before = w.balance(b)
	spender.run("send 0.1 algo from " + b + " to " + w.funder.GetAddress())
	if got := w.balance(b); got >= before-100_000 {
		t.Fatalf("b holds %d after d paid 100000 and a fee from %d", got, before)
	}
}

// A network file with a cosigner: it signs a treasury's payments up to a
// limit, and no rekey of the mesh until a line allows one.
func TestApdeployBuildsACosignedNetworkFile(t *testing.T) {
	w := newPlanWorld(t)
	for node, role := range map[string]string{"vault": "signer", "control": "cosigner"} {
		w.addNode(node, role)
		w.approveAgent(node)
	}
	w.nameNetworkAndHome()
	text := fmt.Sprintf(`aplane network v1
network %s
signer   vault-node
cosigner control-node
account hot      : ed25519, unrestricted
account treasury : falcon, bounded
account a, b     : ed25519 anchor, guarded by falcon
treasury may send algo to hot
treasury needs control-node for payments
control-node refuses over 0.5 algo from treasury
treasury may be rekeyed only to home
a, b may send algo to each other
a, b may be rekeyed anywhere with control-node
control-node allows a to be rekeyed to home
treasury, a, b fee at most 0.02 algo
`, w.network)
	w.write("mesh.net", text)
	result := w.settle("mesh.net")
	if !result.Plan.Settled() || len(result.Plan.Warnings) != 0 {
		t.Fatalf("the first applies leave %+v, warnings %+v", result.Next, result.Plan.Warnings)
	}
	if again := w.applyFile("mesh.net"); len(again.Writes) != 0 {
		t.Fatalf("a second apply wrote %+v", again.Writes)
	}
	hot, treasury, a, b := w.heldSelector("vault", "hot"), w.heldSelector("vault", "treasury"), w.heldSelector("vault", "a"), w.heldSelector("vault", "b")
	home := w.funder.GetAddress()
	w.fund(2_000_000, treasury, a, b)
	spender := w.newSpendingClient("vault", "control")
	spender.ownsListed(treasury)
	for _, account := range []string{a, b} {
		// The test hands each to the funder.
		w.atEnd(account, func() error {
			return w.closeSigned(account, func(txn types.Transaction) (string, []byte, error) {
				return w.funder.PrepareAndSignTransaction(txn, uint64(txn.Fee))
			})
		})
	}
	spender.run("rekey "+a+" to "+w.heldSelector("vault", "a-guard"), "rekey "+b+" to "+w.heldSelector("vault", "b-guard"))
	w.status(apdeployapp.StateConverged, "mesh.net", "")

	refused := func(why, command string) {
		t.Helper()
		if output, err := spender.script(command); err == nil || !strings.Contains(output, why) {
			t.Fatalf("%q was not refused with %q: %v\n%s", command, why, err, output)
		}
	}
	mark := w.signings()
	spender.run("send 0.5 algo from " + treasury + " to " + hot)
	spender.owns(hot)
	if since := w.signingsSince(mark); len(since["control"]) != 1 || w.balance(hot) != 500_000 {
		t.Fatalf("hot holds %d, and the nodes signed %+v", w.balance(hot), since)
	}
	refused("cosigner policy rejected", "send 0.500001 algo from "+treasury+" to "+hot)

	// The mesh pays without the cosigner, and leaves only with it.
	mark = w.signings()
	spender.run("send 0.1 algo from " + a + " to " + b)
	if since := w.signingsSince(mark); len(since["control"]) != 0 {
		t.Fatalf("the cosigner signed a payment within the mesh: %+v", since)
	}
	refused("cosigner policy rejected", "rekey "+a+" to "+hot)
	refused("cosigner policy rejected", "rekey "+b+" to "+home)
	spender.run("rekey " + a + " to " + home)

	// One more line opens b's exit, and changes the cosigner's policy alone.
	// Enrolling the spending client took control's one admin session, so its
	// operator opens another to approve the change.
	control := w.nodes["control"]
	control.ipc = mustConnectIPCClient(t, control.dataDir)
	w.write("mesh.net", text+"control-node allows b to be rekeyed to home\n")
	opened := w.settle("mesh.net")
	control.ipc.Close()
	if len(opened.Writes) != 1 || !opened.Plan.Settled() {
		t.Fatalf("opening an exit wrote %+v and leaves %+v", opened.Writes, opened.Next)
	}
	spender.run("rekey " + b + " to " + home)
	for _, account := range []string{a, b} {
		if got := authAddress(t, w.chain, account); got != home {
			t.Fatalf("%s answers to %s, not home", account, got)
		}
	}
}
