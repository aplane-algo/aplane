// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
)

// A network file takes an empty signer to a mesh that pays within itself and
// nobody else, and recovers to the account the file names.
func TestApdeployBuildsANetworkFile(t *testing.T) {
	w := newPlanWorld(t)
	w.addNode("vault", "signer")
	w.approveAgent("vault")
	w.setDirect("vault")
	aliases := cache.LoadAliasCacheFromStore(cache.NewStore(w.clientData))
	aliases.Aliases["home"] = w.funder.GetAddress()
	if err := aliases.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	// What apshell has for a network that is not built in. Nothing dials it.
	if !config.IsReservedNetworkID(w.network) {
		settings := fmt.Sprintf("network: %[1]s\nnetworks:\n  %[1]s: {algod: {server: \"http://localhost:4001\"}}\n", w.network)
		if err := os.WriteFile(filepath.Join(w.clientData, "config.yaml"), []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.write("mesh.net", fmt.Sprintf(`aplane network v1
network %s
signer  vault-node
account a, b : ed25519 anchor, guarded by falcon
account d    : falcon, unrestricted
a, b may send algo to each other
a, b may be rekeyed only to d, home
a, b fee at most 0.02 algo
`, w.network))

	result := w.applyFile("mesh.net")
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
