// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/cache"
)

// Only an account whose key exists is suggested an alias, and never one that
// would replace, repeat or be confused with another name.
func TestSuggestAliases(t *testing.T) {
	const text = `aplane network v1
network mainnet
signer vault
account a, b : ed25519 anchor, guarded by falcon
account d, mesh-d, e : falcon, unrestricted
a, b may send algo to each other
a, b may be rekeyed only to d
a, b fee at most 0.01 algo
`
	agent, file := networkAgent(t, text)
	network, err := agent.openNetwork(file)
	if err != nil {
		t.Fatal(err)
	}
	made := func(label string, fill byte) Op {
		return Op{ID: "gen:vault." + label, Kind: OpGenerate, Status: StatusMatched, Selector: addressOf(fill)}
	}
	waiting := made("e", 9)
	waiting.Status = StatusBlocked
	plan := Plan{Ops: []Op{made("a", 4), made("a-guard", 5), made("b", 6), made("d", 7), made("mesh-d", 8), waiting}}
	a, b := SuggestedAlias{Name: "mesh-a", Address: addressOf(4)}, SuggestedAlias{Name: "mesh-b", Address: addressOf(6)}
	named := SuggestedAlias{Name: "mesh-mesh-d", Address: addressOf(8)}

	// d's would be mesh-d, an account of the file.
	if got := agent.suggestAliases("Mesh.net", network, plan); !slices.Equal(got, []SuggestedAlias{a, b, named}) {
		t.Fatalf("suggestAliases() = %+v", got)
	}
	if got := agent.suggestAliases("my mesh.net", network, plan); len(got) != 0 {
		t.Fatalf("a file whose name makes no alias suggests %+v", got)
	}
	if got := agent.suggestAliases("deployment.yaml", nil, plan); len(got) != 0 {
		t.Fatalf("a deployment file suggests %+v", got)
	}

	// Since then, mesh-b was given to another account.
	store := cache.NewStore(agent.clientData)
	aliases := cache.LoadAliasCacheFromStore(store)
	aliases.Aliases["mesh-b"] = addressOf(20)
	if err := aliases.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	if saved, err := agent.SaveAliases([]SuggestedAlias{a, b}); err != nil || !slices.Equal(saved, []SuggestedAlias{a}) {
		t.Fatalf("SaveAliases() = %+v, %v", saved, err)
	}
	aliases = cache.LoadAliasCacheFromStore(store)
	if len(aliases.Aliases) != 3 || aliases.Aliases["mesh-a"] != addressOf(4) || aliases.Aliases["mesh-b"] != addressOf(20) || aliases.Aliases["cold"] != addressOf(1) {
		t.Fatalf("aliases = %v", aliases.Aliases)
	}
	// a has an alias now, whatever its file is called.
	if got := agent.suggestAliases("other.net", network, Plan{Ops: plan.Ops[:1]}); len(got) != 0 {
		t.Fatalf("an account with an alias is suggested %+v", got)
	}
}
