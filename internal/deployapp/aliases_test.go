// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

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
	d, file := networkFile(t, text)
	_, network, err := d.compile(file)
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
	if got := d.suggestAliases(&job{base: "Mesh", network: network}, plan); !slices.Equal(got, []SuggestedAlias{a, b, named}) {
		t.Fatalf("suggestAliases() = %+v", got)
	}
	if got := d.suggestAliases(&job{base: "my mesh", network: network}, plan); len(got) != 0 {
		t.Fatalf("a file whose name makes no alias suggests %+v", got)
	}

	// Since then, mesh-b was given to another account, and a was named.
	aliases := cache.LoadAliasCacheFromStore(cache.NewStore(d.dataDir))
	aliases.Aliases["mesh-b"], aliases.Aliases["savings"] = addressOf(20), addressOf(4)
	if err := aliases.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	if got := d.suggestAliases(&job{base: "mesh", network: network}, plan); !slices.Equal(got, []SuggestedAlias{named}) {
		t.Fatalf("suggestAliases() = %+v, want %+v alone", got, named)
	}
}
