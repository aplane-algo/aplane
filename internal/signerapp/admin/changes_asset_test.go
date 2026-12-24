// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
)

// observationDiff names each observed field that changed, and nothing
// else: the network and identity are the change's, not observed.
func TestObservationDiffNamesEachField(t *testing.T) {
	base := adminproto.ASAObservation{
		Network: "testnet", GenesisHash: apconfig.AlgorandTestnetGenesisHash, AssetID: 7,
		Name: "Widget", UnitName: "WDG", Decimals: 2, Total: 100, URL: "https://example.com",
		Creator: "C", Manager: "M", Reserve: "R", Freeze: "F", Clawback: "B",
	}
	if changed := observationDiff(base, base); changed != nil {
		t.Fatalf("no change names %v", changed)
	}
	for field, mutate := range map[string]func(*adminproto.ASAObservation){
		"name":           func(o *adminproto.ASAObservation) { o.Name = "Widgets" },
		"unit_name":      func(o *adminproto.ASAObservation) { o.UnitName = "WDGS" },
		"decimals":       func(o *adminproto.ASAObservation) { o.Decimals = 3 },
		"total":          func(o *adminproto.ASAObservation) { o.Total = 101 },
		"default_frozen": func(o *adminproto.ASAObservation) { o.DefaultFrozen = true },
		"url":            func(o *adminproto.ASAObservation) { o.URL = "" },
		"creator":        func(o *adminproto.ASAObservation) { o.Creator = "D" },
		"manager":        func(o *adminproto.ASAObservation) { o.Manager = "" },
		"reserve":        func(o *adminproto.ASAObservation) { o.Reserve = "" },
		"freeze":         func(o *adminproto.ASAObservation) { o.Freeze = "" },
		"clawback":       func(o *adminproto.ASAObservation) { o.Clawback = "" },
	} {
		changed := base
		mutate(&changed)
		if got := observationDiff(base, changed); !slices.Equal(got, []string{field}) {
			t.Errorf("%s changed: diff names %v", field, got)
		}
	}
}

// The review of an asset change flags each asset whose name or unit reads
// as the proposed one's, trimmed and whatever the case, on any chain: a
// built-in, one the operator confirmed and one another open change
// proposes. The asset itself, an ended change and empty text flag nothing.
// A base the change no longer matches is an error.
func TestAssetReviewFlagsCollisions(t *testing.T) {
	testnet, _ := asaset.ParseGenesisHash(apconfig.AlgorandTestnetGenesisHash)
	mainnet, _ := asaset.ParseGenesisHash(apconfig.AlgorandMainnetGenesisHash)
	var builtin asaset.Asset
	for _, a := range asaset.Builtins() {
		if a.Genesis == mainnet && a.UnitName != "" {
			builtin = a
			break
		}
	}
	set, err := asaset.New([]asaset.Entry{{
		Identity: asaset.Identity{Genesis: testnet, AssetID: 55}, Name: "  widget ", UnitName: "OTHER",
		Creator: asaTestCreator, ConfirmedAt: time.Now(), NetworkAtConfirmation: "testnet",
	}})
	if err != nil {
		t.Fatal(err)
	}
	networks, err := apconfig.NewGenesisHashNetworkResolver(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := newNodeBase("set", "snapshot", networks, set, referenceLibrary{})
	now := time.Now()
	file := func(q *changequeue.Queue, filer string, assetID uint64, name, unit string) (*changequeue.Queue, changequeue.Record) {
		t.Helper()
		next, rec, err := q.File(changequeue.Filing{ID: changequeue.NewID(), Filer: filer, Kind: changequeue.KindAsset, Asset: &changequeue.AssetChange{
			Network: "testnet", GenesisHash: apconfig.AlgorandTestnetGenesisHash, AssetID: assetID, ObservedAt: now,
			Observation: &changequeue.AssetObservation{Name: name, UnitName: unit, Creator: asaTestCreator},
		}}, now)
		if err != nil {
			t.Fatal(err)
		}
		return next, rec
	}
	q, reviewed := file(&changequeue.Queue{}, "client:a", 77, "Widget", builtin.UnitName+" ")
	q, theirs := file(q, "client:b", 78, "WIDGET", "")
	q, same := file(q, "client:b", 77, "Widget", "x")
	q, ended := file(q, "client:c", 79, "Widget", "")
	q, _, _ = q.Withdraw(ended.ID, "client:c", now)
	q, _ = file(q, "client:c", 80, "", "")

	var result adminproto.ChangeReviewResult
	reviewAsset(&result, reviewed, base, q)
	review := result.Asset
	if review == nil || review.Network != "testnet" || review.AssetID != 77 || review.Observation.Name != "Widget" || len(result.Errors) != 0 {
		t.Fatalf("review = %+v, errors %v", review, result.Errors)
	}
	type key struct {
		field, origin, change string
		id                    uint64
	}
	var got []key
	for _, c := range review.Collisions {
		got = append(got, key{c.Field, c.Origin, c.Change, c.AssetID})
	}
	// Every built-in with the unit collides, on every chain.
	var want []key
	for _, a := range asaset.Builtins() {
		if strings.EqualFold(a.UnitName, builtin.UnitName) {
			want = append(want, key{adminproto.CollisionFieldUnit, adminproto.CollisionOriginBuiltin, "", a.AssetID})
		}
	}
	want = append(want, []key{
		{adminproto.CollisionFieldName, adminproto.CollisionOriginOperator, "", 55},
		{adminproto.CollisionFieldName, adminproto.CollisionOriginProposed, theirs.ID, 78},
		{adminproto.CollisionFieldName, adminproto.CollisionOriginProposed, same.ID, 77},
	}...)
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("collision %+v missing from %+v", w, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("collisions = %+v, want %+v", got, want)
	}

	// The asset is in the set now: the review says the change can't be
	// approved.
	confirmed, err := set.With(asaset.Entry{Identity: asaset.Identity{Genesis: testnet, AssetID: 77}, Name: "Widget",
		Creator: asaTestCreator, ConfirmedAt: now, NetworkAtConfirmation: "testnet"})
	if err != nil {
		t.Fatal(err)
	}
	result = adminproto.ChangeReviewResult{}
	reviewAsset(&result, reviewed, newNodeBase("set", "snapshot", networks, confirmed, referenceLibrary{}), q)
	if len(result.Errors) != 1 {
		t.Fatalf("errors = %v", result.Errors)
	}
	for _, c := range result.Asset.Collisions {
		if c.AssetID == 77 && c.Origin != adminproto.CollisionOriginProposed {
			t.Fatalf("the asset collides with itself: %+v", c)
		}
	}
}

// Each kind is judged against its own base: a policies change against the
// policy set and snapshot it was filed on, an asset change against its
// network's chain and the ASA set. Only a pending change is stale, and an
// unread base makes none stale.
func TestNodeBaseJudgesEachKindByItsOwnBase(t *testing.T) {
	testnet, _ := asaset.ParseGenesisHash(apconfig.AlgorandTestnetGenesisHash)
	networks, err := apconfig.NewGenesisHashNetworkResolver(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := newNodeBase("aa", "bb", networks, asaset.Empty(), referenceLibrary{})
	policies := changequeue.Record{Kind: changequeue.KindPolicies, State: changequeue.StatePending,
		Policies: &changequeue.PolicyChange{BasePolicySetSHA256: "AA", BaseSnapshotSHA256: "bb"}}
	asset := changequeue.Record{Kind: changequeue.KindAsset, State: changequeue.StatePending,
		Asset: &changequeue.AssetChange{Network: "testnet", GenesisHash: apconfig.AlgorandTestnetGenesisHash, AssetID: 77}}
	if base.stale(policies) || base.stale(asset) {
		t.Fatal("a change on the node's base reads stale")
	}
	moved := base
	moved.snapshot = "cc"
	if !moved.stale(policies) || moved.stale(asset) {
		t.Fatal("a moved snapshot is judged by the wrong kind")
	}
	confirmed, err := asaset.Empty().With(asaset.Entry{Identity: asaset.Identity{Genesis: testnet, AssetID: 77}, Name: "Widget",
		Creator: asaTestCreator, ConfirmedAt: time.Now(), NetworkAtConfirmation: "testnet"})
	if err != nil {
		t.Fatal(err)
	}
	if added := newNodeBase("aa", "bb", networks, confirmed, referenceLibrary{}); !added.stale(asset) || added.stale(policies) {
		t.Fatal("an asset added to the set is judged by the wrong kind")
	}
	elsewhere := asset
	elsewhere.Asset = &changequeue.AssetChange{Network: "testnet", GenesisHash: apconfig.AlgorandMainnetGenesisHash, AssetID: 77}
	if !base.stale(elsewhere) {
		t.Fatal("a network naming another chain is not stale")
	}
	ended := asset
	ended.State = changequeue.StateWithdrawn
	if base.stale(ended) || (nodeBase{}).stale(elsewhere) {
		t.Fatal("an ended change, or an unread base, reads stale")
	}
}

// An approval judges an asset change only by a read made for that change
// and the content it names: a change that became pending again after the
// read began, with no read of its own, is refused and stays pending, not
// added from the observation it was filed with.
func TestAnAssetApprovalWithoutItsReadIsRefused(t *testing.T) {
	networks, err := apconfig.NewGenesisHashNetworkResolver(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := newNodeBase("aa", "bb", networks, asaset.Empty(), referenceLibrary{})
	rec := changequeue.Record{ID: "chg-1000000000000001", Kind: changequeue.KindAsset, State: changequeue.StatePending,
		ContentSHA256: strings.Repeat("ab", 32),
		Asset:         &changequeue.AssetChange{Network: "testnet", GenesisHash: apconfig.AlgorandTestnetGenesisHash, AssetID: 77}}
	for name, read := range map[string]*assetRead{
		"no read":              nil,
		"another change's":     {id: "chg-1000000000000002", digest: rec.ContentSHA256},
		"other content's read": {id: rec.ID, digest: strings.Repeat("cd", 32)},
	} {
		refusal := Service{}.assetBaseLocked(context.Background(), rec, base, read)
		if refusal == nil || refusal.Success || refusal.Code != protocol.ResultCodeASALookupFailed {
			t.Fatalf("%s: assetBaseLocked() = %+v, want a refusal", name, refusal)
		}
	}
	if refusal := (Service{}).assetBaseLocked(context.Background(), rec, base, &assetRead{id: rec.ID, digest: rec.ContentSHA256}); refusal != nil {
		t.Fatalf("an unchanged read = %+v, want the approval to go on", refusal)
	}
}
