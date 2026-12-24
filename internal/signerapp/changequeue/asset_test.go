// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package changequeue

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	testnetHash = "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="
	mainnetHash = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="
)

func testObservation() *AssetObservation {
	return &AssetObservation{
		Name: "Widget", UnitName: "WDG", Decimals: 2, Total: 1 << 63, URL: "https://example.com",
		Creator: "CREATOR", Manager: "MANAGER", Reserve: "RESERVE", Freeze: "FREEZE", Clawback: "CLAWBACK",
	}
}

func assetFiling(filer, requestID string, assetID uint64) Filing {
	return Filing{ID: NewID(), Filer: filer, RequestID: requestID, Kind: KindAsset, Asset: &AssetChange{
		Network: "testnet", GenesisHash: testnetHash, AssetID: assetID, ObservedAt: t0, Observation: testObservation(),
	}}
}

// An asset change's digest binds its network, chain, asset ID and every
// observed field; when it was observed is evidence only.
func TestAssetDigestCoversEveryField(t *testing.T) {
	a := assetFiling(clientA, "", 7).Asset
	digest := contentDigest(KindAsset, nil, a, nil)
	later := *a
	later.ObservedAt = t0.Add(time.Hour)
	if contentDigest(KindAsset, nil, &later, nil) != digest {
		t.Fatal("the observation's time changed the content digest")
	}
	for name, mutate := range map[string]func(*AssetChange){
		"network":        func(c *AssetChange) { c.Network = "mainnet" },
		"genesis hash":   func(c *AssetChange) { c.GenesisHash = mainnetHash },
		"asset ID":       func(c *AssetChange) { c.AssetID = 8 },
		"name":           func(c *AssetChange) { c.Observation.Name = "Widgets" },
		"unit":           func(c *AssetChange) { c.Observation.UnitName = "WDGS" },
		"decimals":       func(c *AssetChange) { c.Observation.Decimals = 3 },
		"total":          func(c *AssetChange) { c.Observation.Total++ },
		"default frozen": func(c *AssetChange) { c.Observation.DefaultFrozen = true },
		"url":            func(c *AssetChange) { c.Observation.URL += "/" },
		"creator":        func(c *AssetChange) { c.Observation.Creator = "OTHER" },
		"manager":        func(c *AssetChange) { c.Observation.Manager = "" },
		"reserve":        func(c *AssetChange) { c.Observation.Reserve = "" },
		"freeze":         func(c *AssetChange) { c.Observation.Freeze = "" },
		"clawback":       func(c *AssetChange) { c.Observation.Clawback = "" },
	} {
		changed := assetFiling(clientA, "", 7).Asset
		mutate(changed)
		if contentDigest(KindAsset, nil, changed, nil) == digest {
			t.Errorf("%s: the content digest did not change", name)
		}
	}
	if contentDigest(KindPolicies, nil, a, nil) == digest {
		t.Error("the kind did not change the content digest")
	}
}

// An ended change keeps its target: a policies change its keys, an asset
// change its asset's identity, without the observation, and a reference
// change its name and Witness Key ID, without the key. Each survives the
// codec.
func TestReceiptsKeepTheirTarget(t *testing.T) {
	q, asset := mustFile(t, &Queue{}, assetFiling(clientA, "req-1", 7), t0)
	q, policies := mustFile(t, q, filing(clientA, "req-2", "KEYA"), t0)
	q, ref := mustFile(t, q, referenceFiling(clientA, "req-3", "ops", 0xab), t0)
	q, _, _ = q.Withdraw(asset.ID, clientA, t0)
	q, _, _ = q.Reject(policies.ID, "operator", "no", t0)
	q, _, _ = q.Reserve(ref.ID, "operator", "", t0)
	q, _, _ = q.Finish(ref.ID, StateApplied, "", "", t0)
	parsed, err := Parse(q.Marshal())
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, q.Marshal())
	}
	got, _ := parsed.Lookup(asset.ID)
	want := AssetChange{Network: "testnet", GenesisHash: testnetHash, AssetID: 7}
	if got.Asset == nil || *got.Asset != want || got.Keys != nil || got.ContentSHA256 != asset.ContentSHA256 {
		t.Fatalf("asset receipt = %+v %+v", got, got.Asset)
	}
	if got, _ := parsed.Lookup(policies.ID); got.Policies != nil || len(got.Keys) != 1 || got.Keys[0] != "KEYA" {
		t.Fatalf("policies receipt = %+v", got)
	}
	// A reference receipt keeps its name, which a receipt not yet durable
	// holds, and its key's type and ID, but not the key.
	wantRef := *ref.Reference
	wantRef.PublicKeyHex = ""
	if got, _ := parsed.Lookup(ref.ID); got.Reference == nil || *got.Reference != wantRef || got.ContentSHA256 != ref.ContentSHA256 {
		t.Fatalf("reference receipt = %+v %+v", got, got.Reference)
	}
	if string(parsed.Marshal()) != string(q.Marshal()) {
		t.Fatal("the round trip changed the document")
	}
	// The receipt still answers its request ID, matched on its asset.
	if got, found, err := parsed.Replay(assetFiling(clientA, "req-1", 7)); err != nil || !found || got.ID != asset.ID {
		t.Fatalf("replay of an asset receipt: %+v found=%v err=%v", got, found, err)
	}
}

// An asset filing is replayed on its chain and asset, whatever the node
// observed of it: a retry never reads the chain. Another asset under the
// same request ID is a conflict.
func TestAnAssetReplayMatchesItsTarget(t *testing.T) {
	q, rec := mustFile(t, &Queue{}, assetFiling(clientA, "req-1", 7), t0)
	retry := assetFiling(clientA, "req-1", 7)
	retry.Asset.Observation = nil
	retry.Asset.ObservedAt = time.Time{}
	if got, found, err := q.Replay(retry); err != nil || !found || got.ID != rec.ID {
		t.Fatalf("replay: %+v found=%v err=%v", got, found, err)
	}
	for name, f := range map[string]Filing{
		"another asset": assetFiling(clientA, "req-1", 8),
		"another chain": func() Filing { f := assetFiling(clientA, "req-1", 7); f.Asset.GenesisHash = mainnetHash; return f }(),
		"another kind":  filing(clientA, "req-1", "KEYA"),
	} {
		if _, _, err := q.Replay(f); !errors.Is(err, ErrRequestConflict) {
			t.Errorf("%s: err = %v, want ErrRequestConflict", name, err)
		}
	}
}

// A client proposes an asset once at a time; another client may propose it
// too, and the client may propose another asset or a policy change.
func TestFileRefusesAnAssetTheFilersPendingProposalNames(t *testing.T) {
	q, rec := mustFile(t, &Queue{}, assetFiling(clientA, "", 7), t0)
	if _, _, err := q.File(assetFiling(clientA, "", 7), t0); !errors.Is(err, ErrTargetConflict) {
		t.Fatalf("the same asset again: err = %v", err)
	}
	for name, f := range map[string]Filing{
		"another client": assetFiling(clientB, "", 7),
		"another asset":  assetFiling(clientA, "", 8),
		"another chain":  func() Filing { f := assetFiling(clientA, "", 7); f.Asset.GenesisHash = mainnetHash; return f }(),
		"a policy":       filing(clientA, "", "KEYA"),
	} {
		if _, _, err := q.File(f, t0); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	q, _, _ = q.MarkStale(rec.ID, t0)
	if _, _, err := q.File(assetFiling(clientA, "", 7), t0); err != nil {
		t.Fatalf("after the pending proposal ended: %v", err)
	}
}

// An asset change counts its encoded length against the content limits.
func TestAnAssetChangeCountsAgainstTheContentLimits(t *testing.T) {
	asset := assetFiling(clientA, "", 7)
	size := len(mustMarshal(asset.Asset))
	f := filing(clientA, "", "KEYA")
	f.Policies.Documents[0].Document = strings.Repeat("x", MaxOpenContentBytesPerFiler-size+1)
	q, _ := mustFile(t, &Queue{}, f, t0)
	if _, _, err := q.File(asset, t0); !errors.Is(err, ErrFilerContentFull) {
		t.Fatalf("over the filer's share by one byte: err = %v", err)
	}
	f.Policies.Documents[0].Document = strings.Repeat("x", MaxOpenContentBytesPerFiler-size)
	q, _ = mustFile(t, &Queue{}, f, t0)
	if _, _, err := q.File(asset, t0); err != nil {
		t.Fatalf("at the filer's share: %v", err)
	}
}

func TestFileRefusesMalformedAssetFilings(t *testing.T) {
	for name, mutate := range map[string]func(*Filing){
		"no asset":          func(f *Filing) { f.Asset = nil },
		"documents as well": func(f *Filing) { f.Policies = filing(clientA, "", "KEYA").Policies },
		"policies kind":     func(f *Filing) { f.Kind = KindPolicies },
		"no network":        func(f *Filing) { f.Asset.Network = "" },
		"hex genesis hash":  func(f *Filing) { f.Asset.GenesisHash = strings.Repeat("ab", 32) },
		"no asset ID":       func(f *Filing) { f.Asset.AssetID = 0 },
		"no observation":    func(f *Filing) { f.Asset.Observation = nil },
		"no observed time":  func(f *Filing) { f.Asset.ObservedAt = time.Time{} },
	} {
		f := assetFiling(clientA, "req", 7)
		mutate(&f)
		if _, _, err := (&Queue{}).File(f, t0); !errors.Is(err, ErrInvalidFiling) {
			t.Errorf("%s: err = %v, want ErrInvalidFiling", name, err)
		}
	}
	f := filing(clientA, "req", "KEYA")
	f.Asset = assetFiling(clientA, "", 7).Asset
	if _, _, err := (&Queue{}).File(f, t0); !errors.Is(err, ErrInvalidFiling) {
		t.Errorf("a policies change naming an asset: err = %v", err)
	}
}

func TestParseRefusesInconsistentAssetRecords(t *testing.T) {
	q, rec := mustFile(t, &Queue{}, assetFiling(clientA, "req-1", 7), t0)
	good := string(q.Marshal())
	q2, _, _ := q.Withdraw(rec.ID, clientA, t0)
	receipt := string(q2.Marshal())
	cases := map[string]string{
		"digest":            strings.Replace(good, `"name": "Widget"`, `"name": "Widgets"`, 1),
		"keys":              strings.Replace(good, `"kind": "asset",`, `"kind": "asset", "keys": ["KEYA"],`, 1),
		"no observation":    strings.Replace(receipt, `"state": "withdrawn"`, `"state": "pending"`, 1),
		"observation kept":  strings.Replace(good, `"state": "pending"`, `"state": "withdrawn"`, 1),
		"canonical hash":    strings.Replace(good, testnetHash, strings.TrimSuffix(testnetHash, "="), 1),
		"documents as well": strings.Replace(good, `"content_sha256"`, `"policies": {"base_policy_set_sha256": "`+baseSet+`", "base_snapshot_sha256": "`+baseSnapshot+`", "documents": [{"key": "KEYA", "document": "x"}]}, "content_sha256"`, 1),
		"no asset on receipt": strings.Replace(receipt, `"asset": {
        "network": "testnet",
        "genesis_hash": "`+testnetHash+`",
        "asset_id": 7
      },`, "", 1),
	}
	for name, doc := range cases {
		if doc == good || doc == receipt {
			t.Fatalf("%s: the case did not change the document", name)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// The queue file writes when an asset was observed in UTC, as it does every
// other time of a change, and reads back the same document.
func TestAnObservationTimeIsWrittenInUTC(t *testing.T) {
	filing := assetFiling(clientA, "", 7)
	local := time.Date(2026, 12, 18, 14, 0, 0, 123456789, time.FixedZone("local", 7*3600))
	filing.Asset.ObservedAt = local
	q, _, err := (&Queue{}).File(filing, local)
	if err != nil {
		t.Fatal(err)
	}
	out := string(q.Marshal())
	if !strings.Contains(out, `"observed_at": "2026-12-18T07:00:00.123456789Z"`) {
		t.Fatalf("observed_at is not written in UTC:\n%s", out)
	}
	parsed, err := Parse(q.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if string(parsed.Marshal()) != out {
		t.Fatal("the queue does not read back as written")
	}
}
