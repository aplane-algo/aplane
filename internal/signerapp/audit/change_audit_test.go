// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
)

// An asset change's entries name its asset, as the ASA set's own entries
// do, and never what the node observed of it; a stale one records the
// fields that changed.
func TestChangeEntriesNameAnAssetChangesTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	rec := changequeue.Record{
		ID: "chg-1", Filer: "agent:SHA256:aaaa", Kind: changequeue.KindAsset, State: changequeue.StatePending,
		ContentSHA256: strings.Repeat("ab", 32), OperationID: "change-chg-1",
		Asset: &changequeue.AssetChange{
			Network: "testnet", GenesisHash: "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=", AssetID: 12345,
			ObservedAt:  time.Now(),
			Observation: &changequeue.AssetObservation{Name: "Widget-observed", UnitName: "WDG-observed"},
		},
	}
	ctx := context.Background()
	logger.LogChange(ctx, rec, "", "")
	if err := logger.LogChangeApplyIntentDurable(ctx, rec); err != nil {
		t.Fatal(err)
	}
	rec.State = changequeue.StateStale
	logger.LogChange(ctx, rec, "confirmation_stale", "the asset's manager changed since the change was filed")

	entries := mutationEntries(t, path)
	for i, entry := range entries {
		if entry["network"] != "testnet" || entry["genesis_hash"] != rec.Asset.GenesisHash || entry["asset_id"] != float64(12345) || entry["policy_updates"] != nil {
			t.Fatalf("entry %d does not name the asset: %#v", i, entry)
		}
	}
	if stale := entries[2]; stale["event"] != "CHANGE_STALE" || stale["result_code"] != "confirmation_stale" || !strings.Contains(stale["reason"].(string), "manager") {
		t.Fatalf("stale: %#v", stale)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "observed") {
		t.Fatal("an entry carries the observation")
	}
}

// A reference change's entries name its reference, by its name and
// Witness Key ID, as an operator's import does, and never its public key;
// an applied one names no generation.
func TestChangeEntriesNameAReferenceChangesTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	const id = "3MD3SK5FBFMBNDDGYU626MHSKJEIECTVACXLAKZRRIB2SGBSTYZQ"
	key := strings.Repeat("3b", 32)
	rec := changequeue.Record{
		ID: "chg-1", Filer: "agent:SHA256:aaaa", Kind: changequeue.KindReference, State: changequeue.StatePending,
		ContentSHA256: strings.Repeat("ab", 32), OperationID: "change-chg-1",
		Reference: &changequeue.ReferenceChange{Name: "ops-cosigner", KeyType: "aplane.witness-ed25519.v1", WitnessKeyID: id, PublicKeyHex: key},
	}
	ctx := context.Background()
	logger.LogChange(ctx, rec, "", "")
	if err := logger.LogChangeApplyIntentDurable(ctx, rec); err != nil {
		t.Fatal(err)
	}
	rec.State = changequeue.StateApplied
	logger.LogChange(ctx, rec, "", "")

	entries := mutationEntries(t, path)
	for i, entry := range entries {
		if entry["cosigner_name"] != "ops-cosigner" || entry["witness_key_id"] != id || entry["policy_updates"] != nil ||
			entry["generation_id"] != nil || entry["parent_generation_id"] != nil {
			t.Fatalf("entry %d does not name the reference alone: %#v", i, entry)
		}
	}
	if applied := entries[2]; applied["event"] != "CHANGE_APPLIED" {
		t.Fatalf("applied: %#v", applied)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), key) {
		t.Fatal("an entry carries the public key")
	}
}

// A decided change's entries name its decider as the approver and the mode
// it was decided under, as the queue records it: direct for a change filed
// under direct, and review for one decided otherwise, by its filer's
// principal too. An undecided change's name neither.
func TestChangeEntriesNameTheDeciderAndTheMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	const filer = "agent:SHA256:aaaa"
	ctx := context.Background()
	for _, decided := range []struct {
		by     string
		direct bool
	}{{"", false}, {"operator", false}, {filer, true}, {filer, false}} {
		rec := changequeue.Record{ID: "chg-1", Filer: filer, Kind: changequeue.KindPolicies, State: changequeue.StateApplying,
			ContentSHA256: strings.Repeat("ab", 32), OperationID: "change-chg-1", DecidedBy: decided.by, Direct: decided.direct}
		if err := logger.LogChangeApplyIntentDurable(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	entries := mutationEntries(t, path)
	for i, want := range []struct{ approver, mode any }{{nil, nil}, {"operator", "review"}, {filer, "direct"}, {filer, "review"}} {
		if entries[i]["approver_principal"] != want.approver || entries[i]["agent_changes"] != want.mode {
			t.Errorf("entry %d = %#v, want approver %v under %v", i, entries[i], want.approver, want.mode)
		}
	}
}
