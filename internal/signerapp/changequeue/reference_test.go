// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package changequeue

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/witness"
)

// testReference is a reference change naming name, for an Ed25519 witness
// key of bytes all b.
func testReference(name string, b byte) *ReferenceChange {
	key := bytes.Repeat([]byte{b}, witness.Ed25519PublicKeySize)
	return &ReferenceChange{
		Name: name, KeyType: witness.Ed25519V1,
		WitnessKeyID: witness.DeriveID(witness.Ed25519V1, key), PublicKeyHex: hex.EncodeToString(key),
	}
}

func referenceFiling(filer, requestID, name string, b byte) Filing {
	return Filing{ID: NewID(), Filer: filer, RequestID: requestID, Kind: KindReference, Reference: testReference(name, b)}
}

// A reference change's digest binds its name, key type, Witness Key ID and
// public key, and its kind.
func TestReferenceDigestCoversEveryField(t *testing.T) {
	r := testReference("ops", 0xab)
	digest := contentDigest(KindReference, nil, nil, r)
	other := testReference("ops", 0xcd)
	for name, changed := range map[string]ReferenceChange{
		"name":     {Name: "ops2", KeyType: r.KeyType, WitnessKeyID: r.WitnessKeyID, PublicKeyHex: r.PublicKeyHex},
		"key type": {Name: r.Name, KeyType: witness.Falcon1024V1, WitnessKeyID: r.WitnessKeyID, PublicKeyHex: r.PublicKeyHex},
		"id":       {Name: r.Name, KeyType: r.KeyType, WitnessKeyID: other.WitnessKeyID, PublicKeyHex: r.PublicKeyHex},
		"key":      {Name: r.Name, KeyType: r.KeyType, WitnessKeyID: r.WitnessKeyID, PublicKeyHex: other.PublicKeyHex},
	} {
		if contentDigest(KindReference, nil, nil, &changed) == digest {
			t.Errorf("the digest does not cover the %s", name)
		}
	}
	if contentDigest(KindAsset, nil, nil, r) == digest {
		t.Error("the digest does not cover the kind")
	}
	// A retry files the same content, so it replays; another key under
	// the request ID is a conflict.
	q, rec := mustFile(t, &Queue{}, referenceFiling(clientA, "req-1", "ops", 0xab), t0)
	if got, found, err := q.Replay(referenceFiling(clientA, "req-1", "ops", 0xab)); err != nil || !found || got.ID != rec.ID {
		t.Fatalf("replay: %+v found=%v err=%v", got, found, err)
	}
	if _, _, err := q.Replay(referenceFiling(clientA, "req-1", "ops", 0xcd)); !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("another key: err = %v", err)
	}
}

// A reference filing names a canonical reference name of at most 64
// characters, and a public witness key whose ID derives from it, with
// nothing of another kind; a filer's second pending change to a name is a
// conflict, another filer's is not.
func TestReferenceFilingsAreChecked(t *testing.T) {
	q, _ := mustFile(t, &Queue{}, referenceFiling(clientA, "", strings.Repeat("a", MaxReferenceNameLength), 0xab), t0)
	for name, mutate := range map[string]func(*Filing){
		"upper case":     func(f *Filing) { f.Reference.Name = "Ops" },
		"spaces":         func(f *Filing) { f.Reference.Name = " ops" },
		"dot dot":        func(f *Filing) { f.Reference.Name = "a..b" },
		"too long":       func(f *Filing) { f.Reference.Name = strings.Repeat("a", MaxReferenceNameLength+1) },
		"not a witness":  func(f *Filing) { f.Reference.KeyType = "ed25519" },
		"wrong id":       func(f *Filing) { f.Reference.WitnessKeyID = testReference("ops", 0xcd).WitnessKeyID },
		"id not uniform": func(f *Filing) { f.Reference.WitnessKeyID = " " + f.Reference.WitnessKeyID },
		"upper case key": func(f *Filing) { f.Reference.PublicKeyHex = strings.ToUpper(f.Reference.PublicKeyHex) },
		"no key":         func(f *Filing) { f.Reference.PublicKeyHex = "" },
		"no id":          func(f *Filing) { f.Reference.WitnessKeyID = "" },
		"not a key":      func(f *Filing) { f.Reference.WitnessKeyID, f.Reference.PublicKeyHex = "", "abcd" },
		"no reference":   func(f *Filing) { f.Reference = nil },
		"an asset too":   func(f *Filing) { f.Asset = assetFiling(clientA, "", 7).Asset },
		"documents too":  func(f *Filing) { f.Policies = filing(clientA, "", "KEYA").Policies },
		"another kind":   func(f *Filing) { f.Kind = KindAsset },
		"policies kind":  func(f *Filing) { f.Kind = KindPolicies },
	} {
		f := referenceFiling(clientB, "", "ops", 0xab)
		mutate(&f)
		if _, _, err := q.File(f, t0); !errors.Is(err, ErrInvalidFiling) {
			t.Errorf("%s: err = %v, want ErrInvalidFiling", name, err)
		}
	}
	q, _ = mustFile(t, q, referenceFiling(clientA, "", "ops", 0xab), t0)
	if _, _, err := q.File(referenceFiling(clientA, "", "ops", 0xcd), t0); !errors.Is(err, ErrTargetConflict) {
		t.Fatalf("a second change to the name: err = %v", err)
	}
	mustFile(t, q, referenceFiling(clientB, "", "ops", 0xcd), t0)
	mustFile(t, q, referenceFiling(clientA, "", "ops2", 0xab), t0)
}

// A reference mints no generation: it is reserved and applied with none,
// and the other kinds still need theirs. A loaded record holds the same.
func TestOnlyReferencesReserveWithoutAGeneration(t *testing.T) {
	q, ref := mustFile(t, &Queue{}, referenceFiling(clientA, "", "ops", 0xab), t0)
	q, policies := mustFile(t, q, filing(clientA, "", "KEYA"), t0)
	if _, _, err := q.Reserve(ref.ID, "operator", "gen-1", t0); err == nil {
		t.Fatal("a reference reserved with a generation")
	}
	if _, _, err := q.Reserve(policies.ID, "operator", "", t0); err == nil {
		t.Fatal("a policies change reserved without one")
	}
	reserved, got, err := q.Reserve(ref.ID, "operator", "", t0)
	if err != nil || got.State != StateApplying || got.ReservedGenerationID != "" || got.Reference.PublicKeyHex == "" {
		t.Fatalf("reserve: %+v err=%v", got, err)
	}
	if _, _, err := reserved.Finish(ref.ID, StateApplied, "gen-2", "", t0); err == nil {
		t.Fatal("a reference applied with a generation")
	}
	for _, outcome := range []State{StateApplied, StateFailed, StateUnknown} {
		finished, got, err := reserved.Finish(ref.ID, outcome, "", "why", t0)
		if err != nil || got.State != outcome || got.GenerationID != "" {
			t.Fatalf("finish %s: %+v err=%v", outcome, got, err)
		}
		if _, err := Parse(finished.Marshal()); err != nil {
			t.Fatalf("finish %s: %v", outcome, err)
		}
	}
	data := string(reserved.Marshal())
	for name, doc := range map[string]string{
		"reserved generation": strings.Replace(data, `"operation_id"`, `"reserved_generation_id": "gen-1", "operation_id"`, 1),
		"generation":          strings.Replace(data, `"operation_id"`, `"generation_id": "gen-1", "operation_id"`, 1),
	} {
		if doc == data {
			t.Fatalf("%s: the case did not change the document", name)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("a reference with a %s parsed", name)
		}
	}
}

// A loaded receipt keeps its reference's target and no key: a key type, a
// canonical Witness Key ID, and no public key.
func TestALoadedReferenceReceiptIsChecked(t *testing.T) {
	q, rec := mustFile(t, &Queue{}, referenceFiling(clientA, "", "ops", 0xab), t0)
	q, _, err := q.Withdraw(rec.ID, clientA, t0)
	if err != nil {
		t.Fatal(err)
	}
	data := string(q.Marshal())
	if _, err := Parse([]byte(data)); err != nil {
		t.Fatal(err)
	}
	id := rec.Reference.WitnessKeyID
	for name, doc := range map[string]string{
		"a public key":      strings.Replace(data, `"witness_key_id"`, `"public_key_hex": "`+rec.Reference.PublicKeyHex+`", "witness_key_id"`, 1),
		"no key type":       strings.Replace(data, `"key_type": "`+witness.Ed25519V1+`"`, `"key_type": "ed25519"`, 1),
		"a lowercase ID":    strings.Replace(data, id, strings.ToLower(id), 1),
		"no Witness Key ID": strings.Replace(data, `"witness_key_id": "`+id+`"`, `"witness_key_id": ""`, 1),
	} {
		if doc == data {
			t.Fatalf("%s: the case did not change the document", name)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("a receipt with %s parsed", name)
		}
	}
}
