// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
)

// A change is compared with what governs each key now: a key with a
// document of its own with that document, one without with the default, and
// a removal with the default in force after the change.
func TestDiffChangeComparesEachKeyWithWhatGovernsIt(t *testing.T) {
	const testKeyB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	def := policytest.EmbeddedDefault(t, noderole.RoleCosigner)
	nextDefault := policytest.Cosigner(t, policy.DefaultKey, `{"reject_clawback":true}`)
	ownB := testCosignerDoc(testKeyB)
	view := adminproto.PolicyView{NodeRole: "cosigner",
		Documents: []adminproto.PolicyDocumentInfo{{Key: policy.DefaultKey}, {Key: testKeyB}},
		Keys: []adminproto.PolicyKeyStatus{
			{Key: testKeyA, Status: adminproto.PolicyKeyDefault},
			{Key: testKeyB, Status: adminproto.PolicyKeyOwn},
		}}

	docs := []adminproto.PolicyDocument{{Key: testKeyA, Document: testCosignerDoc(testKeyA)}, {Key: testKeyB, Document: ownB}}
	if keys := GoverningKeys(view, docs, nil); !slices.Equal(keys, []string{policy.DefaultKey, testKeyB}) {
		t.Fatalf("governing keys = %v", keys)
	}
	current := map[string]string{policy.DefaultKey: def, testKeyB: ownB}
	diffs, err := DiffChange(view, nil, current, docs, nil, map[string]string{testKeyA: "a.json"})
	if err != nil || len(diffs) != 2 {
		t.Fatalf("diffs %+v err %v", diffs, err)
	}
	if diffs[0].Label != "a.json" || diffs[0].Identical || !strings.Contains(diffs[0].Changes[0].Summary, "policy of its own") {
		t.Fatalf("a key on the default gaining a document: %+v", diffs[0])
	}
	if diffs[1].Label != testKeyB || !diffs[1].Identical {
		t.Fatalf("a key's own document resubmitted: %+v", diffs[1])
	}

	docs = []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: nextDefault}}
	if keys := GoverningKeys(view, docs, []string{testKeyB}); !slices.Equal(keys, []string{policy.DefaultKey, testKeyB}) {
		t.Fatalf("governing keys with a removal = %v", keys)
	}
	diffs, err = DiffChange(view, nil, current, docs, []string{testKeyB}, nil)
	if err != nil || len(diffs) != 2 {
		t.Fatalf("diffs %+v err %v", diffs, err)
	}
	if diffs[0].Label != policy.DefaultKey+" (governs 2 held key(s): "+testKeyA+", "+testKeyB+")" {
		t.Fatalf("default label = %q", diffs[0].Label)
	}
	// The removal is compared with the submitted default, which sets
	// reject_clawback; the default in force now does not.
	setsClawback := func(changes []policy.PolicyChange) bool {
		return slices.ContainsFunc(changes, func(c policy.PolicyChange) bool { return c.Path == "/reject_clawback" })
	}
	if now, err := DiffRemoval(noderole.RoleCosigner, testKeyB, ownB, def, nil); err != nil || setsClawback(now) || !setsClawback(diffs[1].Changes) {
		t.Fatalf("removal compared with the default in force now: %+v", diffs[1].Changes)
	}

	delete(current, testKeyB)
	if _, err := DiffChange(view, nil, current, docs, []string{testKeyB}, nil); err == nil {
		t.Fatal("a removal was diffed without the key's document")
	}
}

// Removing a held key's document returns it to the default; removing a
// stored document for a key the node does not hold governs nothing.
func TestGovernedKeysNoteReflectsTheWholeChange(t *testing.T) {
	notHeld := strings.Repeat("C", 52)
	view := adminproto.PolicyView{NodeRole: "cosigner", Keys: []adminproto.PolicyKeyStatus{
		{Key: testKeyA, Status: adminproto.PolicyKeyDefault},
		{Key: testKeyB, Status: adminproto.PolicyKeyOwn},
		{Key: notHeld, Status: adminproto.PolicyKeyNotHeld},
	}}
	if note := governedKeysNote(view, nil, []string{testKeyB, notHeld}); note != " (governs 2 held key(s): "+testKeyA+", "+testKeyB+")" {
		t.Fatalf("governed note with removals = %q", note)
	}
	docs := []adminproto.PolicyDocument{{Key: policy.DefaultKey}, {Key: testKeyA}}
	if note := governedKeysNote(view, docs, []string{testKeyB}); note != " (governs 1 held key(s): "+testKeyB+")" {
		t.Fatalf("governed note with a key gaining its own document = %q", note)
	}
	if note := governedKeysNote(view, docs, nil); note != " (governs no held key; every held key has a policy of its own)" {
		t.Fatalf("governed note with nothing on the default = %q", note)
	}
}

// EscapeChange keeps printable ASCII, quotes and backslashes included, line
// breaks and the diff's arrow, and escapes every other character.
func TestEscapeChangeLeavesOnlyASCIIAndTheArrow(t *testing.T) {
	in := "label \"a\\b\"\n  /x: 1 \u2192 2\nhttps://ex\u0430mple.com\t\x1b[2J\xff"
	want := `label "a\b"` + "\n" + "  /x: 1 \u2192 2\n" + `https://ex\u0430mple.com\t` + `\x1b[2J\xff`
	if got := EscapeChange(in); got != want {
		t.Fatalf("EscapeChange = %q, want %q", got, want)
	}
}
