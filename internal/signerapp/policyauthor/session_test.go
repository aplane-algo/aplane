// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyauthor

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
)

func set(pointer, value string) func(*policy.Draft) (*policy.Draft, error) {
	return func(d *policy.Draft) (*policy.Draft, error) { return d.Set(pointer, []byte(value)) }
}

func TestSessionEditUndoRedo(t *testing.T) {
	f := LoadFile(writeFile(t, t.TempDir(), "ops.json", fixture(t, "signer_key_full.json")))
	s, err := NewSession(f)
	if err != nil {
		t.Fatal(err)
	}
	if s.Modified() || s.Current().State != StateValid {
		t.Fatalf("fresh session: modified %v state %s", s.Modified(), s.Current().State)
	}
	if err := s.Apply(set("/max_fee_microalgos", `"5000"`)); err != nil {
		t.Fatal(err)
	}
	if !s.Modified() || s.Current().Document.MaxFeeMicroAlgos != 5000 {
		t.Fatal("edit not applied")
	}
	if err := s.Apply(set("/reject_clawback", `"no"`)); err != nil {
		t.Fatal(err)
	}
	if s.Current().State != StateInvalid || !s.Current().Errors() {
		t.Fatal("an invalid edit was not re-checked")
	}
	if !s.Undo() || s.Current().State != StateValid || s.Current().Document.MaxFeeMicroAlgos != 5000 {
		t.Fatal("undo did not restore the previous edit")
	}
	if !s.Redo() || s.Current().State != StateInvalid {
		t.Fatal("redo did not reapply")
	}
	s.Undo()
	s.Undo()
	if s.Modified() || s.Undo() {
		t.Fatal("undoing every edit left the session modified or with more to undo")
	}
	if err := s.Apply(set("/nope/x", `1`)); err == nil || len(s.undo) != 0 {
		t.Fatal("a failed edit changed the session")
	}
	// A new edit clears redo.
	s.Redo()
	if err := s.Apply(set("/description", `"x"`)); err != nil || s.Redo() {
		t.Fatalf("redo survived a new edit (err %v)", err)
	}
	if !bytes.Equal(f.Loaded, fixture(t, "signer_key_full.json")) {
		t.Fatal("editing changed the loaded file")
	}
}

func TestSessionFormattingAloneIsNotAChange(t *testing.T) {
	spaced := bytes.ReplaceAll(fixture(t, "signer_default.json"), []byte("  "), []byte("    "))
	s, err := NewSession(LoadFile(writeFile(t, t.TempDir(), "d.json", spaced)))
	if err != nil {
		t.Fatal(err)
	}
	if s.Modified() {
		t.Fatal("an unedited non-canonical file is modified")
	}
}

func TestUnparsableFileIsNotEditable(t *testing.T) {
	if _, err := NewSession(LoadFile(writeFile(t, t.TempDir(), "bad.json", []byte("{")))); !errors.Is(err, ErrNotEditable) {
		t.Fatalf("err = %v", err)
	}
}

func TestWorkspaceWithChecksTheEditedFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.json", fixture(t, "signer_default.json"))
	writeFile(t, dir, "b.json", fixture(t, "signer_key_full.json"))
	w, _ := Open(dir)
	s, _ := NewSession(w.Files[1])
	if err := s.Apply(set("/key", `"default"`)); err != nil {
		t.Fatal(err)
	}
	edited := w.With(1, s.Current())
	if len(edited.Problems) != 2 || len(w.Problems) != 0 {
		t.Fatalf("edited workspace problems %+v, original %+v", edited.Problems, w.Problems)
	}
}

// A draft taken back in, the JSON of the document edited elsewhere, is one
// edit that undo reverts, and a draft that says the same is none.
func TestSessionReplaceDraft(t *testing.T) {
	s, err := NewSession(ParseBytes("a.json", []byte(policytest.Signer(t, policy.DefaultKey, ""))))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := s.Current().Canonical()
	same, err := policy.ParseDraft([]byte(strings.ReplaceAll(string(before), "\n", "\n    ")))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := s.ReplaceDraft(same); err != nil || changed || s.Undo() {
		t.Fatalf("a re-indented copy: changed %v, err %v, or it left an undo step", changed, err)
	}
	edited, err := policy.ParseDraft([]byte(policytest.Signer(t, policy.DefaultKey, `{"max_fee_microalgos":"2000"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := s.ReplaceDraft(edited); err != nil || !changed || !s.Modified() {
		t.Fatalf("an edit: changed %v, err %v, modified %v", changed, err, s.Modified())
	}
	if !s.Undo() || s.Modified() {
		t.Fatal("one undo did not revert the replaced draft")
	}
}

// An in-memory workspace reads nothing, and against a live node context its
// admission problems are errors.
func TestNewInMemoryAndLiveNodeContext(t *testing.T) {
	ctx := builtinContext(noderole.RoleSigner)
	node := LiveNodeContext(ctx)
	if got := node.Describe(time.Now()); got != "the live signer node" {
		t.Fatalf("Describe() = %q", got)
	}
	doc := policytest.Signer(t, policy.DefaultKey, `{"transfer_policy":{"routes":[{"id":"r","networks":["nowhere"],"sources":["*"],"assets":["algo"],"destinations":["self"]}]}}`)
	ws := NewInMemory(ParseBytes("default.json", []byte(doc)), node)
	if len(ws.Files) != 1 || ws.Paths != nil {
		t.Fatalf("workspace = %+v", ws)
	}
	found := false
	for _, p := range ws.Problems {
		if p.Severity == SeverityError && strings.Contains(p.Pointer, "/networks") {
			found = true
		}
	}
	if !found {
		t.Fatalf("an unknown network against the live node is not an error: %+v", ws.Problems)
	}
}
