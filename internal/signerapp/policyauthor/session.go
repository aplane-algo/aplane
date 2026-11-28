// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyauthor

import (
	"bytes"
	"errors"

	"github.com/aplane-algo/aplane/internal/policy"
)

// ErrNotEditable reports a document that is not JSON: it has no draft to
// edit.
var ErrNotEditable = errors.New("the document is not valid JSON and cannot be edited as a form")

// Session is one document being edited: the document as loaded, the draft as
// it stands, and the drafts before and after it for undo and redo. Every edit
// is re-checked at once, the same way a loaded document is.
type Session struct {
	// Loaded is the document as it was loaded, the baseline Modified compares
	// the edits with.
	Loaded *File

	draft      *policy.Draft
	current    *File
	undo, redo []*policy.Draft
}

// NewSession starts editing f. A file that is not JSON cannot be edited.
func NewSession(f *File) (*Session, error) {
	if f.Draft == nil {
		return nil, ErrNotEditable
	}
	s := &Session{Loaded: f, draft: f.Draft}
	if err := s.refresh(); err != nil {
		return nil, err
	}
	return s, nil
}

// refresh analyzes the current draft.
func (s *Session) refresh() error {
	data, err := s.draft.Canonical()
	if err != nil {
		return err
	}
	f := &File{Path: s.Loaded.Path}
	f.analyze(data)
	s.current = f
	return nil
}

// Current is the edited document as a File: its draft, state, decoded
// document and problems, for laying out. Its Loaded bytes are the canonical
// form of the draft.
func (s *Session) Current() *File {
	c := *s.current
	data, _ := s.draft.Canonical()
	c.Loaded = data
	return &c
}

// Apply makes one edit. A failed edit changes nothing. A successful one can
// be undone, and clears what could be redone.
func (s *Session) Apply(edit func(*policy.Draft) (*policy.Draft, error)) error {
	next, err := edit(s.draft)
	if err != nil {
		return err
	}
	prev := s.draft
	s.draft = next
	if err := s.refresh(); err != nil {
		s.draft = prev
		return err
	}
	s.undo = append(s.undo, prev)
	s.redo = nil
	return nil
}

// ReplaceDraft makes d the edited document, as one edit that undo reverts:
// the JSON of the document, edited elsewhere, taken back in. A draft that
// says the same as the current one, whatever its layout, is no edit, and
// ReplaceDraft reports false.
func (s *Session) ReplaceDraft(d *policy.Draft) (bool, error) {
	next, err := d.Canonical()
	if err != nil {
		return false, err
	}
	current, err := s.draft.Canonical()
	if err == nil && bytes.Equal(next, current) {
		return false, nil
	}
	if err := s.Apply(func(*policy.Draft) (*policy.Draft, error) { return d, nil }); err != nil {
		return false, err
	}
	return true, nil
}

// Undo reverts the last edit, reporting false when there is none.
func (s *Session) Undo() bool {
	if len(s.undo) == 0 {
		return false
	}
	s.redo = append(s.redo, s.draft)
	s.draft = s.undo[len(s.undo)-1]
	s.undo = s.undo[:len(s.undo)-1]
	_ = s.refresh()
	return true
}

// Redo reapplies the last undone edit, reporting false when there is none.
func (s *Session) Redo() bool {
	if len(s.redo) == 0 {
		return false
	}
	s.undo = append(s.undo, s.draft)
	s.draft = s.redo[len(s.redo)-1]
	s.redo = s.redo[:len(s.redo)-1]
	_ = s.refresh()
	return true
}

// Modified reports whether the edited document differs from the one
// loaded. Formatting alone is not a change.
func (s *Session) Modified() bool {
	current, err := s.draft.Canonical()
	if err != nil {
		return true
	}
	loaded, err := s.Loaded.Draft.Canonical()
	return err != nil || !bytes.Equal(current, loaded)
}

// With returns a copy of the workspace with file i replaced by f and the
// rules across files checked again, so an edit's effect on them (a key
// changed to one another file holds) shows before it is saved.
func (w *Workspace) With(i int, f *File) *Workspace {
	c := *w
	c.Files = append([]*File(nil), w.Files...)
	c.Files[i] = f
	c.Check()
	return &c
}
