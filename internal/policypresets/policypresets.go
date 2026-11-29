// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package policypresets is the node's own policy presets: named
// aplane.policy.v1 documents an operator saved as starting text, beside the
// presets apadmin is built with. A preset is only starting text. A document
// started from one is a full copy that never follows a later change to it,
// and nothing about signing reads them.
//
// The file format is aplane.policy-presets.v1; this package parses and
// writes it and checks its structure, and the admin service checks each
// document against the node's role before saving it.
package policypresets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Format is the presets file's format.
const Format = "aplane.policy-presets.v1"

const (
	// MaxPresets bounds how many presets a node holds.
	MaxPresets = 32
	// MaxDocumentBytes bounds one preset's document, compact, so a preset
	// always fits one admin frame however its text is escaped.
	MaxDocumentBytes = 256 << 10
	// MaxFileBytes bounds the presets file.
	MaxFileBytes = 1 << 20
	// MaxNameLength bounds a preset's name.
	MaxNameLength = 40
)

// ErrLimit is a set that would hold more presets than MaxPresets, a
// document larger than MaxDocumentBytes, or a file larger than MaxFileBytes.
var ErrLimit = errors.New("policy presets limit")

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// ValidateName reports whether name may name a preset: lowercase letters,
// digits, '-' and '_', starting with a letter or digit, at most
// MaxNameLength characters.
// The refusal quotes at most MaxNameLength bytes of name, so a reply
// stays small whatever was sent.
func ValidateName(name string) error {
	if len(name) > MaxNameLength || !namePattern.MatchString(name) {
		shown := name
		if len(shown) > MaxNameLength {
			cut := MaxNameLength
			for cut > 0 && !utf8.RuneStart(shown[cut]) {
				cut--
			}
			shown = shown[:cut] + "…"
		}
		return fmt.Errorf("preset name %q must be 1 to %d lowercase letters, digits, '-' or '_', starting with a letter or digit", shown, MaxNameLength)
	}
	return nil
}

// Preset is one named document. Document is the document's compact JSON
// object.
type Preset struct {
	Name     string
	Document []byte
}

// Set is a node's presets, sorted by name. A Set is immutable.
type Set struct {
	presets []Preset
}

// Empty is a node with no presets of its own.
func Empty() *Set { return &Set{} }

// New builds a set from presets, refusing an invalid name, a repeated name,
// a document that is not a JSON object, and what exceeds the limits.
func New(presets []Preset) (*Set, error) {
	if len(presets) > MaxPresets {
		return nil, fmt.Errorf("%w: %d presets, at most %d", ErrLimit, len(presets), MaxPresets)
	}
	out := make([]Preset, 0, len(presets))
	seen := map[string]bool{}
	for _, p := range presets {
		if err := ValidateName(p.Name); err != nil {
			return nil, err
		}
		if seen[p.Name] {
			return nil, fmt.Errorf("preset %q appears twice", p.Name)
		}
		seen[p.Name] = true
		document, err := compactObject(p.Document)
		if err != nil {
			return nil, fmt.Errorf("preset %q: %w", p.Name, err)
		}
		out = append(out, Preset{Name: p.Name, Document: document})
	}
	slices.SortFunc(out, func(a, b Preset) int { return strings.Compare(a.Name, b.Name) })
	return &Set{presets: out}, nil
}

// compactObject is document as the file holds it: compact, with U+2028 and
// U+2029 escaped, which some encoders escape and some do not, so a preset's
// bytes, digest and size are the same before and after storing whichever
// one wrote the file. Raw, they can only appear inside a string.
func compactObject(document []byte) ([]byte, error) {
	var b bytes.Buffer
	if err := json.Compact(&b, document); err != nil {
		return nil, fmt.Errorf("document is not JSON: %w", err)
	}
	out := bytes.ReplaceAll(b.Bytes(), []byte("\u2028"), []byte(`\u2028`))
	out = bytes.ReplaceAll(out, []byte("\u2029"), []byte(`\u2029`))
	if len(out) == 0 || out[0] != '{' {
		return nil, errors.New("document is not a JSON object")
	}
	if len(out) > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: document is %d bytes compact, at most %d", ErrLimit, len(out), MaxDocumentBytes)
	}
	return out, nil
}

// Presets lists the set's presets by name.
func (s *Set) Presets() []Preset { return slices.Clone(s.presets) }

// Lookup returns the preset named name.
func (s *Set) Lookup(name string) (Preset, bool) {
	for _, p := range s.presets {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}

// With is the set with p added, or replacing the preset of its name.
func (s *Set) With(p Preset) (*Set, error) {
	next := make([]Preset, 0, len(s.presets)+1)
	for _, existing := range s.presets {
		if existing.Name != p.Name {
			next = append(next, existing)
		}
	}
	return New(append(next, p))
}

// Without is the set with the preset named name removed.
func (s *Set) Without(name string) *Set {
	next := make([]Preset, 0, len(s.presets))
	for _, p := range s.presets {
		if p.Name != name {
			next = append(next, p)
		}
	}
	return &Set{presets: next}
}

// fileV1 is the presets file. Its field order is the canonical member order.
type fileV1 struct {
	Format  string        `json:"format"`
	Presets []fileEntryV1 `json:"presets"`
}

type fileEntryV1 struct {
	Name     string          `json:"name"`
	Document json.RawMessage `json:"document"`
}

// Marshal returns the presets file's canonical bytes: two-space indented
// JSON, presets sorted by name, each document's members in its own order,
// and a trailing newline. It refuses a file larger than MaxFileBytes.
func (s *Set) Marshal() ([]byte, error) {
	f := fileV1{Format: Format, Presets: make([]fileEntryV1, 0, len(s.presets))}
	for _, p := range s.presets {
		f.Presets = append(f.Presets, fileEntryV1{Name: p.Name, Document: p.Document})
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	if b.Len() > MaxFileBytes {
		return nil, fmt.Errorf("%w: presets file is %d bytes, at most %d", ErrLimit, b.Len(), MaxFileBytes)
	}
	return b.Bytes(), nil
}

// Parse reads a presets file. It refuses unknown members, content after the
// object, another format, and any invalid preset, and it requires the
// canonical form, so a stored file has one byte representation. It checks
// structure only: whether each document is a valid policy for the node is
// the admin service's check when it saves one.
func Parse(data []byte) (*Set, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("policy presets: %w: file is %d bytes, at most %d", ErrLimit, len(data), MaxFileBytes)
	}
	var f fileV1
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("policy presets: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("policy presets: unexpected content after the presets")
	}
	if f.Format != Format {
		return nil, fmt.Errorf("policy presets: format is %q, want %q", f.Format, Format)
	}
	if f.Presets == nil {
		return nil, errors.New(`policy presets: "presets" is required`)
	}
	presets := make([]Preset, 0, len(f.Presets))
	for _, fe := range f.Presets {
		presets = append(presets, Preset{Name: fe.Name, Document: fe.Document})
	}
	s, err := New(presets)
	if err != nil {
		return nil, fmt.Errorf("policy presets: %w", err)
	}
	canonical, err := s.Marshal()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, data) {
		return nil, errors.New("policy presets: the file is not in canonical form")
	}
	return s, nil
}
