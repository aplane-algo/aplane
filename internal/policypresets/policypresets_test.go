// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policypresets

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const doc = `{"format": "aplane.policy.v1", "role": "signer", "key": "default"}`

func TestValidateName(t *testing.T) {
	for _, name := range []string{"a", "ops", "ops-2", "a_b", "0x", strings.Repeat("a", MaxNameLength)} {
		if err := ValidateName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"", "Ops", "-ops", "_ops", "ops.json", "a b", "ops/x", strings.Repeat("a", MaxNameLength+1), "é"} {
		if ValidateName(name) == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

// A set is sorted by name and holds each document compact; New refuses what
// the file may not hold.
func TestNewChecksEveryPreset(t *testing.T) {
	s, err := New([]Preset{{Name: "b", Document: []byte(doc)}, {Name: "a", Document: []byte("{ }")}})
	if err != nil {
		t.Fatal(err)
	}
	got := s.Presets()
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" || string(got[0].Document) != "{}" ||
		string(got[1].Document) != `{"format":"aplane.policy.v1","role":"signer","key":"default"}` {
		t.Fatalf("presets = %q", got)
	}
	for name, presets := range map[string][]Preset{
		"a bad name":     {{Name: "Bad", Document: []byte("{}")}},
		"a name twice":   {{Name: "a", Document: []byte("{}")}, {Name: "a", Document: []byte("{}")}},
		"not JSON":       {{Name: "a", Document: []byte("{")}},
		"not an object":  {{Name: "a", Document: []byte(`["x"]`)}},
		"empty":          {{Name: "a"}},
		"two values":     {{Name: "a", Document: []byte("{} {}")}},
		"over the limit": {{Name: "a", Document: []byte(`{"x":"` + strings.Repeat("a", MaxDocumentBytes) + `"}`)}},
	} {
		if _, err := New(presets); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many []Preset
	for i := range MaxPresets + 1 {
		many = append(many, Preset{Name: string(rune('a'+i%26)) + strings.Repeat("x", i), Document: []byte("{}")})
	}
	if _, err := New(many); !errors.Is(err, ErrLimit) {
		t.Errorf("%d presets: %v, want the limit", len(many), err)
	}
	if _, err := New(many[:MaxPresets]); err != nil {
		t.Errorf("%d presets: %v", MaxPresets, err)
	}
	big := []byte(`{"x":"` + strings.Repeat("a", MaxDocumentBytes) + `"}`)
	if _, err := New([]Preset{{Name: "a", Document: big}}); !errors.Is(err, ErrLimit) {
		t.Errorf("a document over the limit: %v, want ErrLimit", err)
	}
}

func TestWithReplacesAndWithoutRemoves(t *testing.T) {
	s, err := Empty().With(Preset{Name: "ops", Document: []byte(doc)})
	if err != nil {
		t.Fatal(err)
	}
	s, err = s.With(Preset{Name: "ops", Document: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Lookup("ops"); !ok || string(got.Document) != "{}" || len(s.Presets()) != 1 {
		t.Fatalf("after a replace: %q", s.Presets())
	}
	if _, err := s.With(Preset{Name: "Bad", Document: []byte("{}")}); err == nil {
		t.Fatal("With took a bad name")
	}
	next := s.Without("ops")
	if len(next.Presets()) != 0 || len(s.Presets()) != 1 {
		t.Fatalf("Without: next %q, original %q", next.Presets(), s.Presets())
	}
	if again := next.Without("ops"); len(again.Presets()) != 0 {
		t.Fatalf("Without of a missing preset: %q", again.Presets())
	}
}

// The file has one byte form: Parse takes what Marshal writes and refuses
// anything else.
func TestParseTakesOnlyTheCanonicalForm(t *testing.T) {
	s, err := New([]Preset{{Name: "ops", Document: []byte(doc)}, {Name: "deny", Document: []byte("{}")}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(data)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if again, _ := back.Marshal(); !bytes.Equal(again, data) {
		t.Fatalf("round trip changed the bytes:\n%s\n%s", data, again)
	}
	empty, err := Empty().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Parse(empty); err != nil || len(s.Presets()) != 0 {
		t.Fatalf("an empty file: %v", err)
	}
	for name, text := range map[string]string{
		"not canonical":   strings.Replace(string(data), "  ", "   ", 1),
		"out of order":    `{"format":"aplane.policy-presets.v1","presets":[{"name":"ops","document":{}},{"name":"deny","document":{}}]}`,
		"another format":  strings.Replace(string(data), Format, "aplane.policy-presets.v2", 1),
		"no presets":      `{"format":"aplane.policy-presets.v1"}`,
		"an unknown key":  strings.Replace(string(data), `"presets"`, `"extra": 1, "presets"`, 1),
		"trailing data":   string(data) + "{}",
		"a bad name":      strings.Replace(string(data), `"ops"`, `"Ops"`, 1),
		"not an object":   strings.Replace(string(data), `"document": {}`, `"document": []`, 1),
		"repeated preset": strings.Replace(string(data), `"ops"`, `"deny"`, 1),
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse(bytes.Repeat([]byte(" "), MaxFileBytes+1)); !errors.Is(err, ErrLimit) {
		t.Errorf("a file over the limit: %v", err)
	}
}

// Marshal refuses a set whose file would exceed MaxFileBytes.
func TestMarshalRefusesAFileOverTheLimit(t *testing.T) {
	big := `{"x":"` + strings.Repeat("a", MaxDocumentBytes-16) + `"}`
	var presets []Preset
	for i := range MaxFileBytes/MaxDocumentBytes + 1 {
		presets = append(presets, Preset{Name: string(rune('a' + i)), Document: []byte(big)})
	}
	s, err := New(presets)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Marshal(); !errors.Is(err, ErrLimit) {
		t.Fatalf("Marshal: %v, want ErrLimit", err)
	}
}

// The contract fixtures pin the file format: every valid one parses and is
// canonical; every invalid one is refused.
func TestPresetsFileFixtures(t *testing.T) {
	dir := filepath.Join("..", "..", "test", "contracts", "policypresets", "v1")
	valid, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	invalid, _ := filepath.Glob(filepath.Join(dir, "invalid", "*.json"))
	if len(valid) == 0 || len(invalid) == 0 {
		t.Fatalf("fixtures missing: %d valid, %d invalid", len(valid), len(invalid))
	}
	for _, path := range valid {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err != nil {
			t.Errorf("%s: %v", filepath.Base(path), err)
		}
	}
	for _, path := range invalid {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err == nil {
			t.Errorf("invalid/%s: parsed", filepath.Base(path))
		}
	}
}

// A document's bytes are the stored ones before it is stored: characters
// the file's encoder escapes are escaped already, so its digest and size
// never change on the way in.
func TestADocumentIsStoredAsItIsHeld(t *testing.T) {
	for text, want := range map[string]string{
		"line\u2028separator": `line\u2028separator`,
		"para\u2029graph":     `para\u2029graph`,
		"<tag> & é":           "<tag> & é",
		"del\u007f":           "del\u007f",
	} {
		s, err := New([]Preset{{Name: "ops", Document: []byte(`{"description": "` + text + `"}`)}})
		if err != nil {
			t.Fatal(err)
		}
		held, _ := s.Lookup("ops")
		if string(held.Document) != `{"description":"`+want+`"}` {
			t.Errorf("%q is held as %s", text, held.Document)
		}
		data, err := s.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := Parse(data)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		stored, _ := back.Lookup("ops")
		if !bytes.Equal(held.Document, stored.Document) {
			t.Errorf("%q: held %q, stored %q", text, held.Document, stored.Document)
		}
	}
}

func TestValidateNameQuotesABoundedName(t *testing.T) {
	err := ValidateName(strings.Repeat("\x7f", 1<<20))
	if err == nil || len(err.Error()) > 512 {
		t.Fatalf("refusal of a 1 MiB name is %d bytes", len(err.Error()))
	}
	// The cut falls inside a two-byte rune: it backs up to the rune's start
	// rather than quote half of it.
	err = ValidateName(strings.Repeat("a", MaxNameLength-1) + "é" + "a")
	if want := `"` + strings.Repeat("a", MaxNameLength-1) + `…"`; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("refusal = %v, want it to quote %s", err, want)
	}
}
