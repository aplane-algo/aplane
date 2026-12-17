// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy

import (
	"strings"
	"testing"
)

func bindingTestSource() ExternalSourceV1 {
	return ExternalSourceV1{
		BaseURL:          "https://screen.example.com/api",
		Token:            &ExternalTokenV1{Header: "Authorization", Prefix: "Bearer "},
		TimeoutMS:        2000,
		MaxResponseBytes: 65536,
		TLSPins:          [][32]byte{{1}, {2}},
	}
}

func mustBinding(t *testing.T, s ExternalSourceV1) ExternalTokenBinding {
	t.Helper()
	b, ok := s.TokenBinding()
	if !ok {
		t.Fatalf("TokenBinding(%+v) = false, want a binding", s)
	}
	return b
}

// A change to any one of the four fields, alone, is another destination:
// the URL's path and the prefix's trailing spaces included.
func TestTokenBindingChangesWithEachFieldAlone(t *testing.T) {
	base := mustBinding(t, bindingTestSource())
	for name, change := range map[string]func(*ExternalSourceV1){
		"host":                    func(s *ExternalSourceV1) { s.BaseURL = "https://screen2.example.com/api" },
		"path":                    func(s *ExternalSourceV1) { s.BaseURL = "https://screen.example.com/api2" },
		"trailing slash":          func(s *ExternalSourceV1) { s.BaseURL = "https://screen.example.com/api/" },
		"port":                    func(s *ExternalSourceV1) { s.BaseURL = "https://screen.example.com:8443/api" },
		"one pin replaced":        func(s *ExternalSourceV1) { s.TLSPins = [][32]byte{{1}, {3}} },
		"a pin added":             func(s *ExternalSourceV1) { s.TLSPins = append(s.TLSPins, [32]byte{3}) },
		"a pin removed":           func(s *ExternalSourceV1) { s.TLSPins = s.TLSPins[:1] },
		"no pins":                 func(s *ExternalSourceV1) { s.TLSPins = nil },
		"header":                  func(s *ExternalSourceV1) { s.Token = &ExternalTokenV1{Header: "X-Api-Key", Prefix: "Bearer "} },
		"prefix":                  func(s *ExternalSourceV1) { s.Token = &ExternalTokenV1{Header: "Authorization", Prefix: "Token "} },
		"prefix trailing space":   func(s *ExternalSourceV1) { s.Token = &ExternalTokenV1{Header: "Authorization", Prefix: "Bearer"} },
		"prefix two spaces":       func(s *ExternalSourceV1) { s.Token = &ExternalTokenV1{Header: "Authorization", Prefix: "Bearer  "} },
		"header and prefix split": func(s *ExternalSourceV1) { s.Token = &ExternalTokenV1{Header: "AuthorizationB", Prefix: "earer "} },
	} {
		s := bindingTestSource()
		change(&s)
		if got := mustBinding(t, s); got == base {
			t.Errorf("%s: binding unchanged", name)
		}
	}
}

// The pins are a set: their order in the document does not move the token,
// and neither do the fields the binding does not cover.
func TestTokenBindingIgnoresPinOrderAndOtherFields(t *testing.T) {
	base := mustBinding(t, bindingTestSource())
	s := bindingTestSource()
	s.TLSPins = [][32]byte{{2}, {1}}
	s.TimeoutMS, s.MaxResponseBytes = 500, 1024
	if got := mustBinding(t, s); got != base {
		t.Fatalf("binding moved with pin order or limits: %s, want %s", got, base)
	}
	if want := bindingTestSource().TLSPins; want[0] != [32]byte{1} {
		t.Fatal("TokenBinding sorted the caller's pins in place")
	}
}

// The encoding is a stored contract: every token file holds digests of it,
// so a change to it needs a new format name, not a new value here.
func TestTokenBindingEncodingIsPinned(t *testing.T) {
	const want = "ed29bfde571077988841b534faaa9be10d872aef2782461565e16e161c661034"
	if got := mustBinding(t, bindingTestSource()).String(); got != want {
		t.Fatalf("binding = %s, want %s", got, want)
	}
}

func TestTokenBindingOfASourceWithoutAToken(t *testing.T) {
	s := bindingTestSource()
	s.Token = nil
	if b, ok := s.TokenBinding(); ok || b != (ExternalTokenBinding{}) {
		t.Fatalf("TokenBinding() = %s, %v; want none", b, ok)
	}
	if _, ok := (ExternalSourceV1{}).TokenBinding(); ok {
		t.Fatal("the zero source has a binding")
	}
}

// The document's base URL is bound as decoded: as written, path included.
func TestTokenBindingOfADecodedSource(t *testing.T) {
	doc, err := decodeExternalDoc(t, externalFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	s := doc.ExternalSources["screening"]
	if s.BaseURL != "https://screen.example.com/api" {
		t.Fatalf("decoded base URL %q", s.BaseURL)
	}
	want := mustBinding(t, ExternalSourceV1{BaseURL: s.BaseURL, Token: &ExternalTokenV1{Header: "Authorization", Prefix: "Bearer "}})
	if got := mustBinding(t, s); got != want {
		t.Fatalf("decoded binding %s, want %s", got, want)
	}
}

func TestParseExternalTokenBinding(t *testing.T) {
	b := mustBinding(t, bindingTestSource())
	got, err := ParseExternalTokenBinding(b.String())
	if err != nil || got != b {
		t.Fatalf("ParseExternalTokenBinding(%s) = %s, %v", b, got, err)
	}
	for name, s := range map[string]string{
		"empty":     "",
		"uppercase": strings.ToUpper(b.String()),
		"short":     b.String()[:62],
		"long":      b.String() + "00",
		"not hex":   strings.Repeat("g", 64),
	} {
		if _, err := ParseExternalTokenBinding(s); err == nil {
			t.Errorf("%s: %q parsed", name, s)
		}
	}
}
