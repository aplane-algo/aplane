// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policycmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policyexport"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

// An export of an unlocked cosigner records the binding of every token by
// selector and source; one from a node that did not know them records none.
// A token set after the export does not make an apply from it stale: tokens
// are not policy.
func TestExportAllRecordsSourceTokenBindings(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner", protocol.PolicyDocumentWire{Key: testKeyA, Document: testCosignerDoc(testKeyA)})
	session.makeReal(t, nil)
	session.tokens = policy.ExternalTokenBindings{testKeyA: {"screening": {3}}}
	dir := filepath.Join(t.TempDir(), "export")
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbExport, ExportDir: dir}, Streams{Stdout: &bytes.Buffer{}}); err != nil {
		t.Fatal(err)
	}
	selected, err := policyexport.Discover([]string{filepath.Join(dir, policy.DefaultKey+".json")}, "")
	if err != nil || selected == nil {
		t.Fatalf("Discover() = %v, %v", selected, err)
	}
	if got := fmt.Sprint(selected.Export.SourceTokens); got != fmt.Sprint(session.tokens) {
		t.Fatalf("recorded tokens = %s", got)
	}

	session.tokens[testKeyA]["treasury"] = policy.ExternalTokenBinding{4}
	edited := filepath.Join(dir, testKeyA+".json")
	if err := os.WriteFile(edited, []byte(editedCosignerDoc()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbApply, Args: []string{edited}, Yes: true},
		Streams{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); err != nil || len(session.applies) != 1 {
		t.Fatalf("apply after a token was set = %v, %d applies", err, len(session.applies))
	}

	session.tokens = nil
	unknown := filepath.Join(t.TempDir(), "export")
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbExport, ExportDir: unknown}, Streams{Stdout: &bytes.Buffer{}}); err != nil {
		t.Fatal(err)
	}
	selected, err = policyexport.Discover([]string{filepath.Join(unknown, policy.DefaultKey+".json")}, "")
	if err != nil || selected == nil || selected.Export.SourceTokens != nil {
		t.Fatalf("an export from a node that did not know its tokens = %+v, %v", selected, err)
	}
}

// fixtureBindings are the bindings of the fixture's two sources that take a
// token, screening and treasury.
func fixtureBindings(t *testing.T) (screening, treasury policy.ExternalTokenBinding) {
	t.Helper()
	doc, err := policy.DecodePolicyV1([]byte(fixtureForKey(t, testKeyA)), testKeyA, noderole.RoleCosigner)
	if err != nil {
		t.Fatal(err)
	}
	screening, _ = doc.ExternalSources["screening"].TokenBinding()
	treasury, _ = doc.ExternalSources["treasury"].TokenBinding()
	return screening, treasury
}

// fixtureForKey is the external checks fixture as key's own document: its
// screening and treasury sources take a token, ops takes none.
func fixtureForKey(t *testing.T, key string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "contracts", "policy", "v1", "cosigner_key_external_checks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["key"] = key
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// offlineTokenWarnings checks file as appolicy check does, against the export
// it was written into, and returns its token_not_set warnings by pointer.
func offlineTokenWarnings(t *testing.T, exportDir, file string) []string {
	t.Helper()
	selected, err := policyexport.Discover([]string{file}, "")
	if err != nil || selected == nil {
		t.Fatalf("Discover(%s) = %v, %v", exportDir, selected, err)
	}
	w, err := policyauthor.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	w = w.WithNode(&policyauthor.NodeContext{Context: selected.Export.Context, ExportedAt: selected.Export.ExportedAt,
		Path: selected.Path, SourceTokens: selected.Export.SourceTokens})
	var out []string
	for _, p := range w.AllProblems() {
		if p.RuleID == policy.ConfigAdvisoryExternalTokenNotSet {
			out = append(out, p.Pointer)
		}
	}
	slices.Sort(out)
	return out
}

// A key that follows the node default has no document of its own, but may
// have tokens set already. The export records them, so a new document
// written for the key from the export warns only of the tokens it truly
// lacks or holds for another destination, and of every one when the key has
// none.
func TestAnExportKnowsTheTokensOfAKeyWithoutADocument(t *testing.T) {
	onlineEnv(t)
	screening, treasury := fixtureBindings(t)
	for _, tt := range []struct {
		name   string
		tokens policy.ExternalTokenBindings
		want   string
	}{
		{"both tokens set", policy.ExternalTokenBindings{testKeyA: {"screening": screening, "treasury": treasury}}, ""},
		{"one token set", policy.ExternalTokenBindings{testKeyA: {"screening": screening}}, "/external_sources/treasury/token"},
		{"one token set elsewhere", policy.ExternalTokenBindings{testKeyA: {"screening": screening, "treasury": screening}}, "/external_sources/treasury/token"},
		{"no token set", policy.ExternalTokenBindings{}, "/external_sources/screening/token,/external_sources/treasury/token"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			session := newFakeSession("cosigner")
			session.makeReal(t, nil)
			session.tokens = tt.tokens
			dir := filepath.Join(t.TempDir(), "export")
			if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbExport, ExportDir: dir},
				Streams{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, testKeyA+".json")
			if err := os.WriteFile(file, []byte(fixtureForKey(t, testKeyA)), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(offlineTokenWarnings(t, dir, file), ","); got != tt.want {
				t.Fatalf("token warnings = %q, want %q", got, tt.want)
			}
		})
	}
}

// The export reads the node's token listing a page at a time, until no
// selector is left out.
func TestExportReadsEveryPageOfTheTokenListing(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner")
	session.makeReal(t, nil)
	session.tokens = policy.ExternalTokenBindings{policy.DefaultKey: {"ops": {1}}, testKeyA: {"screening": {2}}, testKeyB: {"treasury": {3}}}
	session.tokenPage = 1
	dir := filepath.Join(t.TempDir(), "export")
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbExport, ExportDir: dir},
		Streams{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); err != nil {
		t.Fatal(err)
	}
	selected, err := policyexport.Discover([]string{filepath.Join(dir, policy.DefaultKey+".json")}, "")
	if err != nil || selected == nil {
		t.Fatalf("Discover() = %v, %v", selected, err)
	}
	if got := fmt.Sprint(selected.Export.SourceTokens); got != fmt.Sprint(session.tokens) || session.tokenLists != 3 {
		t.Fatalf("recorded tokens = %s over %d requests, want every selector's over 3", got, session.tokenLists)
	}
}

// A session the node will not tell token names to, one without
// policy.update, still exports the documents; the export records no tokens
// and says so, and appolicy check then says nothing of tokens.
func TestAnExportWithoutPolicyUpdateRecordsNoTokens(t *testing.T) {
	onlineEnv(t)
	session := newFakeSession("cosigner")
	session.makeReal(t, nil)
	session.tokens = policy.ExternalTokenBindings{testKeyA: {"screening": {1}}}
	session.tokensDenied = true
	dir := filepath.Join(t.TempDir(), "export")
	var stderr bytes.Buffer
	if err := (OnlineRunner{Session: session}).Run(context.Background(), Command{Verb: VerbExport, ExportDir: dir},
		Streams{Stdout: &bytes.Buffer{}, Stderr: &stderr}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "the export records no source tokens") || !strings.Contains(stderr.String(), "authorization denied") {
		t.Fatalf("stderr = %q, want a note that no tokens were recorded", stderr.String())
	}
	file := filepath.Join(dir, testKeyA+".json")
	if err := os.WriteFile(file, []byte(fixtureForKey(t, testKeyA)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := offlineTokenWarnings(t, dir, file); len(got) != 0 {
		t.Fatalf("token warnings from an export without tokens: %v", got)
	}
}
