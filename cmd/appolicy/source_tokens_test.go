// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/asaset"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/policyexport"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

// tokenFixtureKey is the key of the external checks fixture, whose
// screening and treasury sources take a token and ops takes none.
const tokenFixtureKey = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"

// fixtureBinding is the binding of one of the external checks fixture's
// sources that take a token.
func fixtureBinding(t *testing.T, source string) policy.ExternalTokenBinding {
	t.Helper()
	doc, err := policy.DecodePolicyV1(fixture(t, externalFixture), tokenFixtureKey, noderole.RoleCosigner)
	if err != nil {
		t.Fatal(err)
	}
	binding, ok := doc.ExternalSources[source].TokenBinding()
	if !ok {
		t.Fatalf("source %s takes no token", source)
	}
	return binding
}

// writeCosignerExport writes, into dir, the external checks fixture and the
// context of the cosigner node it was exported from, with the built-in
// networks. tokens are the tokens the export recorded; nil records none.
func writeCosignerExport(t *testing.T, dir string, tokens policy.ExternalTokenBindings) string {
	t.Helper()
	doc := put(t, dir, "cosigner.json", fixture(t, externalFixture))
	ctx, err := policycontext.New(noderole.RoleCosigner, apconfig.DefaultGenesisHashNetworkResolver(), asaset.Empty())
	if err != nil {
		t.Fatal(err)
	}
	export, err := policycontext.NewExport(ctx, []policy.DocumentDigest{
		{Key: policy.DefaultKey, SHA256: strings.Repeat("a", 64)},
		{Key: tokenFixtureKey, SHA256: strings.Repeat("b", 64)},
	}, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if tokens != nil {
		if err := export.RecordSourceTokens(tokens); err != nil {
			t.Fatal(err)
		}
	}
	data, err := export.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, policyexport.ContextDir), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, policyexport.ContextDir), policyexport.ContextFile, data)
	return doc
}

// tokenAdvisories are the token_not_set warnings of a report, by pointer.
func tokenAdvisories(report policyauthor.CheckReport) []string {
	var out []string
	for _, p := range report.Problems {
		if p.RuleID == policy.ConfigAdvisoryExternalTokenNotSet {
			out = append(out, string(p.Severity)+" "+p.Pointer)
		}
	}
	return out
}

// check warns of a source that takes a token the export's node did not have
// for the document's key, or had for another destination, and only when the
// export recorded the node's tokens: without them, or without an export, it
// says nothing of tokens.
func TestCheckWarnsOfATokenTheExportLacks(t *testing.T) {
	screening, treasury := fixtureBinding(t, "screening"), fixtureBinding(t, "treasury")
	dir := t.TempDir()
	doc := writeCosignerExport(t, dir, policy.ExternalTokenBindings{tokenFixtureKey: {"screening": screening}, policy.DefaultKey: {"treasury": treasury}})
	code, report := checkJSON(t, doc)
	if code != exitOK || report.Errors != 0 {
		t.Fatalf("check: exit %d, %+v", code, report)
	}
	if got := strings.Join(tokenAdvisories(report), ","); got != "warning /external_sources/treasury/token" {
		t.Fatalf("token advisories = %q, want treasury's only: the key has screening's, and the default's do not count", got)
	}
	code, out, _ := appolicy("check", doc)
	want := "/external_sources/treasury/token: warning: source treasury takes a token and " + tokenFixtureKey + " has none set"
	if code != exitOK || !strings.Contains(out, want) || strings.Contains(out, "source screening takes a token") {
		t.Fatalf("check: exit %d\n%s", code, out)
	}

	// Every token the document needs: no advisory.
	all := writeCosignerExport(t, t.TempDir(), policy.ExternalTokenBindings{tokenFixtureKey: {"screening": screening, "treasury": treasury}})
	if _, report := checkJSON(t, all); len(tokenAdvisories(report)) != 0 {
		t.Fatalf("token advisories with every token set: %v", tokenAdvisories(report))
	}
	// Treasury's token set for another destination: it is left unsent.
	elsewhere := writeCosignerExport(t, t.TempDir(), policy.ExternalTokenBindings{tokenFixtureKey: {"screening": screening, "treasury": screening}})
	if _, report := checkJSON(t, elsewhere); strings.Join(tokenAdvisories(report), ",") != "warning /external_sources/treasury/token" {
		t.Fatalf("token advisories with treasury's token set elsewhere: %v", tokenAdvisories(report))
	}
	// None set: both sources that take one.
	none := writeCosignerExport(t, t.TempDir(), policy.ExternalTokenBindings{})
	if _, report := checkJSON(t, none); strings.Join(tokenAdvisories(report), ",") != "warning /external_sources/screening/token,warning /external_sources/treasury/token" {
		t.Fatalf("token advisories with no token set: %v", tokenAdvisories(report))
	}
	// An export that recorded no tokens, and a file from no export, say
	// nothing of tokens.
	unrecorded := writeCosignerExport(t, t.TempDir(), nil)
	bare := put(t, t.TempDir(), "cosigner.json", fixture(t, externalFixture))
	for _, path := range []string{unrecorded, bare} {
		if _, report := checkJSON(t, path); len(tokenAdvisories(report)) != 0 {
			t.Fatalf("%s: token advisories without recorded tokens: %v", path, tokenAdvisories(report))
		}
	}
}
