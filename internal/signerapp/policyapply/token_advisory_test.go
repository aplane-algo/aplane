// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyapply

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyruntime"
)

// externalChecksDocument is the external checks contract fixture, whose
// screening and treasury sources take a token and ops takes none, keyed by
// key.
func externalChecksDocument(t *testing.T, key string) string {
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

func tokenWarnings(problems []adminproto.PolicyProblem) []string {
	var out []string
	for _, p := range problems {
		if strings.Contains(p.Pointer, "/token") {
			out = append(out, p.Key+" "+p.Pointer+" "+p.Message)
		}
	}
	return out
}

// externalChecksBinding is the binding of one of the fixture's sources that
// take a token; the fixture's key does not change it.
func externalChecksBinding(t *testing.T, source string) policy.ExternalTokenBinding {
	t.Helper()
	doc, err := policy.DecodePolicyV1([]byte(externalChecksDocument(t, policy.DefaultKey)), policy.DefaultKey, noderole.RoleCosigner)
	if err != nil {
		t.Fatal(err)
	}
	binding, ok := doc.ExternalSources[source].TokenBinding()
	if !ok {
		t.Fatalf("source %s takes no token", source)
	}
	return binding
}

// A check warns, never refuses, for each source the document declares a
// token for that its selector has none of, or has one set for another
// destination, checked against the selector's own tokens.
func TestCheckWarnsOfASourceTokenTheSelectorLacks(t *testing.T) {
	key := manyWitnessKeyIDs(1)[0]
	screening, treasury := externalChecksBinding(t, "screening"), externalChecksBinding(t, "treasury")
	current := &policyruntime.NodePolicy{Role: noderole.RoleCosigner, Documents: []policy.StoredDocument{cosignerDefaultDoc()}}
	req := adminproto.CheckPolicyRequest{Documents: []adminproto.PolicyDocument{
		{Key: policy.DefaultKey, Document: externalChecksDocument(t, policy.DefaultKey)},
		{Key: key, Document: externalChecksDocument(t, key)},
	}}
	env := Env{Role: noderole.RoleCosigner, HeldKeys: map[string]bool{key: true}, SourceTokens: SourceTokenBindingsOf(policy.ExternalTokenBindings{
		policy.DefaultKey: {"screening": screening, "unrelated": {9}},
		key:               {"treasury": treasury, "screening": treasury},
	})}
	result := Check(env, current, req)
	if !result.Success || !result.Valid {
		t.Fatalf("Check() = %+v", result)
	}
	got := tokenWarnings(result.Warnings)
	want := []string{
		"default /external_sources/treasury/token source treasury takes a token and default has none set, so every lookup to it refuses; set one with apadmin source token set default treasury",
		key + " /external_sources/screening/token source screening takes a token and the token " + key + " has was set for another base_url, TLS pins, header or prefix, so every lookup to it refuses; set one with apadmin source token set " + key + " screening",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("token warnings:\n got %q\nwant %q", got, want)
	}

	// Every token set: no warning. No token knowledge: none either.
	both := map[string]policy.ExternalTokenBinding{"screening": screening, "treasury": treasury}
	env.SourceTokens = SourceTokenBindingsOf(policy.ExternalTokenBindings{policy.DefaultKey: both, key: both})
	if got := tokenWarnings(Check(env, current, req).Warnings); len(got) != 0 {
		t.Fatalf("token warnings with every token set: %q", got)
	}
	env.SourceTokens = nil
	if got := tokenWarnings(Check(env, current, req).Warnings); len(got) != 0 {
		t.Fatalf("token warnings without token knowledge: %q", got)
	}
	// A lookup that does not know a selector's tokens says nothing of it.
	env.SourceTokens = func(string) (map[string]policy.ExternalTokenBinding, bool) { return nil, false }
	if got := tokenWarnings(Check(env, current, req).Warnings); len(got) != 0 {
		t.Fatalf("token warnings from a lookup that does not know: %q", got)
	}
}
