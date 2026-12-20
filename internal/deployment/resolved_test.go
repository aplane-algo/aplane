// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployment

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

const resolvedInput = `# a comment
schema: aplane.deployment.v1
nodes: {vault: {endpoint: v, role: signer, default: d.json}, spare: {endpoint: s, role: signer}}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: aplane.falcon1024.v1, policy: b.json, parameters: {max_fee: 5000, rekey_to: ["@vault.a"], note: "123", empty: []}}
  vault.c: {key_type: aplane.falcon1024.v1, policy: b.json, boundary: c.yaml}
assets: [{node: vault, network: mainnet, asset_id: 18446744073709551615}]
rekeys: [{network: mainnet, account: "@vault.a", to: "@vault.b"}]
`

// A resolved deployment is a deployment file that says what the input says,
// with every key pinned, whatever it was pinned to.
func TestResolved(t *testing.T) {
	d := parse(t, resolvedInput)
	selectors := map[KeyID]string{}
	for i, key := range d.Keys {
		selectors[key.ID] = types.Address{byte(i + 1)}.String()
	}
	data, err := d.Resolved(resolver(selectors))
	if err != nil {
		t.Fatal(err)
	}
	got := parse(t, string(data))
	for _, key := range d.Keys {
		key.ExpectedSelector = selectors[key.ID]
	}
	if !reflect.DeepEqual(got, d) {
		t.Fatalf("the resolved file reads as\n%+v\nwant\n%+v\nfile\n%s", got, d, data)
	}
	if again, err := got.Resolved(resolver(selectors)); err != nil || string(again) != string(data) {
		t.Fatalf("resolving it again gives %v\n%s", err, again)
	}

	delete(selectors, KeyID{Node: "vault", Label: "b"})
	if data, err := d.Resolved(resolver(selectors)); err == nil || data != nil || !strings.Contains(err.Error(), "vault.b has no selector") {
		t.Fatalf("Resolved() without a selector = %q, %v", data, err)
	}
}

// A value that YAML does not give back as it was could name another file or
// parameter, so the deployment has no resolved form.
func TestResolvedRefusesWhatYAMLLoses(t *testing.T) {
	pin := func(KeyID) (string, bool) { return types.Address{1}.String(), true }
	for old, text := range map[string]string{
		"policy: b.json, parameters": `policy: "\n b.json", parameters`,
		"boundary: c.yaml":           `boundary: "\nc.yaml"`,
		"default: d.json":            `default: "\nd.json"`,
		`note: "123"`:                `note: "\n123"`,
		`"@vault.a"], note`:          `"@vault.a", "\nx"], note`,
	} {
		input := strings.Replace(resolvedInput, old, text, 1)
		if input == resolvedInput {
			t.Fatalf("%q is not in the input", old)
		}
		if data, err := parse(t, input).Resolved(pin); err == nil || errors.Is(err, ErrInvalid) || data != nil || !strings.Contains(err.Error(), "no resolved form") {
			t.Errorf("Resolved() with %s = %q, %v", text, data, err)
		}
	}
	// An empty mapping is no loss.
	if _, err := parse(t, strings.Replace(resolvedInput, "policy: inherit}", "policy: inherit, parameters: {}}", 1)).Resolved(pin); err != nil {
		t.Fatal(err)
	}
}

// What the pins make too large for a deployment file is not written.
func TestResolvedIsBounded(t *testing.T) {
	d := parse(t, resolvedInput)
	d.Keys[1].Parameters["note"] = Value{Items: []string{strings.Repeat("x", MaxFileBytes-100)}}
	_, err := d.Resolved(func(KeyID) (string, bool) { return types.Address{1}.String(), true })
	if err == nil || !strings.Contains(err.Error(), "more than 262144") {
		t.Fatalf("Resolved() error = %v", err)
	}
}
