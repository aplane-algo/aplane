// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy_test

import (
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/pkg/policyschema"
)

var (
	posAddrA     = types.Address{1}.String()
	posAddrB     = types.Address{2}.String()
	posWitnessID = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(make([]byte, 32))
)

// addressPositionDocuments fill every position the schema says holds an
// address or a Witness Key ID, in one document of each role.
func addressPositionDocuments(t *testing.T) map[noderole.Role]string {
	t.Helper()
	signer := policytest.Signer(t, posAddrA, fmt.Sprintf(`{
		"address_sets": {"flat": [%[1]q], "nets": {"testnet": [%[2]q]}},
		"transfer_policy": {
			"blocked_destinations": [%[2]q],
			"routes": [{"id": "r", "networks": ["testnet"], "sources": [%[1]q], "assets": ["asa:5"],
				"destinations": [%[2]q], "asset_sources": [%[1]q], "allow_clawback": true}]
		}
	}`, posAddrA, posAddrB))
	cosigner := policytest.Cosigner(t, posWitnessID, fmt.Sprintf(`{
		"reject_rekey": false,
		"address_sets": {"flat": [%[1]q]},
		"transfer_policy": {
			"blocked_destinations": [%[2]q],
			"routes": [{"id": "r", "networks": ["testnet"], "sources": [%[1]q], "assets": ["algo"],
				"destinations": [%[2]q]}]
		},
		"rekey_policy": {"allowed": [{"sender": %[1]q, "targets": [%[2]q]}]}
	}`, posAddrA, posAddrB))
	return map[noderole.Role]string{noderole.RoleSigner: signer, noderole.RoleCosigner: cosigner}
}

// TestAddressPositionsMatchTheSchema pins AddressPositions against the
// address fields of the document format: every position the published
// schema types as an address or a Witness Key ID is listed, and nothing
// else is. A field added to the format fails here until it is listed.
func TestAddressPositionsMatchTheSchema(t *testing.T) {
	patterns := schemaAddressPatterns(t)
	matched := map[string]bool{}
	for role, doc := range addressPositionDocuments(t) {
		key := posAddrA
		if role == noderole.RoleCosigner {
			key = posWitnessID
		}
		if _, err := policy.DecodePolicyV1([]byte(doc), key, role); err != nil {
			t.Fatalf("%s sample does not decode: %v", role, err)
		}
		draft, err := policy.ParseDraft([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		for _, pointer := range policy.AddressPositions(draft) {
			pattern, ok := matchPattern(patterns, pointer)
			if !ok {
				t.Errorf("%s: %s is listed, but the schema has no address there", role, pointer)
				continue
			}
			matched[pattern] = true
			// The decoder reads an address there: anything else is refused
			// at that pointer.
			broken, err := draft.Set(pointer, []byte(`"not-an-address"`))
			if err != nil {
				t.Fatal(err)
			}
			data, err := broken.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			_, err = policy.DecodePolicyV1(data, key, role)
			var docErr *policy.DocumentError
			if pointer != "/key" && (!errors.As(err, &docErr) || docErr.Pointer != pointer) {
				t.Errorf("%s: a non-address at %s decodes as %v", role, pointer, err)
			}
		}
	}
	for _, pattern := range patterns {
		if !matched[pattern] {
			t.Errorf("the schema has an address at %s, which no sample lists", pattern)
		}
	}
}

// TestAddressPositionsReadsADraftThatDoesNotDecode lists positions in a
// document the decoder refuses, and skips values that are not strings.
func TestAddressPositionsReadsADraftThatDoesNotDecode(t *testing.T) {
	draft, err := policy.ParseDraft([]byte(`{"key": "@vault.a", "address_sets": {"s": ["@vault.b", 7]},
		"transfer_policy": {"routes": [{"sources": ["@vault.a"], "destinations": "x"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := policy.AddressPositions(draft)
	want := []string{"/key", "/address_sets/s/0", "/transfer_policy/routes/0/sources/0"}
	if !slices.Equal(got, want) {
		t.Fatalf("AddressPositions = %q, want %q", got, want)
	}
}

// schemaAddressPatterns walks the schema from each role's document and
// returns the pointer pattern of every value typed as an address or a
// Witness Key ID, "*" standing for any member name or array index.
func schemaAddressPatterns(t *testing.T) []string {
	t.Helper()
	var schema map[string]any
	if err := json.Unmarshal(policyschema.SchemaV1, &schema); err != nil {
		t.Fatal(err)
	}
	defs, _ := schema["$defs"].(map[string]any)
	found := map[string]bool{}
	var walk func(node any, path string, depth int)
	walk = func(node any, path string, depth int) {
		object, ok := node.(map[string]any)
		if !ok || depth > 32 {
			return
		}
		if ref, ok := object["$ref"].(string); ok {
			name := strings.TrimPrefix(ref, "#/$defs/")
			if name == "address" || name == "witnessKeyID" {
				found[path] = true
				return
			}
			walk(defs[name], path, depth+1)
		}
		for _, combinator := range []string{"anyOf", "oneOf", "allOf"} {
			alternatives, _ := object[combinator].([]any)
			for _, alternative := range alternatives {
				walk(alternative, path, depth+1)
			}
		}
		properties, _ := object["properties"].(map[string]any)
		for name, property := range properties {
			walk(property, path+"/"+name, depth+1)
		}
		walk(object["additionalProperties"], path+"/*", depth+1)
		walk(object["items"], path+"/*", depth+1)
	}
	walk(defs["signerPolicy"], "", 0)
	walk(defs["cosignerPolicy"], "", 0)
	patterns := make([]string, 0, len(found))
	for pattern := range found {
		patterns = append(patterns, pattern)
	}
	slices.Sort(patterns)
	if len(patterns) == 0 {
		t.Fatal("the schema has no address positions")
	}
	return patterns
}

func matchPattern(patterns []string, pointer string) (string, bool) {
	tokens := strings.Split(pointer, "/")
	for _, pattern := range patterns {
		want := strings.Split(pattern, "/")
		if len(want) != len(tokens) {
			continue
		}
		ok := true
		for i := range want {
			if want[i] != "*" && want[i] != tokens[i] {
				ok = false
				break
			}
		}
		if ok {
			return pattern, true
		}
	}
	return "", false
}
