// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/noderole"
)

func advisorySignerDoc(t *testing.T, settings, route string) *PolicyV1 {
	t.Helper()
	return mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{%s "transfer_policy": {"routes": [
    {"id": "r", "networks": ["testnet"], "sources": ["*"], "assets": ["*"], "destinations": [%q]%s}
  ]}}`, settings, v1Vendor.String(), route))
}

func TestSignerAdvisoriesReportCloseOverlap(t *testing.T) {
	doc := advisorySignerDoc(t, `"reject_close_remainder": true, "reject_asset_close": true,`, `, "allow_close": true`)
	assertAdvisoryRuleIDs(t, doc.Advisories(), []string{
		ConfigAdvisoryRejectCloseRemainderRouteOverlap,
		ConfigAdvisoryRejectAssetCloseRouteOverlap,
	})
}

func TestSignerAdvisoriesReportClawbackOverlap(t *testing.T) {
	doc := advisorySignerDoc(t, `"reject_clawback": true,`,
		fmt.Sprintf(`, "allow_clawback": true, "asset_sources": [%q]`, v1Holder.String()))
	got := doc.Advisories()
	assertAdvisoryRuleIDs(t, got, []string{ConfigAdvisoryRejectClawbackRouteOverlap})
	if got[0].Pointer != "/reject_clawback" {
		t.Fatalf("advisory = %+v", got[0])
	}
}

func TestSignerAdvisoriesIgnoreUnsetRejects(t *testing.T) {
	doc := advisorySignerDoc(t, "", `, "allow_close": true`)
	if got := doc.Advisories(); len(got) != 0 {
		t.Fatalf("advisories = %+v, want none", got)
	}
}

// A route that names an asset only a rejected type moves is reported, and so
// is one that every type it could match is rejected for; one that keeps to
// the assets the allowed types move, or names no asset while a type it could
// match is allowed, is not: rejecting a type is how a document keeps to one
// kind of asset. A set counts only on the networks the route applies to.
func TestAdvisoriesReportRoutesForRejectedTypes(t *testing.T) {
	doc := func(types, assets, extra string) *PolicyV1 {
		return mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{"transaction_types": %s,
  "asset_sets": {"stables": {"testnet": ["asa:31566704"]}, "mixed": {"mainnet": ["asa:31566704"], "testnet": ["algo"]}},
  "transfer_policy": {"routes": [
    {"id": "r", "networks": ["testnet"], "sources": ["*"], "assets": %s, "destinations": [%q]%s},
    {"id": "s", "networks": ["testnet"], "sources": ["*"], "assets": ["algo"], "destinations": [%q]}
  ]}}`, types, assets, v1Vendor.String(), extra, v1Vendor.String()))
	}
	payOnly, axferOnly := `{"*": "reject", "pay": "allow"}`, `{"*": "reject", "axfer": "allow"}`
	clawback := fmt.Sprintf(`, "allow_clawback": true, "asset_sources": [%q]`, v1Holder.String())
	for _, tc := range []struct {
		name, types, assets, extra string
		want                       []string
	}{
		{"ALGO routes, axfer rejected", payOnly, `["algo"]`, "", nil},
		{"any asset, axfer rejected", payOnly, `["*"]`, "", nil},
		{"an ASA, axfer rejected", payOnly, `["algo", "asa:31566704"]`, "", []string{"transaction_types rejects axfer, so route r can never move an ASA"}},
		{"a set of ASAs, axfer rejected", payOnly, `["@stables"]`, "", []string{"transaction_types rejects axfer, so route r can never match a transaction"}},
		{"a set with its ASA on another network", payOnly, `["@mixed"]`, "", nil},
		{"a set of ASAs, pay rejected", axferOnly, `["@stables"]`, "", []string{"transaction_types rejects pay, so route s can never match a transaction"}},
		{"ALGO routes, pay rejected", axferOnly, `["algo"]`, "", []string{"transaction_types rejects pay, so routes r, s can never match a transaction"}},
		{"both rejected", `{"*": "reject"}`, `["asa:31566704"]`, "", []string{
			"transaction_types rejects axfer, so route r can never match a transaction", "transaction_types rejects pay, so route s can never match a transaction"}},
		{"any asset, both rejected", `{"*": "reject"}`, `["*"]`, "", []string{
			"transaction_types rejects pay and axfer, so route r can never match a transaction", "transaction_types rejects pay, so route s can never match a transaction"}},
		{"any asset, both rejected by name", `{"*": "allow", "pay": "reject", "axfer": "reject"}`, `["*"]`, "", []string{
			"transaction_types rejects pay and axfer, so route r can never match a transaction", "transaction_types rejects pay, so route s can never match a transaction"}},
		{"a clawback of any asset, axfer rejected", payOnly, `["*"]`, clawback, []string{"transaction_types rejects axfer, so route r can never match a transaction"}},
		{"a clawback of any asset, pay rejected", axferOnly, `["*"]`, clawback, []string{"transaction_types rejects pay, so route s can never match a transaction"}},
	} {
		var got []string
		for _, advisory := range doc(tc.types, tc.assets, tc.extra).Advisories() {
			if advisory.RuleID == ConfigAdvisoryRejectedTypeRouted {
				if advisory.Pointer != "/transaction_types" {
					t.Errorf("%s: pointer %q", tc.name, advisory.Pointer)
				}
				got = append(got, advisory.Message)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: advisories %q, want %q", tc.name, got, tc.want)
		}
	}
	// Without routes there is nothing a rejected type makes unreachable.
	none := mustSignerDoc(t, DefaultKey, `{"transaction_types": {"*": "reject"}}`)
	if got := none.Advisories(); len(got) != 0 {
		t.Fatalf("advisories = %+v, want none", got)
	}
}

func TestCosignerAdvisoriesReportCloseOverlapAndMissingFeeCap(t *testing.T) {
	doc := mustCosignerDoc(t, testWitnessKeyIDV1, fmt.Sprintf(`{"reject_close_remainder": true,
  "transfer_policy": {"routes": [
    {"id": "r", "networks": ["testnet"], "sources": ["*"], "assets": ["algo"], "destinations": [%q], "allow_close": true}
  ]}}`, v1Vendor.String()))
	assertAdvisoryRuleIDs(t, doc.Advisories(), []string{ConfigAdvisoryRejectCloseRemainderRouteOverlap, ConfigAdvisoryCosignerNoFeeCap})

	capped := mustCosignerDoc(t, testWitnessKeyIDV1, fmt.Sprintf(`{"max_fee_microalgos": "5000",
  "transfer_policy": {"routes": [
    {"id": "r", "networks": ["testnet"], "sources": ["*"], "assets": ["algo"], "destinations": [%q]}
  ]}}`, v1Vendor.String()))
	if got := capped.Advisories(); len(got) != 0 {
		t.Fatalf("advisories = %+v, want none", got)
	}
	// The deny-all default permits nothing, so a missing cap is not a gap.
	if got := mustCosignerDoc(t, DefaultKey, `{"transaction_types": {"*": "reject"}}`).Advisories(); len(got) != 0 {
		t.Fatalf("advisories = %+v, want none", got)
	}
}

func assertAdvisoryRuleIDs(t *testing.T, got []ConfigAdvisory, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("advisories = %+v, want %v", got, want)
	}
	for i, wantRuleID := range want {
		if got[i].RuleID != wantRuleID {
			t.Fatalf("advisories = %+v, want %v", got, want)
		}
	}
}

// resolvePointer returns the node a JSON Pointer names, or nil.
func resolvePointer(root *jsonNode, pointer string) *jsonNode {
	node := root
	if pointer == "" {
		return node
	}
	for _, token := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		if node == nil || node.kind != nodeObject {
			return nil
		}
		node = node.members[token]
	}
	return node
}

// TestAdvisoryPointersNameFieldsInTheDocument triggers every advisory and
// checks that each one's pointer names a field present in the document, so an
// editor or apadmin can show it on that field.
func TestAdvisoryPointersNameFieldsInTheDocument(t *testing.T) {
	signer := signerJSON(t, DefaultKey, fmt.Sprintf(`{"reject_close_remainder": true, "reject_asset_close": true, "reject_clawback": true,
  "transaction_types": {"*": "allow", "axfer": "reject"},
  "transfer_policy": {"routes": [
    {"id": "r", "networks": ["testnet"], "sources": ["*"], "assets": ["algo", "asa:31566704"], "destinations": [%q],
     "allow_close": true, "allow_clawback": true, "asset_sources": [%q]}
  ]}}`, v1Vendor.String(), v1Holder.String()))
	cosigner := cosignerJSON(t, testWitnessKeyIDV1, fmt.Sprintf(`{"transfer_policy": {"routes": [
    {"id": "r", "networks": ["testnet"], "sources": ["*"], "assets": ["algo"], "destinations": [%q]}
  ]}}`, v1Vendor.String()))

	seen := map[string]string{}
	for _, tt := range []struct {
		data []byte
		key  string
		role noderole.Role
	}{
		{signer, DefaultKey, noderole.RoleSigner},
		{cosigner, testWitnessKeyIDV1, noderole.RoleCosigner},
	} {
		doc, err := DecodePolicyV1(tt.data, tt.key, tt.role)
		if err != nil {
			t.Fatal(err)
		}
		root, err := parseJSONTree(tt.data)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range doc.Advisories() {
			if a.Pointer == "" || resolvePointer(root, a.Pointer) == nil {
				t.Errorf("%s: pointer %q names no field in the document", a.RuleID, a.Pointer)
			}
			seen[a.RuleID] = a.Pointer
		}
	}
	want := map[string]string{
		ConfigAdvisoryRejectCloseRemainderRouteOverlap: "/reject_close_remainder",
		ConfigAdvisoryRejectAssetCloseRouteOverlap:     "/reject_asset_close",
		ConfigAdvisoryRejectClawbackRouteOverlap:       "/reject_clawback",
		ConfigAdvisoryRejectedTypeRouted:               "/transaction_types",
		ConfigAdvisoryCosignerNoFeeCap:                 "/max_fee_microalgos",
	}
	if !maps.Equal(seen, want) {
		t.Fatalf("advisory pointers = %v, want %v", seen, want)
	}
}
