// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerapi

import (
	"strings"
	"testing"
)

// A filing holds exactly the content its kind names.
func TestFileChangeRequestIsATaggedUnion(t *testing.T) {
	policies := &PolicyChangeContent{
		BasePolicySetSHA256: strings.Repeat("a", 64), BaseSnapshotSHA256: strings.Repeat("b", 64),
		Documents: []PolicyChangeDocument{{Selector: "default", Document: "{}"}},
	}
	asset := &AssetChangeRequest{Network: "testnet", AssetID: 7}
	reference := &ReferenceChangeRequest{Name: "ops", Envelope: WitnessPublicReference{Schema: "aplane.witness-key-public.v1"}}
	for name, tc := range map[string]struct {
		req FileChangeRequest
		ok  bool
	}{
		"policies":                           {FileChangeRequest{Kind: ChangeKindPolicies, Policies: policies}, true},
		"asset":                              {FileChangeRequest{Kind: ChangeKindAsset, Asset: asset}, true},
		"policies with an asset":             {FileChangeRequest{Kind: ChangeKindPolicies, Policies: policies, Asset: asset}, false},
		"asset with policies":                {FileChangeRequest{Kind: ChangeKindAsset, Policies: policies, Asset: asset}, false},
		"policies without them":              {FileChangeRequest{Kind: ChangeKindPolicies, Asset: asset}, false},
		"asset without one":                  {FileChangeRequest{Kind: ChangeKindAsset, Policies: policies}, false},
		"asset without a network":            {FileChangeRequest{Kind: ChangeKindAsset, Asset: &AssetChangeRequest{AssetID: 7}}, false},
		"asset without an ID":                {FileChangeRequest{Kind: ChangeKindAsset, Asset: &AssetChangeRequest{Network: "testnet"}}, false},
		"reference":                          {FileChangeRequest{Kind: ChangeKindReference, Reference: reference}, true},
		"reference with an asset":            {FileChangeRequest{Kind: ChangeKindReference, Reference: reference, Asset: asset}, false},
		"reference with policies":            {FileChangeRequest{Kind: ChangeKindReference, Reference: reference, Policies: policies}, false},
		"reference without one":              {FileChangeRequest{Kind: ChangeKindReference, Asset: asset}, false},
		"policies with a reference":          {FileChangeRequest{Kind: ChangeKindPolicies, Policies: policies, Reference: reference}, false},
		"asset with a reference":             {FileChangeRequest{Kind: ChangeKindAsset, Asset: asset, Reference: reference}, false},
		"reference without a name":           {FileChangeRequest{Kind: ChangeKindReference, Reference: &ReferenceChangeRequest{}}, false},
		"reference with a 64-character name": {FileChangeRequest{Kind: ChangeKindReference, Reference: &ReferenceChangeRequest{Name: strings.Repeat("a", 64)}}, true},
		"reference with a 65-character name": {FileChangeRequest{Kind: ChangeKindReference, Reference: &ReferenceChangeRequest{Name: strings.Repeat("a", 65)}}, false},
		"another kind":                       {FileChangeRequest{Kind: "key", Asset: asset}, false},
	} {
		if err := tc.req.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v", name, err)
		}
	}
}
