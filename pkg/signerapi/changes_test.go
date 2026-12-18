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
	for name, tc := range map[string]struct {
		req FileChangeRequest
		ok  bool
	}{
		"policies":                {FileChangeRequest{Kind: ChangeKindPolicies, Policies: policies}, true},
		"asset":                   {FileChangeRequest{Kind: ChangeKindAsset, Asset: asset}, true},
		"policies with an asset":  {FileChangeRequest{Kind: ChangeKindPolicies, Policies: policies, Asset: asset}, false},
		"asset with policies":     {FileChangeRequest{Kind: ChangeKindAsset, Policies: policies, Asset: asset}, false},
		"policies without them":   {FileChangeRequest{Kind: ChangeKindPolicies, Asset: asset}, false},
		"asset without one":       {FileChangeRequest{Kind: ChangeKindAsset, Policies: policies}, false},
		"asset without a network": {FileChangeRequest{Kind: ChangeKindAsset, Asset: &AssetChangeRequest{AssetID: 7}}, false},
		"asset without an ID":     {FileChangeRequest{Kind: ChangeKindAsset, Asset: &AssetChangeRequest{Network: "testnet"}}, false},
		"another kind":            {FileChangeRequest{Kind: "reference", Asset: asset}, false},
	} {
		if err := tc.req.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v", name, err)
		}
	}
}
