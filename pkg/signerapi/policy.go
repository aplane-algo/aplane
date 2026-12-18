// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerapi

import "errors"

// Where a governing policy document comes from.
const (
	// PolicySourceOwn: the key has a policy document of its own.
	PolicySourceOwn = "own"
	// PolicySourceDefault: the node default governs it.
	PolicySourceDefault = "default"
)

// PolicyNetwork is one network token the node maps to a chain.
type PolicyNetwork struct {
	Network     string `json:"network"`
	GenesisHash string `json:"genesis_hash"`
}

// PolicyAsset is one entry of the node's ASA set, built in or added by the
// operator.
type PolicyAsset struct {
	// Network is the token that names the asset's chain on this node now,
	// empty when no token does.
	Network     string `json:"network,omitempty"`
	GenesisHash string `json:"genesis_hash"`
	AssetID     uint64 `json:"asset_id"`
	Name        string `json:"name"`
	UnitName    string `json:"unit_name"`
	Decimals    uint64 `json:"decimals"`
	// Origin is "builtin" or "operator".
	Origin string `json:"origin"`
}

// PolicyContextResponse is the response from GET /policy/context: the
// context the node evaluates policy in, and the digests a change names as
// the base it was written against. The three digests are read together.
type PolicyContextResponse struct {
	NodeRole        string          `json:"node_role"`
	RulesVersion    int             `json:"rules_version"`
	Networks        []PolicyNetwork `json:"networks"`
	Assets          []PolicyAsset   `json:"assets"`
	ContextSHA256   string          `json:"context_sha256"`
	PolicySetSHA256 string          `json:"policy_set_sha256"`
	SnapshotSHA256  string          `json:"snapshot_sha256"`
}

// PolicyDocumentResponse is the response from GET /policy/default and
// GET /policy/keys/{selector}: the document that governs, exactly as stored.
type PolicyDocumentResponse struct {
	// Selector is the key read, or "default" for the node default.
	Selector string `json:"selector"`
	// Source is PolicySourceOwn or PolicySourceDefault.
	Source string `json:"source"`
	// Document is the aplane.policy.v1 document's exact bytes; SHA256 is
	// their digest.
	Document string `json:"document"`
	SHA256   string `json:"sha256"`
	// SnapshotSHA256 is the node's policy snapshot the document was read
	// at. A read that names a snapshot is refused with
	// ErrCodePolicySnapshotChanged when the node has moved on.
	SnapshotSHA256 string `json:"snapshot_sha256"`
}

// AssetLookupRequest is the request payload for POST /assets/lookup.
type AssetLookupRequest struct {
	Network string `json:"network"`
	AssetID uint64 `json:"asset_id"`
}

// Validate checks the request's shape.
func (r AssetLookupRequest) Validate() error {
	if r.Network == "" {
		return errors.New("network is required")
	}
	if r.AssetID == 0 {
		return errors.New("asset_id is required")
	}
	return nil
}

// AssetObservation is what the node's own algod reports for an asset. The
// node never takes one back from a caller: adding the asset reads it again.
type AssetObservation struct {
	Network     string `json:"network"`
	GenesisHash string `json:"genesis_hash"`
	AssetID     uint64 `json:"asset_id"`
	Name        string `json:"name"`
	UnitName    string `json:"unit_name"`
	Decimals    uint64 `json:"decimals"`
	// Total is the asset's total supply in base units, a decimal string:
	// totals reach 2^64-1, past what a JSON number keeps exactly.
	Total         string `json:"total"`
	DefaultFrozen bool   `json:"default_frozen"`
	URL           string `json:"url,omitempty"`
	Creator       string `json:"creator"`
	Manager       string `json:"manager,omitempty"`
	Reserve       string `json:"reserve,omitempty"`
	Freeze        string `json:"freeze,omitempty"`
	Clawback      string `json:"clawback,omitempty"`
}

// AssetLookupResponse is the response from POST /assets/lookup: one
// observation of an asset the node's ASA set could add.
type AssetLookupResponse struct {
	Asset AssetObservation `json:"asset"`
}
