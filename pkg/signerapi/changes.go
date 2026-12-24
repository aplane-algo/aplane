// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerapi

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Change kinds: what a change proposes.
const (
	// ChangeKindPolicies replaces policy documents.
	ChangeKindPolicies = "policies"
	// ChangeKindAsset adds an asset to the node's ASA set.
	ChangeKindAsset = "asset"
	// ChangeKindReference imports a cosigner reference: a name for a
	// cosigner's public witness key.
	ChangeKindReference = "reference"
)

// Change states. A change is open while pending or applying; every other
// state is a receipt the node keeps for a while.
const (
	ChangeStatePending   = "pending"
	ChangeStateApplying  = "applying"
	ChangeStateApplied   = "applied"
	ChangeStateFailed    = "failed"
	ChangeStateUnknown   = "unknown"
	ChangeStateRejected  = "rejected"
	ChangeStateWithdrawn = "withdrawn"
	ChangeStateExpired   = "expired"
	ChangeStateStale     = "stale"
	ChangeStateRevoked   = "revoked"
)

const (
	// maxChangeRequestIDLength bounds a change's request ID.
	maxChangeRequestIDLength = 128
	// maxChangeDocuments bounds the documents one change names.
	maxChangeDocuments = 64
	// maxReferenceNameLength bounds the name a reference change proposes;
	// an operator's own import has no such bound.
	maxReferenceNameLength = 64
)

// PolicyChangeDocument is one proposed policy document: an aplane.policy.v1
// document for a selector, "default" for the node default.
type PolicyChangeDocument struct {
	Selector string `json:"selector"`
	Document string `json:"document"`
}

// PolicyChangeContent is a policies change: documents to put in place of
// the current ones, written against the base the client read from
// GET /policy/context.
type PolicyChangeContent struct {
	BasePolicySetSHA256 string                 `json:"base_policy_set_sha256"`
	BaseSnapshotSHA256  string                 `json:"base_snapshot_sha256"`
	Documents           []PolicyChangeDocument `json:"documents"`
}

// AssetChangeRequest names the asset an asset change adds: a network the
// node maps to a chain, and the asset's ID there. The node reads the asset
// from its own algod; it never takes an observation from a client.
type AssetChangeRequest struct {
	Network string `json:"network"`
	AssetID uint64 `json:"asset_id"`
}

// WitnessPublicReference is a cosigner's public witness key, as
// `apadmin cosigner export` writes it: the schema
// aplane.witness-key-public.v1, the key type, the Witness Key ID the type
// and key derive, and the public key in lowercase hex. The node checks the
// ID against the key.
type WitnessPublicReference struct {
	Schema       string `json:"schema"`
	KeyType      string `json:"key_type"`
	WitnessKeyID string `json:"witness_key_id"`
	PublicKeyHex string `json:"public_key_hex"`
}

// ReferenceChangeRequest names the cosigner reference a reference change
// imports: a name the node does not use, already in its canonical form
// (lowercase letters, digits, '.', '-' and '_', at most 64 characters), and
// the cosigner's public witness key.
type ReferenceChangeRequest struct {
	Name     string                 `json:"name"`
	Envelope WitnessPublicReference `json:"envelope"`
}

// FileChangeRequest is the request payload for POST /changes. It holds
// exactly the content its kind names: Policies for ChangeKindPolicies,
// Asset for ChangeKindAsset, Reference for ChangeKindReference.
type FileChangeRequest struct {
	// RequestID, when set, makes the filing idempotent: a retry with the
	// same ID and content returns the change it filed, and one with other
	// content is refused with ErrCodeChangeConflict. An asset change's
	// content is its network's chain and its asset ID.
	RequestID string                  `json:"request_id,omitempty"`
	Kind      string                  `json:"kind"`
	Policies  *PolicyChangeContent    `json:"policies,omitempty"`
	Asset     *AssetChangeRequest     `json:"asset,omitempty"`
	Reference *ReferenceChangeRequest `json:"reference,omitempty"`
}

// Validate checks the request's shape.
func (r FileChangeRequest) Validate() error {
	if len(r.RequestID) > maxChangeRequestIDLength {
		return fmt.Errorf("request_id is at most %d characters", maxChangeRequestIDLength)
	}
	for _, c := range r.RequestID {
		if !isRequestIDChar(c) {
			return errors.New("request_id may hold only A-Z a-z 0-9 . _ : -")
		}
	}
	switch r.Kind {
	case ChangeKindPolicies:
		if r.Asset != nil || r.Reference != nil {
			return errors.New("a policies change has no asset or reference")
		}
		return r.Policies.validate()
	case ChangeKindAsset:
		switch {
		case r.Policies != nil || r.Reference != nil:
			return errors.New("an asset change has no policies or reference")
		case r.Asset == nil:
			return errors.New("asset is required")
		}
		return AssetLookupRequest(*r.Asset).Validate()
	case ChangeKindReference:
		switch {
		case r.Policies != nil || r.Asset != nil:
			return errors.New("a reference change has no policies or asset")
		case r.Reference == nil:
			return errors.New("reference is required")
		}
		return r.Reference.validate()
	}
	return fmt.Errorf("kind must be %q, %q or %q", ChangeKindPolicies, ChangeKindAsset, ChangeKindReference)
}

// validate checks the name's length; the node checks its form, and parses
// the envelope, its Witness Key ID checked against its key.
func (r *ReferenceChangeRequest) validate() error {
	if r.Name == "" || len(r.Name) > maxReferenceNameLength {
		return fmt.Errorf("reference name is 1 to %d characters", maxReferenceNameLength)
	}
	return nil
}

func (c *PolicyChangeContent) validate() error {
	if c == nil {
		return errors.New("policies is required")
	}
	if !isSHA256Hex(c.BasePolicySetSHA256) || !isSHA256Hex(c.BaseSnapshotSHA256) {
		return errors.New("base_policy_set_sha256 and base_snapshot_sha256 must be SHA-256 digests in hex")
	}
	if len(c.Documents) == 0 || len(c.Documents) > maxChangeDocuments {
		return fmt.Errorf("documents names 1 to %d documents", maxChangeDocuments)
	}
	seen := map[string]bool{}
	for _, doc := range c.Documents {
		if doc.Selector == "" {
			return errors.New("every document names its selector")
		}
		if seen[doc.Selector] {
			return fmt.Errorf("the document for %s is listed twice", doc.Selector)
		}
		seen[doc.Selector] = true
	}
	return nil
}

func isRequestIDChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '.' || c == '_' || c == ':' || c == '-'
}

func isSHA256Hex(s string) bool {
	digest, err := hex.DecodeString(s)
	return err == nil && len(digest) == 32
}

// Change is one of the client's changes: a proposal or the receipt of one.
type Change struct {
	ID        string `json:"id"`
	RequestID string `json:"request_id,omitempty"`
	Kind      string `json:"kind"`
	// State is one of the ChangeState values.
	State string `json:"state"`
	// Selectors are the keys a policies change names, sorted; none for
	// another kind.
	Selectors []string `json:"selectors"`
	// ContentSHA256 is the digest the operator's approval names.
	ContentSHA256  string    `json:"content_sha256"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	StateChangedAt time.Time `json:"state_changed_at"`
	// Stale reports a pending change whose base the node has moved from:
	// the operator cannot approve it. File a new one against the new base.
	Stale bool `json:"stale,omitempty"`
	// GenerationID is the store generation an applied change committed.
	GenerationID string `json:"generation_id,omitempty"`
	// Reason is a rejection's reason, or why an application failed.
	Reason string `json:"reason,omitempty"`
	// Policies is an open policies change's content, on GET /changes/{id}
	// only.
	Policies *PolicyChangeContent `json:"policies,omitempty"`
	// Asset names an asset change's asset, receipts included.
	Asset *AssetChange `json:"asset,omitempty"`
	// Reference names a reference change's reference, receipts included.
	Reference *ReferenceChange `json:"reference,omitempty"`
}

// ReferenceChange is the cosigner reference a reference change imports: its
// name, key type and Witness Key ID. While the change is open,
// GET /changes/{id} adds the public key.
type ReferenceChange struct {
	Name         string `json:"name"`
	KeyType      string `json:"key_type"`
	WitnessKeyID string `json:"witness_key_id"`
	PublicKeyHex string `json:"public_key_hex,omitempty"`
}

// AssetChange is the asset an asset change adds: the network the client
// named, the chain it named then, and the asset ID. While the change is
// open, GET /changes/{id} adds what the node's algod reported of the asset
// at filing, which is what an approval reads again and must find
// unchanged.
type AssetChange struct {
	Network     string            `json:"network"`
	GenesisHash string            `json:"genesis_hash"`
	AssetID     uint64            `json:"asset_id"`
	ObservedAt  time.Time         `json:"observed_at,omitzero"`
	Observation *AssetObservation `json:"observation,omitempty"`
}

// ChangeResponse is the response from POST /changes, GET /changes/{id} and
// DELETE /changes/{id}.
type ChangeResponse struct {
	Change Change `json:"change"`
	// Replayed reports a filing whose request ID returned the change it
	// filed before.
	Replayed bool `json:"replayed,omitempty"`
}

// ChangeListResponse is the response from GET /changes: a page of the
// client's changes, newest first. NextCursor, when set, reads the next page.
type ChangeListResponse struct {
	Changes    []Change `json:"changes"`
	NextCursor string   `json:"next_cursor,omitempty"`
}
