// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerapi

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// ChangeKindPolicies is the change kind that replaces policy documents.
const ChangeKindPolicies = "policies"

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
)

// PolicyChangeDocument is one proposed policy document: an aplane.policy.v1
// document for a selector, "default" for the node default.
type PolicyChangeDocument struct {
	Selector string `json:"selector"`
	Document string `json:"document"`
}

// PolicyChangeContent is a policies change: documents to put in place of
// the current ones, written against the base the agent read from
// GET /policy/context.
type PolicyChangeContent struct {
	BasePolicySetSHA256 string                 `json:"base_policy_set_sha256"`
	BaseSnapshotSHA256  string                 `json:"base_snapshot_sha256"`
	Documents           []PolicyChangeDocument `json:"documents"`
}

// FileChangeRequest is the request payload for POST /changes.
type FileChangeRequest struct {
	// RequestID, when set, makes the filing idempotent: a retry with the
	// same ID and content returns the change it filed, and one with other
	// content is refused with ErrCodeChangeConflict.
	RequestID string               `json:"request_id,omitempty"`
	Kind      string               `json:"kind"`
	Policies  *PolicyChangeContent `json:"policies"`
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
	if r.Kind != ChangeKindPolicies {
		return fmt.Errorf("kind must be %q", ChangeKindPolicies)
	}
	if r.Policies == nil {
		return errors.New("policies is required")
	}
	if !isSHA256Hex(r.Policies.BasePolicySetSHA256) || !isSHA256Hex(r.Policies.BaseSnapshotSHA256) {
		return errors.New("base_policy_set_sha256 and base_snapshot_sha256 must be SHA-256 digests in hex")
	}
	if len(r.Policies.Documents) == 0 || len(r.Policies.Documents) > maxChangeDocuments {
		return fmt.Errorf("documents names 1 to %d documents", maxChangeDocuments)
	}
	seen := map[string]bool{}
	for _, doc := range r.Policies.Documents {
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

// Change is one of the agent's changes: a proposal or the receipt of one.
type Change struct {
	ID        string `json:"id"`
	RequestID string `json:"request_id,omitempty"`
	Kind      string `json:"kind"`
	// State is one of the ChangeState values.
	State string `json:"state"`
	// Selectors are the keys the change names, sorted.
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
	// Policies is an open change's content, on GET /changes/{id} only.
	Policies *PolicyChangeContent `json:"policies,omitempty"`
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
// agent's changes, newest first. NextCursor, when set, reads the next page.
type ChangeListResponse struct {
	Changes    []Change `json:"changes"`
	NextCursor string   `json:"next_cursor,omitempty"`
}
