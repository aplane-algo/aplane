// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package protocol

import "time"

// Change review message types: the operator's view of the changes enrolled
// clients filed for review, and the decisions on them. Reading takes
// policy.view and deciding policy.update.
const (
	MsgTypeListChanges         = "list_changes"          // Client → server: a page of the node's changes, newest first
	MsgTypeChangesList         = "changes_list"          // Server → client: the page
	MsgTypeGetChangeReview     = "get_change_review"     // Client → server: one change's review
	MsgTypeChangeReview        = "change_review"         // Server → client: the change rendered against the node now
	MsgTypeGetChangeDocument   = "get_change_document"   // Client → server: one document of an open change
	MsgTypeChangeDocument      = "change_document"       // Server → client: the document's exact text
	MsgTypeApproveChange       = "approve_change"        // Client → server: apply a pending change, naming its content digest
	MsgTypeApproveChangeResult = "approve_change_result" // Server → client: the change's outcome
	MsgTypeRejectChange        = "reject_change"         // Client → server: reject a pending change with a reason
	MsgTypeRejectChangeResult  = "reject_change_result"  // Server → client: the rejected change
)

// ChangeSummaryWire is one change without its documents.
type ChangeSummaryWire struct {
	ID                  string               `json:"id"`
	Filer               string               `json:"filer"`
	FilerLabel          string               `json:"filer_label,omitempty"`
	RequestID           string               `json:"request_id,omitempty"`
	Kind                string               `json:"kind"`
	State               string               `json:"state"`
	Keys                []string             `json:"keys"`
	Asset               *ChangeAssetWire     `json:"asset,omitempty"`
	Reference           *ChangeReferenceWire `json:"reference,omitempty"`
	ContentSHA256       string               `json:"content_sha256"`
	BasePolicySetSHA256 string               `json:"base_policy_set_sha256,omitempty"`
	BaseSnapshotSHA256  string               `json:"base_snapshot_sha256,omitempty"`
	CreatedAt           time.Time            `json:"created_at"`
	ExpiresAt           time.Time            `json:"expires_at"`
	StateChangedAt      time.Time            `json:"state_changed_at"`
	GenerationID        string               `json:"generation_id,omitempty"`
	DecidedBy           string               `json:"decided_by,omitempty"`
	Reason              string               `json:"reason,omitempty"`
	Stale               bool                 `json:"stale,omitempty"`
}

// ChangeAssetWire names an asset change's asset: the network the client
// named, the chain it named then and the asset ID, with the unit the node
// observed while the change is open.
type ChangeAssetWire struct {
	Network     string `json:"network"`
	GenesisHash string `json:"genesis_hash"`
	AssetID     uint64 `json:"asset_id"`
	UnitName    string `json:"unit_name,omitempty"`
}

// ChangeReferenceWire names a reference change's cosigner reference: the
// name it imports, and the public witness key's type and Witness Key ID.
type ChangeReferenceWire struct {
	Name         string `json:"name"`
	KeyType      string `json:"key_type"`
	WitnessKeyID string `json:"witness_key_id"`
}

type ListChangesMessage struct {
	BaseMessage
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type ChangesListMessage struct {
	BaseMessage
	Success    bool                `json:"success"`
	Changes    []ChangeSummaryWire `json:"changes"`
	NextCursor string              `json:"next_cursor,omitempty"`
	Code       string              `json:"code,omitempty"`
	Error      string              `json:"error,omitempty"`
}

type GetChangeReviewMessage struct {
	BaseMessage
	ChangeID string `json:"change_id"`
}

// ChangeDocumentReviewWire names one proposed document.
type ChangeDocumentReviewWire struct {
	Key      string `json:"key"`
	KeyLabel string `json:"key_label,omitempty"`
	SHA256   string `json:"sha256"`
	Size     int    `json:"size"`
}

// ChangeExternalSourceWire is one external source a proposed document sends
// requests to.
type ChangeExternalSourceWire struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	BaseURL     string   `json:"base_url"`
	TakesToken  bool     `json:"takes_token,omitempty"`
	TokenHeader string   `json:"token_header,omitempty"`
	TokenPrefix string   `json:"token_prefix,omitempty"`
	TLSPins     []string `json:"tls_pins,omitempty"`
}

type ChangeReviewMessage struct {
	BaseMessage
	Success                bool                       `json:"success"`
	Change                 ChangeSummaryWire          `json:"change"`
	CurrentPolicySetSHA256 string                     `json:"current_policy_set_sha256,omitempty"`
	CurrentSnapshotSHA256  string                     `json:"current_snapshot_sha256,omitempty"`
	Documents              []ChangeDocumentReviewWire `json:"documents,omitempty"`
	Errors                 []PolicyProblemWire        `json:"errors,omitempty"`
	Warnings               []PolicyProblemWire        `json:"warnings,omitempty"`
	ExternalSources        []ChangeExternalSourceWire `json:"external_sources,omitempty"`
	Asset                  *ChangeAssetReviewWire     `json:"asset,omitempty"`
	Reference              *ChangeReferenceReviewWire `json:"reference,omitempty"`
	Code                   string                     `json:"code,omitempty"`
	Error                  string                     `json:"error,omitempty"`
}

// ChangeAssetReviewWire is an open asset change's review: the chain (the
// token naming it now, empty when none does, and its genesis hash), the
// asset ID, what the node observed at filing and when, and the assets
// whose name or unit reads the same.
type ChangeAssetReviewWire struct {
	Network     string                     `json:"network,omitempty"`
	GenesisHash string                     `json:"genesis_hash"`
	AssetID     uint64                     `json:"asset_id"`
	ObservedAt  time.Time                  `json:"observed_at"`
	Observation ASAObservation             `json:"observation"`
	Collisions  []ChangeAssetCollisionWire `json:"collisions,omitempty"`
}

// ChangeReferenceReviewWire is an open reference change's review: the name
// and the public witness key it imports, with the full Witness Key ID,
// what the name holds now (name_state unused, reference with its Witness
// Key ID in name_key_id, or invalid), and the other names holding this
// Witness Key ID already.
type ChangeReferenceReviewWire struct {
	Name         string   `json:"name"`
	KeyType      string   `json:"key_type"`
	WitnessKeyID string   `json:"witness_key_id"`
	NameState    string   `json:"name_state"`
	NameKeyID    string   `json:"name_key_id,omitempty"`
	SameKeyNames []string `json:"same_key_names,omitempty"`
}

// ChangeAssetCollisionWire is an asset whose name or unit (field) reads as
// the proposed asset's: a builtin, an operator confirmation, or one another
// open change proposes (origin proposed, with its change ID).
type ChangeAssetCollisionWire struct {
	Field       string `json:"field"`
	Origin      string `json:"origin"`
	Network     string `json:"network,omitempty"`
	GenesisHash string `json:"genesis_hash"`
	AssetID     uint64 `json:"asset_id"`
	Change      string `json:"change,omitempty"`
}

type GetChangeDocumentMessage struct {
	BaseMessage
	ChangeID string `json:"change_id"`
	Key      string `json:"key"`
}

type ChangeDocumentMessage struct {
	BaseMessage
	Success  bool   `json:"success"`
	Key      string `json:"key,omitempty"`
	Document string `json:"document,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Code     string `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
}

// ApproveChangeMessage applies a pending change. ContentSHA256 is the
// digest the review showed; a change whose content differs is refused.
type ApproveChangeMessage struct {
	BaseMessage
	ChangeID      string `json:"change_id"`
	ContentSHA256 string `json:"content_sha256"`
}

type ApproveChangeResultMessage struct {
	BaseMessage
	Success         bool              `json:"success"`
	Change          ChangeSummaryWire `json:"change"`
	GenerationID    string            `json:"generation_id,omitempty"`
	PolicySetSHA256 string            `json:"policy_set_sha256,omitempty"`
	CommitUncertain bool              `json:"commit_uncertain,omitempty"`
	ReceiptError    string            `json:"receipt_error,omitempty"`
	Code            string            `json:"code,omitempty"`
	Error           string            `json:"error,omitempty"`
}

// RejectChangeMessage rejects a pending change. Reason, at most 256 bytes,
// is public: the client that filed the change reads it.
type RejectChangeMessage struct {
	BaseMessage
	ChangeID string `json:"change_id"`
	Reason   string `json:"reason,omitempty"`
}

type RejectChangeResultMessage struct {
	BaseMessage
	Success bool              `json:"success"`
	Change  ChangeSummaryWire `json:"change"`
	Code    string            `json:"code,omitempty"`
	Error   string            `json:"error,omitempty"`
}
