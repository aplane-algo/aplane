// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package changequeue

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

type document struct {
	SchemaVersion int         `json:"schema_version"`
	Changes       []recordDoc `json:"changes"`
}

type recordDoc struct {
	ID                   string           `json:"id"`
	Filer                string           `json:"filer"`
	RequestID            string           `json:"request_id,omitempty"`
	Kind                 Kind             `json:"kind"`
	Keys                 []string         `json:"keys,omitempty"`
	CreatedAt            time.Time        `json:"created_at"`
	ExpiresAt            time.Time        `json:"expires_at"`
	State                State            `json:"state"`
	StateChangedAt       time.Time        `json:"state_changed_at"`
	Policies             *PolicyChange    `json:"policies,omitempty"`
	Asset                *AssetChange     `json:"asset,omitempty"`
	Reference            *ReferenceChange `json:"reference,omitempty"`
	ContentSHA256        string           `json:"content_sha256"`
	OperationID          string           `json:"operation_id"`
	ReservedGenerationID string           `json:"reserved_generation_id,omitempty"`
	GenerationID         string           `json:"generation_id,omitempty"`
	DecidedBy            string           `json:"decided_by,omitempty"`
	Direct               bool             `json:"direct,omitempty"`
	Reason               string           `json:"reason,omitempty"`
}

// Parse validates data as a complete queue. Empty data is an empty queue.
// Records are kept as written: Advance applies the passage of time.
func Parse(data []byte) (*Queue, error) {
	q := &Queue{}
	if len(bytes.TrimSpace(data)) == 0 {
		return q, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var doc document
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("change queue: %w", err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("change queue: trailing data after the document")
	}
	if doc.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("change queue: schema_version = %d, want %d", doc.SchemaVersion, SchemaVersion)
	}
	ids := map[string]bool{}
	requests := map[[2]string]bool{}
	for i, raw := range doc.Changes {
		rec := Record(raw)
		if err := validateRecord(rec); err != nil {
			return nil, fmt.Errorf("change queue: change %d: %w", i+1, err)
		}
		if ids[rec.ID] {
			return nil, fmt.Errorf("change queue: change %d: duplicate ID %s", i+1, rec.ID)
		}
		ids[rec.ID] = true
		if rec.RequestID != "" {
			request := [2]string{rec.Filer, rec.RequestID}
			if requests[request] {
				return nil, fmt.Errorf("change queue: change %d: the filer's request ID is used twice", i+1)
			}
			requests[request] = true
		}
		q.records = append(q.records, rec.clone())
	}
	q.sortRecords()
	return q, nil
}

func validateRecord(rec Record) error {
	switch {
	case !ValidID(rec.ID):
		return fmt.Errorf("invalid ID %q", rec.ID)
	case rec.Filer == "":
		return fmt.Errorf("the filer is required")
	case !ValidRequestID(rec.RequestID):
		return fmt.Errorf("invalid request ID")
	case !rec.State.Known():
		return fmt.Errorf("unknown state %q", rec.State)
	case rec.CreatedAt.IsZero() || rec.StateChangedAt.IsZero():
		return fmt.Errorf("created_at and state_changed_at are required")
	case !rec.ExpiresAt.After(rec.CreatedAt):
		return fmt.Errorf("expires_at must follow created_at")
	case rec.OperationID != OperationIDFor(rec.ID):
		return fmt.Errorf("operation_id must be %s", OperationIDFor(rec.ID))
	case !validDigest(rec.ContentSHA256):
		return fmt.Errorf("content_sha256 must be SHA-256 hex")
	}
	if err := validateRecordContent(rec); err != nil {
		return err
	}
	return validateOutcome(rec)
}

// validateRecordContent checks a record's content against its kind and
// state: a policies change names its keys, and an open change's content
// is the content its digest names.
func validateRecordContent(rec Record) error {
	if err := validateContent(rec.Kind, rec.Policies, rec.Asset, rec.Reference, rec.State.Open()); err != nil {
		return err
	}
	switch {
	case rec.Kind != KindPolicies && rec.Keys != nil:
		return fmt.Errorf("a %s change names no keys", rec.Kind)
	case rec.Kind == KindPolicies && (len(rec.Keys) == 0 || !slices.IsSorted(rec.Keys) || len(slices.Compact(slices.Clone(rec.Keys))) != len(rec.Keys)):
		return fmt.Errorf("keys must be sorted, unique and not empty")
	case rec.Policies != nil && !slices.Equal(policyKeys(*rec.Policies), rec.Keys):
		return fmt.Errorf("keys do not match the documents")
	case rec.State.Open() && contentDigest(rec.Kind, rec.Policies, rec.Asset, rec.Reference) != rec.ContentSHA256:
		return fmt.Errorf("content_sha256 does not match the content")
	}
	return nil
}

// validateOutcome checks the generations a record names against its state
// and kind: a change whose application mints a generation names the one it
// was reserved at from its reservation on, and an applied one the one it
// minted; a reference, which mints none, names neither. A direct change is
// reserved from its filing on, its filer the decider, and an applying
// change its filer decided is marked direct: unmarked, its refusal would
// return it to pending, and it would read as the operator's decision.
func validateOutcome(rec Record) error {
	reserved := rec.State == StateApplying || rec.State == StateApplied ||
		rec.State == StateFailed || rec.State == StateUnknown
	minted := rec.Kind.MintsGeneration()
	switch {
	case !minted && (rec.ReservedGenerationID != "" || rec.GenerationID != ""):
		return fmt.Errorf("a %s change records no generation", rec.Kind)
	case minted && reserved && rec.ReservedGenerationID == "":
		return fmt.Errorf("a %s change records its reserved generation", rec.State)
	case !reserved && rec.ReservedGenerationID != "":
		return fmt.Errorf("a %s change was never reserved", rec.State)
	case minted && rec.State == StateApplied && rec.GenerationID == "":
		return fmt.Errorf("an applied change records its generation")
	case rec.State != StateApplied && rec.GenerationID != "":
		return fmt.Errorf("only an applied change records a generation")
	case len(rec.Reason) > MaxReasonBytes:
		return fmt.Errorf("reason is longer than %d bytes", MaxReasonBytes)
	case rec.Direct && (!reserved || rec.DecidedBy != rec.Filer):
		return fmt.Errorf("a direct change is reserved, its filer the decider")
	case rec.State == StateApplying && rec.DecidedBy == rec.Filer && !rec.Direct:
		return fmt.Errorf("an applying change its filer decided is marked direct")
	}
	return nil
}

// Marshal renders the queue as its on-disk document.
func (q *Queue) Marshal() []byte {
	doc := document{SchemaVersion: SchemaVersion, Changes: []recordDoc{}}
	for _, rec := range q.Records() {
		rec.CreatedAt = rec.CreatedAt.UTC()
		rec.ExpiresAt = rec.ExpiresAt.UTC()
		rec.StateChangedAt = rec.StateChangedAt.UTC()
		if rec.Asset != nil {
			rec.Asset.ObservedAt = rec.Asset.ObservedAt.UTC()
		}
		doc.Changes = append(doc.Changes, recordDoc(rec))
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		// Only our own fixed types are marshaled.
		panic(err)
	}
	return append(data, '\n')
}
