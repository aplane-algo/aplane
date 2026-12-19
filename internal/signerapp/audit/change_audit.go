// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package audit

import (
	"context"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
)

// Change queue transitions. Every entry names the change, its filer as the
// requester, its target (the selectors a policies change names, or an
// asset change's network, genesis hash and asset ID) and its content
// digest, never a document or an observation. An approval writes a durable CHANGE_APPLY_INTENT before its
// commit, with the change's operation ID, which the generation it mints
// records, and the generation current when it was reserved; its outcome is
// CHANGE_APPLIED with the generation, or CHANGE_APPLY_FAILED or
// CHANGE_APPLY_UNKNOWN with the reason, or CHANGE_RELEASED when the node
// refused the approval before committing and the change is pending again.
// A crash between the two leaves an intent the next unlock resolves,
// recording the outcome then. Every other transition is one entry, best
// effort: the queue's receipt is its record.
//
// A change filed under agent_changes direct is filed already reserved, its
// agent deciding it, so it has no CHANGE_FILED: its entries are the intent
// and then the outcome, or CHANGE_APPLY_FAILED alone when the node refused
// it before the intent. An outcome the queue could not record is entered
// once a later resolution records it. Every entry of a decided change
// names its decider as the approver and the mode it was decided under,
// which the queue records with it: direct for a change filed under direct,
// review for one the operator decided.

// LogChangeApplyIntentDurable records an approved change before its commit.
func (a *AuditLogger) LogChangeApplyIntentDurable(ctx context.Context, rec changequeue.Record) error {
	entry := changeEntry(ctx, rec)
	entry.Event, entry.Outcome = AuditChangeApplyIntent, "requested"
	if rec.Policies != nil {
		entry.BasePolicySetSHA256 = rec.Policies.BasePolicySetSHA256
		entry.ExpectedSnapshotSHA256 = rec.Policies.BaseSnapshotSHA256
	}
	return a.logDurable(entry)
}

// LogChangeReleased records a reserved change the node returned to pending,
// its approval refused before any commit, with the refusal's code and
// reason.
func (a *AuditLogger) LogChangeReleased(ctx context.Context, rec changequeue.Record, code, reason string) {
	entry := changeEntry(ctx, rec)
	entry.Event, entry.Outcome = AuditChangeReleased, "released"
	entry.ResultCode = code
	entry.Reason = boundText(reason, maxAuditReason)
	a.Log(entry)
}

// LogChange records the transition that put rec in its state, with the code
// and reason of an application that failed.
func (a *AuditLogger) LogChange(ctx context.Context, rec changequeue.Record, code, reason string) {
	entry := changeEntry(ctx, rec)
	switch rec.State {
	case changequeue.StatePending:
		entry.Event, entry.Outcome = AuditChangeFiled, "filed"
		if rec.Policies != nil {
			entry.BasePolicySetSHA256 = rec.Policies.BasePolicySetSHA256
			entry.ExpectedSnapshotSHA256 = rec.Policies.BaseSnapshotSHA256
		}
	case changequeue.StateWithdrawn:
		entry.Event, entry.Outcome = AuditChangeWithdrawn, "withdrawn"
	case changequeue.StateRejected:
		entry.Event, entry.Outcome = AuditChangeRejected, "rejected"
	case changequeue.StateExpired:
		entry.Event, entry.Outcome = AuditChangeExpired, "expired"
	case changequeue.StateStale:
		entry.Event, entry.Outcome = AuditChangeStale, "stale"
	case changequeue.StateRevoked:
		entry.Event, entry.Outcome = AuditChangeRevoked, "revoked"
	case changequeue.StateApplied:
		entry.Event, entry.Outcome = AuditChangeApplied, "applied"
	case changequeue.StateFailed:
		entry.Event, entry.Outcome = AuditChangeApplyFailed, "failed"
	case changequeue.StateUnknown:
		entry.Event, entry.Outcome = AuditChangeApplyUnknown, "unknown"
	default:
		return
	}
	entry.ResultCode = code
	if reason != "" {
		entry.Reason = boundText(reason, maxAuditReason)
	}
	a.Log(entry)
}

func changeEntry(ctx context.Context, rec changequeue.Record) AuditEntry {
	entry := contextAuditFields(ctx)
	entry.RequesterPrincipal = rec.Filer
	entry.ChangeID = rec.ID
	entry.ContentSHA256 = rec.ContentSHA256
	entry.OperationID = rec.OperationID
	entry.PolicyUpdates = rec.Keys
	if a := rec.Asset; a != nil {
		entry.Network, entry.GenesisHash, entry.AssetID = a.Network, a.GenesisHash, a.AssetID
	}
	if r := rec.Reference; r != nil {
		entry.CosignerName, entry.WitnessKeyID = r.Name, r.WitnessKeyID
	}
	entry.ParentGenerationID = rec.ReservedGenerationID
	entry.GenerationID = rec.GenerationID
	entry.Reason = rec.Reason
	if rec.DecidedBy != "" {
		entry.ApproverPrincipal = rec.DecidedBy
		entry.AgentChanges = adminproto.AgentChangesReview
		if rec.Direct {
			entry.AgentChanges = adminproto.AgentChangesDirect
		}
	}
	return entry
}
