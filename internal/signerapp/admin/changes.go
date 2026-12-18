// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/policyapply"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

const (
	defaultChangePage = 50
	maxChangePage     = 100
)

// ChangeAudit records the change queue's transitions.
type ChangeAudit interface {
	// LogChangeApplyIntentDurable records an approved change, reserved for
	// application, before its commit; a failure refuses the commit.
	LogChangeApplyIntentDurable(ctx context.Context, rec changequeue.Record) error
	// LogChange records the transition that put rec in its state, with the
	// code and reason of an application that failed.
	LogChange(ctx context.Context, rec changequeue.Record, code, reason string)
	// LogChangeReleased records a reserved change returned to pending, its
	// approval refused by the node before any commit.
	LogChangeReleased(ctx context.Context, rec changequeue.Record, code, reason string)
}

// KeyOwnership reports whether the node holds selector, and whether
// identity may act on its policy: an agent only on keys it generated, whose
// recorded generated_by is the agent's principal; any other caller on any
// held key. /keys names every key's generator, so the answer reveals
// nothing.
func KeyOwnership(ir *productruntime.Runtime, identity *auth.Identity, selector string) (held, owned bool) {
	metadata, held := ir.KeyIndexSnapshot().KeyMetadata[selector]
	if !held {
		return false, false
	}
	return true, identity.Role != auth.RoleAgent || metadata.GeneratedBy == identity.ID
}

// FileChange files an agent's proposal for the operator's review. Under the
// store mutation lock it admits the caller (unlocked, not in recovery, its
// connection not revoked, its key still enrolled), returns the change a
// repeated request ID filed, and otherwise judges the proposal: every key
// the node default or one the caller generated, the base the node's
// current one, the documents valid, and the change not a no-op. Pending
// changes whose base the node has moved from are marked stale first, so a
// stale proposal never blocks a fresh one. A filing written but not durable
// fails with its change, and a retry with the same request ID returns it
// once the queue is durable, whatever the node's policy is by then. Under
// agent_changes direct, a proposal still waits for review.
func (s Service) FileChange(ctx context.Context, req adminproto.FileChangeRequest) adminproto.ChangeResult {
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return changeFailure(protocol.ErrCodeInternal, "request has no identity")
	}
	// The HTTP request was validated where it entered; the queue enforces
	// the same shape again as its own invariant, whoever calls it.
	change := changequeue.PolicyChange{
		BasePolicySetSHA256: req.BasePolicySetSHA256,
		BaseSnapshotSHA256:  req.BaseSnapshotSHA256,
	}
	for _, doc := range req.Documents {
		change.Documents = append(change.Documents, changequeue.PolicyDocument{Key: doc.Key, Document: doc.Document})
	}
	var result adminproto.ChangeResult
	_ = s.Deps.WithStoreMutation(func() error {
		result = s.fileChangeLocked(ctx, identity, req.RequestID, changequeue.Kind(req.Kind), change)
		return nil
	})
	return result
}

func (s Service) fileChangeLocked(ctx context.Context, identity *auth.Identity, requestID string, kind changequeue.Kind, change changequeue.PolicyChange) adminproto.ChangeResult {
	if refusal := s.admitAgentLocked(identity); refusal != nil {
		return *refusal
	}
	now := s.now()
	digest := changequeue.ContentDigest(kind, change)
	if replay, done := s.replayFilingLocked(identity.ID, requestID, digest, now); done {
		return replay
	}
	if refusal := s.checkProposal(identity, change); refusal != nil {
		return *refusal
	}
	base, err := s.currentBase()
	if err != nil {
		return changeFailure(protocol.ResultCodePolicyUnavailable, "the node's policy cannot be read now")
	}
	var filed changequeue.Record
	var stale []changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		q, stale = markStale(q, base, now)
		next, rec, err := q.File(changequeue.Filing{
			ID: changequeue.NewID(), Filer: identity.ID, RequestID: requestID,
			Kind: kind, Policies: change,
		}, now)
		filed = rec
		return next, err
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		return changeQueueFailure(err)
	}
	s.logChanges(expired, stale)
	s.logChange(ctx, filed, "", "")
	if err != nil {
		result := changeFailure(protocol.ResultCodeChangeNotDurable, "the change was filed but is not yet durable; retry with the same request ID")
		result.Change = changeSummary(filed, base, "")
		return result
	}
	return adminproto.ChangeResult{Success: true, Change: changeSummary(filed, base, "")}
}

// replayFilingLocked answers a retried filing with the change its request
// ID filed; done is false when the request ID is new. The queue is read
// through an update, which first writes again a queue an earlier write left
// not durable, so a replay answers only once its change is durable.
func (s Service) replayFilingLocked(filer, requestID, digest string, now time.Time) (result adminproto.ChangeResult, done bool) {
	if requestID == "" {
		return adminproto.ChangeResult{}, false
	}
	var rec changequeue.Record
	var found bool
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		var err error
		rec, found, err = q.Replay(filer, requestID, digest)
		return q, err
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		return changeQueueFailure(err), true
	}
	s.logChanges(expired)
	switch {
	case !found:
		return adminproto.ChangeResult{}, false
	case err != nil:
		result = changeFailure(protocol.ResultCodeChangeNotDurable, "the change was filed but is not yet durable; retry with the same request ID")
		result.Change = changeSummary(rec, policyBase{}, "")
		return result, true
	}
	base, _ := s.currentBase()
	return adminproto.ChangeResult{Success: true, Replayed: true, Change: changeSummary(rec, base, "")}, true
}

// checkProposal judges a proposal against the node's current policy, with
// the store mutation lock held: every key the default or one the caller
// generated, the base current, the documents valid, and a change.
func (s Service) checkProposal(identity *auth.Identity, change changequeue.PolicyChange) *adminproto.ChangeResult {
	docs := make([]adminproto.PolicyDocument, 0, len(change.Documents))
	for _, doc := range change.Documents {
		if doc.Key != policy.DefaultKey {
			held, owned := KeyOwnership(s.Runtime, identity, doc.Key)
			if !held {
				refusal := changeFailure(protocol.ResultCodeNotFound, fmt.Sprintf("the node holds no key %s", doc.Key))
				return &refusal
			}
			if !owned {
				refusal := changeFailure(protocol.ResultCodeChangeKeyNotOwned, fmt.Sprintf("an agent proposes policy only for the default and keys it generated, not %s", doc.Key))
				return &refusal
			}
		}
		docs = append(docs, adminproto.PolicyDocument{Key: doc.Key, Document: doc.Document})
	}
	current, set := s.Runtime.PolicyState()
	if current == nil {
		refusal := changeFailure(protocol.ResultCodePolicyUnavailable, "the node's policy cannot be read now")
		return &refusal
	}
	env := s.policyEnv(nil)
	env.ASASet = set
	_, snapshot, err := policyapply.Snapshot(env, current)
	if err != nil {
		refusal := changeFailure(protocol.ResultCodePolicyContextUnavailable, "the node's policy context cannot be read now")
		return &refusal
	}
	if !strings.EqualFold(change.BasePolicySetSHA256, current.SetSHA256()) || !strings.EqualFold(change.BaseSnapshotSHA256, snapshot) {
		refusal := changeFailure(protocol.ResultCodePolicySnapshotChanged, "the node's policy or its context changed since the base; read it again")
		return &refusal
	}
	candidate, problems, err := policyapply.Candidate(env, current, docs, nil)
	if err != nil {
		refusal := changeFailure(policyapply.Code(err, protocol.ResultCodeInvalidPolicyRequest), err.Error())
		return &refusal
	}
	if len(problems) > 0 {
		bounded, note := policyapply.BoundProblems(problems, nil)
		refusal := changeFailure(protocol.ResultCodePolicyValidationFailed, "policy documents are invalid")
		refusal.Problems = append(bounded, note...)
		return &refusal
	}
	if candidate.SetSHA256() == current.SetSHA256() {
		refusal := changeFailure(protocol.ResultCodeNoChange, "the change leaves the node's policy as it is")
		return &refusal
	}
	return nil
}

// ListOwnChanges returns a page of the caller's changes, newest first.
func (s Service) ListOwnChanges(ctx context.Context, req adminproto.ListChangesRequest) adminproto.ListChangesResult {
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return adminproto.ListChangesResult{Code: protocol.ErrCodeInternal, Error: "request has no identity"}
	}
	return s.listChanges(req, func(rec changequeue.Record) bool { return rec.Filer == identity.ID }, nil)
}

// GetOwnChange returns one of the caller's changes, with its content while
// it is open. Another agent's change reads as absent.
func (s Service) GetOwnChange(ctx context.Context, id string) adminproto.ChangeResult {
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return changeFailure(protocol.ErrCodeInternal, "request has no identity")
	}
	q, err := s.Runtime.Changes(s.now())
	if err != nil {
		return changeQueueFailure(err)
	}
	rec, ok := q.Lookup(id)
	if !ok || rec.Filer != identity.ID {
		return changeFailure(protocol.ResultCodeNotFound, "no such change")
	}
	base, _ := s.currentBase()
	return adminproto.ChangeResult{Success: true, Change: changeSummary(rec, base, ""), Documents: changeDocuments(rec)}
}

// WithdrawChange ends one of the caller's pending changes.
func (s Service) WithdrawChange(ctx context.Context, id string) adminproto.ChangeResult {
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return changeFailure(protocol.ErrCodeInternal, "request has no identity")
	}
	var result adminproto.ChangeResult
	_ = s.Deps.WithStoreMutation(func() error {
		if refusal := s.admitAgentLocked(identity); refusal != nil {
			result = *refusal
			return nil
		}
		result = s.endChangeLocked(ctx, func(q *changequeue.Queue, now time.Time) (*changequeue.Queue, changequeue.Record, error) {
			return q.Withdraw(id, identity.ID, now)
		})
		return nil
	})
	return result
}

// endChangeLocked runs one transition that ends a pending change, with the
// store mutation lock held, and records it.
func (s Service) endChangeLocked(ctx context.Context, transition func(*changequeue.Queue, time.Time) (*changequeue.Queue, changequeue.Record, error)) adminproto.ChangeResult {
	now := s.now()
	var ended changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, rec, err := transition(q, now)
		ended = rec
		return next, err
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		return changeQueueFailure(err)
	}
	s.logChanges(expired)
	s.logChange(ctx, ended, "", "")
	base, _ := s.currentBase()
	if err != nil {
		result := changeFailure(protocol.ResultCodeChangeNotDurable, "the change ended but the queue is not yet durable; the node writes it again before its next change")
		result.Change = changeSummary(ended, base, "")
		return result
	}
	return adminproto.ChangeResult{Success: true, Change: changeSummary(ended, base, "")}
}

// admitAgentLocked admits a caller's queue mutation, with the store
// mutation lock held: the signer unlocked and not in recovery, the
// caller's connection not revoked, and its key still enrolled. The HTTP
// handler checked the lock state before the request queued on this lock;
// it is checked again here because a lock can land in between. A
// revocation sets its connections' flags under the same lock, so a
// request admitted here lands before the revocation completes, and one
// admitted after it is refused, its key enrolled again since or not. The
// enrollment check is deliberately layered on the flag: an agent's change
// must never outlive its enrollment.
func (s Service) admitAgentLocked(identity *auth.Identity) *adminproto.ChangeResult {
	var refusal adminproto.ChangeResult
	switch {
	case s.Runtime.IsRecovery():
		refusal = changeFailure(protocol.ResultCodeRecoveryBlocked, "the store is in recovery mode")
	case !s.Runtime.IsUnlocked():
		refusal = changeFailure(protocol.ErrCodeSignerLocked, "the signer is locked")
	case identity.Revoked(), !s.principalEnrolled(identity.ID):
		refusal = changeFailure(protocol.ErrCodeAuthorizationDenied, "the connection's key was revoked")
	default:
		return nil
	}
	return &refusal
}

// principalEnrolled reports whether principal is an enrolled key's, still
// in its role's registry.
func (s Service) principalEnrolled(principal string) bool {
	role, fingerprint, ok := auth.EnrolledKeyPrincipal(principal)
	if !ok {
		return false
	}
	_, enrolled := s.Runtime.EnrolledKey(role, fingerprint)
	return enrolled
}

// policyBase is the node's current base: its policy set and snapshot.
type policyBase struct {
	set, snapshot string
}

// currentBase reads the node's base. It is empty when the policy can't be
// read, and then no change reads as stale.
func (s Service) currentBase() (policyBase, error) {
	current, set := s.Runtime.PolicyState()
	if current == nil {
		return policyBase{}, fmt.Errorf("policy is not loaded")
	}
	env := s.policyEnv(nil)
	env.ASASet = set
	_, snapshot, err := policyapply.Snapshot(env, current)
	if err != nil {
		return policyBase{}, err
	}
	return policyBase{set: current.SetSHA256(), snapshot: snapshot}, nil
}

// matches reports whether a change's base is b.
func (b policyBase) matches(change *changequeue.PolicyChange) bool {
	return change != nil && b.set != "" && strings.EqualFold(change.BasePolicySetSHA256, b.set) &&
		strings.EqualFold(change.BaseSnapshotSHA256, b.snapshot)
}

// markStale ends every pending change whose base is not b.
func markStale(q *changequeue.Queue, b policyBase, now time.Time) (*changequeue.Queue, []changequeue.Record) {
	var stale []changequeue.Record
	for _, rec := range q.Records() {
		if rec.State != changequeue.StatePending || b.matches(rec.Policies) {
			continue
		}
		next, ended, err := q.MarkStale(rec.ID, now)
		if err != nil {
			continue
		}
		q = next
		stale = append(stale, ended)
	}
	return q, stale
}

func (s Service) listChanges(req adminproto.ListChangesRequest, include func(changequeue.Record) bool, label func(string) string) adminproto.ListChangesResult {
	limit := req.Limit
	switch {
	case limit == 0:
		limit = defaultChangePage
	case limit < 0 || limit > maxChangePage:
		return adminproto.ListChangesResult{Code: protocol.ErrCodeInvalidRequest, Error: fmt.Sprintf("limit is 1 to %d", maxChangePage)}
	}
	q, err := s.Runtime.Changes(s.now())
	if err != nil {
		failure := changeQueueFailure(err)
		return adminproto.ListChangesResult{Code: failure.Code, Error: failure.Error}
	}
	records := slices.DeleteFunc(q.Records(), func(rec changequeue.Record) bool { return !include(rec) })
	slices.Reverse(records)
	start := 0
	if req.Cursor != "" {
		start = slices.IndexFunc(records, func(rec changequeue.Record) bool { return rec.ID == req.Cursor })
		if start < 0 {
			return adminproto.ListChangesResult{Code: protocol.ErrCodeInvalidRequest, Error: "the cursor names no change; list again from the start"}
		}
		start++
	}
	end := min(start+limit, len(records))
	base, _ := s.currentBase()
	result := adminproto.ListChangesResult{Success: true, Changes: []adminproto.ChangeSummary{}}
	for _, rec := range records[start:end] {
		filerLabel := ""
		if label != nil {
			filerLabel = label(rec.Filer)
		}
		result.Changes = append(result.Changes, changeSummary(rec, base, filerLabel))
	}
	if end < len(records) {
		result.NextCursor = records[end-1].ID
	}
	return result
}

func changeSummary(rec changequeue.Record, base policyBase, filerLabel string) adminproto.ChangeSummary {
	summary := adminproto.ChangeSummary{
		ID: rec.ID, Filer: rec.Filer, FilerLabel: filerLabel, RequestID: rec.RequestID,
		Kind: string(rec.Kind), State: string(rec.State), Keys: slices.Clone(rec.Keys),
		ContentSHA256: rec.ContentSHA256, CreatedAt: rec.CreatedAt, ExpiresAt: rec.ExpiresAt,
		StateChangedAt: rec.StateChangedAt, GenerationID: rec.GenerationID, Reason: rec.Reason,
	}
	if rec.Policies != nil {
		summary.BasePolicySetSHA256 = rec.Policies.BasePolicySetSHA256
		summary.BaseSnapshotSHA256 = rec.Policies.BaseSnapshotSHA256
	}
	summary.Stale = rec.State == changequeue.StatePending && base.set != "" && !base.matches(rec.Policies)
	return summary
}

func changeDocuments(rec changequeue.Record) []adminproto.PolicyDocument {
	if rec.Policies == nil {
		return nil
	}
	docs := make([]adminproto.PolicyDocument, len(rec.Policies.Documents))
	for i, doc := range rec.Policies.Documents {
		docs[i] = adminproto.PolicyDocument{Key: doc.Key, Document: doc.Document}
	}
	return docs
}

func changeFailure(code, message string) adminproto.ChangeResult {
	return adminproto.ChangeResult{Code: code, Error: message}
}

// changeQueueFailure maps a queue error to a result.
func changeQueueFailure(err error) adminproto.ChangeResult {
	switch {
	case errors.Is(err, changequeue.ErrInvalidFiling):
		return changeFailure(protocol.ResultCodeInvalidPolicyRequest, err.Error())
	case errors.Is(err, changequeue.ErrNotFound):
		return changeFailure(protocol.ResultCodeNotFound, "no such change")
	case errors.Is(err, changequeue.ErrNotPending), errors.Is(err, changequeue.ErrNotApplying):
		return changeFailure(protocol.ResultCodeChangeNotPending, "the change is no longer pending")
	case errors.Is(err, changequeue.ErrKeyConflict):
		return changeFailure(protocol.ResultCodeChangeConflict, "a pending change of this agent already names one of the keys; withdraw it first")
	case errors.Is(err, changequeue.ErrRequestConflict):
		return changeFailure(protocol.ResultCodeChangeConflict, "the request ID was already used for a different change")
	case errors.Is(err, changequeue.ErrFilerFull):
		return changeFailure(protocol.ResultCodeChangeQueueFull, fmt.Sprintf("the agent has %d changes open; withdraw one or wait for review", changequeue.MaxOpenPerFiler))
	case errors.Is(err, changequeue.ErrFilerContentFull):
		return changeFailure(protocol.ResultCodeChangeQueueFull, fmt.Sprintf("the agent's open changes would hold more than %d MiB of documents; withdraw one or wait for review", changequeue.MaxOpenContentBytesPerFiler>>20))
	case errors.Is(err, changequeue.ErrQueueFull):
		return changeFailure(protocol.ResultCodeChangeQueueFull, "the node's change queue is full; try again after the operator reviews it")
	default:
		return changeFailure(protocol.ResultCodeChangeQueueUnavailable, "the change queue is unavailable: "+err.Error())
	}
}

func (s Service) logChange(ctx context.Context, rec changequeue.Record, code, reason string) {
	if s.ChangeAudit != nil && rec.ID != "" {
		s.ChangeAudit.LogChange(ctx, rec, code, reason)
	}
}

// logChanges records changes the node ended on its own, lapsed or stale,
// as the node's.
func (s Service) logChanges(lists ...[]changequeue.Record) {
	for _, list := range lists {
		for _, rec := range list {
			s.logChange(context.Background(), rec, "", "")
		}
	}
}
