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
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/auth"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/policyapply"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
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
// identity may act on its policy (auth.Identity.OwnsKey).
func KeyOwnership(ir *productruntime.Runtime, identity *auth.Identity, selector string) (held, owned bool) {
	metadata, held := ir.KeyIndexSnapshot().KeyMetadata[selector]
	return held, held && identity.OwnsKey(metadata.GeneratedBy)
}

// FileChange files an agent's proposal. Under the store mutation lock it
// admits the caller (unlocked, not in recovery, its connection not revoked,
// its key still enrolled), returns the change a repeated request ID filed,
// whatever the node's mode or policy is by then, and otherwise reads the
// node's agent_changes mode (filingModeLocked) and judges the proposal: for
// policies, every key the node default or one the caller generated, the
// base the node's current one, the documents valid, and the change not a
// no-op; for an asset, see fileAssetChange, and for a reference
// fileReferenceChange. Under review the change is filed pending, for the
// operator's review; pending changes whose base the node has moved from are
// marked stale first, so a stale proposal never blocks a fresh one. A
// filing written but not durable fails with its change, and a retry with
// the same request ID returns it once the queue is durable. Under direct
// the change is applied at once, its agent deciding it (applyDirectLocked),
// and chargeDirect counts it against its agent's budget when it would mint
// a generation.
func (s Service) FileChange(ctx context.Context, req adminproto.FileChangeRequest, chargeDirect adminproto.DirectChangeCharger) adminproto.ChangeResult {
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return changeFailure(protocol.ErrCodeInternal, "request has no identity")
	}
	filing := changequeue.Filing{Filer: identity.ID, RequestID: req.RequestID, Kind: changequeue.Kind(req.Kind)}
	switch filing.Kind {
	case changequeue.KindAsset:
		return s.fileAssetChange(ctx, identity, filing, req.Asset, chargeDirect)
	case changequeue.KindReference:
		return s.fileReferenceChange(ctx, identity, filing, req.Reference)
	}
	// The HTTP request was validated where it entered; the queue enforces
	// the same shape again as its own invariant, whoever calls it.
	change := &changequeue.PolicyChange{
		BasePolicySetSHA256: req.BasePolicySetSHA256,
		BaseSnapshotSHA256:  req.BaseSnapshotSHA256,
	}
	for _, doc := range req.Documents {
		change.Documents = append(change.Documents, changequeue.PolicyDocument{Key: doc.Key, Document: doc.Document})
	}
	filing.Policies = change
	var result adminproto.ChangeResult
	_ = s.Deps.WithStoreMutation(func() error {
		result = s.filePolicyChangeLocked(ctx, identity, filing, chargeDirect)
		return nil
	})
	return result
}

func (s Service) filePolicyChangeLocked(ctx context.Context, identity *auth.Identity, filing changequeue.Filing, chargeDirect adminproto.DirectChangeCharger) adminproto.ChangeResult {
	if refusal := s.admitAgentLocked(identity); refusal != nil {
		return *refusal
	}
	s.resolveApplyingLocked()
	if replay, done := s.replayFilingLocked(filing, s.now()); done {
		return replay
	}
	return s.fileJudgedLocked(ctx, filing, s.filingModeLocked(), chargeDirect, func() *adminproto.ChangeResult {
		return s.checkProposal(identity, *filing.Policies)
	})
}

// filingModeLocked reports whether a filing acts under agent_changes
// direct, with the store mutation lock held, which every agent_changes
// update holds too, so the mode stays as read until the hold ends. The mode
// in effect is the one a restart keeps whenever it is direct: a switch to
// direct is published only once saved, and only the restrictive review is
// ever in effect unsaved (setting_publish.tla, SP2).
func (s Service) filingModeLocked() (direct bool) {
	return s.Runtime.Config().AgentChanges() == productruntime.AgentChangesDirect
}

// fileJudgedLocked files filing, with the store mutation lock held, the
// filer admitted and its request ID new: under direct it is applied at once
// (applyDirectLocked, which judges it there); under review judge's refusal
// refuses it, and otherwise it is filed pending.
func (s Service) fileJudgedLocked(ctx context.Context, filing changequeue.Filing, direct bool, chargeDirect adminproto.DirectChangeCharger, judge func() *adminproto.ChangeResult) adminproto.ChangeResult {
	if direct {
		return s.applyDirectLocked(ctx, filing, chargeDirect, judge)
	}
	if refusal := judge(); refusal != nil {
		return *refusal
	}
	return s.fileChangeLocked(ctx, filing)
}

// fileChangeLocked files a proposal judged admissible, with the store
// mutation lock held, first marking stale every pending change whose base
// the node has moved from.
func (s Service) fileChangeLocked(ctx context.Context, filing changequeue.Filing) adminproto.ChangeResult {
	base, err := s.currentBase()
	if err != nil {
		return changeFailure(protocol.ResultCodePolicyUnavailable, "the node's policy cannot be read now")
	}
	now := s.now()
	filing.ID = changequeue.NewID()
	var filed changequeue.Record
	var stale []changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		q, stale = markStale(q, base, now)
		next, rec, err := q.File(filing, now)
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

// fileReferenceChange files an agent's proposal to import a cosigner
// reference: a name and a public witness envelope, parsed as the operator's
// import parses one. It is one step under the store mutation lock, with no
// network I/O: it admits the caller, answers a retry from its request ID,
// and judges the proposal (judgeReferenceLocked) before filing it. The node
// is a signer: the HTTP handler refused a cosigner, whose role never
// changes.
func (s Service) fileReferenceChange(ctx context.Context, identity *auth.Identity, filing changequeue.Filing, req adminproto.ImportCosignerReferenceRequest) adminproto.ChangeResult {
	envelope, err := witness.ParsePublicReference([]byte(req.EnvelopeJSON))
	if err != nil {
		return changeFailure(protocol.ResultCodeInvalidPolicyRequest, "the envelope is not a public witness key: "+err.Error())
	}
	filing.Reference = &changequeue.ReferenceChange{
		Name: req.Name, KeyType: envelope.KeyType, WitnessKeyID: envelope.WitnessKeyID, PublicKeyHex: envelope.PublicKeyHex,
	}
	var result adminproto.ChangeResult
	_ = s.Deps.WithStoreMutation(func() error {
		if refusal := s.admitAgentLocked(identity); refusal != nil {
			result = *refusal
			return nil
		}
		s.resolveApplyingLocked()
		if replay, done := s.replayFilingLocked(filing, s.now()); done {
			result = replay
			return nil
		}
		direct := s.filingModeLocked()
		// A reference mints no generation, so no budget charges it.
		result = s.fileJudgedLocked(ctx, filing, direct, nil, func() *adminproto.ChangeResult {
			return s.judgeReferenceLocked(*filing.Reference, direct)
		})
		return nil
	})
	return result
}

// judgeReferenceLocked judges a reference proposal against the reference
// library (checkReferenceProposal), with the store mutation lock held.
// Under review a change filed for a held name waits, and its approval
// checks the hold and syncs the library before its fresh read. Under
// direct the filing is that approval, so it first makes the checks the
// approval makes (referenceReadyLocked).
func (s Service) judgeReferenceLocked(c changequeue.ReferenceChange, direct bool) *adminproto.ChangeResult {
	if direct {
		var refusal adminproto.ChangeResult
		switch code, err := s.referenceReadyLocked(c.Name, ""); code {
		case "":
		case protocol.ResultCodeReferenceNameHeld:
			refusal = changeFailure(code, "another agent change to this name is still being recorded; file it again shortly")
			return &refusal
		default:
			refusal = changeFailure(code, "the cosigner reference directory could not be synced: "+err.Error())
			return &refusal
		}
	}
	return checkReferenceProposal(readReferenceLibrary(s.Deps.KeyPaths()), c)
}

// checkReferenceProposal judges a reference proposal against the reference
// library. The proposed key already under the name is no change; anything
// else under it, an entry that is not a valid reference included, is
// reference_in_use; and the key under another name is no change, since an
// agent names a cosigner by its Witness Key ID. A Witness Key ID derives
// from the key's type and bytes, so the same ID is the same key. The
// messages never quote the agent's name, whose form the queue checks after
// this.
func checkReferenceProposal(refs referenceLibrary, c changequeue.ReferenceChange) *adminproto.ChangeResult {
	var refusal adminproto.ChangeResult
	held, used := refs.byName[c.Name]
	switch others := refs.otherNames(c); {
	case !refs.known:
		refusal = changeFailure(protocol.ResultCodePolicyUnavailable, "the node's cosigner references cannot be read now")
	case used && held == c.WitnessKeyID:
		refusal = changeFailure(protocol.ResultCodeNoChange, "the node already holds this cosigner reference under that name")
	case used:
		refusal = changeFailure(protocol.ResultCodeReferenceInUse, "the node already uses that name for another cosigner reference, or for an entry that is not a valid one")
	case len(others) > 0:
		refusal = changeFailure(protocol.ResultCodeNoChange, fmt.Sprintf("the node already holds this Witness Key ID as the cosigner reference %q; name the cosigner by its Witness Key ID", others[0]))
	default:
		return nil
	}
	return &refusal
}

// fileAssetChange files an agent's proposal to add an asset to the ASA set,
// in three steps, so the store mutation lock is never held across network
// I/O. Under the lock it admits the caller, resolves the network to the
// chain it names now (unknown_network), and answers a retry from its
// request ID, matched on the chain and asset, so a retry never reads the
// chain. Without the lock it reads the asset from the node's algod, under
// the request's context, refusing an asset already in the set as
// LookupASA does. Under the lock again it admits and answers a retry
// again, checks the network still names the chain and the asset is still
// addable, and files the observation it read: that read is the only one,
// under direct too, as it is seconds old. Each hold reads the node's
// agent_changes mode after its replay, and a second hold that reads the
// other mode than the first refuses the filing, in either direction, with
// nothing filed (agent_changes_changed): the asset was read for one mode,
// and a filing never moves to the other on its own.
func (s Service) fileAssetChange(ctx context.Context, identity *auth.Identity, filing changequeue.Filing, req adminproto.LookupASARequest, chargeDirect adminproto.DirectChangeCharger) adminproto.ChangeResult {
	var result adminproto.ChangeResult
	var entryDirect bool
	done := true
	_ = s.Deps.WithStoreMutation(func() error {
		if refusal := s.admitAgentLocked(identity); refusal != nil {
			result = *refusal
			return nil
		}
		genesis, err := s.chainFor(req.Network)
		if err != nil {
			result = changeFailure(protocol.ResultCodeASAUnknownNetwork, err.Error())
			return nil
		}
		filing.Asset = &changequeue.AssetChange{Network: req.Network, GenesisHash: genesis.String(), AssetID: req.AssetID}
		s.resolveApplyingLocked()
		if result, done = s.replayFilingLocked(filing, s.now()); !done {
			entryDirect = s.filingModeLocked()
		}
		return nil
	})
	if done {
		return result
	}
	looked := s.LookupASA(ctx, req)
	if !looked.Success {
		return assetLookupFailure(looked.Code, looked.Error)
	}
	if looked.Asset.GenesisHash != filing.Asset.GenesisHash {
		return changeFailure(protocol.ResultCodePolicySnapshotChanged, fmt.Sprintf("network %q changed while the asset was read; file it again", req.Network))
	}
	filing.Asset.ObservedAt = s.now()
	filing.Asset.Observation = queueObservation(looked.Asset)
	_ = s.Deps.WithStoreMutation(func() error {
		if refusal := s.admitAgentLocked(identity); refusal != nil {
			result = *refusal
			return nil
		}
		s.resolveApplyingLocked()
		if replay, done := s.replayFilingLocked(filing, s.now()); done {
			result = replay
			return nil
		}
		direct := s.filingModeLocked()
		if direct != entryDirect {
			result = changeFailure(protocol.ResultCodeAgentChangesChanged, "the node's agent_changes mode changed while the change was being filed; nothing was filed")
			return nil
		}
		result = s.fileJudgedLocked(ctx, filing, direct, chargeDirect, func() *adminproto.ChangeResult {
			return s.checkAssetProposal(*filing.Asset)
		})
		return nil
	})
	return result
}

// assetLookupFailure is a failed lookup as an asset filing answers it: a
// failed read keeps only its code, since its detail names the node's algod.
func assetLookupFailure(code, message string) adminproto.ChangeResult {
	switch code {
	case protocol.ResultCodeNotFound:
		message = "the node's algod has no such asset"
	case protocol.ResultCodeASALookupFailed:
		message = "the node could not read the asset"
	}
	return changeFailure(code, message)
}

// checkAssetProposal judges an asset proposal with the store mutation lock
// held: its network still names the chain it was read on, and the asset
// is still one the set can add.
func (s Service) checkAssetProposal(asset changequeue.AssetChange) *adminproto.ChangeResult {
	_, set := s.Runtime.PolicyState()
	if set == nil {
		refusal := changeFailure(protocol.ResultCodePolicyUnavailable, "the node's policy cannot be read now")
		return &refusal
	}
	genesis, err := s.chainFor(asset.Network)
	if err != nil || genesis.String() != asset.GenesisHash {
		refusal := changeFailure(protocol.ResultCodePolicySnapshotChanged, fmt.Sprintf("network %q changed while the asset was read; file it again", asset.Network))
		return &refusal
	}
	if err := addableIdentity(asaset.Identity{Genesis: genesis, AssetID: asset.AssetID}, set); err != nil {
		refusal := changeFailure(asaCode(err, protocol.ResultCodeASAAlreadyConfirmed), err.Error())
		return &refusal
	}
	return nil
}

// queueObservation is what the queue keeps of an observation: the asset's
// fields, without the identity the change names.
func queueObservation(o adminproto.ASAObservation) *changequeue.AssetObservation {
	return &changequeue.AssetObservation{
		Name: o.Name, UnitName: o.UnitName, Decimals: o.Decimals, Total: o.Total,
		DefaultFrozen: o.DefaultFrozen, URL: o.URL, Creator: o.Creator,
		Manager: o.Manager, Reserve: o.Reserve, Freeze: o.Freeze, Clawback: o.Clawback,
	}
}

// adminObservation is an asset change's observation as the admin surface
// shows it, with the identity the change names.
func adminObservation(a changequeue.AssetChange) adminproto.ASAObservation {
	out := adminproto.ASAObservation{Network: a.Network, GenesisHash: a.GenesisHash, AssetID: a.AssetID}
	if o := a.Observation; o != nil {
		out.Name, out.UnitName, out.Decimals, out.Total = o.Name, o.UnitName, o.Decimals, o.Total
		out.DefaultFrozen, out.URL, out.Creator = o.DefaultFrozen, o.URL, o.Creator
		out.Manager, out.Reserve, out.Freeze, out.Clawback = o.Manager, o.Reserve, o.Freeze, o.Clawback
	}
	return out
}

// replayFilingLocked answers a retried filing with the change its request
// ID filed; done is false when the request ID is new. The queue is read
// through an update, which first writes again a queue an earlier write left
// not durable, so a replay answers only once its change is durable.
func (s Service) replayFilingLocked(filing changequeue.Filing, now time.Time) (result adminproto.ChangeResult, done bool) {
	if filing.RequestID == "" {
		return adminproto.ChangeResult{}, false
	}
	var rec changequeue.Record
	var found bool
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		var err error
		rec, found, err = q.Replay(filing)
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
		result.Change = changeSummary(rec, nodeBase{}, "")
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
	result := adminproto.ChangeResult{Success: true, Change: changeSummary(rec, base, ""), Documents: changeDocuments(rec)}
	if rec.Asset != nil && rec.Asset.Observation != nil {
		observation := adminObservation(*rec.Asset)
		result.Observation, result.ObservedAt = &observation, rec.Asset.ObservedAt
	}
	if rec.Reference != nil {
		result.ReferencePublicKeyHex = rec.Reference.PublicKeyHex
	}
	return result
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

// nodeBase is what the node judges its pending changes against now: its
// policy set and snapshot, which a policies change was filed on; the
// network naming each chain and its ASA set, which an asset change names
// its asset in; and its cosigner reference library, which a reference
// change imports into.
type nodeBase struct {
	set, snapshot string
	networks      map[asaset.GenesisHash]string
	assets        *asaset.Set
	refs          referenceLibrary
}

// referenceLibrary is the cosigner reference library as reference changes
// are judged against it: each name's Witness Key ID, empty for an entry
// that is not a valid reference, and the names holding each Witness Key
// ID. known is false when the library could not be read: no reference
// change is then judged stale, as no change is on a policy that cannot be
// read.
type referenceLibrary struct {
	known  bool
	byName map[string]string
	byID   map[string][]string
}

func readReferenceLibrary(paths storepaths.Paths) referenceLibrary {
	records, invalid, err := cosignerrefs.List(paths)
	if err != nil {
		return referenceLibrary{}
	}
	refs := referenceLibrary{known: true, byName: map[string]string{}, byID: map[string][]string{}}
	for _, rec := range records {
		refs.byName[rec.Name] = rec.ComponentKey
		refs.byID[rec.ComponentKey] = append(refs.byID[rec.ComponentKey], rec.Name)
	}
	for _, bad := range invalid {
		refs.byName[bad.Stem] = ""
	}
	return refs
}

// otherNames lists the names other than c's that hold c's Witness Key ID.
func (r referenceLibrary) otherNames(c changequeue.ReferenceChange) []string {
	return slices.DeleteFunc(slices.Clone(r.byID[c.WitnessKeyID]), func(name string) bool { return name == c.Name })
}

// moved says how a reference change's base moved: its name holds
// something now, a valid reference or not, or its Witness Key ID is under
// another name, which it does not name: the review names it only to a
// session that may view the references. It is empty while the library is
// as the change was filed against, or cannot be read.
func (r referenceLibrary) moved(c changequeue.ReferenceChange) string {
	if !r.known {
		return ""
	}
	if _, used := r.byName[c.Name]; used {
		return "the node now uses the reference's name"
	}
	if others := r.otherNames(c); len(others) > 0 {
		return "the node now holds the reference's Witness Key ID under another name"
	}
	return ""
}

// currentBase reads the node's base. It is empty when the policy can't be
// read, and then no change reads as stale.
func (s Service) currentBase() (nodeBase, error) {
	current, set := s.Runtime.PolicyState()
	if current == nil {
		return nodeBase{}, fmt.Errorf("policy is not loaded")
	}
	env := s.policyEnv(nil)
	env.ASASet = set
	_, snapshot, err := policyapply.Snapshot(env, current)
	if err != nil {
		return nodeBase{}, err
	}
	return newNodeBase(current.SetSHA256(), snapshot, env.Networks, set, readReferenceLibrary(s.Deps.KeyPaths())), nil
}

func newNodeBase(policySet, snapshot string, networks apconfig.GenesisHashNetworkResolver, set *asaset.Set, refs referenceLibrary) nodeBase {
	if set == nil {
		set = asaset.Empty()
	}
	return nodeBase{set: policySet, snapshot: snapshot, networks: chainTokens(networks), assets: set, refs: refs}
}

// stale reports whether rec, pending, is on a base the node has moved from:
// a policies change filed on another policy set or snapshot, an asset
// change whose network names another chain now, or whose asset the set
// can no longer add, or a reference change whose name is used now, or
// whose Witness Key ID is under another name. Each kind is judged by its
// own base, so a change of one kind never makes another stale unless it
// moves that base: an approved asset changes the snapshot every policies
// change was filed on, and a reference is in no snapshot.
func (b nodeBase) stale(rec changequeue.Record) bool {
	if b.set == "" || rec.State != changequeue.StatePending {
		return false
	}
	switch rec.Kind {
	case changequeue.KindPolicies:
		return rec.Policies == nil || !strings.EqualFold(rec.Policies.BasePolicySetSHA256, b.set) ||
			!strings.EqualFold(rec.Policies.BaseSnapshotSHA256, b.snapshot)
	case changequeue.KindAsset:
		return b.assetMoved(rec.Asset) != ""
	case changequeue.KindReference:
		return b.refs.moved(*rec.Reference) != ""
	}
	return true
}

// assetMoved says how an asset change's base moved: its network names
// another chain, or the asset is built in or confirmed now. It is empty
// when the base is where the change was filed.
func (b nodeBase) assetMoved(asset *changequeue.AssetChange) string {
	if asset == nil {
		return "the change names no asset"
	}
	genesis, err := asaset.ParseGenesisHash(asset.GenesisHash)
	if err != nil || b.networks[genesis] != asset.Network {
		return fmt.Sprintf("network %q no longer names the chain the asset was read on", asset.Network)
	}
	if err := addableIdentity(asaset.Identity{Genesis: genesis, AssetID: asset.AssetID}, b.assets); err != nil {
		return err.Error()
	}
	return ""
}

// markStale ends every pending change whose base is not b.
func markStale(q *changequeue.Queue, b nodeBase, now time.Time) (*changequeue.Queue, []changequeue.Record) {
	var stale []changequeue.Record
	for _, rec := range q.Records() {
		if !b.stale(rec) {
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

func changeSummary(rec changequeue.Record, base nodeBase, filerLabel string) adminproto.ChangeSummary {
	summary := adminproto.ChangeSummary{
		ID: rec.ID, Filer: rec.Filer, FilerLabel: filerLabel, RequestID: rec.RequestID,
		Kind: string(rec.Kind), State: string(rec.State), Keys: slices.Clone(rec.Keys),
		ContentSHA256: rec.ContentSHA256, CreatedAt: rec.CreatedAt, ExpiresAt: rec.ExpiresAt,
		StateChangedAt: rec.StateChangedAt, GenerationID: rec.GenerationID, DecidedBy: changeDecider(rec),
		Reason: rec.Reason, Stale: base.stale(rec),
	}
	if rec.Policies != nil {
		summary.BasePolicySetSHA256 = rec.Policies.BasePolicySetSHA256
		summary.BaseSnapshotSHA256 = rec.Policies.BaseSnapshotSHA256
	}
	if a := rec.Asset; a != nil {
		summary.Asset = &adminproto.ChangeAsset{Network: a.Network, GenesisHash: a.GenesisHash, AssetID: a.AssetID}
		if a.Observation != nil {
			summary.Asset.UnitName = a.Observation.UnitName
		}
	}
	if r := rec.Reference; r != nil {
		summary.Reference = &adminproto.ChangeReference{Name: r.Name, KeyType: r.KeyType, WitnessKeyID: r.WitnessKeyID}
	}
	return summary
}

// changeDecider is who decided rec: no one until the queue records a
// principal deciding it; its agent for a change filed under direct; and
// otherwise the operator, since only an admin session approves or rejects
// a change, whatever admin role it holds.
func changeDecider(rec changequeue.Record) string {
	switch {
	case rec.DecidedBy == "":
		return ""
	case rec.Direct:
		return adminproto.ChangeDecidedByAgent
	}
	return adminproto.ChangeDecidedByOperator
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
	case errors.Is(err, changequeue.ErrTargetConflict):
		return changeFailure(protocol.ResultCodeChangeConflict, "a pending change of this agent already names one of the keys, the asset, or the reference name; withdraw it first")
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
