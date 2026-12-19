// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/chainread"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/policyapply"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/witness"
)

// ApproveChange applies a pending change the operator reviewed. Under the
// store mutation lock, changes an interrupted application left applying
// are resolved first (resolveApplyingLocked). The change must be pending, its
// content the digest the operator reviewed, its filer still enrolled, the
// session allowed to import a reference change's reference
// (authorizeReference), its filer still the generator of every key it
// names, and its base the node's
// current one; a change whose base moved is marked stale instead. An
// asset change is read again first, before the lock, and must still
// report what the node observed at filing (assetBaseLocked); a reference
// change's name must be neither held nor used (referenceBaseLocked). It is
// then reserved durably, with the generation current now (none for a
// reference, which mints none), and a durable audit intent names it. Only
// then is it committed, carrying its operation ID into the generation it
// mints, and its outcome recorded; a reference's outcome is read back from
// its name's file (applyReservedLocked, which a direct filing shares). An
// approval the node refuses for its own state before committing (the queue
// or audit log not durable, the signer locked since the request was
// admitted) releases the change to pending, for the operator to approve
// again. An outcome the commit cannot report stays applying for the
// store's reconcile, which syncs the root before it reads the outcome from
// the lineage.
func (s Service) ApproveChange(ctx context.Context, req adminproto.ApproveChangeRequest, authorize adminproto.ReferenceAuthorizer) adminproto.ApproveChangeResult {
	// The second read of an asset is made before the store lock: network
	// I/O is never done while holding it.
	read := s.readProposedAsset(ctx, req)
	var result adminproto.ApproveChangeResult
	_ = s.Deps.WithStoreMutation(func() error {
		result = s.approveChangeLocked(ctx, req, read, authorize)
		return nil
	})
	return result
}

// assetRead is an approval's second read of the asset a change proposes:
// the fields that changed since the observation the change holds, or why
// the read could not tell. It belongs to the change and the content
// digest it was made for.
type assetRead struct {
	id, digest string
	changed    []string
	err        error
}

// readProposedAsset reads again the asset of the pending asset change req
// names with the digest it names, from the node's algod for the chain the
// change records. It returns nil for any other change, which the locked
// approval refuses or judges by itself.
func (s Service) readProposedAsset(ctx context.Context, req adminproto.ApproveChangeRequest) *assetRead {
	q, err := s.Runtime.Changes(s.now())
	if err != nil {
		return nil
	}
	rec, ok := q.Lookup(req.ID)
	if !ok || rec.Kind != changequeue.KindAsset || rec.Asset == nil || rec.State != changequeue.StatePending ||
		!strings.EqualFold(req.ContentSHA256, rec.ContentSHA256) {
		return nil
	}
	_, changed, err := s.confirmAsset(ctx, adminObservation(*rec.Asset))
	return &assetRead{id: rec.ID, digest: rec.ContentSHA256, changed: changed, err: err}
}

func (s Service) approveChangeLocked(ctx context.Context, req adminproto.ApproveChangeRequest, read *assetRead, authorize adminproto.ReferenceAuthorizer) adminproto.ApproveChangeResult {
	ir := s.Runtime
	switch {
	case ir.IsRecovery():
		return approveFailure(protocol.ResultCodeRecoveryBlocked, "the store is in recovery mode; reconcile, roll back, or restore it before approving a change")
	case !ir.IsUnlocked():
		return approveFailure(protocol.ErrCodeSignerLocked, lockedApprovalMessage)
	case s.ChangeAudit == nil:
		return approveFailure(protocol.ResultCodeAuditUnavailable, "approval refused: the daemon has no audit log, because it could not be opened at startup (see the daemon log). Repair the audit log's storage or permissions, then restart the daemon")
	}
	s.resolveApplyingLocked()
	q, err := ir.Changes(s.now())
	if err != nil {
		return approveQueueFailure(err)
	}
	rec, ok := q.Lookup(req.ID)
	switch {
	case !ok:
		return approveFailure(protocol.ResultCodeNotFound, "no such change")
	case rec.State != changequeue.StatePending:
		result := approveFailure(protocol.ResultCodeChangeNotPending, fmt.Sprintf("the change is %s, not pending", rec.State))
		result.Change = changeSummary(rec, nodeBase{}, s.filerLabel(rec.Filer))
		return result
	case !strings.EqualFold(req.ContentSHA256, rec.ContentSHA256):
		return approveFailure(protocol.ResultCodeChangeContentMismatch, "the change's content is not the content named; review it again")
	case !s.principalEnrolled(rec.Filer):
		// Revocation and re-enrollment retire an agent's pending changes
		// first; this layered check keeps a change from outliving its
		// filer's enrollment should one be missed.
		return approveFailure(protocol.ResultCodeChangeFilerNotEnrolled, "the agent that filed the change is no longer enrolled")
	}
	if refusal := authorizeReference(authorize, rec); refusal != nil {
		return *refusal
	}
	if refusal := s.checkFilerStillOwns(rec); refusal != nil {
		return *refusal
	}
	base, err := s.currentBase()
	if err != nil {
		return approveFailure(protocol.ResultCodePolicyUnavailable, "the node's policy cannot be read now")
	}
	if refusal := s.checkChangeBaseLocked(ctx, rec, base, read); refusal != nil {
		return *refusal
	}
	reservedGen := ""
	if rec.Kind.MintsGeneration() {
		active, err := ir.ActivePaths()
		if err != nil {
			return approveFailure(protocol.ResultCodePolicyUnavailable, "the node's current generation cannot be read now")
		}
		reservedGen = active.GenerationID()
	}
	now := s.now()
	reserved, notDurable, err := s.reserveLocked(now, func(q *changequeue.Queue) (*changequeue.Queue, changequeue.Record, error) {
		return q.Reserve(rec.ID, req.Principal, reservedGen, now)
	})
	if err != nil {
		return approveQueueFailure(err)
	}
	return s.applyReservedLocked(ctx, reserved, notDurable, func(code, msg string) adminproto.ApproveChangeResult {
		return s.releaseLocked(ctx, reserved, code, msg)
	})
}

// reserveLocked runs reserve, a queue transition that leaves one change
// reserved for application, with the store mutation lock held, and returns
// the change it reserved. notDurable is the error of a publish that landed
// without being durable; err is a transition or publish that left nothing
// reserved.
func (s Service) reserveLocked(now time.Time, reserve func(*changequeue.Queue) (*changequeue.Queue, changequeue.Record, error)) (reserved changequeue.Record, notDurable, err error) {
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, rec, err := reserve(q)
		reserved = rec
		return next, err
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		return changequeue.Record{}, nil, err
	}
	s.logChanges(expired)
	return reserved, err, nil
}

// applyReservedLocked applies a reserved change, the tail an approval and a
// direct filing share: a durable audit intent names it, then it is
// committed and its outcome recorded (finishApprovalLocked). The node
// refuses it before any commit, through refuse, when the reservation is not
// durable (notDurable), the intent cannot be written, or the signer locked
// since the request was admitted: an approval releases the change to
// pending, and a direct filing, which no review follows, ends it failed.
func (s Service) applyReservedLocked(ctx context.Context, reserved changequeue.Record, notDurable error, refuse func(code, msg string) adminproto.ApproveChangeResult) adminproto.ApproveChangeResult {
	if notDurable != nil {
		return refuse(protocol.ResultCodeChangeQueueUnavailable,
			"the change queue could not record the change's reservation durably, so the change was not applied: "+notDurable.Error())
	}
	if err := s.ChangeAudit.LogChangeApplyIntentDurable(ctx, reserved); err != nil {
		return refuse(protocol.ResultCodeAuditWriteFailed,
			fmt.Sprintf("the audit log could not record the change's application, so it was not applied: %v. Repair the cause, such as a full disk or wrong permissions, and try again", err))
	}
	commit := s.commitChangeLocked(reserved)
	if refusedBeforeCommit(commit) {
		return refuse(protocol.ErrCodeSignerLocked, commit.err.Error())
	}
	return s.finishApprovalLocked(ctx, reserved, commit)
}

// checkChangeBaseLocked refuses a change whose base the node has moved
// from, marking it stale: a policies change filed on another policy set or
// snapshot, an asset change as assetBaseLocked judges it, and a reference
// change as referenceBaseLocked does.
func (s Service) checkChangeBaseLocked(ctx context.Context, rec changequeue.Record, base nodeBase, read *assetRead) *adminproto.ApproveChangeResult {
	switch rec.Kind {
	case changequeue.KindAsset:
		return s.assetBaseLocked(ctx, rec, base, read)
	case changequeue.KindReference:
		return s.referenceBaseLocked(ctx, rec, base)
	}
	if !base.stale(rec) {
		return nil
	}
	refusal := s.endStaleLocked(ctx, rec, base, protocol.ResultCodePolicySnapshotChanged,
		"the node's policy or its context changed since the change was filed; the change is stale, and its agent may file it again")
	return &refusal
}

// assetBaseLocked judges an asset change against the node now and the
// approval's second read of the asset, made before the lock. The change
// is marked stale (confirmation_stale) when its network names another
// chain, the asset is no longer one the set can add, the node's algod no
// longer has it, or any field the change observed has changed, which the
// operator's refusal and the audit log name; its agent reads only that it
// is stale. A read that failed otherwise, or none made for this change,
// refuses the approval with nothing reserved, and the change stays
// pending.
func (s Service) assetBaseLocked(ctx context.Context, rec changequeue.Record, base nodeBase, read *assetRead) *adminproto.ApproveChangeResult {
	stale := func(why string) *adminproto.ApproveChangeResult {
		refusal := s.endStaleLocked(ctx, rec, base, protocol.ResultCodeASAConfirmationStale,
			why+"; the change is stale, and its agent may file it again")
		return &refusal
	}
	if moved := base.assetMoved(rec.Asset); moved != "" {
		return stale(moved)
	}
	switch {
	case read == nil || read.id != rec.ID || read.digest != rec.ContentSHA256:
		refusal := approveFailure(protocol.ResultCodeASALookupFailed, "the asset was not read again for this change; approve it again")
		return &refusal
	case errors.Is(read.err, chainread.ErrAssetNotFound):
		return stale("the node's algod no longer has the asset")
	case read.err != nil:
		// A network that moved while the asset was read is judged by the
		// base above, under the lock; here it is a read to make again.
		refusal := approveFailure(protocol.ResultCodeASALookupFailed, "the asset could not be read again, so the change was not applied and is still pending: "+read.err.Error())
		return &refusal
	case len(read.changed) > 0:
		return stale(fmt.Sprintf("the asset's %s changed since the change was filed", strings.Join(read.changed, ", ")))
	}
	return nil
}

// referenceBaseLocked judges a reference change against the reference
// library now: first as referenceReadyLocked does, then read again, a name
// used now, or the Witness Key ID under another name, marks the change
// stale (reference_in_use). A refusal before that last one, or a library
// that cannot be read, leaves the change pending.
func (s Service) referenceBaseLocked(ctx context.Context, rec changequeue.Record, base nodeBase) *adminproto.ApproveChangeResult {
	switch code, err := s.referenceReadyLocked(rec.Reference.Name, rec.ID); code {
	case "":
	case protocol.ResultCodeReferenceNameHeld:
		refusal := approveFailure(code, "another agent change to this name is still being recorded, so the change was not applied and is still pending; approve it again shortly")
		return &refusal
	default:
		refusal := approveFailure(code, "the cosigner reference directory could not be synced, so the change was not applied and is still pending: "+err.Error())
		return &refusal
	}
	// A directory that cannot be opened fails the sync above; this refuses
	// a read that fails after it, since an unknown library cannot say
	// whether the key is already under another name.
	refs := readReferenceLibrary(s.Deps.KeyPaths())
	if !refs.known {
		refusal := approveFailure(protocol.ResultCodePolicyUnavailable, "the node's cosigner references cannot be read now, so the change was not applied and is still pending")
		return &refusal
	}
	if moved := refs.moved(*rec.Reference); moved != "" {
		refusal := s.endStaleLocked(ctx, rec, base, protocol.ResultCodeReferenceInUse,
			moved+"; the change is stale, and its agent may file it again")
		return &refusal
	}
	return nil
}

// referenceReadyLocked reports why a reference change to name may not be
// applied now, before the library is read, as an approval and a direct
// filing each check it: the name is held by another reference change
// (reference_name_held, except the change itself), since that change's
// outcome is read from the name's file alone, so nothing else may write
// it; or the library cannot be synced (import_failed, with the cause), so
// an absence the read finds, a removal not yet synced included, would not
// be durable before the reservation. A library with no directory is empty.
func (s Service) referenceReadyLocked(name, except string) (code string, err error) {
	if s.Runtime.ReferenceNameHeld(name, except) {
		return protocol.ResultCodeReferenceNameHeld, nil
	}
	if err := fsutil.SyncDir(s.Deps.KeyPaths().CosignerRefsDir()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return protocol.ResultCodeImportFailed, err
	}
	return "", nil
}

// changeCommit is what a change's commit reports: the generation it
// minted, empty when it minted none; uncertain for a commit that may have
// landed without the runtime following it, or a reference import whose
// outcome cannot be read now; for a policies change the policy set it
// leaves; and for a reference change the outcome read back from its
// name's file, with the reason its agent reads.
type changeCommit struct {
	generationID    string
	uncertain       bool
	policySetSHA256 string
	state           changequeue.State
	reason          string
	err             error
}

// commitChangeLocked commits a reserved change, carrying its operation ID
// into the generation it mints: a policies change as apply_policy commits,
// an asset change as add_asa does. A reference change is imported, as
// import_cosigner_reference imports one.
func (s Service) commitChangeLocked(reserved changequeue.Record) changeCommit {
	switch reserved.Kind {
	case changequeue.KindAsset:
		return s.commitAssetChangeLocked(reserved)
	case changequeue.KindReference:
		return s.commitReferenceChangeLocked(reserved)
	}
	var outcome policyapply.Outcome
	err := s.commitAndReload(s.Runtime, adminproto.ApplyPolicyRequest{
		Documents:               changeDocuments(reserved),
		ExpectedPolicySetSHA256: reserved.Policies.BasePolicySetSHA256,
		ExpectedSnapshotSHA256:  reserved.Policies.BaseSnapshotSHA256,
		OperationID:             reserved.OperationID,
	}, &outcome)
	return changeCommit{generationID: outcome.GenerationID, uncertain: outcome.Uncertain, policySetSHA256: outcome.PolicySetSHA256, err: err}
}

// commitAssetChangeLocked adds a reserved asset change's asset to the ASA
// set, as the node observed it at filing, confirmed now under the network
// the agent named. An approval read it again and found it unchanged; a
// direct filing's read, seconds old, is the only one.
func (s Service) commitAssetChangeLocked(reserved changequeue.Record) changeCommit {
	genesis, err := asaset.ParseGenesisHash(reserved.Asset.GenesisHash)
	if err != nil {
		return changeCommit{err: err}
	}
	entry := s.confirmedEntry(genesis, adminObservation(*reserved.Asset))
	generationID, uncertain, err := s.mutateASASetLocked(reserved.OperationID, s.addASAEntry(entry))
	return changeCommit{generationID: generationID, uncertain: uncertain, err: err}
}

// commitReferenceChangeLocked imports a reserved reference change's
// reference under its name. It does not check the name hold: the change's
// own applying record is that hold. Whatever the import reports, the
// outcome is read back from the name's file (referenceOutcome), as
// resolution reads it, so one flow decides it: an import that failed after
// its write landed is applied, and one whose outcome cannot be read stays
// applying.
func (s Service) commitReferenceChangeLocked(reserved changequeue.Record) changeCommit {
	ref := reserved.Reference
	data, err := witness.MarshalPublicReference(witness.PublicReference{
		KeyType: ref.KeyType, WitnessKeyID: ref.WitnessKeyID, PublicKeyHex: ref.PublicKeyHex,
	})
	if err == nil {
		_, err = cosignerrefs.Import(s.Deps.KeyPaths(), ref.Name, data)
	}
	state, reason, readErr := s.referenceOutcome(reserved)
	if readErr != nil {
		return changeCommit{uncertain: true, err: readErr}
	}
	return changeCommit{state: state, reason: reason, err: err}
}

// referenceOutcome reads a reserved reference change's outcome from its
// name's file, after syncing the reference directory, so that what is read
// is durable (an import syncs the product directory, which holds the
// reference directory, before it writes): the change's own public witness
// key means applied; nothing there, or no reference directory, failed;
// another key, or an entry that is not a valid reference, unknown. The
// name hold keeps any other writer from the name until this outcome is
// recorded durably. An error means the outcome cannot be read now, and the
// change stays applying, its name held.
func (s Service) referenceOutcome(rec changequeue.Record) (changequeue.State, string, error) {
	paths := s.Deps.KeyPaths()
	if err := fsutil.SyncDir(paths.CosignerRefsDir()); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return changequeue.StateFailed, "the import did not land", nil
		}
		return "", "", fmt.Errorf("the cosigner reference directory could not be synced: %w", err)
	}
	held, found, err := cosignerrefs.Get(paths, rec.Reference.Name)
	switch {
	case errors.Is(err, cosignerrefs.ErrInvalidRecord):
		return changequeue.StateUnknown, "the reference's name holds an entry that is not a valid reference", nil
	case err != nil:
		return "", "", err
	case !found:
		return changequeue.StateFailed, "the import did not land", nil
	case held.ComponentKey == rec.Reference.WitnessKeyID && held.KeyType == rec.Reference.KeyType:
		// Get checks that the stored ID derives from the stored type and
		// key, so the same ID and type is the same key.
		return changequeue.StateApplied, "", nil
	}
	return changequeue.StateUnknown, "the reference's name holds another key", nil
}

// operationFor is the operation a change's commit records in the
// generation it mints, which resolution looks for with the change's
// operation ID.
func operationFor(kind changequeue.Kind) string {
	if kind == changequeue.KindAsset {
		return ASAOperation
	}
	return policyapply.Operation
}

// authorizeReference asks the session whether it may import the reference
// a reference change names, as the operator's own import needs. It is
// asked of the record the approval applies, under the store mutation lock,
// before anything is written; any other kind needs nothing more. A nil
// authorize refuses.
func authorizeReference(authorize adminproto.ReferenceAuthorizer, rec changequeue.Record) *adminproto.ApproveChangeResult {
	if rec.Kind != changequeue.KindReference || authorize != nil && authorize(rec.Reference.Name) {
		return nil
	}
	refusal := approveFailure(protocol.ErrCodeAuthorizationDenied, "authorization denied")
	return &refusal
}

// checkFilerStillOwns refuses a change naming a key its filer did not
// generate. Filing checked the same, and it is checked again because a
// restore or deletion may have changed the node's keys while the change
// waited.
func (s Service) checkFilerStillOwns(rec changequeue.Record) *adminproto.ApproveChangeResult {
	role, _, _ := auth.EnrolledKeyPrincipal(rec.Filer)
	filer := &auth.Identity{ID: rec.Filer, Role: role}
	for _, key := range rec.Keys {
		if key == policy.DefaultKey {
			continue
		}
		if held, owned := KeyOwnership(s.Runtime, filer, key); !held || !owned {
			// A lock since admission empties the key index; that is not
			// the key gone.
			if !s.Runtime.IsUnlocked() {
				refusal := approveFailure(protocol.ErrCodeSignerLocked, lockedApprovalMessage)
				return &refusal
			}
			refusal := approveFailure(protocol.ResultCodeChangeKeyNotOwned, fmt.Sprintf("the node no longer holds key %s as one the change's agent generated; reject the change", key))
			refusal.Change = changeSummary(rec, nodeBase{}, s.filerLabel(rec.Filer))
			return &refusal
		}
	}
	return nil
}

const lockedApprovalMessage = "identity is locked; unlock the signer before approving a change"

// refusedBeforeCommit reports a commit refused because the signer locked
// since the approval was admitted, with nothing committed. Recovery cannot
// begin while the approval holds the store mutation lock, so locking is the
// only change of the node's state that can refuse it here.
func refusedBeforeCommit(commit changeCommit) bool {
	return commit.err != nil && !commit.uncertain && commit.generationID == "" && errors.Is(commit.err, keystore.ErrStoreLocked)
}

// endStaleLocked marks rec stale, with every other pending change whose
// base is not base, and refuses rec's approval with code and msg, which
// the audit log records of rec.
func (s Service) endStaleLocked(ctx context.Context, rec changequeue.Record, base nodeBase, code, msg string) adminproto.ApproveChangeResult {
	now := s.now()
	var stale []changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, ended, err := q.MarkStale(rec.ID, now)
		if err != nil {
			return nil, err
		}
		next, stale = markStale(next, base, now)
		stale = append(stale, ended)
		return next, nil
	})
	if err == nil || errors.Is(err, productruntime.ErrAppliedNotDurable) {
		others := slices.DeleteFunc(slices.Clone(stale), func(r changequeue.Record) bool { return r.ID == rec.ID })
		s.logChanges(expired, others)
		if i := slices.IndexFunc(stale, func(r changequeue.Record) bool { return r.ID == rec.ID }); i >= 0 {
			rec = stale[i]
			s.logChange(ctx, rec, code, msg)
		}
	}
	result := approveFailure(code, msg)
	result.Change = changeSummary(rec, base, s.filerLabel(rec.Filer))
	return result
}

// releaseLocked returns reserved to pending, its approval refused by the
// node before any commit, and refuses the approval with code and msg. A
// release the queue cannot record leaves the change applying, and its next
// resolution finds no commit for it, or for a reference no import, and
// records it failed.
func (s Service) releaseLocked(ctx context.Context, reserved changequeue.Record, code, msg string) adminproto.ApproveChangeResult {
	result := approveFailure(code, msg)
	result.Change = changeSummary(reserved, nodeBase{}, s.filerLabel(reserved.Filer))
	now := s.now()
	var released changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, rec, err := q.Release(reserved.ID, now)
		released = rec
		return next, err
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		result.ReceiptError = "the change could not be returned to pending, so it stays applying until the next approval, agent filing or unlock records it failed"
		if !reserved.Kind.MintsGeneration() {
			result.ReceiptError = "the change could not be returned to pending, so it stays applying, its name held, until the next approval, agent filing, cosigner reference import or removal, unlock or restart records it failed"
		}
		return result
	}
	s.logChanges(expired)
	s.ChangeAudit.LogChangeReleased(ctx, released, code, msg)
	result.Change = changeSummary(released, nodeBase{}, s.filerLabel(released.Filer))
	return result
}

// finishApprovalLocked records a committed approval's outcome.
func (s Service) finishApprovalLocked(ctx context.Context, reserved changequeue.Record, commit changeCommit) adminproto.ApproveChangeResult {
	// reason is what the change's agent reads; detail, which may name the
	// node's files, goes to the operator and the audit log.
	state, generationID, code, reason, detail := changequeue.StateApplied, commit.generationID, "", "", errorText(commit.err)
	switch {
	case commit.uncertain && !reserved.Kind.MintsGeneration():
		// The store and the runtime are as they were: only the name's file
		// may have changed, so this is no commit for the store's reconcile.
		result := approveFailure(protocol.ResultCodeReferenceImportUncertain,
			"the import's outcome cannot be read now: "+errorText(commit.err)+
				"; the change stays applying, and its name held, until it is read: at the next approval, agent filing, cosigner reference import or removal, unlock or restart")
		result.Change = changeSummary(reserved, nodeBase{}, s.filerLabel(reserved.Filer))
		return result
	case commit.uncertain:
		// The root this commit wrote may not be durable, so the lineage
		// cannot be read yet: the reconcile syncs the root, then records
		// the change's outcome from it.
		result := approveFailure(commitCode(commit.err),
			errorText(commit.err)+"; the change stays applying until the store's reconcile records its outcome")
		result.CommitUncertain = true
		result.GenerationID = commit.generationID
		result.Change = changeSummary(reserved, nodeBase{}, s.filerLabel(reserved.Filer))
		return result
	case commit.state == changequeue.StateApplied:
		detail = ""
	case commit.state != "":
		state, code, reason = commit.state, protocol.ResultCodeImportFailed, commit.reason
		if detail == "" {
			detail = reason
		}
	case commit.err != nil:
		state, code = changequeue.StateFailed, commitCode(commit.err)
		reason = "the node could not apply the change (" + code + ")"
	case generationID == "":
		state, code, reason = changequeue.StateFailed, protocol.ResultCodeNoChange, "the change leaves the node's policy as it is"
		detail = reason
	}
	result := adminproto.ApproveChangeResult{
		Success:         state == changequeue.StateApplied,
		GenerationID:    generationID,
		PolicySetSHA256: commit.policySetSHA256,
		Change:          changeSummary(reserved, nodeBase{}, s.filerLabel(reserved.Filer)),
	}
	if !result.Success {
		result.Code, result.Error = code, detail
	}
	finished, ok := s.finishLocked(reserved.ID, state, generationID, reason)
	if !ok {
		result.ReceiptError = "the change's outcome could not be recorded in the queue; the next approval, agent filing or unlock records it from the store"
		if !reserved.Kind.MintsGeneration() {
			result.ReceiptError = "the change's outcome could not be recorded in the queue; the next approval, agent filing, cosigner reference import or removal, unlock or restart records it from the reference's file"
		}
		return result
	}
	if detail == "" {
		detail = reason
	}
	s.logChange(ctx, finished, code, detail)
	result.Change = changeSummary(finished, nodeBase{}, s.filerLabel(finished.Filer))
	return result
}

// commitCode is the result code of a commit that failed: the policy
// apply's or the ASA set change's own, else change_apply_failed.
func commitCode(err error) string {
	return policyapply.Code(err, asaCode(err, protocol.ResultCodeChangeApplyFailed))
}

// finishLocked records the outcome of applying change id. It reports
// false when the queue cannot record it now.
func (s Service) finishLocked(id string, state changequeue.State, generationID, reason string) (changequeue.Record, bool) {
	now := s.now()
	var finished changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, rec, err := q.Finish(id, state, generationID, reason, now)
		finished = rec
		return next, err
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		return changequeue.Record{}, false
	}
	s.logChanges(expired)
	return finished, true
}

// lineageOutcome reads a reserved change's outcome from the store's
// lineage: the generation carrying its operation ID, under the operation
// its kind's commit records, means applied, and a
// lineage that reaches the generation it was reserved at without one means
// failed. A lineage that cannot tell, through a prior that is missing or
// does not verify, means unknown. known is false when the store cannot be
// read now, and the change then stays applying.
func (s Service) lineageOutcome(kr *crypto.Keyring, rec changequeue.Record) (state changequeue.State, generationID, reason string, known bool) {
	search, err := genstore.FindOperation(s.Deps.KeyPaths(), kr, operationFor(rec.Kind), rec.OperationID, rec.ReservedGenerationID)
	switch {
	case err != nil:
		return "", "", "", false
	case search.GenerationID != "":
		return changequeue.StateApplied, search.GenerationID, "", true
	case search.ReachedBase:
		return changequeue.StateFailed, "", "the commit did not land", true
	default:
		return changequeue.StateUnknown, "", "the store's lineage cannot tell whether the commit landed", true
	}
}

// resolveApplyingLocked resolves, with the store mutation lock held, every
// change an interrupted application left applying, with the store root's
// keyring (ResolveApplyingChanges): an approval runs it before its own, and
// every filing hold before its replay, so a filing retried after a change
// was left applying answers with the change resolved.
func (s Service) resolveApplyingLocked() {
	_ = s.Runtime.WithKeyring(func(kr *crypto.Keyring) error {
		s.ResolveApplyingChanges(kr)
		return nil
	})
}

// ResolveApplyingChanges records the outcome of every change an
// interrupted application left applying: a reference change's read from its
// name's file (referenceOutcome), and any other's from the store's lineage
// with kr, the store root's open keyring; with no keyring, as at startup
// and before an operator's cosigner reference import or removal, only
// reference changes are resolved. The caller holds the store mutation
// lock: an approval before its own, a filing hold before its replay
// (resolveApplyingLocked), the reconcile every unlock runs, startup, or a
// cosigner reference import or removal. It never fails, so an unlock never
// enters recovery over the queue: a change whose outcome cannot be read now
// stays applying.
func (s Service) ResolveApplyingChanges(kr *crypto.Keyring) {
	q, err := s.Runtime.Changes(s.now())
	if err != nil {
		return
	}
	type outcome struct {
		state      changequeue.State
		generation string
		reason     string
	}
	decided := map[string]outcome{}
	for _, rec := range q.Records() {
		switch {
		case rec.State != changequeue.StateApplying:
		case !rec.Kind.MintsGeneration():
			if state, reason, err := s.referenceOutcome(rec); err == nil {
				decided[rec.ID] = outcome{state, "", reason}
			}
		case kr != nil:
			if state, generation, reason, known := s.lineageOutcome(kr, rec); known {
				decided[rec.ID] = outcome{state, generation, reason}
			}
		}
	}
	if len(decided) == 0 {
		return
	}
	now := s.now()
	var finished []changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		finished = nil
		for _, id := range slices.Sorted(maps.Keys(decided)) {
			o := decided[id]
			next, rec, err := q.Finish(id, o.state, o.generation, o.reason, now)
			if err != nil {
				continue
			}
			q = next
			finished = append(finished, rec)
		}
		return q, nil
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		return
	}
	s.logChanges(expired, finished)
}

// RejectChange ends a pending change with the operator's reason, which its
// agent reads.
func (s Service) RejectChange(ctx context.Context, req adminproto.RejectChangeRequest) adminproto.ChangeResult {
	var result adminproto.ChangeResult
	_ = s.Deps.WithStoreMutation(func() error {
		result = s.endChangeLocked(ctx, func(q *changequeue.Queue, now time.Time) (*changequeue.Queue, changequeue.Record, error) {
			return q.Reject(req.ID, req.Principal, req.Reason, now)
		})
		return nil
	})
	return result
}

func approveFailure(code, message string) adminproto.ApproveChangeResult {
	return adminproto.ApproveChangeResult{Code: code, Error: message}
}

func approveQueueFailure(err error) adminproto.ApproveChangeResult {
	failure := changeQueueFailure(err)
	return approveFailure(failure.Code, failure.Error)
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// RetireUnenrolledChangesLocked ends every pending change principal filed,
// unless principal's key is enrolled: as it is revoked, or before it is
// enrolled again. A key enrolled already keeps its changes, so an approval
// retried after it enrolled the key ends nothing, and only agents file
// changes, so another role's key has none. It reports an error unless the
// queue is durable with them ended. A damaged queue is such an error: its
// file may be repaired rather than discarded, and would then hold the
// changes, so an agent key is not enrolled again until it can be read. The
// caller holds the store mutation lock.
func (s Service) RetireUnenrolledChangesLocked(ctx context.Context, principal string) error {
	role, _, ok := auth.EnrolledKeyPrincipal(principal)
	if !ok || role != auth.RoleAgent || s.principalEnrolled(principal) {
		return nil
	}
	now := s.now()
	var retired []changequeue.Record
	expired, err := s.Runtime.UpdateChanges(now, func(q *changequeue.Queue) (*changequeue.Queue, error) {
		var next *changequeue.Queue
		next, retired = q.Retire(principal, now)
		return next, nil
	})
	if err != nil && !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		return err
	}
	s.logChanges(expired)
	for _, rec := range retired {
		s.logChange(ctx, rec, "", "")
	}
	return err
}
