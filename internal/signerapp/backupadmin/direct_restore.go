// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backupadmin

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/backup"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/storevalidate"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/testcheckpoint"
)

// RestoreBackup authenticates an archive and admits its selected credentials
// before committing the admitted ones through one generation transaction. A
// credential the node cannot admit is skipped and reported, unless the
// request named it.
// Destination policy, templates, and key-type generation state are neither
// read from the archive nor changed by this operation.
func (s Service) RestoreBackup(
	req adminproto.RestoreBackupRequest,
) adminproto.RestoreBackupResult {
	result := adminproto.RestoreBackupResult{OperationID: req.OperationID}
	passphrase := req.ExportPassphrase
	defer crypto.ZeroBytes(passphrase)
	if req.OperationID == "" {
		result.Code = protocol.ResultCodeRestoreFailed
		result.Error = "restore requires an operation ID"
		return result
	}
	archivePath, err := backup.ResolveManagedBackupPath(
		s.Deps.KeyPaths(), req.ArchivePath,
	)
	if err != nil {
		result.Code = protocol.ResultCodeRestoreFailed
		result.Error = err.Error()
		return result
	}
	limiter := s.Deps.RestoreLimiter()
	if retryAfter := limiter.RetryAfter(archivePath); retryAfter > 0 {
		result.Code = protocol.ResultCodeRestoreRateLimited
		result.Error = RestoreRateLimitedError(retryAfter)
		return result
	}

	run := &restoreRun{
		s: s, req: req, result: &result, passphrase: passphrase, archivePath: archivePath,
	}
	err = s.Deps.WithStoreMutation(run.mutate)
	if err != nil {
		// The limiter guards the archive passphrase, so only an attempt
		// that tried it counts: a refusal for the signer's state, or a
		// keyring a lock closed, came before the archive was read.
		if run.archiveTried && !run.archiveAuthenticated {
			limiter.RecordFailure(archivePath)
		}
		var restoreErr *restoreRollbackError
		if errors.As(err, &restoreErr) {
			result.Code = restoreErr.code
		} else {
			result.Code = protocol.ResultCodeRestoreFailed
		}
		result.Error = err.Error()
		return result
	}
	limiter.RecordSuccess(archivePath)
	result.Success = true
	s.Deps.Logf(
		"restored %d credential(s) from archive %s as generation %s; skipped %d",
		len(result.Restored)+result.RestoredOmitted, result.ArchiveSHA256, result.GenerationID, len(result.Skipped)+result.SkippedOmitted,
	)
	return result
}

// restoreRun is one RestoreBackup call: what it was asked, and what it has
// learned and committed so far. Its methods run inside the store mutation.
type restoreRun struct {
	s           Service
	req         adminproto.RestoreBackupRequest
	result      *adminproto.RestoreBackupResult
	passphrase  []byte
	archivePath string
	// wasRecovery is whether the identity was recovery-blocked when the
	// restore acquired the store mutation lock.
	wasRecovery bool
	// archiveTried is set once the archive is read with the passphrase, and
	// archiveAuthenticated once the passphrase is proven: only a failure
	// between the two counts against the rate limit.
	archiveTried         bool
	archiveAuthenticated bool
	// committedGeneration is the generation the restore published, or empty
	// while nothing has been.
	committedGeneration string
	hints               map[string]backup.RotatingStageHint
}

// mutate is the whole store mutation: load and commit under the keyring,
// then bring the runtime up on what was committed (FollowCommit). Every path
// that leaves the runtime behind the store root enters recovery before it
// returns, which is before the store lock is released.
func (r *restoreRun) mutate() (restoreErr error) {
	s, ir, result := r.s, r.s.Runtime, r.result
	defer func() {
		if restoreErr == nil {
			backup.PublishRotatingHints(ir.StageTables(), r.hints, s.Deps.Logf)
		}
	}()
	if err := ir.RequireUnlockedOrRecovery(); err != nil {
		return err
	}
	r.wasRecovery = ir.IsRecovery()
	prepareErr := ir.WithKeyring(r.loadAndCommit)
	if prepareErr != nil {
		if result.CommitUncertain {
			_, _ = ir.FollowCommit(genstore.Uncertain)
		}
		return prepareErr
	}
	if r.committedGeneration == "" {
		if !r.wasRecovery {
			return nil // canonical-plaintext idempotent no-op
		}
		// Nothing was committed, but the reload is a commit's: in recovery it
		// publishes recovery's view, and the reconcile that follows the
		// restore publishes the keys.
		report, reloadErr := ir.FollowCommit(genstore.Committed)
		if reloadErr != nil {
			return restoreFailure(
				protocol.ResultCodeRecoveryBlocked,
				"idempotent restore left signing blocked because the current generation failed reload: %v",
				reloadErr,
			)
		}
		if report != nil {
			result.KeyCount = report.KeyCount
		}
		return nil
	}
	if checkpointErr := testcheckpoint.Reach("restore.store_root_replaced"); checkpointErr != nil {
		_, _ = ir.FollowCommit(genstore.Uncertain)
		return restoreFailure(
			protocol.ResultCodeRestoreRollbackFailed,
			"restore committed as generation %s but cleanup was interrupted; signing is blocked pending reconciliation: %v",
			r.committedGeneration, checkpointErr,
		)
	}

	reloadErr := testcheckpoint.Reach("restore.reload_started")
	if reloadErr != nil {
		_, _ = ir.FollowCommit(genstore.Uncertain)
	} else {
		report, err := ir.FollowCommit(genstore.Committed)
		reloadErr = err
		if report != nil {
			result.KeyCount = report.KeyCount
		}
	}
	if reloadErr == nil {
		return nil
	}
	return restoreFailure(
		protocol.ResultCodeRestoreRollbackFailed,
		"restore committed as generation %s but runtime reload failed; signing is blocked pending recovery: %v",
		r.committedGeneration, reloadErr,
	)
}

// loadAndCommit authenticates the archive, classifies its entries against
// the current generation, and commits what is pending. It returns nil with
// nothing committed when the archive holds nothing new.
func (r *restoreRun) loadAndCommit(masterKey *crypto.Keyring) error {
	s, ir, result, req := r.s, r.s.Runtime, r.result, r.req
	r.archiveTried = true
	set, loadErr := backup.LoadManagedRestoreSet(
		s.Deps.KeyPaths(),

		r.archivePath,
		req.Addresses,
		r.passphrase,
		ir.NodeRole(),
	)
	if loadErr != nil {
		r.archiveAuthenticated = backup.ArchiveAuthenticated(loadErr)
		var refusal *backup.SkipRefusalError
		if errors.As(loadErr, &refusal) {
			result.Skipped, result.SkippedOmitted = projectSkippedEntries(refusal.Skipped)
		}
		return loadErr
	}
	r.archiveAuthenticated = true
	defer set.ZeroSecrets()
	result.Skipped, result.SkippedOmitted = projectSkippedEntries(set.Skipped)
	r.hints = set.StageHints()
	result.ArchiveSHA256 = set.ArchiveSHA256

	current, resolveErr := genstore.ResolveStoreRootWithKeyring(s.Deps.KeyPaths(), masterKey)
	if resolveErr != nil {
		return fmt.Errorf("resolve current generation: %w", resolveErr)
	}
	if r.wasRecovery {
		if validateErr := genstore.ValidateCurrent(current); validateErr != nil {
			return fmt.Errorf("validate recovery-mode current generation: %w", validateErr)
		}
	}
	classification, classifyErr := backup.ClassifyRestoreSet(current, set, masterKey)
	if classifyErr != nil {
		return classifyErr
	}
	result.Identical, result.IdenticalOmitted = projectCredentialEntries(classification.Identical)
	result.Conflicts, result.ConflictsOmitted = projectRestoreConflicts(classification.Conflicts)
	if len(classification.Conflicts) > 0 && !req.ReplaceExisting {
		return restoreFailure(
			protocol.ResultCodeRestoreConflict,
			"%d credential conflict(s) require replace_existing",
			len(classification.Conflicts),
		)
	}
	if len(classification.Pending) == 0 && len(classification.Policies) == 0 && len(classification.SourceTokens) == 0 {
		result.GenerationID = current.GenerationID()
		result.KeyCount = ir.KeyCount()
		return nil
	}
	if r.wasRecovery {
		// The selectors whose credential or source tokens this restore
		// replaces: their destination copies may be the damage it repairs.
		repaired := make(map[string]bool, len(classification.Pending)+len(classification.SourceTokens))
		for i := range classification.Pending {
			repaired[classification.Pending[i].Selector()] = true
		}
		for i := range classification.SourceTokens {
			repaired[classification.SourceTokens[i].Selector()] = true
		}
		opts := storevalidate.Options{
			Paths: s.Deps.KeyPaths(), Candidate: current, Keyring: masterKey,
			ExpectedRole: ir.NodeRole(), DataDir: s.Deps.DataDir(), Config: s.Deps.Config(),
		}
		if validateErr := storevalidate.RecoveryDestination(opts, repaired); validateErr != nil {
			return recoveryRefusal(opts, repaired, set.Skipped, validateErr)
		}
	}
	// After the recovery check, which answers for a damaged destination
	// first: the label scan reads the same destination.
	labelConflicts, labelErr := backup.RestoreLabelConflicts(current, masterKey, classification.Pending)
	if labelErr != nil {
		return fmt.Errorf("read the labels the node holds: %w", labelErr)
	}
	if len(labelConflicts) > 0 {
		return restoreFailure(protocol.ErrCodeLabelInUse, "%s", describeLabelConflicts(labelConflicts))
	}
	// Under the store mutation lock, which an enrollment approval and an
	// agent_changes update also take, so the agents and the mode checked
	// here are the ones in effect when the generation is minted. Every
	// outcome from here on names the keys: refused, given, or perhaps given
	// when the commit's outcome is unknown.
	delegated := projectDelegations(backup.RestoreDelegations(current, masterKey, classification.Pending, ir.CommittedFingerprints(auth.RoleAgent)))
	result.Delegated, result.DelegatedOmitted = adminproto.Reported(delegated)
	cfg := ir.Config()
	mode := string(cfg.AgentChanges())
	if err := checkDelegations(req.DelegationDigest, mode, delegated); err != nil {
		return err
	}
	if len(delegated) > 0 && cfg.IsUnsaved(adminproto.AdminSettingAgentChanges) {
		return delegationUnsaved("restore", len(delegated), mode, ir.IsRecovery())
	}
	return r.commit(current, set, classification, masterKey)
}

// delegationUnsaved refuses a restore or rollback that gives keys to
// enrolled agents while the agent_changes mode is in effect but not saved,
// whatever digest it sends: a restart would load the saved mode, not the
// one the operator confirmed, as an agent's enrollment approval is refused
// for (agent_changes_unsaved). It says what to do first: save the mode in
// Settings, or in recovery, where apadmin does not open Settings, restart
// the daemon, whose mode is then the saved one.
func delegationUnsaved(what string, given int, mode string, recovery bool) error {
	first := "save it by setting agent_changes again in Settings, then " + what + " again"
	if recovery {
		first = "in recovery, restart the daemon, which starts under the saved mode, then " + what + " again"
		if what == "restore" {
			first += ", or leave these keys out of the selection if the repair does not need them"
		}
	}
	return restoreFailure(protocol.ResultCodeAgentChangesUnsaved,
		"%s refused: it gives %d key(s) to enrolled agents, and the node's agent_changes mode (%s) is in effect but not saved, so a restart would put them under the saved mode instead; %s",
		what, given, mode, first)
}

// checkDelegations refuses a restore whose keys given to enrolled agents,
// with the agent_changes mode, are not the ones the request's digest
// confirmed; an omitted digest confirms that it gives none.
func checkDelegations(confirmed, agentChanges string, delegated []adminproto.Delegation) error {
	if adminproto.DelegationDigest(agentChanges, delegated) == confirmed {
		return nil
	}
	switch {
	case confirmed == "":
		return restoreFailure(protocol.ResultCodeRestoreDelegationMismatch,
			"restore refused: it gives %d key(s) to enrolled agents, %s to %s first, with agent_changes %s; confirm them with the delegation digest from a preview of the same selection",
			len(delegated), delegated[0].Selector, delegated[0].Fingerprint, agentChanges)
	case len(delegated) == 0:
		return restoreFailure(protocol.ResultCodeRestoreDelegationMismatch,
			"restore refused: it no longer gives any key to an enrolled agent, unlike the preview its delegation digest confirmed; preview it again")
	default:
		return restoreFailure(protocol.ResultCodeRestoreDelegationMismatch,
			"restore refused: the %d key(s) it gives to enrolled agents, or agent_changes (now %s), differ from the preview its delegation digest confirmed; preview it again",
			len(delegated), agentChanges)
	}
}

func projectDelegations(delegated []backup.Delegation) []adminproto.Delegation {
	out := make([]adminproto.Delegation, len(delegated))
	for i, delegation := range delegated {
		out[i] = adminproto.Delegation{Selector: delegation.Selector, Fingerprint: delegation.Fingerprint}
	}
	return out
}

// recoveryRefusal explains a recovery restore refused for destination damage
// outside what it repairs. When the damage lies only in credentials the
// backup holds but skips, it names the damaged ones with the skip reason: a
// skipped copy repairs nothing. It keeps the validation's own error. It only
// words the refusal, which is already decided, so the checks it runs never
// let a restore through.
func recoveryRefusal(
	opts storevalidate.Options,
	repaired map[string]bool,
	skipped []backup.SkippedEntry,
	validateErr error,
) error {
	if damaged := damagedSkippedRepairs(opts, repaired, skipped); len(damaged) > 0 {
		more := ""
		if len(damaged) > 1 {
			more = fmt.Sprintf(" (and %d more)", len(damaged)-1)
		}
		return restoreFailure(
			protocol.ResultCodeRecoveryBlocked,
			"recovery restore refused: damaged destination credential %s%s is in the backup, but its copy there is skipped (%s): %v",
			damaged[0].Quoted().Selector, more, damaged[0].Quoted().Reason, validateErr,
		)
	}
	return restoreFailure(
		protocol.ResultCodeRecoveryBlocked,
		"recovery restore refused because destination authority outside the authenticated credential selection is damaged: %v",
		validateErr,
	)
}

// damagedSkippedRepairs returns the skipped credentials whose destination
// file is damaged, when the destination's damage lies in them alone, and
// nothing otherwise.
func damagedSkippedRepairs(opts storevalidate.Options, repaired map[string]bool, skipped []backup.SkippedEntry) []backup.SkippedEntry {
	bySelector := make(map[string]backup.SkippedEntry, len(skipped))
	for _, entry := range skipped {
		bySelector[entry.Selector] = entry
	}
	scan, err := keys.ScanKeysDirectory(opts.Candidate, opts.Keyring, repaired)
	if err != nil {
		return nil
	}
	widened := maps.Clone(repaired)
	var damaged []backup.SkippedEntry
	for _, warning := range scan.Warnings {
		selector, _, ok := keys.ParseManagedCredentialFilename(filepath.Base(warning.KeyFile))
		entry, held := bySelector[selector]
		if !ok || !held {
			return nil
		}
		if !widened[selector] {
			widened[selector] = true
			damaged = append(damaged, entry)
		}
	}
	if len(damaged) == 0 || storevalidate.RecoveryDestination(opts, widened) != nil {
		return nil
	}
	return damaged
}

// commit mints the generation that holds the restored entries. A mint that
// may have replaced the store root without proving it durable reports the
// commit as uncertain; the caller enters recovery once WithKeyring returns.
func (r *restoreRun) commit(
	current storepaths.GenPaths,
	set *backup.RestoreSet,
	classification backup.RestoreClassification,
	masterKey *crypto.Keyring,
) error {
	s, ir, result, req := r.s, r.s.Runtime, r.result, r.req
	parent := current.GenerationID()
	generationID, generationErr := genstore.NewGenerationID(time.Now())
	if generationErr != nil {
		return generationErr
	}
	var rollbackCapability *genstore.RollbackCapability
	if !r.wasRecovery {
		rollbackCapability = genstore.NewRollbackCapabilitySeed(
			req.OperationID,
			set.ArchiveSHA256,
			parent,
		)
	}
	_, mintErr := genstore.Mint(s.Deps.KeyPaths(), genstore.MintRequest{
		GenerationID:       generationID,
		Parent:             parent,
		Operation:          genstore.OperationCredentialRestore,
		OperationID:        req.OperationID,
		RollbackCapability: rollbackCapability,
		CreatedAt:          time.Now(),
		Integrity:          masterKey,
		ValidateCandidate:  storevalidate.StandardCandidate(s.Deps.KeyPaths(), ir.NodeRole(), s.Deps.DataDir(), s.Deps.Config(), masterKey),
		Apply: func(staged storepaths.GenPaths) error {
			for i := range classification.Policies {
				entry := classification.Policies[i]
				if applyErr := backup.ApplyPolicyEntry(staged, ir.NodeRole(), entry, masterKey); applyErr != nil {
					return fmt.Errorf("apply restored policy %s: %w", entry.Selector(), applyErr)
				}
			}
			for i := range classification.Pending {
				entry := classification.Pending[i]
				if applyErr := backup.ApplyCredentialEntry(
					staged, entry, masterKey, req.ReplaceExisting,
				); applyErr != nil {
					return fmt.Errorf("apply restored credential %s: %w", entry.Selector(), applyErr)
				}
			}
			for i := range classification.SourceTokens {
				entry := classification.SourceTokens[i]
				if applyErr := backup.ApplySourceTokensEntry(staged, entry, masterKey); applyErr != nil {
					return fmt.Errorf("apply restored source tokens %s: %w", entry.Selector(), applyErr)
				}
			}
			return nil
		},
	})
	if mintErr != nil {
		if genstore.MintOutcomeOf(mintErr) != genstore.NotCommitted {
			// The caller enters recovery once WithKeyring has returned
			// (FollowCommit), before the store mutation lock is released.
			r.committedGeneration = generationID
			result.GenerationID = generationID
			result.CommitUncertain = true
			return restoreFailure(
				protocol.ResultCodeRestoreRollbackFailed,
				"restore may have committed as generation %s; signing is blocked pending reconciliation: %v",
				generationID, mintErr,
			)
		}
		return fmt.Errorf("restore failed before commit: %w", mintErr)
	}
	result.GenerationID = generationID
	r.committedGeneration = generationID
	result.Restored, result.RestoredOmitted = projectCredentialEntries(classification.Pending)
	for _, entry := range classification.Policies {
		result.PoliciesRestored = append(result.PoliciesRestored, entry.Selector())
	}
	for _, entry := range classification.SourceTokens {
		result.SourceTokensRestored = append(result.SourceTokensRestored, entry.Selector())
	}

	return nil
}

// projectCredentialEntries lists the first credentials for a result and
// returns how many it left out.
func projectCredentialEntries(entries []backup.CredentialEntry) ([]adminproto.RestoreCredential, int) {
	listed, omitted := adminproto.Reported(entries)
	result := make([]adminproto.RestoreCredential, len(listed))
	for i := range listed {
		result[i] = adminproto.RestoreCredential{
			Selector: listed[i].Selector(),
			Category: listed[i].Category(),
			KeyType:  listed[i].KeyType(),
		}
	}
	return result, omitted
}

// projectSkippedEntries lists the first skipped credentials for a result,
// each as a reply quotes it, and returns how many it left out.
func projectSkippedEntries(skipped []backup.SkippedEntry) ([]adminproto.RestoreSkipped, int) {
	listed, omitted := adminproto.Reported(skipped)
	if len(listed) == 0 {
		return nil, omitted
	}
	result := make([]adminproto.RestoreSkipped, len(listed))
	for i, entry := range listed {
		quoted := entry.Quoted()
		result[i] = adminproto.RestoreSkipped{Selector: quoted.Selector, Reason: quoted.Reason}
	}
	return result, omitted
}

// maxConflictReasonBytes bounds a conflict's reason, which can quote a
// destination read error.
const maxConflictReasonBytes = 1024

// projectRestoreConflicts lists the first conflicts for a result and returns
// how many it left out.
func projectRestoreConflicts(conflicts []backup.RestoreConflict) ([]adminproto.RestoreConflict, int) {
	listed, omitted := adminproto.Reported(conflicts)
	result := make([]adminproto.RestoreConflict, len(listed))
	for i := range listed {
		result[i] = adminproto.RestoreConflict{
			Selector:       listed[i].Selector,
			Category:       listed[i].Category,
			KeyType:        listed[i].KeyType,
			ExistingSHA256: listed[i].ExistingSHA256,
			Reason:         backup.BoundText(listed[i].Reason, maxConflictReasonBytes),
		}
	}
	return result, omitted
}

// describeLabelConflicts names the first labels a restore would leave on
// more than one key, with their holders.
func describeLabelConflicts(conflicts []backup.LabelConflict) string {
	const shown = 3
	parts := make([]string, 0, shown)
	for _, conflict := range conflicts[:min(len(conflicts), shown)] {
		parts = append(parts, fmt.Sprintf("label %q would be held by %s", conflict.Label, strings.Join(conflict.Selectors, ", ")))
	}
	message := "restore refused: " + strings.Join(parts, "; ")
	if len(conflicts) > shown {
		message += fmt.Sprintf("; and %d more", len(conflicts)-shown)
	}
	return message + "; restore a selection without them"
}
