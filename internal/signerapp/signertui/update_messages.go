// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/theme"

	tea "github.com/charmbracelet/bubbletea"
)

// Handlers for the messages update dispatches whose handling is more than a
// few lines. Each is the body of its case in update.

func (m Model) handleKeyMsg(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.belowMinSize() {
		// The operator cannot see the screen a key would act on, so
		// only quitting is allowed, and nothing counts as activity.
		if msg.String() == "ctrl+c" {
			return m.handleKeyPress(msg)
		}
		return m, nil
	}
	var activityCmd tea.Cmd
	m, activityCmd = m.recordUserActivity(time.Now())
	next, cmd := m.handleKeyPress(msg)
	return next, tea.Batch(activityCmd, cmd)
}

func (m Model) handleWindowSizeMsg(msg tea.WindowSizeMsg) (tea.Model, tea.Cmd) {
	m.sizeKnown = true
	m.width = msg.Width
	m.height = msg.Height
	if m.standalone {
		m.height--
	}
	if m.signing.request != nil {
		m.resizeSigningViewport()
	}
	if m.browser.active() {
		m.browser.keepSelectionVisible(m.fileBrowserVisibleRows())
	}
	return m, nil
}

func (m Model) handleAuthResultMsg(msg AuthResultMsg) (tea.Model, tea.Cmd) {
	m.auth.loggingIn = false
	if msg.Success {
		// Server will send signer status next; key-type and template
		// information arrives via the admin protocol (ListKeyTypes).
		m.auth.passphraseError = ""
		m.clearAuthPassphrase()
		m.resetActivityState()
		// The signer may have restarted since that result.
		m.admin.settingWarning = settingResultWarning{}
		// The status that follows says what the signer is now, and an
		// unlocked one is entered afresh (handleSignerStatusMsg).
		m.signerStatusKnown = false
	} else if msg.Code == protocol.ErrCodeLoginTimeout {
		// The signer gave up on this login and closes the connection;
		// stay disconnected rather than retake its single login slot.
		m.endAdminSession()
		m.connectionState = ConnectionDisconnected
		m.auth.passphraseError = ""
		m.auth.endedReason = loginTimeoutReason
		return m, nil
	} else {
		// Authentication failed - show error and stay on auth screen
		m.auth.passphraseError = msg.Error
		if m.auth.passphraseError == "" {
			m.auth.passphraseError = "Authentication failed"
		}
		if isSeriousUnlockError(msg.Code) {
			m.showSeriousErrorPopup("Signer unlock failed", msg.Error, ViewAuth)
			m.clearAuthPassphrase()
		}
	}
	return m, nil
}

func (m Model) handleLocalIdleDisconnectedMsg(msg localIdleDisconnectedMsg) (tea.Model, tea.Cmd) {
	// Stay disconnected: an automatic reconnect would sit at the login
	// screen holding the signer's single login slot, locking out every
	// other apadmin until someone found this terminal.
	m.endAdminSession()
	m.connectionState = ConnectionDisconnected
	m.signerStatusKnown = false
	m.viewState = ViewAuth
	m.auth.passphraseError = ""
	m.auth.loggingIn = false
	m.auth.endedReason = msg.Reason
	m.lastError = ""
	return m, nil
}

func (m Model) handleSignerStatusMsg(msg SignerStatusMsg) (tea.Model, tea.Cmd) {
	m.signerWarnings = msg.Warnings
	switch signerRuntimeStateFromWire(msg.State) {
	case signerRuntimeUnlocked:
		if m.signerStatusKnown && m.signerState == signerRuntimeUnlocked {
			// A signer already shown unlocked pushes its status when its
			// alerts change (the rotating stage table worker): the
			// operator's screen, and whatever runs on it, stays.
			m.keyCount = msg.KeyCount
			return m, nil
		}
		return m, m.enterUnlocked(msg.KeyCount)
	case signerRuntimeRecovery:
		// Signing is blocked by store damage or an unresolved generation
		// transition; open the general recovery screen.
		return m, m.enterRecovery()
	default:
		// Signer locked; show unlock screen immediately regardless of
		// current view. Any in-progress operation would fail anyway since
		// the keyring has been zeroed. Key types are not asked for: a
		// locked signer cannot list them, and enterUnlocked loads them.
		abort := m.interruptBackupTransfers(true)
		m.applySignerLockedState()
		return m, tea.Batch(m.sendGetAdminSettingsCmd(), abort)
	}
}

func (m Model) handleUnlockResultMsg(msg UnlockResultMsg) (tea.Model, tea.Cmd) {
	m.auth.loggingIn = false
	if msg.Success {
		m.auth.passphraseError = ""
		m.clearAuthPassphrase()
		if msg.Code == protocol.ResultCodeRecoveryBlocked {
			// Unlock succeeded into recovery mode; signing stays blocked
			// until a strict reconcile/reload succeeds.
			return m, m.enterRecovery()
		}
		return m, m.enterUnlocked(msg.KeyCount)
	} else {
		m.auth.passphraseError = msg.Error
		if m.auth.passphraseError == "" {
			m.auth.passphraseError = "Unlock failed"
		}
		if isSeriousUnlockError(msg.Code) {
			m.showSeriousErrorPopup("Signer unlock failed", msg.Error, ViewUnlock)
			m.clearAuthPassphrase()
		}
	}
	return m, nil
}

func (m Model) handleKeysListMsg(msg KeysListMsg) (tea.Model, tea.Cmd) {
	// Sort keys alphabetically by address
	sort.Slice(msg.Keys, func(i, j int) bool {
		return msg.Keys[i].Address < msg.Keys[j].Address
	})
	m.keylist.keys = msg.Keys
	m.keyCount = len(msg.Keys)
	// Ensure selectedKey and scrollOffset are within bounds
	displayKeys := m.filteredKeys()
	if m.keylist.selectedKey >= len(displayKeys) {
		m.keylist.selectedKey = len(displayKeys) - 1
		if m.keylist.selectedKey < 0 {
			m.keylist.selectedKey = 0
		}
	}
	m.keylist.scrollOffset = m.keyListScrollOffset(len(displayKeys))
	return m, m.requestKeyListPolicy()
}

// keyListPolicyRead prefixes the request IDs of the key list's summary
// reads. Keys are listed twice for one change (the change's own reply and
// the keys-changed notice), so a read can be superseded while in flight;
// its answer, or its failure, is still the key list's, never the status
// bar's.
const keyListPolicyRead = "keylist-policy"

func isKeyListPolicyRead(id string) bool {
	return strings.HasPrefix(id, keyListPolicyRead+"-")
}

// requestKeyListPolicy reads the policy summary the key list marks keys
// with a policy of their own from.
func (m *Model) requestKeyListPolicy() tea.Cmd {
	m.keylist.pendingPolicyID = newRequestID(keyListPolicyRead)
	return m.sendGetPolicyCmd(m.keylist.pendingPolicyID)
}

// handleKeyListPolicy takes the marks from the latest read; a superseded
// read's answer is dropped.
func (m Model) handleKeyListPolicy(msg PolicyLoadedMsg) Model {
	if msg.Policy.ID != m.keylist.pendingPolicyID {
		return m
	}
	m.keylist.pendingPolicyID = ""
	m.keylist.ownPolicy = nil
	if msg.Policy.Success {
		m.keylist.ownPolicy = ownPolicyKeys(msg.Policy)
	}
	return m
}

// ownPolicyKeys is the keys a policy summary says have a policy of their own.
func ownPolicyKeys(p protocol.PolicyMessage) map[string]bool {
	own := make(map[string]bool)
	for _, key := range p.Keys {
		if key.Status == adminproto.PolicyKeyOwn {
			own[key.Key] = true
		}
	}
	return own
}

// handleFailure routes an untyped failure, from the daemon (ErrorMsg) or from
// a send (sendFailedMsg), to the request id names.
func (m Model) handleFailure(id string, err error) (Model, tea.Cmd) {
	if m.mnemonicExport.pending && id == m.mnemonicExport.requestID {
		m.mnemonicExport.pending = false
		m.mnemonicExport.error = err.Error()
		return m, nil
	}
	if next, ok := m.failPendingSourceTokens(id, err); ok {
		return next, nil
	}
	if isKeyListPolicyRead(id) {
		if id == m.keylist.pendingPolicyID {
			m.keylist.pendingPolicyID, m.keylist.ownPolicy = "", nil
		}
		return m, nil
	}
	if next, cmd, ok := m.failPendingPolicyExport(id, err); ok {
		return next, cmd
	}
	if next, ok := m.failPendingBackupExport(id, err); ok {
		return next, nil
	}
	if next, cmd, ok := m.failPendingBackupImport(id, err); ok {
		return next, cmd
	}
	if next, ok := m.failPendingBackupDelete(id, err); ok {
		return next, nil
	}
	if next, cmd, ok := m.failPendingNodePresets(id, err); ok {
		return next, cmd
	}
	if next, ok := m.failPendingPolicyApply(id, err); ok {
		return next, nil
	}
	if next, cmd, ok := m.failPendingPolicyView(id, err); ok {
		return next, cmd
	}
	if next, ok := m.failPendingLibraryDetails(id, err); ok {
		return next, nil
	}
	if next, ok := m.failPendingClientsList(id, err); ok {
		return next, nil
	}
	if next, ok := m.failAgentChangesRead(id, err); ok {
		return next, nil
	}
	if next, cmd, ok := m.failChangesRequest(id, err); ok {
		return next, cmd
	}
	if next, cmd, ok := m.failInspectRead(id, err); ok {
		return next, cmd
	}
	if next, cmd, ok := m.failEnrollmentAnswer(id, err); ok {
		return next, cmd
	}
	if next, ok := m.failOperationInProgress(id, err); ok {
		return next, nil
	}
	if id != "" && id == m.restore.pendingID {
		return m.failRestoreRequest(err), nil
	}
	// A failed key details read is reported in the status line like any
	// other failure; the key list stops waiting on it.
	if id != "" && id == m.details.requestID {
		m.details.requestID = ""
	}
	m.lastError = err.Error()
	return m, nil
}

func (m Model) handleGenerateResultMsg(msg GenerateResultMsg) (tea.Model, tea.Cmd) {
	if m.isRecoveryBlockedReply(msg.ID, msg.Code) {
		m = m.settleGenerateReview(msg)
		return m.showRecoveryBlockedReply(keyChangeCause("Key generation", msg.Address, msg.Error))
	}
	if !m.takeOperationReply(msg.ID) {
		return m.holdLateSuccess(msg.ID, msg.Success, msg), nil
	}
	return m.applyGenerateResult(msg)
}

// isRecoveryBlockedReply reports a reply to this session's generate, delete or
// import, or to a KeyType Library action, whose reload entered recovery. The signer pushes its new state while that reload
// runs, so the recovery screen is usually open when the reply arrives, which
// would make it a late failure and drop it, cause and all.
func (m Model) isRecoveryBlockedReply(id, code string) bool {
	return code == protocol.ResultCodeRecoveryBlocked && id != "" && id == m.operation.id
}

// keyChangeCause is a recovery_blocked reply's cause for the recovery
// screen: the change, the key it wrote or removed when the reply names one,
// and the reply's error.
func keyChangeCause(change, address, errText string) string {
	if address != "" {
		change += " of " + address
	}
	return change + ": " + errText
}

// showRecoveryBlockedReply ends the operation on the recovery screen with the
// reply's cause, which names what to repair before the reconcile, as a policy
// apply that ended in recovery does. A lock that came after the recovery,
// before the reply, stands, as it does for a reconcile's or a rollback's
// reply: the next unlock finds the recovery.
func (m Model) showRecoveryBlockedReply(cause string) (tea.Model, tea.Cmd) {
	m.operation = pendingOperation{}
	if m.signerKnownLocked() {
		return m, nil
	}
	var cmd tea.Cmd
	if m.viewState != ViewStoreRecovery {
		cmd = m.enterRecovery()
	}
	m.restore.recoveryError = cause
	return m, cmd
}

// applyGenerateResult shows a generation's result.
func (m Model) applyGenerateResult(msg GenerateResultMsg) (tea.Model, tea.Cmd) {
	m = m.settleGenerateReview(msg)
	if msg.Success {
		m.lastError = ""
		m.cosigner.generateFromManager = false
		m.forms.generatedAddress = msg.Address
		m.forms.generatedKeyType = msg.KeyType
		m.forms.generatedWarnings = msg.Warnings
		m.forms.generatedWarningsOpen = false
		m.viewState = ViewGenerateDisplay
		return m, m.sendListKeysCmd()
	} else {
		m.forms.generateError = msg.Error
		// Go back to params view for generic LogicSigs, otherwise form
		if m.forms.genericLSigParams != nil {
			m.viewState = ViewGenerateParams
		} else {
			m.viewState = ViewGenerateForm
		}
	}
	return m, nil
}

func (m Model) handleDeleteResultMsg(msg DeleteResultMsg) (tea.Model, tea.Cmd) {
	if m.isRecoveryBlockedReply(msg.ID, msg.Code) {
		cause := keyChangeCause("Key deletion", m.del.address, msg.Error)
		m.del.address = ""
		m.del.keyType = ""
		return m.showRecoveryBlockedReply(cause)
	}
	if !m.takeOperationReply(msg.ID) {
		return m, nil
	}
	if msg.Success {
		m.lastError = ""
		// Clear delete state and return to key list
		m.del.address = ""
		m.del.keyType = ""
		m.viewState = ViewKeyList
		// Request updated key list
		return m, m.sendListKeysCmd()
	} else {
		m.lastError = msg.Error
		// Return to confirm dialog on error
		m.viewState = ViewDeleteConfirm
	}
	return m, nil
}

// handleRestorePreviewMsg applies a preview only while the passphrase screen
// still waits on that preview request. One that arrives after a lock showed
// the unlock screen, where previewing is still set, changes nothing.
func (m Model) handleRestorePreviewMsg(msg RestorePreviewMsg) (tea.Model, tea.Cmd) {
	if msg.ID == "" || msg.ID != m.restore.pendingID || !m.restore.previewing || m.viewState != ViewRestorePassphrase {
		return m, nil
	}
	m.restore.pendingID = ""
	m.restore.previewing = false
	if msg.Error != "" {
		m.clearRestorePassphrase()
		m.restore.passphraseError = msg.Error
		m.viewState = ViewRestorePassphrase
		return m, nil
	}
	m.lastError = ""
	m.restore.archivePath = msg.ArchivePath
	m.restore.archiveCreatedAt = msg.ArchiveCreatedAt
	m.restore.agentChanges = msg.AgentChanges
	m.restore.agentChangesUnsaved = msg.AgentChangesUnsaved
	m.restore.previewKeys = msg.Keys
	m.restore.previewSkipped = msg.Skipped
	m.restore.previewSkipOmitted = msg.SkippedOmitted
	m.restore.passphraseError = ""
	m.restore.previewError = ""
	m.restore.selectedKey = 0
	m.restore.previewScrollOffset = 0
	m.restore.previewFocus = restoreFocusList
	m.initializeRestoreSelection()
	m.viewState = ViewRestorePreview
	return m, nil
}

func (m Model) handleRestoreBackupResultMsg(msg RestoreBackupResultMsg) (tea.Model, tea.Cmd) {
	if m.signerKnownLocked() {
		// The signer locked after the restore was sent: the lock stands,
		// as for a reconcile's or a rollback's reply, and the signer's
		// state on the next unlock says what is needed.
		if !msg.Result.Success {
			m.restore.recoveryError = msg.Result.Error
		}
		return m, nil
	}
	if !msg.Result.Success && msg.Result.Code == protocol.ResultCodeRestoreConflict {
		m.clearRestorePassphrase()
		m.restore.replaceExisting = true
		m.restore.replaceConflicts = append([]RestoreConflict(nil), msg.Result.Conflicts...)
		m.restore.replaceConflictsOmitted = msg.Result.ConflictsOmitted
		m.restore.passphraseError = fmt.Sprintf(
			"%d credential conflict(s). Re-enter the export passphrase and press Enter to confirm replacement.",
			len(msg.Result.Conflicts)+msg.Result.ConflictsOmitted,
		)
		m.viewState = ViewRestorePassphrase
		return m, nil
	}
	if !msg.Result.Success && msg.Result.Code == protocol.ResultCodeRestoreDelegationMismatch {
		// What the preview showed is out of date; a new preview shows what
		// the restore would now do.
		m.clearRestorePassphrase()
		m.restore.replaceExisting = false
		m.restore.replaceConflicts = nil
		m.restore.replaceConflictsOmitted = 0
		m.restore.passphraseError = "The keys this restore gives to enrolled agents, or agent_changes, changed since the preview. Re-enter the export passphrase to preview it again."
		m.viewState = ViewRestorePassphrase
		return m, nil
	}
	m.clearRestorePassphrase()
	m.restore.replaceExisting = false
	m.restore.replaceConflicts = nil
	m.restore.replaceConflictsOmitted = 0
	withPolicy := make(map[string]bool, len(msg.Result.PoliciesRestored))
	for _, key := range msg.Result.PoliciesRestored {
		withPolicy[key] = true
	}
	withTokens := make(map[string]bool, len(msg.Result.SourceTokensRestored))
	for _, key := range msg.Result.SourceTokensRestored {
		withTokens[key] = true
	}
	restored := make([]RestoreKeyInfo, 0, len(msg.Result.Restored)+len(withPolicy)+len(withTokens))
	listed := make(map[string]bool, cap(restored))
	for _, entry := range msg.Result.Restored {
		restored = append(restored, RestoreKeyInfo{Address: entry.Selector, KeyType: entry.KeyType, HasPolicy: withPolicy[entry.Selector]})
		listed[entry.Selector] = true
	}
	// A key whose credential was already identical is listed for what the
	// restore installed with it.
	for _, keys := range [][]string{msg.Result.PoliciesRestored, msg.Result.SourceTokensRestored} {
		for _, key := range keys {
			if !listed[key] {
				restored = append(restored, RestoreKeyInfo{Address: key, HasPolicy: withPolicy[key]})
				listed[key] = true
			}
		}
	}
	m.restore.result = RestoreDisplayResult{
		ArchivePath: m.restore.archivePath,
		Success:     msg.Result.Success,
		Activated:   restored,
		// Restored is bounded, so some restored keys may not be listed.
		ActivatedOmitted: msg.Result.RestoredOmitted,
		TokensRestored:   withTokens,
		Skipped:          restoreSkippedUnion(m.restore.previewSkipped, msg.Result.Skipped),
		// Each list is bounded on its own; their omitted counts add.
		SkippedOmitted: m.restore.previewSkipOmitted + msg.Result.SkippedOmitted,
		KeyCount:       msg.Result.KeyCount,
		Error:          msg.Result.Error,
	}
	m.restore.displaySelectedKey = 0
	m.restore.displayScrollOffset = 0
	if msg.Result.Success {
		m.viewState = ViewRestoreDisplay
		return m, tea.Batch(m.sendListKeysCmd(), m.sendListKeyTypesCmd())
	}
	var cmd tea.Cmd
	if msg.Result.Code == protocol.ResultCodeRestoreRollbackFailed || msg.Result.Code == protocol.ResultCodeRecoveryBlocked {
		// The signer is recovery-blocked: enter that state, as every
		// path into it does, but show the restore's result first; leaving
		// it opens the recovery screen.
		cmd = m.enterRecovery()
	}
	m.viewState = ViewRestoreDisplay
	return m, cmd
}

func (m Model) handleRollbackRestoreResultMsg(msg RollbackRestoreResultMsg) (tea.Model, tea.Cmd) {
	if m.signerKnownLocked() {
		return m.recordLateRollback(msg.Result), nil
	}
	if msg.Result.Code == protocol.ResultCodeRestoreDelegationMismatch && msg.Result.DelegationDigest != "" {
		return m.openRollbackDelegationConfirm(msg.Result), nil
	}
	if !msg.Result.Success {
		if next, cmd, ok := m.handleRefusedBackupUndo(msg.Result); ok {
			return next, cmd
		}
		m.backups.undoPending = false
		if msg.Result.Code == protocol.ResultCodeRestoreRollbackFailed || msg.Result.Code == protocol.ResultCodeRecoveryBlocked ||
			m.signerState == signerRuntimeRecovery {
			cmd := m.enterRecovery()
			m.restore.recoveryError = msg.Result.Error
			return m, cmd
		}
		m.restore.recoveryError = msg.Result.Error
		m.lastError = msg.Result.Error
		m.viewState = ViewKeyList
		return m, nil
	}
	m.backups.undoPending = false
	m.restore.recoveryError = "Restore rollback completed; reconciling current generation"
	m.viewState = ViewStoreRecovery
	return m, m.sendReconcileStoreCmd(m.beginRestoreRequest("reconcile-store"))
}

func (m Model) handleReconcileStoreResultMsg(msg ReconcileStoreResultMsg) (tea.Model, tea.Cmd) {
	if m.signerKnownLocked() {
		// The signer locked after the reconcile was sent; its state on
		// the next unlock says what is needed. (A reply from an ended
		// session is never delivered.)
		if !msg.Result.Success {
			m.restore.recoveryError = msg.Result.Error
		}
		return m, nil
	}
	if !msg.Result.Success {
		// The signer is recovery-blocked whichever screen the operator
		// moved to; the recovery screen is where that is handled. It is
		// entered as every path into recovery enters it, closing what
		// recovery closes.
		cmd := m.enterRecovery()
		m.restore.recoveryError = msg.Result.Error
		return m, cmd
	}
	m.restore.recoveryError = ""
	if !m.restoreFlowWaiting() {
		// The operator moved on from the recovery screen meanwhile: the
		// signer is unlocked all the same, so enter that state, loading
		// what unlock loads, but keep their screen.
		view := m.viewState
		cmd := m.enterUnlocked(msg.Result.KeyCount)
		m.viewState = view
		m.restore.returnToRecovery = false
		return m, cmd
	}
	return m, m.enterUnlocked(msg.Result.KeyCount)
}

func (m Model) handleImportResultMsg(msg ImportResultMsg) (tea.Model, tea.Cmd) {
	if m.isRecoveryBlockedReply(msg.ID, msg.Code) {
		// The key was imported: its recovery phrase leaves the form, as
		// it does on success.
		m.clearImportMnemonic()
		return m.showRecoveryBlockedReply(keyChangeCause("Key import", msg.Address, msg.Error))
	}
	if !m.takeOperationReply(msg.ID) {
		return m.holdLateSuccess(msg.ID, msg.Success, msg), nil
	}
	return m.applyImportResult(msg)
}

// applyImportResult shows an import's result.
func (m Model) applyImportResult(msg ImportResultMsg) (tea.Model, tea.Cmd) {
	if msg.Success {
		m.lastError = ""
		m.clearImportMnemonic()
		m.forms.importError = ""
		// Store imported key info for display
		m.forms.importedAddress = msg.Address
		m.forms.importedKeyType = msg.KeyType
		m.viewState = ViewImportDisplay
		// Also refresh key list in background
		return m, m.sendListKeysCmd()
	} else {
		m.forms.importError = msg.Error
		// Return to the form the import was sent from to show the error.
		m.viewState = m.importErrorView()
	}
	return m, nil
}

func (m Model) handleBackupResultMsg(msg BackupResultMsg) (tea.Model, tea.Cmd) {
	if !m.takeOperationReply(msg.ID) {
		return m.holdLateSuccess(msg.ID, msg.Success, msg), nil
	}
	return m.applyBackupResult(msg)
}

// applyBackupResult shows a backup's result.
func (m Model) applyBackupResult(msg BackupResultMsg) (tea.Model, tea.Cmd) {
	if msg.Success {
		m.lastError = ""
		m.backup.archivePath = msg.ArchivePath
		m.backup.archiveWarning = msg.Warning
		m.clearBackupPassphrases()
		m.backup.confirmError = ""
		m.viewState = ViewBackupDisplay
	} else {
		m.backup.confirmError = msg.Error
		m.viewState = ViewBackupConfirm
	}
	return m, nil
}

// importErrorView is the form a failed import returns to: the parameter form
// for a key type that takes parameters, otherwise the import form. As on the
// generate side (generateErrorView), the parameter form needs its values: an
// import sent from the import form while the key type list changed under it
// has none, and returns to the import form.
func (m Model) importErrorView() ViewState {
	if m.forms.genericLSigParams != nil && getParamSpecForKeyType(getImportKeyTypeByIndex(m.forms.importKeyType)) != nil {
		return ViewImportParams
	}
	return ViewImportForm
}

func (m Model) handleAdminSettingsMsg(msg AdminSettingsMsg) (tea.Model, tea.Cmd) {
	// Detect theme change and re-init styles
	if m.admin.settings == nil || m.admin.settings.Theme != msg.Settings.Theme {
		theme.Init(msg.Settings.Theme)
		initStyles()
	}
	m.admin.settings = &msg.Settings
	if w := m.admin.settingWarning; w.key != "" && !slices.Contains(msg.Settings.UnsavedSettings, w.key) {
		// Saved since, perhaps by another admin client.
		m.admin.settingWarning = settingResultWarning{}
	}
	m.syncKeyListWithRole()
	timeoutCmd := m.applyAdminSettingsTimeout(msg.Settings)
	return m, timeoutCmd
}

func (m Model) handleAdminSettingUpdatedMsg(msg AdminSettingUpdatedMsg) (tea.Model, tea.Cmd) {
	// A value in effect but not saved is not a failure. The panel draws
	// its unsaved warning from the settings re-read below; the status
	// line gives the signer's reason.
	switch {
	case msg.Code == protocol.ResultCodeAppliedNotSaved:
		reason := msg.Error
		if reason == "" {
			reason = msg.Key + " is in effect but not saved"
		}
		text := "Warning: " + reason
		if m.settingUnsaved(msg.Key) {
			// A retry of a save that had failed failed again: the way
			// out goes ahead of the cause, so the line's cut keeps it.
			text = "restart apsigner for the saved value; " + msg.Key + " still not saved: " + reason
		}
		m.admin.settingWarning = settingResultWarning{key: msg.Key, text: text}
	case !msg.Success:
		m.lastError = "Setting update failed: " + msg.Error
	case msg.Key == m.admin.settingWarning.key:
		m.admin.settingWarning = settingResultWarning{}
	}
	// Re-read the settings either way: a failed update can still be in
	// effect (a restrictive value not saved), so the panel shows what the
	// signer holds rather than what it showed before.
	return m, m.sendGetAdminSettingsCmd()
}

func (m Model) handleKeyDetailsMsg(msg KeyDetailsMsg) (tea.Model, tea.Cmd) {
	// Only the reply to the read the key list, or an inspection, waits on is
	// taken, and it opens the details only while that is still on screen: a
	// reply to an earlier read, or one that lands after the operator moved on,
	// is late.
	if msg.ID == "" || msg.ID != m.details.requestID {
		return m, nil
	}
	m.details.requestID = ""
	m.details.fromInspection = m.viewState == ViewInspection
	if msg.Success && m.viewState != ViewKeyList && !m.details.fromInspection {
		return m, nil
	}
	if msg.Success {
		m.details.address = msg.Address
		m.details.keyType = msg.KeyType
		m.details.publicKeyHex = msg.PublicKeyHex
		m.details.parameters = msg.Parameters
		m.details.teal = msg.DisplayTEAL
		m.details.templateProvenanceStatus = msg.TemplateProvenanceStatus
		m.details.templateProvenanceNote = msg.TemplateProvenanceNote
		m.details.policyLabel = msg.PolicyLabel
		m.details.recipientsParameter = msg.RecipientsParameter
		m.details.label, m.details.generatedBy = "", ""
		for _, key := range m.keylist.keys {
			if key.Address == msg.Address {
				m.details.label, m.details.generatedBy = key.Label, key.GeneratedBy
				break
			}
		}
		m.details.scrollOffset = 0 // Reset scroll on open
		m.viewState = ViewKeyDetails
		return m, m.requestSourceTokens()
	}
	if m.details.fromInspection {
		m.inspect.status = "Could not read its details: " + terminalSafe(msg.Error)
		return m, nil
	}
	m.lastError = msg.Error
	return m, nil
}

func (m Model) handleLibraryTemplatesMsg(msg LibraryTemplatesMsg) (tea.Model, tea.Cmd) {
	if msg.Error != "" {
		m.library.installError = msg.Error
		m.library.installStatus = ""
	} else {
		m.library.templates = msg.Templates
		if m.library.selectedTemplate >= len(m.library.templates) {
			m.library.selectedTemplate = len(m.library.templates) - 1
		}
		if m.library.selectedTemplate < 0 {
			m.library.selectedTemplate = 0
		}
		m = m.ensureTemplateVisible()
	}
	return m, nil
}

func (m Model) handleShowLibraryTemplateResultMsg(msg ShowLibraryTemplateResultMsg) (tea.Model, tea.Cmd) {
	// Only adopt the reply to the read the screen waits on: a reply to a read
	// left earlier, even for the same template, is late.
	if m.viewState == ViewLibraryTemplateDetails &&
		msg.ID != "" && msg.ID == m.library.detailsRequestID {
		m.library.detailsLoading = false
		m.library.detailsRequestID = ""
		if msg.Success {
			m.library.detailsContent = string(msg.TemplateYAML)
			m.library.detailsSourcePath = msg.SourcePath
			m.library.detailsSourceSHA256 = msg.SourceSHA256
			m.library.detailsSourceModTime = msg.SourceModTime
			m.library.detailsError = ""
			m.library.detailsScrollOffset = 0
		} else {
			m.library.detailsContent = ""
			m.library.detailsSourceSHA256 = ""
			m.library.detailsSourceModTime = 0
			m.library.detailsError = msg.Error
			if m.library.detailsError == "" {
				m.library.detailsError = "Failed to load library YAML"
			}
		}
	}
	return m, nil
}

func (m Model) handleKeyTypesMsg(msg KeyTypesMsg) (tea.Model, tea.Cmd) {
	if msg.Error != "" {
		m.lastError = msg.Error
	} else {
		selectedGenerate := m.generateSelection()
		selectedImport := getImportKeyTypeByIndex(m.forms.importKeyType)
		setServerKeyTypes(msg.KeyTypes)
		m = m.reselectKeyTypes(selectedGenerate, selectedImport)
		resumeEnrollment := false
		for _, info := range msg.KeyTypes {
			if info.KeyType != m.cosigner.pendingKeyType {
				continue
			}
			// A per-key type does not advertise the selector, because its
			// cosigner is optional. The preset that asked for one is the field,
			// and so is the overlay form's cosigner control, preset or not.
			resumeEnrollment = m.forms.boundaryPreset != nil
			for _, param := range info.CreationParams {
				if param.Name == cosignerrefs.ParamCosignerName {
					resumeEnrollment = true
					break
				}
			}
			if spec := m.paramSpecFor(info.KeyType); spec != nil && spec.Overlay {
				resumeEnrollment = true
			}
			break
		}
		if m.cosigner.pendingWitnessID != "" && m.cosigner.pendingKeyType != "" && resumeEnrollment {
			m = m.resumeCosignerImport()
		}
	}
	return m, nil
}

func (m Model) handleCosignerRemoveResultMsg(msg CosignerRemoveResultMsg) (tea.Model, tea.Cmd) {
	if !m.takeOperationReply(msg.ID) {
		return m, nil
	}
	if !msg.Success {
		m.cosigner.importError = msg.Error
		if m.cosigner.importError == "" {
			m.cosigner.importError = "Cosigner reference removal failed"
		}
		m.viewState = ViewCosignerRemoveConfirm
		return m, nil
	}
	m.cosigner.importError = ""
	if msg.Removed {
		m.cosigner.managerStatus = "Removed " + msg.Name
	} else {
		m.cosigner.managerStatus = msg.Name + " was already absent"
	}
	m.viewState = ViewCosignerReferences
	return m, tea.Batch(
		m.sendListCosignerReferencesCmd(),
		m.sendListKeyTypesCmd(),
	)
}

func (m Model) handleCosignerExportResultMsg(msg CosignerExportResultMsg) (tea.Model, tea.Cmd) {
	if !m.takeOperationReply(msg.ID) {
		return m, nil
	}
	if !msg.Success {
		m.cosigner.exportError = msg.Error
		if m.cosigner.exportError == "" {
			m.cosigner.exportError = "Cosigner key export failed"
		}
		m.viewState = ViewCosignerExportPath
		return m, nil
	}
	if msg.WitnessKeyID != m.cosigner.exportWitnessID || msg.EnvelopeJSON == "" {
		m.cosigner.exportError = "Signer returned inconsistent cosigner key metadata"
		m.viewState = ViewCosignerExportPath
		return m, nil
	}
	artifactJSON, err := composeCosignerExportArtifact(msg.EnvelopeJSON)
	if err != nil {
		m.cosigner.exportError = "Cannot compose cosigner key JSON: " + err.Error()
		m.viewState = ViewCosignerExportPath
		return m, nil
	}
	if m.cosigner.exportShowJSON {
		m.cosigner.exportError = ""
		m.viewState = ViewCosignerExportJSON
		return m, tea.Exec(&cosignerJSONTerminalDisplay{document: artifactJSON}, func(err error) tea.Msg {
			return cosignerJSONTerminalClosedMsg{err: err}
		})
	}
	return m, writeCosignerPublicEnvelopeCmd(m.cosigner.exportPath, artifactJSON)
}
