// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

const (
	localIdleDisconnectReason             = "apadmin disconnected after inactivity timeout"
	loginTimeoutReason                    = "Login timed out"
	manualLockReason                      = "apadmin manual lock"
	invalidPassphraseTimeoutWarningPrefix = "Invalid passphrase timeout from server: "
)

func (m Model) recordUserActivity(now time.Time) (Model, tea.Cmd) {
	if !m.canTrackLocalIdle() {
		return m, nil
	}

	m.activity.lastInputAt = now
	m.activity.idleDisconnectSent = false

	return m, m.armLocalIdleTimer()
}

func (m Model) canTrackLocalIdle() bool {
	if m.connectionState != ConnectionConnected || m.adminClient == nil {
		return false
	}
	// Recovery mode holds the keyring resident with recovery-admin
	// operations live; a walked-away operator must not leave it available
	// indefinitely. Batch state is durable, so an idle disconnect
	// mid-recovery loses nothing.
	if !m.signerStatusKnown ||
		(m.signerState != signerRuntimeUnlocked && m.signerState != signerRuntimeRecovery) {
		return false
	}
	return m.viewState != ViewAuth && m.viewState != ViewUnlock
}

func (m *Model) resetActivityState() {
	m.activity.lastInputAt = time.Time{}
	m.activity.idleDisconnectSent = false
	m.activity.idleGeneration++
	m.activity.idleDueAt = time.Time{}
}

// clearSessionSecrets zeroes and drops every secret the model holds. With
// keepActiveImport, the passphrase of a backup import under way stays: an import
// goes on through a recovery, and its commit sends the passphrase.
func (m *Model) clearSessionSecrets(keepActiveImport bool) {
	m.clearAuthPassphrase()
	m.clearBackupPassphrases()
	m.clearRestorePassphrase()
	m.clearMnemonicExport()
	m.clearSourceTokens()
	m.clearImportMnemonic()
	if !keepActiveImport || m.backups.imp.phase == importIdle {
		*m = m.closeBackupImportForm()
	}
}

func (m *Model) applySignerLockedState() {
	// An undo whose confirmation is open has no request in flight, so no
	// outcome will come back to the Backups page; one in flight keeps the
	// flag for its late reply.
	if m.viewState == ViewRollbackDelegationConfirm {
		m.backups.undoPending = false
	}
	m.restore.rollbackConfirm = rollbackDelegationConfirm{}
	m.clearSessionSecrets(false)
	m.clearPendingApprovals()
	m.manualLock = manualLockState{returnView: ViewKeyList}
	m.clearCosignerWorkflowState()
	m.clearPolicyWorkflow()
	m.signerState = signerRuntimeLocked
	m.signerStatusKnown = true
	m.viewState = ViewUnlock
	m.auth.passphraseError = ""
	m.resetActivityState()
}

func (m *Model) applySignerUnlockedState(keyCount int) {
	m.manualLock = manualLockState{returnView: ViewKeyList}
	m.signerState = signerRuntimeUnlocked
	m.signerStatusKnown = true
	m.keyCount = keyCount
	m.viewState = ViewKeyList
	m.resetActivityState()
	m.activity.lastInputAt = time.Now()
}

// endAdminSession clears everything tied to an admin session that has ended.
// apsigner has already failed the session's pending approvals and requests, and
// no secret may outlive the session.
func (m *Model) endAdminSession() {
	// The connection is gone: nothing more can be sent on it, and no reply
	// to a request made on it will arrive.
	_ = m.interruptBackupTransfers(false)
	m.clearSessionSecrets(false)
	m.clearPendingApprovals()
	// No reply settles an answer sent on the ended session; the next
	// login announces the requests still waiting.
	m.enrollmentApproval.answering = nil
	m.clearCosignerWorkflowState()
	m.clearPolicyWorkflow()
	// A result is held only across a lock within one session, never into the
	// next: an idle disconnect exists for a terminal walked away from. No
	// reply to a request made on the ended session will arrive.
	m.heldResult = nil
	m.lateApproval = changeApprovalState{}
	m.resetActivityState()
	m.manualLock.pending = false
}

// enterUnlocked shows the unlocked signer and loads everything its screens
// read. Every path into the unlocked state goes through here.
func (m *Model) enterUnlocked(keyCount int) tea.Cmd {
	m.applySignerUnlockedState(keyCount)
	return tea.Batch(
		m.sendListKeysCmd(),
		m.sendListKeyTypesCmd(),
		m.sendListCosignerReferencesCmd(),
		m.sendGetAdminSettingsCmd(),
		m.armLocalIdleTimer(),
	)
}

// enterRecovery opens the blocking recovery screen and loads the settings it
// shows.
func (m *Model) enterRecovery() tea.Cmd {
	m.applySignerRecoveryState()
	return tea.Batch(m.sendGetAdminSettingsCmd(), m.armLocalIdleTimer())
}

// applySignerRecoveryState opens the blocking recovery screen: an incomplete
// store validation blocks signing server-side, so ordinary navigation is disabled
// until every marker is resolved.
func (m *Model) applySignerRecoveryState() {
	m.clearSessionSecrets(true)
	// The signer refuses an agent's approval in recovery. Enrollment
	// popups stay: a client's approval goes on.
	m.closeAgentEnrollmentConfirm()
	m.manualLock = manualLockState{returnView: ViewKeyList}
	m.signerState = signerRuntimeRecovery
	m.clearPolicyWorkflow()
	m.signerStatusKnown = true
	m.keyCount = 0
	m.restore.recoveryError = ""
	m.viewState = ViewStoreRecovery
	m.resetActivityState()
	m.activity.lastInputAt = time.Now()
}

func (m *Model) applyAdminSettingsTimeout(settings AdminSettings) tea.Cmd {
	timeout, err := serverconfig.ParsePassphraseTimeout(settings.PassphraseTimeout)
	if err != nil {
		m.activity.sessionTimeout = 0
		m.activity.idleGeneration++
		m.activity.idleDueAt = time.Time{}
		m.setPersistentWarning(invalidPassphraseTimeoutWarningPrefix + err.Error())
		return nil
	}

	if strings.HasPrefix(m.lastWarning, invalidPassphraseTimeoutWarningPrefix) {
		m.clearWarning()
	}

	if timeout == m.activity.sessionTimeout {
		if m.activity.idleDueAt.IsZero() {
			return m.armLocalIdleTimer()
		}
		return nil
	}
	m.activity.sessionTimeout = timeout
	return m.armLocalIdleTimer()
}

func (m *Model) armLocalIdleTimer() tea.Cmd {
	if !m.canTrackLocalIdle() ||
		m.activity.sessionTimeout <= 0 ||
		m.activity.lastInputAt.IsZero() {
		return nil
	}

	m.activity.idleGeneration++
	m.activity.idleDueAt = m.activity.lastInputAt.Add(m.activity.sessionTimeout)
	return localIdleTickCmd(m.activity.idleGeneration, m.activity.idleDueAt)
}

func (m *Model) handleLocalIdleTick(msg localIdleTickMsg) tea.Cmd {
	if msg.Generation != m.activity.idleGeneration || !msg.DueAt.Equal(m.activity.idleDueAt) {
		return nil
	}
	if !m.canTrackLocalIdle() || m.activity.idleDisconnectSent {
		return nil
	}

	now := time.Now()
	if !m.isLocallyIdle(now) {
		return m.armLocalIdleTimer()
	}

	m.activity.idleDisconnectSent = true
	return m.disconnectForLocalIdleCmd()
}

func localIdleTickCmd(generation uint64, dueAt time.Time) tea.Cmd {
	return tea.Tick(tickDelay(dueAt), func(time.Time) tea.Msg {
		return localIdleTickMsg{Generation: generation, DueAt: dueAt}
	})
}

func (m Model) isLocallyIdle(now time.Time) bool {
	if m.activity.sessionTimeout <= 0 || m.activity.lastInputAt.IsZero() {
		return false
	}
	return !now.Before(m.activity.lastInputAt.Add(m.activity.sessionTimeout))
}

func (m *Model) handleManualLockFailed(errText string) {
	m.manualLock.pending = false
	if errText == "" {
		errText = "request failed"
	}
	m.lastError = "Lock failed: " + errText
	if m.viewState == ViewLockConfirm {
		m.viewState = m.lockConfirmReturnView()
	}
}

func (m Model) lockConfirmReturnView() ViewState {
	if m.manualLock.returnView == ViewAuth || m.manualLock.returnView == ViewUnlock || m.manualLock.returnView == ViewLockConfirm {
		return ViewKeyList
	}
	return m.manualLock.returnView
}

func tickDelay(dueAt time.Time) time.Duration {
	delay := time.Until(dueAt)
	if delay <= 0 {
		return time.Nanosecond
	}
	return delay
}

func (m Model) disconnectForLocalIdleCmd() tea.Cmd {
	client := m.adminClient
	return func() tea.Msg {
		if client != nil {
			client.Disconnect()
		}
		return localIdleDisconnectedMsg{Reason: localIdleDisconnectReason}
	}
}

func (m Model) sendLockIdentityCmd(reason string) tea.Cmd {
	client := m.adminClient
	return func() tea.Msg {
		if client == nil {
			return lockIdentitySendFailedMsg{Error: fmt.Errorf("not connected")}
		}
		msg := LockIdentityMessage{BaseMessage: BaseMessage{Type: MsgTypeLockIdentity, ID: clockRequestID("lock")}, Reason: reason}
		if err := client.sendMessage(msg); err != nil {
			return lockIdentitySendFailedMsg{Error: err}
		}
		return nil
	}
}
