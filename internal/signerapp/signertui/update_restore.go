// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/keyinput"
	"github.com/aplane-algo/aplane/internal/secretbuf"
)

// openBackups opens the Backups page and lists the repository.
func (m Model) openBackups() (tea.Model, tea.Cmd) {
	fromRecovery := m.signerState == signerRuntimeRecovery || m.viewState == ViewStoreRecovery
	m.resetRestoreFlow()
	m.restore.returnToRecovery = fromRecovery
	m.viewState = ViewBackups
	return m, m.sendListBackupsCmd()
}

func (m Model) handleRestorePassphraseKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.restore.previewing {
		if msg.String() == "esc" {
			m.lastError = "Preview in progress; wait for completion"
		}
		return m, nil
	}

	switch msg.String() {
	case "esc":
		m.clearRestorePassphrase()
		m.restore.passphraseError = ""
		m.viewState = ViewBackups
		return m, nil
	case "enter":
		if len(m.restore.passphrase) == 0 {
			m.restore.passphraseError = "Please enter the backup export passphrase"
			return m, nil
		}
		if m.restore.archivePath == "" {
			m.restore.passphraseError = "Please select a backup archive"
			return m, nil
		}
		if m.restore.replaceExisting {
			addresses := m.selectedRestoreAddresses()
			if len(addresses) == 0 {
				m.restore.passphraseError = "No conflicting credentials are selected"
				return m, nil
			}
			restoreCmd := m.sendRestoreBackupCmd(
				m.restore.archivePath, addresses, m.restore.passphrase, true, m.restoreDelegationDigest(addresses), m.beginRestoreRequest("restore-backup"),
			)
			m.clearRestorePassphrase()
			m.restore.passphraseError = ""
			m.restore.progressLabel = "Replacing Conflicting Credentials"
			m.viewState = ViewRestoring
			return m, restoreCmd
		}
		m.restore.passphraseError = ""
		m.restore.previewing = true
		id := m.beginRestoreRequest("preview-restore")
		return m, m.sendPreviewRestoreCmd(m.restore.archivePath, m.restore.passphrase, id)
	case "backspace":
		if len(m.restore.passphrase) > 0 {
			m.restore.passphrase = secretbuf.TrimRune(m.restore.passphrase)
			m.restore.passphraseError = ""
		}
		return m, nil
	default:
		if keyinput.EachRune(msg, func(r rune) { m.restore.passphrase = secretbuf.AppendRune(m.restore.passphrase, r) }) {
			m.restore.passphraseError = ""
		}
	}
	return m, nil
}

func (m Model) handleRestorePreviewKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "esc":
		m.clearRestorePassphrase()
		m.restore.previewError = ""
		m.viewState = ViewBackups
		return m, nil
	case "up", "k":
		if m.restore.previewFocus != restoreFocusList {
			return m, nil
		}
		if m.restore.selectedKey > 0 {
			m.restore.selectedKey--
			if m.restore.selectedKey < m.restore.previewScrollOffset {
				m.restore.previewScrollOffset = m.restore.selectedKey
			}
		}
	case "down", "j":
		if m.restore.previewFocus != restoreFocusList {
			return m, nil
		}
		if m.restore.selectedKey < m.restorePreviewRowCount()-1 {
			m.restore.selectedKey++
			visibleHeight := m.restorePreviewVisibleHeight()
			if m.restore.selectedKey >= m.restore.previewScrollOffset+visibleHeight {
				m.restore.previewScrollOffset = m.restore.selectedKey - visibleHeight + 1
			}
		}
	case " ":
		// Recovery is inactive and never overwrites anything: conflicting
		// keys are freely selectable, and the replace-existing consent is
		// collected on the restore confirmation beside the exact conflicts.
		// A skipped key, listed after the rest, is never selectable.
		if m.restore.selectedKey >= len(m.restore.previewKeys) {
			return m, nil
		}
		key := m.restore.previewKeys[m.restore.selectedKey]
		if m.restore.selected == nil {
			m.restore.selected = make(map[string]bool)
		}
		m.restore.selected[key.Address] = !m.restore.selected[key.Address]
		if !m.restore.selected[key.Address] {
			delete(m.restore.selected, key.Address)
		}
		m.restore.previewError = ""
	case "a", "A":
		m.restore.selected = make(map[string]bool)
		for _, key := range m.restore.previewKeys {
			m.restore.selected[key.Address] = true
		}
		m.restore.previewError = ""
	case "tab", "shift+tab":
		if m.restore.previewFocus == restoreFocusList {
			m.restore.previewFocus = restoreFocusAction
		} else {
			m.restore.previewFocus = restoreFocusList
		}
		m.restore.previewError = ""
	case "enter":
		// Enter commits only from the Restore button, so arrowing through the
		// key list cannot start a restore by reflex.
		if m.restore.previewFocus != restoreFocusAction {
			return m, nil
		}
		addresses := m.selectedRestoreAddresses()
		if len(m.restore.previewKeys) == 0 {
			m.restore.previewError = "Nothing to restore: every key in this backup is skipped"
			return m, nil
		}
		if len(addresses) == 0 {
			m.restore.previewError = "Select at least one key to restore"
			return m, nil
		}
		if len(m.restore.passphrase) == 0 {
			// The passphrase is zeroed once recovery launches; a doomed
			// retry must not consume a restore rate-limiter slot.
			m.restore.previewError = "Export passphrase no longer available; press Esc and re-enter it"
			return m, nil
		}
		restoreCmd := m.sendRestoreBackupCmd(
			m.restore.archivePath, addresses, m.restore.passphrase, false, m.restoreDelegationDigest(addresses), m.beginRestoreRequest("restore-backup"),
		)
		m.clearRestorePassphrase()
		m.restore.previewError = ""
		m.restore.progressLabel = "Restoring Credentials"
		m.viewState = ViewRestoring
		return m, restoreCmd
	}
	return m, nil
}

func (m Model) handleRestoreDisplayKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up":
		if m.restore.displaySelectedKey > 0 {
			m.restore.displaySelectedKey--
		}
	case "down":
		if m.restore.displaySelectedKey < m.restore.result.rowCount()-1 {
			m.restore.displaySelectedKey++
		}
	case "q", "esc", "enter", " ":
		result := m.restore.result
		if m.signerState == signerRuntimeRecovery {
			// The daemon is still in recovery — for example after a restore
			// whose post-commit recovery-exit rescan left the signer
			// recovery-blocked (ResultCodeRecoveryBlocked) or after an earlier
			// recovery status push — so ordinary administration must stay
			// unavailable (ARCH_ADMIN). The blocking recovery screen is the
			// only valid destination.
			return m.openStoreRecovery()
		}
		m.resetRestoreFlow()
		if len(result.Activated) > 0 {
			m.selectKeyByAddress(result.Activated[0].Address)
		}
		m.viewState = ViewKeyList
		return m, m.sendListKeysCmd()
	}
	return m, nil
}
