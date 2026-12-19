// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// rollbackDelegationConfirm is what a rollback refused for the keys it gives
// to enrolled agents reported, for the operator to confirm: the keys, the
// agent_changes mode, whether it is unsaved, which the signer refuses the
// rollback for until it is saved, and the digest that confirms both.
type rollbackDelegationConfirm struct {
	delegated []protocol.RestoreDelegation
	omitted   int
	mode      string
	unsaved   bool
	digest    string
	focus     int // 0 = cancel, 1 = undo
	// offset is the first listed key shown: the operator can scroll
	// through every key the reply lists.
	offset int
}

// openRollbackDelegationConfirm asks the operator to confirm the keys a
// refused rollback gives to agents. An undo from the Backups page stays
// pending, so its outcome still returns there.
func (m Model) openRollbackDelegationConfirm(result protocol.RollbackRestoreResultMessage) Model {
	m.restore.rollbackConfirm = rollbackDelegationConfirm{
		delegated: result.Delegated, omitted: result.DelegatedOmitted,
		mode: result.AgentChanges, unsaved: result.AgentChangesUnsaved, digest: result.DelegationDigest,
	}
	m.viewState = ViewRollbackDelegationConfirm
	return m
}

func (m Model) handleRollbackDelegationConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	confirm := &m.restore.rollbackConfirm
	switch msg.String() {
	case "esc", "n", "N":
		return m.cancelRollbackDelegation()
	case "tab", "shift+tab", "left", "right", "h", "l":
		confirm.focus = 1 - confirm.focus
		return m, nil
	case "up", "k":
		confirm.offset = max(confirm.offset-1, 0)
		return m, nil
	case "down", "j":
		confirm.offset = min(confirm.offset+1, max(len(confirm.delegated)-confirmationListed, 0))
		return m, nil
	case "enter", " ":
		if m.restore.rollbackConfirm.focus == 0 {
			return m.cancelRollbackDelegation()
		}
		return m.confirmRollbackDelegation()
	case "y", "Y":
		return m.confirmRollbackDelegation()
	}
	return m, nil
}

// cancelRollbackDelegation returns to where the rollback was asked for.
func (m Model) cancelRollbackDelegation() (tea.Model, tea.Cmd) {
	if m.backups.undoPending {
		m.backups.undoPending = false
		return m.returnToBackups("")
	}
	if m.signerState == signerRuntimeRecovery {
		m.viewState = ViewStoreRecovery
	} else {
		m.viewState = ViewKeyList
	}
	return m, nil
}

// confirmRollbackDelegation sends the rollback again with the digest its
// refusal reported; the signer refuses it again if the keys or the mode
// changed since.
func (m Model) confirmRollbackDelegation() (tea.Model, tea.Cmd) {
	m.restore.recoveryError = ""
	m.viewState = ViewRestoring
	return m, m.sendRollbackRestoreCmd(m.beginRestoreRequest("rollback-restore"), m.restore.rollbackConfirm.digest)
}

func (m Model) renderRollbackDelegationConfirm() string {
	confirm := m.restore.rollbackConfirm
	width := m.popupBodyWidth(80)
	total := len(confirm.delegated) + confirm.omitted
	var sb strings.Builder
	sb.WriteString(warningStyle.Render("UNDO GIVES KEYS TO AGENTS"))
	sb.WriteString("\n\n")
	mode := terminalSafe(confirm.mode)
	if confirm.unsaved {
		mode += ", " + m.unsavedModeText()
	}
	sb.WriteString(wrapPlainText(fmt.Sprintf("Undoing the latest restore gives %d key(s) to enrolled agents, under agent_changes %s:",
		total, mode), width))
	sb.WriteString("\n")
	end := min(confirm.offset+confirmationListed, len(confirm.delegated))
	for _, delegation := range confirm.delegated[confirm.offset:end] {
		sb.WriteString(ellipsize("  "+terminalSafe(delegation.Selector), width) + "\n")
		sb.WriteString(ellipsize("    agent "+terminalSafe(delegation.Fingerprint), width) + "\n")
	}
	if len(confirm.delegated) > confirmationListed {
		sb.WriteString(fmt.Sprintf("  keys %d-%d of %d listed; up/down to scroll\n", confirm.offset+1, end, len(confirm.delegated)))
	}
	if confirm.omitted > 0 {
		sb.WriteString(fmt.Sprintf("  and %d more not listed\n", confirm.omitted))
	}
	sb.WriteString("\n")
	sb.WriteString(buttonPair(confirm.focus, "CANCEL", "UNDO", buttonDanger))
	return m.renderPopup(80, sb.String())
}
