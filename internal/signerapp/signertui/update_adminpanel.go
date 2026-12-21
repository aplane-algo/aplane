// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/keyinput"
	tea "github.com/charmbracelet/bubbletea"
)

// handleAdminPanelKeys handles keyboard input on the admin panel screen.
func (m Model) handleAdminPanelKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	rows := m.adminRows()

	// Handle editing mode
	if m.admin.editingRow >= 0 {
		switch msg.String() {
		case "esc":
			m.admin.editingRow = -1
			m.admin.editValue = ""
		case "enter":
			// Submit the edit
			if m.admin.editingRow < len(rows) {
				row := rows[m.admin.editingRow]
				value := strings.TrimSpace(m.admin.editValue)
				m.admin.editingRow = -1
				if err := validateAdminSettingValue(row.key, value); err != nil {
					m.lastError = err.Error()
					return m, nil
				}
				return m, m.sendUpdateAdminSettingCmd(row.key, value)
			}
			m.admin.editingRow = -1
		case "backspace":
			m.admin.editValue = trimLastRune(m.admin.editValue)
		default:
			if text, ok := keyinput.Text(msg); ok {
				m.admin.editValue += text
			}
		}
		return m, nil
	}

	// Normal navigation mode
	switch msg.String() {
	case "esc", "q":
		m.viewState = ViewKeyList
		return m, nil

	case "k", "K":
		m.library.selectedTemplate = 0
		m.library.scrollOffset = 0
		m.library.installError = ""
		m.library.installStatus = ""
		m.library.pendingTemplate = nil
		m.viewState = ViewTemplateLibrary
		return m, m.sendListLibraryTemplatesCmd()

	case "p", "P":
		return m.openPolicies()

	case "up":
		if m.admin.selectedRow > 0 {
			m.admin.selectedRow--
		}

	case "down", "j":
		if m.admin.selectedRow < len(rows)-1 {
			m.admin.selectedRow++
		}

	case "l":
		return m.openManualLockConfirm()

	case "enter":
		if m.admin.selectedRow < len(rows) {
			return m.activateAdminRow(rows[m.admin.selectedRow])
		}
	}

	return m, nil
}

// activateAdminRow acts on Enter on a settings row: it opens what the row
// opens, toggles or cycles its value, or starts editing its text.
func (m Model) activateAdminRow(row adminRow) (tea.Model, tea.Cmd) {
	if row.action == "open_policies" {
		return m.openPolicies()
	}
	if !row.editable {
		return m, nil
	}
	if row.isBool {
		// Toggle boolean, except that a setting in effect but not
		// saved re-sends the value in effect, which the signer takes
		// as a retry of its save. Turning it back is a toggle once
		// it is saved.
		newValue := "true"
		if row.value == "true" {
			newValue = "false"
		}
		if m.settingUnsaved(row.key) {
			newValue = row.value
		}
		if row.key == adminproto.AdminSettingUserAutoApprove && newValue == "true" {
			return m.openAutoApproveConfirm()
		}
		return m, m.sendUpdateAdminSettingCmd(row.key, newValue)
	}
	if row.key == adminproto.AdminSettingAgentChanges {
		return m.activateAgentChanges(row)
	}
	if row.choices != nil {
		// Cycle to next choice
		return m, m.sendUpdateAdminSettingCmd(row.key, nextChoice(row.value, row.choices))
	}
	// Start editing text value
	m.admin.editingRow = m.admin.selectedRow
	m.admin.editValue = row.value
	return m, nil
}

// activateAgentChanges switches agent_changes: to direct through a
// confirmation of what it reaches, back to review at once. Review in effect
// but not saved is re-sent, which the signer takes as a retry of its save.
func (m Model) activateAgentChanges(row adminRow) (tea.Model, tea.Cmd) {
	switch {
	case m.settingUnsaved(row.key):
		return m, m.sendUpdateAdminSettingCmd(row.key, row.value)
	case row.value == adminproto.AgentChangesReview:
		return m.openAgentChangesConfirm()
	default:
		return m, m.sendUpdateAdminSettingCmd(row.key, adminproto.AgentChangesReview)
	}
}

func validateAdminSettingValue(key, value string) error {
	switch key {
	case adminproto.AdminSettingPassphraseTimeout:
		_, err := serverconfig.ParsePassphraseTimeout(value)
		return err
	default:
		return nil
	}
}
