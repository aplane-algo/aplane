// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
)

// openAutoApproveConfirm opens the confirmation that turning User
// Auto-Approve on goes through: what it hands away, as apadmin settings set
// shows it. Turning it off needs none.
func (m Model) openAutoApproveConfirm() (tea.Model, tea.Cmd) {
	m.admin.autoApproveFocus = 0
	m.viewState = ViewAutoApproveConfirm
	m = m.setSharedPopupPosition(0)
	return m, nil
}

func (m Model) handleAutoApproveConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "n":
		m.viewState = ViewAdminPanel
		return m, nil
	case "tab", "left", "right", "h", "l":
		m.admin.autoApproveFocus = (m.admin.autoApproveFocus + 1) % 2
		return m, nil
	case "enter", " ":
		if m.admin.autoApproveFocus == 0 {
			m.viewState = ViewAdminPanel
			return m, nil
		}
		return m.confirmAutoApprove()
	case "y":
		return m.confirmAutoApprove()
	}
	return m, nil
}

func (m Model) confirmAutoApprove() (tea.Model, tea.Cmd) {
	m.viewState = ViewAdminPanel
	return m, m.sendUpdateAdminSettingCmd(adminproto.AdminSettingUserAutoApprove, "true")
}

func (m Model) renderAutoApproveConfirm() string {
	width := m.popupBodyWidth(80)
	var sb strings.Builder
	sb.WriteString(warningStyle.Render("TURN ON USER AUTO-APPROVE") + "\n")
	sb.WriteString(wrapPlainText(apadminapp.UserAutoApproveEffect, width) + "\n\n")
	sb.WriteString(buttonPair(m.admin.autoApproveFocus, "CANCEL", "TURN ON", buttonDanger))
	return m.renderPopup(80, sb.String())
}
