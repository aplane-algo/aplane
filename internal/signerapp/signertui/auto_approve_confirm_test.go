// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// autoApproveRow is the index of the user_auto_approve row on m's panel.
func autoApproveRow(t *testing.T, m Model) int {
	t.Helper()
	for i, row := range m.adminRows() {
		if row.key == adminproto.AdminSettingUserAutoApprove {
			return i
		}
	}
	t.Fatal("the admin panel has no user_auto_approve row")
	return 0
}

// The confirmation shows what turning User Auto-Approve on does, in the
// words apadmin settings set uses.
func requireAutoApproveEffect(t *testing.T, view string) {
	t.Helper()
	if !strings.Contains(view, "TURN ON USER AUTO-APPROVE") ||
		!strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(view, "║", " ")), " "), apadminapp.UserAutoApproveEffect) {
		t.Fatalf("confirmation does not show what it turns on:\n%s", view)
	}
}

func autoApprovePanel(t *testing.T, on bool, unsaved []string) (Model, func(tea.Cmd) string) {
	t.Helper()
	ipc, written := wireClient(t)
	m := Model{viewState: ViewAdminPanel, width: 80, height: 24, adminClient: ipc,
		admin: adminPanelState{editingRow: -1, settings: &AdminSettings{UserAutoApprove: on, UnsavedSettings: unsaved, PassphraseMethod: "none"}}}
	m.admin.selectedRow = autoApproveRow(t, m)
	return m, written
}

func requireSent(t *testing.T, written func(tea.Cmd) string, cmd tea.Cmd, value string) {
	t.Helper()
	var sent protocol.UpdateAdminSettingMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil ||
		sent.Key != adminproto.AdminSettingUserAutoApprove || sent.Value != value {
		t.Fatalf("sent %+v, %v; want user_auto_approve %s", sent, err, value)
	}
}

// Turning User Auto-Approve on goes through a confirmation, which sends it
// only once it is answered yes.
func TestAutoApproveOnConfirmsFirst(t *testing.T) {
	m, written := autoApprovePanel(t, false, nil)
	next, cmd := m.handleAdminPanelKeys(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.viewState != ViewAutoApproveConfirm || cmd != nil {
		t.Fatalf("Enter on off opened view %v, sent %v", m.viewState, cmd != nil)
	}
	view := requireFits(t, m, 80, 24)
	requireAutoApproveEffect(t, view)
	if !strings.Contains(view, "> CANCEL") {
		t.Fatalf("the confirmation does not open on CANCEL:\n%s", view)
	}

	for _, key := range []tea.KeyMsg{{Type: tea.KeyEnter}, {Type: tea.KeyEsc}, runes("n")} {
		if next, cmd := m.handleAutoApproveConfirmKeys(key); cmd != nil || next.(Model).viewState != ViewAdminPanel {
			t.Fatalf("%s on CANCEL: view %v, sent %v", key, next.(Model).viewState, cmd != nil)
		}
	}
	next, _ = m.handleAutoApproveConfirmKeys(tea.KeyMsg{Type: tea.KeyTab})
	if !strings.Contains(requireFits(t, next.(Model), 80, 24), "> TURN ON") {
		t.Fatal("Tab did not move to TURN ON")
	}
	next, cmd = next.(Model).handleAutoApproveConfirmKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if next.(Model).viewState != ViewAdminPanel || cmd == nil {
		t.Fatal("Enter on TURN ON did not send it")
	}
	requireSent(t, written, cmd, "true")

	// The wire takes one request, so y answers a confirmation of its own.
	m, written = autoApprovePanel(t, false, nil)
	next, _ = m.handleAdminPanelKeys(tea.KeyMsg{Type: tea.KeyEnter})
	next, cmd = next.(Model).handleAutoApproveConfirmKeys(runes("y"))
	if next.(Model).viewState != ViewAdminPanel || cmd == nil {
		t.Fatal("y did not send it")
	}
	requireSent(t, written, cmd, "true")
}

// Turning it off needs no confirmation, nor does re-sending an unsaved off,
// the signer's retry of its save.
func TestAutoApproveOffIsImmediate(t *testing.T) {
	for _, tc := range []struct {
		on      bool
		unsaved []string
	}{{true, nil}, {false, []string{adminproto.AdminSettingUserAutoApprove}}} {
		m, written := autoApprovePanel(t, tc.on, tc.unsaved)
		next, cmd := m.handleAdminPanelKeys(tea.KeyMsg{Type: tea.KeyEnter})
		if next.(Model).viewState != ViewAdminPanel || cmd == nil {
			t.Fatalf("Enter on %v (unsaved %v) opened view %v", tc.on, tc.unsaved, next.(Model).viewState)
		}
		requireSent(t, written, cmd, "false")
	}
}

// No other setting asks before it is turned on: the rule is to warn, not
// block, and only User Auto-Approve hands every approval away.
func TestOtherSettingsTurnOnAtOnce(t *testing.T) {
	ipc, written := wireClient(t)
	m := Model{viewState: ViewAdminPanel, width: 80, height: 24, adminClient: ipc,
		admin: adminPanelState{editingRow: -1, settings: &AdminSettings{PassphraseMethod: "none"}}}
	for i, row := range m.adminRows() {
		if row.key == adminproto.AdminSettingLockOnDisconnect {
			m.admin.selectedRow = i
		}
	}
	next, cmd := m.handleAdminPanelKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if next.(Model).viewState != ViewAdminPanel || cmd == nil {
		t.Fatalf("Enter on lock_on_disconnect off opened view %v", next.(Model).viewState)
	}
	var sent protocol.UpdateAdminSettingMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil ||
		sent.Key != adminproto.AdminSettingLockOnDisconnect || sent.Value != "true" {
		t.Fatalf("sent %+v, %v; want lock_on_disconnect true", sent, err)
	}
}

// The confirmation fits the smallest window, standalone or not, under a
// status bar, with its effect and both buttons on screen.
func TestAutoApproveConfirmFitsAtMinSize(t *testing.T) {
	for _, standalone := range []bool{true, false} {
		ipc, _ := wireClient(t)
		m := Model{viewState: ViewAdminPanel, adminClient: ipc, standalone: standalone,
			connectionState: ConnectionConnected, signerStatusKnown: true, signerState: signerRuntimeUnlocked,
			signerWarnings: []string{strings.Repeat("rotating alert ", 8)},
			admin:          adminPanelState{editingRow: -1, settings: &AdminSettings{PassphraseMethod: "none"}}}
		m = sizedForTest(t, m, MinWidth, MinHeight)
		m.admin.selectedRow = autoApproveRow(t, m)
		m, _ = updateForTest(t, m, tea.KeyMsg{Type: tea.KeyEnter})
		if m.viewState != ViewAutoApproveConfirm {
			t.Fatalf("standalone %v: view %v", standalone, m.viewState)
		}
		view := requireFits(t, m, MinWidth, MinHeight)
		requireAutoApproveEffect(t, view)
		if !strings.Contains(view, "> CANCEL") || !strings.Contains(view, "  TURN ON  │") {
			t.Fatalf("standalone %v: buttons not on screen:\n%s", standalone, view)
		}
	}
}
