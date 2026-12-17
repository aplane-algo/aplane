// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// agentChangesRow is the index of the agent_changes row on m's panel.
func agentChangesRow(t *testing.T, m Model) int {
	t.Helper()
	for i, row := range m.adminRows() {
		if row.key == adminproto.AdminSettingAgentChanges {
			return i
		}
	}
	t.Fatal("the admin panel has no agent_changes row")
	return 0
}

// Switching agent_changes to direct opens a confirmation that reads the
// enrolled agents and the keys following the node default, lists them, and
// sends the switch only once both have been read.
func TestAgentChangesDirectConfirmsWhatItReaches(t *testing.T) {
	const agent, client = "SHA256:AGENTAGENTAGENTAGENTAGENTAGENTAGENTAGENTAGE", "SHA256:CLIENTCLIENTCLIENTCLIENTCLIENTCLIENTCLIENT"
	const followsDefault, ownPolicy = "DEFAULTDEFAULTDEFAULTDEFAULTDEFAULTDEFAULTDEFAULTDEFAULTDE", "OWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOWNOW"
	ipc, written := wireClient(t)
	m := Model{viewState: ViewAdminPanel, width: 80, height: 24, adminClient: ipc,
		admin: adminPanelState{editingRow: -1, settings: &AdminSettings{AgentChanges: adminproto.AgentChangesReview, PassphraseMethod: "none"}}}
	m.admin.selectedRow = agentChangesRow(t, m)

	next, _ := m.handleAdminPanelKeys(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	confirm := m.admin.agentConfirm
	if m.viewState != ViewAgentChangesConfirm || confirm.agentsID == "" || confirm.policyID == "" {
		t.Fatalf("Enter on review opened view %v with reads %q %q", m.viewState, confirm.agentsID, confirm.policyID)
	}
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "Reading the enrolled agents") {
		t.Fatalf("confirmation before its reads:\n%s", view)
	}
	if next, cmd := m.handleAgentChangesConfirmKeys(runes("y")); cmd != nil || next.(Model).viewState != ViewAgentChangesConfirm {
		t.Fatal("the switch was sent before the confirmation showed what it reaches")
	}

	m, _ = updateForTest(t, m, EnrolledKeysListMsg{ID: confirm.agentsID, Keys: []protocol.EnrolledKeyInfo{
		{Fingerprint: client, Role: "client"}, {Fingerprint: agent, Role: "agent", Label: "builder"},
	}})
	m, _ = updateForTest(t, m, PolicyLoadedMsg{Policy: protocol.PolicyMessage{BaseMessage: protocol.BaseMessage{ID: confirm.policyID}, Success: true,
		Keys: []protocol.PolicyKeyStatusWire{{Key: followsDefault, Status: adminproto.PolicyKeyDefault}, {Key: ownPolicy, Status: adminproto.PolicyKeyOwn}}}})
	view := requireFits(t, m, 80, 24)
	if !strings.Contains(view, "Enrolled agents: 1") || !strings.Contains(view, agent+`  "builder"`) || strings.Contains(view, client) ||
		!strings.Contains(view, "Keys following the node default: 1") || !strings.Contains(view, followsDefault) || strings.Contains(view, ownPolicy) {
		t.Fatalf("confirmation does not list the agents and the keys following the default:\n%s", view)
	}

	next, cmd := m.handleAgentChangesConfirmKeys(runes("y"))
	if next.(Model).viewState != ViewAdminPanel || cmd == nil {
		t.Fatal("y did not send the switch")
	}
	var sent protocol.UpdateAdminSettingMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil || sent.Key != adminproto.AdminSettingAgentChanges || sent.Value != adminproto.AgentChangesDirect {
		t.Fatalf("sent %+v, %v; want agent_changes direct", sent, err)
	}
}

// A confirmation whose read fails says so and never sends the switch; Esc
// goes back to the panel.
func TestAgentChangesConfirmationWithAFailedReadSendsNothing(t *testing.T) {
	m := Model{viewState: ViewAgentChangesConfirm, width: 80, height: 24}
	m.admin.agentConfirm = agentChangesConfirm{agentsID: "agents-1", policyID: "policy-1", focus: 1}
	m, _ = m.handleFailure("policy-1", errors.New("signer is locked"))
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "Cannot read policy summary: signer is locked") {
		t.Fatalf("a failed read is not shown:\n%s", view)
	}
	m, _ = updateForTest(t, m, EnrolledKeysListMsg{ID: "agents-1"})
	if next, cmd := m.handleAgentChangesConfirmKeys(tea.KeyMsg{Type: tea.KeyEnter}); cmd != nil || next.(Model).viewState != ViewAgentChangesConfirm {
		t.Fatal("the switch was sent after a failed read")
	}
	if next, _ := m.handleAgentChangesConfirmKeys(tea.KeyMsg{Type: tea.KeyEsc}); next.(Model).viewState != ViewAdminPanel {
		t.Fatal("Esc did not go back to the panel")
	}
}

// Switching back to review needs no confirmation, and review in effect but
// not saved is re-sent as a retry of its save.
func TestAgentChangesBackToReviewIsImmediate(t *testing.T) {
	for _, tt := range []struct {
		value   string
		unsaved []string
		want    string
	}{
		{adminproto.AgentChangesDirect, nil, adminproto.AgentChangesReview},
		{adminproto.AgentChangesReview, []string{adminproto.AdminSettingAgentChanges}, adminproto.AgentChangesReview},
	} {
		client, written := wireClient(t)
		m := Model{viewState: ViewAdminPanel, adminClient: client,
			admin: adminPanelState{editingRow: -1, settings: &AdminSettings{AgentChanges: tt.value, UnsavedSettings: tt.unsaved}}}
		m.admin.selectedRow = agentChangesRow(t, m)
		next, cmd := m.handleAdminPanelKeys(tea.KeyMsg{Type: tea.KeyEnter})
		if next.(Model).viewState != ViewAdminPanel || cmd == nil {
			t.Fatalf("Enter on %s (unsaved %v) opened view %v", tt.value, tt.unsaved, next.(Model).viewState)
		}
		var sent protocol.UpdateAdminSettingMessage
		if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil || sent.Value != tt.want {
			t.Fatalf("Enter on %s (unsaved %v) sent %+v, %v; want %s", tt.value, tt.unsaved, sent, err, tt.want)
		}
	}
}
