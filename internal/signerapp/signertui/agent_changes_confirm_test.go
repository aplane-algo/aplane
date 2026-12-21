// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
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
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "Reading the enrolled agents") ||
		!strings.Contains(view, apadminapp.AgentChangesDirectLead) || !strings.Contains(view, "SWITCH") {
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
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "Cannot read policy summary: signer is locked") ||
		!strings.Contains(view, apadminapp.AgentChangesDirectLead) {
		t.Fatalf("a failed read is not shown with the effects:\n%s", view)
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

// sixAgentsAndKeys is a confirmation that has read six agents, the first
// labelled to forge rows and clear the screen, and six keys following the
// node default, the first named to do the same.
func sixAgentsAndKeys() agentChangesConfirm {
	var confirm agentChangesConfirm
	for i := range 6 {
		confirm.agents = append(confirm.agents, protocol.EnrolledKeyInfo{
			Fingerprint: fmt.Sprintf("SHA256:AGENT%d%s", i, strings.Repeat("A", 37)), Role: "agent", Label: fmt.Sprintf("agent %d", i),
		})
		confirm.defaultKeys = append(confirm.defaultKeys, fmt.Sprintf("KEY%d%s", i, strings.Repeat("K", 54)))
	}
	confirm.agents[0].Label = hostileKeyLabel
	confirm.defaultKeys[0] = "KEY0\x1b[2J\u202e" + strings.Repeat("K", 40)
	return confirm
}

// confirmWindow is the confirmation in an 80-column window of height rows,
// standalone or not, under a status bar of alerts alerts, the last two with
// a lost-notification count and an error.
func confirmWindow(t *testing.T, confirm agentChangesConfirm, standalone bool, height, alerts int) Model {
	t.Helper()
	m := Model{viewState: ViewAgentChangesConfirm, standalone: standalone,
		connectionState: ConnectionConnected, signerStatusKnown: true, signerState: signerRuntimeUnlocked}
	m.admin.agentConfirm = confirm
	for i := range alerts {
		m.signerWarnings = append(m.signerWarnings, strings.Repeat(fmt.Sprintf("alert %d ", i), 10))
	}
	if alerts > 1 {
		m.notificationsLost, m.lastError = 2, strings.Repeat("an error on the status bar ", 8)
	}
	return sizedForTest(t, m, MinWidth, height)
}

// flatPopup is what a confirmation's screen says, the popup's frame and
// line breaks dropped.
func flatPopup(view string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(view, "\u2551", "")), " ")
}

// The switch's confirmation always says everything the switch delegates. At
// 80x24 under a status bar of one row, in the TUI and standalone, it also
// shows its buttons and at least one of each list, with the rest counted,
// without scrolling; each list shows as many as the window leaves room
// for, and a tall window lists every one. Under a taller status bar it
// scrolls, opening at its title and what the switch delegates, with its
// lists and buttons further down. Reading, or having failed to read, it
// shows the effects and the buttons in every window. Every label and key
// is escaped.
func TestAgentChangesConfirmationFitsTheSmallestWindow(t *testing.T) {
	effects := []string{
		"SWITCH AGENT CHANGES TO DIRECT",
		apadminapp.AgentChangesDirectLead,
		"It can replace the node default, which governs every key without its own policy, other agents', restored and future keys included;",
		"add assets to the ASA set; and import cosigner references.",
		"It can remove a policy check, or add an external lookup that sends transaction facts to a server it names;",
		"a source token goes only where you set it for.",
	}
	// The buttons as drawn, told apart from the title's "SWITCH".
	buttons := []string{"CANCEL  \u2502", "SWITCH  \u2502"}
	shows := func(view string, want []string) bool {
		for _, w := range want {
			if !strings.Contains(view, w) {
				return false
			}
		}
		return true
	}
	for _, tt := range []struct {
		name       string
		standalone bool
		height     int
		alerts     int
		scrolls    bool
		shown      int
	}{
		{name: "TUI", height: MinHeight, shown: 2},
		{name: "standalone", standalone: true, height: MinHeight, shown: 1},
		{name: "standalone, one alert", standalone: true, height: MinHeight, alerts: 1, scrolls: true, shown: 1},
		{name: "standalone, tallest status bar", standalone: true, height: MinHeight, alerts: 2, scrolls: true, shown: 1},
		{name: "tall", standalone: true, height: 40, shown: 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for state, confirm := range map[string]agentChangesConfirm{
				"reading":     {agentsID: "agents-1", policyID: "policy-1"},
				"failed read": {err: "policy summary: signer is locked"},
			} {
				view := requireFits(t, confirmWindow(t, confirm, tt.standalone, tt.height, tt.alerts), MinWidth, tt.height)
				said := map[string]string{"reading": "Reading the enrolled agents", "failed read": "Cannot read policy summary: signer is locked"}[state]
				if strings.Contains(view, "Panel lines") || !shows(view, buttons) || !shows(flatPopup(view), append(effects, said)) {
					t.Fatalf("%s: the confirmation scrolls, or lacks its effects, its buttons or %q:\n%s", state, said, view)
				}
			}

			m := confirmWindow(t, sixAgentsAndKeys(), tt.standalone, tt.height, tt.alerts)
			top := requireFits(t, m, MinWidth, tt.height)
			if scrolls := strings.Contains(top, "Panel lines"); scrolls != tt.scrolls {
				t.Fatalf("scrolls %v, want %v:\n%s", scrolls, tt.scrolls, top)
			}
			for _, want := range effects[:2] {
				if !strings.Contains(top, want) {
					t.Fatalf("the confirmation does not open at %q:\n%s", want, top)
				}
			}
			views := []string{top}
			if tt.scrolls {
				if strings.Contains(top, buttons[0]) {
					t.Fatalf("a scrolled confirmation shows its buttons at its top, so this proves nothing:\n%s", top)
				}
				for range 10 {
					m, _ = updateForTest(t, m, tea.KeyMsg{Type: tea.KeyCtrlPgDown})
				}
				views = append(views, requireFits(t, m, MinWidth, tt.height))
			}
			if end := views[len(views)-1]; !shows(end, buttons) {
				t.Fatalf("the confirmation's end lacks its buttons:\n%s", end)
			}
			// What the confirmation shows, each line once however the views overlap.
			lines := map[string]bool{}
			for _, view := range views {
				for _, line := range strings.Split(view, "\n") {
					lines[line] = true
					if strings.Contains(line, "\x1b") || strings.ContainsRune(line, '\u202e') || strings.HasPrefix(strings.TrimLeft(line, "\u2551 "), "FAKEFAKE") {
						t.Fatalf("a label or a key reached the screen raw: %q", line)
					}
				}
			}
			flat := flatPopup(strings.Join(views, "\n"))
			for _, want := range append(effects, "Enrolled agents: 6", "Keys following the node default: 6") {
				if !strings.Contains(flat, want) {
					t.Errorf("the confirmation lacks %q:\n%s", want, strings.Join(views, "\n"))
				}
			}
			agents, keys := 0, 0
			for line := range lines {
				switch {
				case strings.Contains(line, "  SHA256:AGENT"):
					agents++
				case strings.Contains(line, "  KEY"):
					keys++
				}
			}
			more := strings.Count(strings.Join(views, "\n"), fmt.Sprintf("  and %d more", 6-tt.shown))
			if tt.scrolls {
				// The views overlap, and each may show a list's count.
				more = min(more, 2)
			}
			if wantMore := 2 * min(6-tt.shown, 1); agents != tt.shown || keys != tt.shown || more != wantMore {
				t.Fatalf("shows %d agents, %d keys and %d counts; want %d, %d and %d:\n%s", agents, keys, more, tt.shown, tt.shown, wantMore,
					strings.Join(views, "\n"))
			}
		})
	}
}

// A confirmation scrolled to its buttons and cancelled opens again at its
// title and what the switch delegates.
func TestAReopenedConfirmationStartsAtItsEffects(t *testing.T) {
	ipc, _ := wireClient(t)
	m := Model{viewState: ViewAdminPanel, adminClient: ipc, standalone: true,
		connectionState: ConnectionConnected, signerStatusKnown: true, signerState: signerRuntimeUnlocked,
		signerWarnings: []string{strings.Repeat("rotating alert ", 8)},
		admin:          adminPanelState{editingRow: -1, settings: &AdminSettings{AgentChanges: adminproto.AgentChangesReview, PassphraseMethod: "none"}}}
	m = sizedForTest(t, m, MinWidth, MinHeight)
	m.admin.selectedRow = agentChangesRow(t, m)
	open := func(m Model) Model {
		t.Helper()
		m, _ = updateForTest(t, m, tea.KeyMsg{Type: tea.KeyEnter})
		confirm, six := m.admin.agentConfirm, sixAgentsAndKeys()
		keys := make([]protocol.PolicyKeyStatusWire, 0, len(six.defaultKeys))
		for _, key := range six.defaultKeys {
			keys = append(keys, protocol.PolicyKeyStatusWire{Key: key, Status: adminproto.PolicyKeyDefault})
		}
		m, _ = updateForTest(t, m, EnrolledKeysListMsg{ID: confirm.agentsID, Keys: six.agents})
		m, _ = updateForTest(t, m, PolicyLoadedMsg{Policy: protocol.PolicyMessage{BaseMessage: protocol.BaseMessage{ID: confirm.policyID}, Success: true, Keys: keys}})
		if view := requireFits(t, m, MinWidth, MinHeight); m.viewState != ViewAgentChangesConfirm ||
			!strings.Contains(view, "SWITCH AGENT CHANGES TO DIRECT") || !strings.Contains(view, apadminapp.AgentChangesDirectLead) {
			t.Fatalf("view %v does not open at the confirmation's effects:\n%s", m.viewState, view)
		}
		return m
	}
	m = open(m)
	for range 10 {
		m, _ = updateForTest(t, m, tea.KeyMsg{Type: tea.KeyCtrlPgDown})
	}
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "CANCEL") || strings.Contains(view, apadminapp.AgentChangesDirectLead) {
		t.Fatalf("paging down did not leave the effects for the buttons:\n%s", view)
	}
	m, _ = updateForTest(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.viewState != ViewAdminPanel {
		t.Fatalf("esc left view %v", m.viewState)
	}
	open(m)
}

// The room between the effects and the buttons is shared between the two
// lists: each shows at least one, the one showing fewer grows first, a list
// that fits whole gives the rest to the other, and a list's last member
// takes the row its count would, whatever the room, rather than "and 1
// more".
func TestSplitListedSharesTheRoom(t *testing.T) {
	for _, tt := range []struct{ room, a, b, wantA, wantB int }{
		{room: 0, a: 2, b: 2, wantA: 2, wantB: 2},
		{room: 3, a: 2, b: 2, wantA: 2, wantB: 2},
		{room: 1, a: 6, b: 2, wantA: 1, wantB: 2},
		{room: 0, a: 1, b: 1, wantA: 1, wantB: 1},
		{room: 4, a: 6, b: 6, wantA: 1, wantB: 1},
		{room: 6, a: 6, b: 6, wantA: 2, wantB: 2},
		{room: 7, a: 6, b: 6, wantA: 3, wantB: 2},
		{room: 6, a: 1, b: 6, wantA: 1, wantB: 4},
		{room: 4, a: 2, b: 6, wantA: 2, wantB: 1},
		{room: 7, a: 0, b: 6, wantA: 0, wantB: 6},
		{room: 20, a: 6, b: 6, wantA: 6, wantB: 6},
		{room: 0, a: 6, b: 6, wantA: 1, wantB: 1},
		{room: 3, a: 0, b: 0, wantA: 0, wantB: 0},
	} {
		if a, b := splitListed(tt.room, tt.a, tt.b); a != tt.wantA || b != tt.wantB {
			t.Errorf("splitListed(%d, %d, %d) = %d, %d; want %d, %d", tt.room, tt.a, tt.b, a, b, tt.wantA, tt.wantB)
		}
	}
}
