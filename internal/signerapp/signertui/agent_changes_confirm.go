// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// agentChangesConfirm is the confirmation a switch of agent_changes to
// direct opens: what the switch delegates, then the agents enrolled on the
// node and the keys that follow its default policy, both read when it opens.
type agentChangesConfirm struct {
	// agentsID and policyID name the reads in flight, empty once answered.
	agentsID, policyID string
	agents             []protocol.EnrolledKeyInfo
	defaultKeys        []string
	// err is why a read failed; the switch waits for both reads.
	err   string
	focus int
}

func (c agentChangesConfirm) loaded() bool {
	return c.agentsID == "" && c.policyID == "" && c.err == ""
}

// confirmationListed bounds each list a confirmation shows when the
// window's size does not decide it; the rest are counted.
const confirmationListed = 4

// What switching to direct delegates, shown whatever the reads say: a lead
// line, then what an agent can then do.
const (
	agentChangesDirectLead    = "Every agent enrolled now or later applies its changes at once."
	agentChangesDirectEffects = "It can replace the node default, which governs every key without its own policy, " +
		"other agents', restored and future keys included; add assets to the ASA set; and import cosigner references. " +
		"It can remove a policy check, or add an external lookup that sends transaction facts to a server it names; " +
		"a source token goes only where you set it for."
)

func (m Model) openAgentChangesConfirm() (tea.Model, tea.Cmd) {
	m.admin.agentConfirm = agentChangesConfirm{
		agentsID: newRequestID("agent-changes-agents"),
		policyID: newRequestID("agent-changes-policy"),
	}
	m.viewState = ViewAgentChangesConfirm
	// A window too small for the whole confirmation scrolls it, and the
	// scroll outlives the view: every opening starts at what the switch
	// delegates, not at the buttons where the last one was left.
	m = m.setSharedPopupPosition(0)
	return m, tea.Batch(m.sendListEnrolledKeysCmd(m.admin.agentConfirm.agentsID), m.sendGetPolicyCmd(m.admin.agentConfirm.policyID))
}

// takeAgentChangesAgents takes the enrolled-key list the confirmation reads.
func (m Model) takeAgentChangesAgents(msg EnrolledKeysListMsg) (Model, bool) {
	if msg.ID == "" || msg.ID != m.admin.agentConfirm.agentsID {
		return m, false
	}
	m.admin.agentConfirm.agentsID = ""
	m.admin.agentConfirm.agents = nil
	for _, key := range msg.Keys {
		if key.Role == string(auth.RoleAgent) {
			m.admin.agentConfirm.agents = append(m.admin.agentConfirm.agents, key)
		}
	}
	return m, true
}

// takeAgentChangesPolicy takes the policy summary the confirmation reads.
func (m Model) takeAgentChangesPolicy(msg PolicyLoadedMsg) (Model, bool) {
	if msg.Policy.ID == "" || msg.Policy.ID != m.admin.agentConfirm.policyID {
		return m, false
	}
	m.admin.agentConfirm.policyID = ""
	if !msg.Policy.Success {
		m.admin.agentConfirm.err = "policy summary: " + msg.Policy.Error
		return m, true
	}
	m.admin.agentConfirm.defaultKeys = nil
	for _, key := range msg.Policy.Keys {
		if key.Status == adminproto.PolicyKeyDefault {
			m.admin.agentConfirm.defaultKeys = append(m.admin.agentConfirm.defaultKeys, key.Key)
		}
	}
	return m, true
}

// failAgentChangesRead records the failure of either read.
func (m Model) failAgentChangesRead(id string, err error) (Model, bool) {
	confirm := &m.admin.agentConfirm
	// "" comes first: a read that finished has its ID cleared.
	switch id {
	case "":
		return m, false
	case confirm.agentsID:
		confirm.agentsID, confirm.err = "", "enrolled keys: "+err.Error()
	case confirm.policyID:
		confirm.policyID, confirm.err = "", "policy summary: "+err.Error()
	default:
		return m, false
	}
	return m, true
}

func (m Model) handleAgentChangesConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "n":
		m.viewState = ViewAdminPanel
		return m, nil
	case "tab", "left", "right", "h", "l":
		m.admin.agentConfirm.focus = (m.admin.agentConfirm.focus + 1) % 2
		return m, nil
	case "enter", " ":
		if m.admin.agentConfirm.focus == 0 {
			m.viewState = ViewAdminPanel
			return m, nil
		}
		return m.confirmAgentChangesDirect()
	case "y":
		return m.confirmAgentChangesDirect()
	}
	return m, nil
}

// confirmAgentChangesDirect sends the switch once the confirmation shows
// what it reaches.
func (m Model) confirmAgentChangesDirect() (tea.Model, tea.Cmd) {
	if !m.admin.agentConfirm.loaded() {
		return m, nil
	}
	m.viewState = ViewAdminPanel
	return m, m.sendUpdateAdminSettingCmd(adminproto.AdminSettingAgentChanges, adminproto.AgentChangesDirect)
}

// agentChangesHead is the confirmation above its lists: the switch and what
// it delegates. It has no blank row: with one agent and one key shown, each
// list's count, and the buttons, it fills the smallest standalone window.
func agentChangesHead(width int) string {
	return warningStyle.Render("SWITCH AGENT CHANGES TO DIRECT") + "\n" +
		wrapPlainText(agentChangesDirectLead, width) + "\n" +
		wrapPlainText(agentChangesDirectEffects, width) + "\n"
}

// agentChangesListed is how many agents and keys the confirmation shows: as
// many as the window leaves room for between its effects and its buttons,
// counting each list's heading and the "and N more" row a cut list adds, at
// least one of each. A window too small even for that falls back to the
// popup's scroll.
func (m Model) agentChangesListed(buttons string) (agents, keys int) {
	confirm := m.admin.agentConfirm
	available := m.popupContentHeight()
	if available <= 0 {
		return min(len(confirm.agents), confirmationListed), min(len(confirm.defaultKeys), confirmationListed)
	}
	const headings = 2
	width := m.popupBodyWidth(80)
	room := available - wrappedHeight(agentChangesHead(width), width) - headings - wrappedHeight(buttons, width)
	return splitListed(room, len(confirm.agents), len(confirm.defaultKeys))
}

// splitListed shares room rows between lists of a and b members, a row for
// each one shown and one for the count a cut list adds: each shows at least
// one, and the list showing fewer grows first, so neither crowds out the
// other. A list's last member takes the row its count would, so it is
// shown whatever the room, rather than "and 1 more".
func splitListed(room, a, b int) (int, int) {
	rows := func(shown, n int) int {
		if shown < n {
			return shown + 1
		}
		return shown
	}
	shownA, shownB := min(a, 1), min(b, 1)
	for {
		// A growth that costs no row is taken even when the least each
		// list shows already overflows the room.
		limit := max(room, rows(shownA, a)+rows(shownB, b))
		growA := shownA < a && rows(shownA+1, a)+rows(shownB, b) <= limit
		growB := shownB < b && rows(shownA, a)+rows(shownB+1, b) <= limit
		switch {
		case growA && (shownA <= shownB || !growB):
			shownA++
		case growB:
			shownB++
		default:
			return shownA, shownB
		}
	}
}

func (m Model) renderAgentChangesConfirm() string {
	confirm := m.admin.agentConfirm
	width := m.popupBodyWidth(80)
	buttons := buttonPair(confirm.focus, "CANCEL", "SWITCH", buttonDanger)
	var sb strings.Builder
	sb.WriteString(agentChangesHead(width))
	switch {
	case confirm.err != "":
		sb.WriteString(errorStyle.Render(wrapPlainText("Cannot read "+terminalSafe(confirm.err), width)))
		sb.WriteString("\n")
	case !confirm.loaded():
		sb.WriteString(helpStyle.Render("Reading the enrolled agents and the node's policy..."))
		sb.WriteString("\n")
	default:
		agents, keys := m.agentChangesListed(buttons)
		sb.WriteString(fmt.Sprintf("Enrolled agents: %d\n", len(confirm.agents)))
		for _, agent := range confirm.agents[:agents] {
			line := "  " + agent.Fingerprint
			if agent.Label != "" {
				line += "  " + termsafe.ResultLabel(agent.Label)
			}
			sb.WriteString(ellipsize(terminalSafe(line), width) + "\n")
		}
		sb.WriteString(moreLine(len(confirm.agents), agents))
		sb.WriteString(fmt.Sprintf("Keys following the node default: %d\n", len(confirm.defaultKeys)))
		for _, key := range confirm.defaultKeys[:keys] {
			sb.WriteString(ellipsize("  "+terminalSafe(key), width) + "\n")
		}
		sb.WriteString(moreLine(len(confirm.defaultKeys), keys))
	}
	sb.WriteString(buttons)
	return m.renderPopup(80, sb.String())
}

// moreLine counts the members of a list of n that a confirmation showing
// shown of them leaves out.
func moreLine(n, shown int) string {
	if n <= shown {
		return ""
	}
	return fmt.Sprintf("  and %d more\n", n-shown)
}
