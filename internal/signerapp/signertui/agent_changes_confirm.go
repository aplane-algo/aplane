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
// direct opens: the agents enrolled on the node and the keys that follow its
// default policy, both read when it opens.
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

// confirmationListed bounds each list a confirmation shows; the rest are
// counted.
const confirmationListed = 4

func (m Model) openAgentChangesConfirm() (tea.Model, tea.Cmd) {
	m.admin.agentConfirm = agentChangesConfirm{
		agentsID: newRequestID("agent-changes-agents"),
		policyID: newRequestID("agent-changes-policy"),
	}
	m.viewState = ViewAgentChangesConfirm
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

func (m Model) renderAgentChangesConfirm() string {
	confirm := m.admin.agentConfirm
	width := m.popupBodyWidth(80)
	var sb strings.Builder
	sb.WriteString(warningStyle.Render("SWITCH AGENT CHANGES TO DIRECT"))
	sb.WriteString("\n\n")
	sb.WriteString(wrapPlainText("Changes an enrolled agent files take effect without your review.", width))
	sb.WriteString("\n\n")
	switch {
	case confirm.err != "":
		sb.WriteString(errorStyle.Render(wrapPlainText("Cannot read "+terminalSafe(confirm.err), width)))
		sb.WriteString("\n")
	case !confirm.loaded():
		sb.WriteString(helpStyle.Render("Reading the enrolled agents and the node's policy..."))
		sb.WriteString("\n")
	default:
		sb.WriteString(fmt.Sprintf("Enrolled agents: %d\n", len(confirm.agents)))
		for _, agent := range confirm.agents[:min(len(confirm.agents), confirmationListed)] {
			line := "  " + agent.Fingerprint
			if agent.Label != "" {
				line += "  " + termsafe.ResultLabel(agent.Label)
			}
			sb.WriteString(ellipsize(terminalSafe(line), width) + "\n")
		}
		sb.WriteString(moreLine(len(confirm.agents)))
		sb.WriteString(fmt.Sprintf("Keys following the node default: %d\n", len(confirm.defaultKeys)))
		for _, key := range confirm.defaultKeys[:min(len(confirm.defaultKeys), confirmationListed)] {
			sb.WriteString(ellipsize("  "+terminalSafe(key), width) + "\n")
		}
		sb.WriteString(moreLine(len(confirm.defaultKeys)))
		if len(confirm.defaultKeys) > 0 {
			sb.WriteString(wrapPlainText("An agent's change to the node default applies to each of them.", width))
			sb.WriteString("\n")
		}
	}
	sb.WriteString("\n")
	sb.WriteString(buttonPair(confirm.focus, "CANCEL", "SWITCH", buttonDanger))
	return m.renderPopup(80, sb.String())
}

// moreLine counts the members of a list of n that a confirmation leaves
// out.
func moreLine(n int) string {
	if n <= confirmationListed {
		return ""
	}
	return fmt.Sprintf("  and %d more\n", n-confirmationListed)
}
