// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Editing the node default or a held key first offers a choice of starting
// text: what the editor would open on anyway (the current document, or the
// node default for a key without one), one of the role's presets
// (policytext.Presets), or one of the node's own that still decodes. A
// preset is only starting text; it reaches the node through the same check,
// diff review, and confirmed apply as any other edit, and for a key with a
// policy of its own the review is against that policy, which applying
// replaces.

// policyPresetPickState is the starting-text picker.
type policyPresetPickState struct {
	row      policyRow
	presets  []policytext.Preset
	selected int
}

// openPolicyPresetPick shows the picker for row, or opens the editor when
// the node has no presets for this row. Presets are offered for the node
// default and for every held key: one with no document of its own starts its
// first from a preset, and one with a document can be reset to a preset,
// which applying then replaces it with.
func (m Model) openPolicyPresetPick(row policyRow) (tea.Model, tea.Cmd) {
	if !m.policySummaryReady() {
		return m, nil
	}
	role, err := noderole.ParseRole(m.policies.policy.NodeRole)
	if err != nil {
		return m.openPolicyEditForRow(row)
	}
	presets := policytext.Presets(role)
	if (len(presets) == 0 && len(m.validNodePresets()) == 0) || (row.key != policy.DefaultKey && !m.policyKeyHeld(row.key)) {
		return m.openPolicyEditForRow(row)
	}
	m.policies.presetPick = policyPresetPickState{row: row, presets: presets}
	m.policies.status = ""
	m.viewState = ViewPolicyPresetPick
	return m, nil
}

// policyPresetFirstChoice names the picker's first choice: the text the
// editor opens on without a preset.
func policyPresetFirstChoice(row policyRow) string {
	if row.doc == nil {
		return "Start from the node default"
	}
	return "Edit the current policy"
}

func (m Model) handlePolicyPresetPickKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	pick := &m.policies.presetPick
	nodePresets := m.validNodePresets()
	choices := 1 + len(pick.presets) + len(nodePresets)
	switch msg.String() {
	case "esc", "q":
		m.policies.presetPick = policyPresetPickState{}
		m = m.closePolicyApply("")
	case "up", "k":
		if pick.selected > 0 {
			pick.selected--
		}
	case "down", "j":
		if pick.selected < choices-1 {
			pick.selected++
		}
	case "enter":
		// A summary being read again, after the context showed it stale, is
		// not yet the node's: the choice waits for it, as e does. So does a
		// node preset the list, read again since, no longer has.
		if !m.policySummaryReady() || pick.selected >= choices {
			return m, nil
		}
		row := pick.row
		selected := pick.selected
		presets := pick.presets
		m.policies.presetPick = policyPresetPickState{}
		switch {
		case selected == 0:
			return m.openPolicyEditForRow(row)
		case selected > len(presets):
			return m.openForPresetEditor(nodePresetOpen{purpose: openPresetToStartPolicy, name: nodePresets[selected-1-len(presets)].Name, row: row})
		}
		role, err := noderole.ParseRole(m.policies.policy.NodeRole)
		var text string
		if err == nil {
			text, err = policytext.PresetTemplate(role, presets[selected-1].Name, row.key)
		}
		if err != nil {
			return m.closePolicyApply("Cannot start from that preset: " + err.Error()), nil
		}
		m = m.startPolicyEditor(row.key, text, row.doc == nil)
		if m.viewState == ViewPolicyEdit {
			m.policies.apply.edit.preset = presets[selected-1].Name
		}
		return m, nil
	}
	return m, nil
}

func (m Model) renderPolicyPresetPick() string {
	pick := m.policies.presetPick
	choices := []presetChoice{{label: policyPresetFirstChoice(pick.row)}}
	for _, p := range pick.presets {
		choices = append(choices, presetChoice{label: "Preset " + p.Name, summary: p.Summary})
	}
	for _, p := range m.validNodePresets() {
		choices = append(choices, presetChoice{label: "Node preset " + terminalSafe(p.Name), summary: terminalSafe(p.Summary)})
	}
	lines, selectedLine := m.presetChoiceLines(choices, pick.selected)
	// The title's margin is a rendered line of its own.
	header := strings.Split(titleStyle.Render("Start Policy"), "\n")
	if problem := m.policies.nodePresets.listErr; problem != "" {
		header = append(header, wrapFitted("Node presets unavailable: "+terminalSafe(problem), m.tableWidth())...)
	}
	return strings.Join(fitPresetPick(header, lines, selectedLine, m.windowBodyHeight()), "\n")
}

// presetChoice is one choice of a starting-text picker: what it is, and a
// summary beside it.
type presetChoice struct {
	label, summary string
}

// presetChoiceLines lays choices out, each summary wrapped beside its label
// in one column, and says which line ends the selected choice. The column
// fits the longest label up to half the window; a longer label puts its
// summary on the lines below, so a summary is always whole.
func (m Model) presetChoiceLines(choices []presetChoice, selected int) ([]string, int) {
	const cursorWidth = 2
	limit := max(30, m.width/2) - cursorWidth - 1
	labelWidth := 0
	for _, c := range choices {
		if w := lipgloss.Width(c.label); c.summary != "" && w <= limit {
			labelWidth = max(labelWidth, w)
		}
	}
	column := cursorWidth + labelWidth + 1
	summaryWidth := 0
	if m.width > 0 {
		summaryWidth = max(20, m.width-column)
	}
	var lines []string
	selectedLine := 0
	for i, c := range choices {
		cursor := "  "
		if i == selected {
			cursor = "> "
		}
		var summary []string
		if c.summary != "" {
			summary = strings.Split(wrapPlainText(c.summary, summaryWidth), "\n")
		}
		if len(summary) > 0 && lipgloss.Width(c.label) <= labelWidth {
			lines = append(lines, cursor+padRight(c.label, labelWidth)+" "+summary[0])
			summary = summary[1:]
		} else {
			lines = append(lines, cursor+c.label)
		}
		for _, continuation := range summary {
			lines = append(lines, strings.Repeat(" ", column)+continuation)
		}
		if i == selected {
			selectedLine = len(lines) - 1
		}
	}
	if m.width > 0 {
		for i := range lines {
			lines[i] = ellipsize(lines[i], m.width)
		}
	}
	return lines, selectedLine
}

// fitPresetPick lays the picker into height lines (0 for no limit), so the
// selected line is always on screen: the lines scroll around it, and in a
// short window the header gives way before any choice does, from the bottom
// up, keeping the title.
func fitPresetPick(header, lines []string, selected, height int) []string {
	if height <= 0 || len(header)+len(lines) <= height {
		return append(header, lines...)
	}
	rows := max(1, min(len(lines), height-len(header)))
	if len(header)+rows > height {
		header = header[:max(1, height-rows)]
	}
	first := 0
	if selected >= rows {
		first = selected - rows + 1
	}
	return append(header, lines[first:first+rows]...)
}
