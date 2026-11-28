// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	tea "github.com/charmbracelet/bubbletea"
)

// Editing the node default or a held key first offers a choice of starting
// text: what the editor would open on anyway (the current document, or the
// node default for a key without one), or one of the role's presets
// (policytext.Presets). A preset is only starting text; it reaches the node through the same check,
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
	if len(presets) == 0 || (row.key != policy.DefaultKey && !m.policyKeyHeld(row.key)) {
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
	choices := 1 + len(pick.presets)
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
		// not yet the node's: the choice waits for it, as e on the list does.
		if !m.policySummaryReady() {
			return m, nil
		}
		row := pick.row
		selected := pick.selected
		presets := pick.presets
		m.policies.presetPick = policyPresetPickState{}
		if selected == 0 {
			return m.openPolicyEditForRow(row)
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
	header := []string{titleStyle.Render("Start Policy")}

	// A summary wraps under itself, so each choice can span several lines;
	// the picker scrolls by line and follows the end of the selected choice.
	const summaryColumn = len("> Preset ") + 20 + 1
	summaryWidth := 0
	if m.width > 0 {
		summaryWidth = max(20, m.width-summaryColumn)
	}
	var lines []string
	selectedLine := 0
	for i := 0; i <= len(pick.presets); i++ {
		cursor := "  "
		if i == pick.selected {
			cursor = "> "
		}
		if i == 0 {
			lines = append(lines, cursor+policyPresetFirstChoice(pick.row))
		} else {
			preset := pick.presets[i-1]
			summary := preset.Summary
			if preset.Placeholders {
				summary += " (fill in placeholders)"
			}
			wrapped := strings.Split(wrapPlainText(summary, summaryWidth), "\n")
			lines = append(lines, fmt.Sprintf("%sPreset %-20s %s", cursor, preset.Name, wrapped[0]))
			for _, continuation := range wrapped[1:] {
				lines = append(lines, strings.Repeat(" ", summaryColumn)+continuation)
			}
		}
		if i == pick.selected {
			selectedLine = len(lines) - 1
		}
	}
	// Count rendered lines: a styled entry may span more than one.
	header = strings.Split(strings.Join(header, "\n"), "\n")
	return strings.Join(fitPresetPick(header, lines, selectedLine, m.windowBodyHeight()), "\n")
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
