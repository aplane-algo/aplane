// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/version"
)

// adminRow represents a single row in the admin panel.
type adminRow struct {
	section  string   // Display section
	label    string   // Display label
	key      string   // Config key (empty = display-only)
	value    string   // Current display value
	editable bool     // Can be toggled/edited
	isBool   bool     // Toggle with enter vs text edit
	choices  []string // Cycle through these on enter (nil = text edit)
	action   string   // Non-empty = navigate/action row
}

// adminRows builds the list of admin panel rows from current settings.
func (m Model) adminRows() []adminRow {
	if m.admin.settings == nil {
		return nil
	}
	s := m.admin.settings
	isPromptMode := s.PassphraseMethod == "none" || s.PassphraseMethod == ""

	rows := []adminRow{
		{section: "User-Editable", label: "User Auto-Approve", key: adminproto.AdminSettingUserAutoApprove, value: boolStr(s.UserAutoApprove), editable: true, isBool: true},
		{section: "User-Editable", label: "Lock-on-disconnect", key: adminproto.AdminSettingLockOnDisconnect, value: boolStr(s.LockOnDisconnect), editable: isPromptMode, isBool: true},
		{section: "User-Editable", label: "Passphrase timeout", key: adminproto.AdminSettingPassphraseTimeout, value: s.PassphraseTimeout, editable: isPromptMode, isBool: false},
		{section: "User-Editable", label: "Color theme", key: adminproto.AdminSettingTheme, value: themeDisplay(s.Theme), editable: true, choices: []string{"auto", "dark", "light"}},
		{section: "User-Editable", label: "Agent changes", key: adminproto.AdminSettingAgentChanges, value: s.AgentChanges, editable: true, choices: []string{"review", "direct"}},
	}
	if !m.isCosignerNode() {
		// A cosigner node holds no accounts to restrict.
		rows = append(rows,
			adminRow{section: "User-Editable", label: "Require contained accounts", key: adminproto.AdminSettingRequireContained, value: boolStr(s.RequireContained), editable: true, isBool: true},
			adminRow{section: "User-Editable", label: "Require cosigner on spends", key: adminproto.AdminSettingRequireCosigner, value: boolStr(s.RequireCosigner), editable: true, isBool: true},
		)
	}
	rows = append(rows,
		adminRow{section: "Runtime", label: "Admin transport", key: "", value: m.transportLabel, editable: false},
		adminRow{section: "Runtime", label: "Node role", key: "", value: nodeRoleDisplay(s.NodeRole), editable: false},
		adminRow{section: "Runtime", label: "Passphrase unlock", key: "", value: passphraseMethodDisplay(s.PassphraseMethod), editable: false},
		adminRow{section: "Runtime", label: m.rolePortLabel(), key: "", value: fmt.Sprintf("%d", s.SignerPort), editable: false},
		adminRow{section: "Runtime", label: "TEAL compile network", key: "", value: s.TEALCompileNet, editable: false},
		adminRow{section: "Runtime", label: "Policy defaults", key: "", value: "node default and presets", editable: false, action: "open_policies"},
	)

	rows = append(rows,
		adminRow{section: "Runtime", label: "SSH port", key: "", value: fmt.Sprintf("%d", s.SSHPort), editable: false},
		adminRow{section: "Runtime", label: "SSH fingerprint", key: "", value: s.SSHFingerprint, editable: false},
		adminRow{section: "Runtime", label: "SSH clients connected", key: "", value: fmt.Sprintf("%d", s.SSHClients), editable: false},
		adminRow{section: "Runtime", label: "Build", key: "", value: version.Short(), editable: false},
	)

	return rows
}

// formatChoices renders choices like "< auto > dark   light" with the current value bracketed.
func formatChoices(current string, choices []string) string {
	var parts []string
	for _, c := range choices {
		if c == current {
			parts = append(parts, fmt.Sprintf("[ %s ]", c))
		} else {
			parts = append(parts, fmt.Sprintf("  %s  ", c))
		}
	}
	return strings.Join(parts, "")
}

// nextChoice returns the next value in the choices list, wrapping around.
func nextChoice(current string, choices []string) string {
	for i, c := range choices {
		if c == current {
			return choices[(i+1)%len(choices)]
		}
	}
	return choices[0]
}

func passphraseMethodDisplay(m string) string {
	switch m {
	case "none":
		return "prompt"
	case "passfile":
		return "passfile"
	case "systemd-creds":
		return "systemd"
	case "custom":
		return "custom"
	default:
		return m
	}
}

func nodeRoleDisplay(role string) string {
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		return "signer"
	}
	return role
}

func themeDisplay(t string) string {
	if t == "" {
		return "auto"
	}
	return t
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// unsavedSettingsWarning is the panel's one-line warning for the settings the
// signer holds in effect but not saved: one named in full, or several named in
// the key order the signer reports them in.
func (m Model) unsavedSettingsWarning() string {
	if m.admin.settings == nil {
		return ""
	}
	keys := m.admin.settings.UnsavedSettings
	switch len(keys) {
	case 0:
		return ""
	case 1:
		return "Warning: " + keys[0] + " is in effect but not saved; a restart reverts it"
	default:
		return "Warning: in effect but not saved: " + strings.Join(keys, ", ")
	}
}

// unsavedRowNote follows the value of a setting the signer holds in effect but
// not saved, on which enter retries the save instead of toggling.
const unsavedRowNote = "  (unsaved; Enter retries the save)"

// settingUnsaved reports whether the signer holds setting key in effect but
// not saved.
func (m Model) settingUnsaved(key string) bool {
	return m.admin.settings != nil && slices.Contains(m.admin.settings.UnsavedSettings, key)
}

// renderAdminPanel renders the admin control panel view. Settings that do
// not fit the window scroll around the selected one.
func (m Model) renderAdminPanel() string {
	var header strings.Builder
	if warning := m.unsavedSettingsWarning(); warning != "" {
		// The warning takes the title's margin line and is cut to the
		// panel's width, so the panel is no taller with it than without.
		header.WriteString(titleStyle.MarginBottom(0).Render("Settings"))
		header.WriteString("\n")
		header.WriteString(warningStyle.Render(ellipsize(warning, m.tableWidth())))
		header.WriteString("\n\n")
	} else {
		header.WriteString(titleStyle.Render("Settings"))
		header.WriteString("\n\n")
	}

	rows := m.adminRows()
	if len(rows) == 0 {
		return header.String() + subtitleStyle.Render("  Loading settings...") + "\n"
	}
	lines, selected := m.settingLines(rows)
	return header.String() + m.listWindow(lines, selected, strings.Count(header.String(), "\n"))
}

// settingLines is the settings, one line each under its section's heading,
// with the selected row marked, and the line the selected row is on.
func (m Model) settingLines(rows []adminRow) (lines []string, selected int) {
	// Find max label width for alignment
	maxLabel := 0
	for _, r := range rows {
		if len(r.label) > maxLabel {
			maxLabel = len(r.label)
		}
	}

	section := ""
	for i, r := range rows {
		if r.section != section {
			if section != "" {
				lines = append(lines, "")
			}
			section = r.section
			lines = append(lines, subtitleStyle.Render(section))
		}

		prefix := "  "
		if i == m.admin.selectedRow {
			prefix = "> "
		}

		// Format value display
		var valueStr string
		if m.admin.editingRow == i {
			valueStr = fmt.Sprintf("[%s_]", terminalSafe(m.admin.editValue))
		} else if r.action != "" {
			valueStr = r.value
		} else if r.choices != nil {
			valueStr = formatChoices(r.value, r.choices)
		} else if r.isBool {
			if r.value == "true" {
				valueStr = "ON"
			} else {
				valueStr = "OFF"
			}
			if m.settingUnsaved(r.key) {
				valueStr += unsavedRowNote
			}
		} else {
			valueStr = r.value
		}

		line := fmt.Sprintf("%s%-*s  %s", prefix, maxLabel, r.label, valueStr)

		if i == m.admin.selectedRow {
			selected = len(lines)
			lines = append(lines, selectedStyle.Render(line))
		} else if r.isBool && r.value == "true" {
			lines = append(lines, statusUnlockedStyle.Render(line))
		} else {
			lines = append(lines, normalStyle.Render(line))
		}
	}
	return lines, selected
}
