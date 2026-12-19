// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/keyinput"
	"github.com/aplane-algo/aplane/internal/keylabel"
)

// The Generate and Import forms take the new key's label on one line, so the
// key type list above it keeps its rows in the smallest window. The signer
// checks the label; the forms only collect it.

const labelFieldPrefix = "Label: "

// editLabelField applies a backspace or typed text to label. handled is false
// for any other key.
func editLabelField(label string, msg tea.KeyMsg) (edited string, handled bool) {
	if msg.String() == "backspace" {
		return trimLastRune(label), true
	}
	if text, ok := keyinput.Text(msg); ok {
		return label + text, true
	}
	return label, false
}

// renderLabelField draws the label line within width, the focused one with a
// cursor. A focused label too long for the line shows its end, where typing
// goes.
func renderLabelField(label string, focused bool, width int) string {
	shown := terminalSafe(label)
	if !focused {
		if shown == "" {
			shown = "none"
		}
		return normalStyle.Render("  " + labelFieldPrefix + ellipsizeMiddle(shown, max(width-2-len(labelFieldPrefix), 1)))
	}
	if room, runes := max(width-3-len(labelFieldPrefix), 2), []rune(shown); len(runes) > room {
		shown = "…" + string(runes[len(runes)-room+1:])
	}
	return selectedStyle.Render("> " + labelFieldPrefix + shown + "_")
}

// generateLabelRefusal answers, from the key list on screen, for a label the
// signer would refuse. This is a deliberately layered check: the signer
// decides, at preparation and again at generation. This one only spares the
// operator a parameter or preset form that a refusal would send them back
// out of, to a screen without the label field.
func (m Model) generateLabelRefusal() string {
	label := m.forms.generateLabel
	if label == "" {
		return ""
	}
	if !keylabel.Valid(label) {
		return fmt.Sprintf("label %q: %v", label, keylabel.ErrInvalid)
	}
	for _, key := range m.keylist.keys {
		if key.Label == label {
			return fmt.Sprintf("label %q is held by %s", label, key.Address)
		}
	}
	return ""
}
