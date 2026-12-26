// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package textkeys gives keys to a bubbles text area, around two things the
// component does wrong with them.
package textkeys

import (
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
)

// Update is input.Update(msg), except that:
//   - a move back by a word with nothing but blanks before the cursor goes to
//     the start of the text, where the component would look for a word forever;
//   - characters read together are text, where the component would take the word
//     "home" for the key.
func Update(input textarea.Model, msg tea.Msg) (textarea.Model, tea.Cmd) {
	press, ok := msg.(tea.KeyMsg)
	if !ok {
		return input.Update(msg)
	}
	if press.Type == tea.KeyRunes && len(press.Runes) > 1 {
		press.Paste = true
	}
	if key.Matches(press, input.KeyMap.WordBackward) && strings.TrimSpace(beforeCursor(input)) == "" {
		press = tea.KeyMsg{Type: tea.KeyCtrlHome}
	}
	return input.Update(press)
}

func beforeCursor(input textarea.Model) string {
	lines := strings.Split(input.Value(), "\n")
	info := input.LineInfo()
	line := []rune(lines[input.Line()])
	return strings.Join(lines[:input.Line()], "\n") + string(line[:info.StartColumn+info.ColumnOffset])
}
