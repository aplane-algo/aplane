// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyinput

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestTextKeepsWhatAKeyTypesAndDropsControlCharacters(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  tea.KeyMsg
		want string
		ok   bool
	}{
		{"space", tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}, " ", true},
		{"letter", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("é")}, "é", true},
		{"paste", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("ж ü\u200d!"), Paste: true}, "ж ü\u200d!", true},
		{"paste with control characters", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("\ta\x1b[2J\r\n\u0085\x7fb\n"), Paste: true}, "a[2Jb", true},
		{"only a newline", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("\n"), Paste: true}, "", true},
		{"alt+a", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a"), Alt: true}, "", false},
		{"alt+space", tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}, Alt: true}, "", false},
		{"enter", tea.KeyMsg{Type: tea.KeyEnter}, "", false},
		{"tab", tea.KeyMsg{Type: tea.KeyTab}, "", false},
		{"backspace", tea.KeyMsg{Type: tea.KeyBackspace}, "", false},
		{"ctrl+u", tea.KeyMsg{Type: tea.KeyCtrlU}, "", false},
	} {
		got, ok := Text(tc.msg)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: Text = %q, %v; want %q, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMaskedShowsAStarPerCharacter(t *testing.T) {
	for secret, want := range map[string]string{"": "", "abc": "***", "äöü": "***", "a ж\u200d": "****"} {
		if got := Masked([]byte(secret)); got != want {
			t.Errorf("Masked(%q) = %q, want %q", secret, got, want)
		}
	}
}
