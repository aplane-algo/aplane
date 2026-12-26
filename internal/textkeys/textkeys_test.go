// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package textkeys

import (
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
)

func newArea(t *testing.T, text string, keys ...tea.KeyMsg) textarea.Model {
	t.Helper()
	input := textarea.New()
	input.SetWidth(12)
	input.Focus()
	input.SetValue(text)
	done := make(chan textarea.Model, 1)
	go func() {
		for _, press := range keys {
			input, _ = Update(input, press)
		}
		done <- input
	}()
	select {
	case input = <-done:
		return input
	case <-time.After(10 * time.Second):
		t.Fatalf("a key never returned in %q", text)
		return input
	}
}

func typed(text string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)} }

func TestWordBackward(t *testing.T) {
	altLeft, altB := tea.KeyMsg{Type: tea.KeyLeft, Alt: true}, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("b"), Alt: true}
	home, down := tea.KeyMsg{Type: tea.KeyCtrlHome}, tea.KeyMsg{Type: tea.KeyDown}
	for name, test := range map[string]struct {
		text string
		keys []tea.KeyMsg
		want string
	}{
		"nothing":                    {"", []tea.KeyMsg{altLeft}, "|"},
		"blank lines":                {"\n  \n\n", []tea.KeyMsg{altLeft}, "|\n  \n\n"},
		"after a blank first line":   {"\nword", []tea.KeyMsg{home, down, altLeft}, "|\nword"},
		"in an indented first line":  {"   ", []tea.KeyMsg{altB}, "|   "},
		"at the start of the text":   {"word", []tea.KeyMsg{home, altLeft}, "|word"},
		"to a word":                  {"one two", []tea.KeyMsg{altLeft}, "one |two"},
		"to a word above":            {"one\n\n", []tea.KeyMsg{altB}, "|one\n\n"},
		"in a line that wraps":       {"    one two three four five", []tea.KeyMsg{altLeft}, "    one two three four |five"},
		"blanks longer than a width": {"                    word", []tea.KeyMsg{altLeft, altLeft}, "|                    word"},
	} {
		t.Run(name, func(t *testing.T) {
			input := newArea(t, test.text, append(test.keys, typed("|"))...)
			if got := input.Value(); got != test.want {
				t.Errorf("the text is %q, want %q", got, test.want)
			}
		})
	}
}

func TestWordsReadTogetherAreText(t *testing.T) {
	input := newArea(t, "")
	for _, word := range []string{"home", "end", "up", "delete", "enter", "ctrl+u", "left"} {
		input, _ = Update(input, typed(word))
	}
	if got, want := input.Value(), "homeendupdeleteenterctrl+uleft"; got != want {
		t.Errorf("the text is %q, want %q", got, want)
	}
}
