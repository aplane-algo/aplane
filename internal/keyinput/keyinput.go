// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package keyinput reads the text a terminal key types into a TUI field, the
// same for every field and every TUI: a passphrase typed in apadmin must be
// the passphrase typed in appass.
package keyinput

import (
	"strings"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
)

// EachRune calls add with each character msg types into a field: its runes,
// a paste's included, any script's, or a space, which arrives as a key of its
// own. It reports false for a key that types nothing, an alt-modified key
// among them, which is a shortcut rather than text. Control characters are
// dropped: none is meant as text, whether a newline or tab a password manager
// adds to a paste or an escape sequence that would act on the terminal. It
// reads msg's runes in place, so a secret field gets no copy it cannot zero.
func EachRune(msg tea.KeyMsg, add func(rune)) bool {
	if msg.Alt {
		return false
	}
	switch msg.Type {
	case tea.KeySpace:
		add(' ')
	case tea.KeyRunes:
		for _, r := range msg.Runes {
			if !unicode.IsControl(r) {
				add(r)
			}
		}
	default:
		return false
	}
	return true
}

// Text returns the text msg types into a field, as EachRune gives it, and
// false for a key that types nothing.
func Text(msg tea.KeyMsg) (string, bool) {
	var text strings.Builder
	ok := EachRune(msg, func(r rune) { text.WriteRune(r) })
	return text.String(), ok
}

// Masked is a secret field as shown: a star for each character, however many
// bytes it takes, so the stars do not tell a non-ASCII character apart.
func Masked(secret []byte) string {
	return strings.Repeat("*", utf8.RuneCount(secret))
}
