// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authortui

import (
	"strings"
	"testing"
)

// WithSubmit names what s and ctrl+s do, in the footer and on the help
// page; New names a check and review.
func TestWithSubmitNamesTheSubmitAction(t *testing.T) {
	m := sizedEditor(t, fixture(t, "signer_key_full.json"), 120, 40)
	if footer := m.FooterKeys(); !strings.Contains(footer, "s: Check and review |") {
		t.Fatalf("footer = %q", footer)
	}
	m = m.WithSubmit("Save", "save the preset")
	if footer := m.FooterKeys(); !strings.Contains(footer, "s: Save |") || strings.Contains(footer, "Check and review") {
		t.Fatalf("footer = %q", footer)
	}
	help, _ := press(t, m, "?")
	if lines := strings.Join(help.page.lines, "\n"); !strings.Contains(lines, "s ctrl+s   save the preset") || strings.Contains(lines, "check and review") {
		t.Fatalf("help:\n%s", lines)
	}
}
