// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authortui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// twoProblems is a signer document with an unknown field and a missing
// required one: two errors in different sections.
func twoProblems(t *testing.T) []byte {
	doc := strings.Replace(string(fixture(t, "signer_key_minimal.json")), `"reject_clawback": false,`, `"zz_extra": 1,`, 1)
	return []byte(doc)
}

func TestJumpBetweenProblemsWraps(t *testing.T) {
	m := sizedEditor(t, twoProblems(t), 160, 40)
	locs := m.problemLocations()
	if len(locs) == 0 {
		t.Fatal("no problems to jump to")
	}
	m, _ = press(t, m, "]")
	if m.sectionCursor != locs[0].section || (locs[0].field >= 0 && (m.focus != paneForm || m.fieldCursor != locs[0].field)) {
		t.Fatalf("] went to section %d field %d, want %+v", m.sectionCursor, m.fieldCursor, locs[0])
	}
	for range locs {
		m, _ = press(t, m, "]")
	}
	if m.sectionCursor != locs[0].section {
		t.Fatal("] did not wrap to the first problem")
	}
	m, _ = press(t, m, "[")
	last := locs[len(locs)-1]
	if m.sectionCursor != last.section {
		t.Fatalf("[ from the first problem went to section %d, want the last (%d)", m.sectionCursor, last.section)
	}

	clean := sizedEditor(t, fixture(t, "signer_default.json"), 120, 30)
	clean, _ = press(t, clean, "]")
	if !strings.Contains(view(clean), "No problems in this document") {
		t.Fatal("] on a clean file did not say so")
	}
}

func TestProblemsListJumpsToAProblem(t *testing.T) {
	m := sizedEditor(t, fixture(t, "semantic_invalid/signer_route_unknown_address_set.json"), 160, 40)
	m, _ = press(t, m, "p")
	if m.screen != screenProblems || !strings.Contains(view(m), `unknown address set "nobody"`) || !strings.Contains(view(m), "Route r › Sources") {
		t.Fatalf("problems list:\n%s", view(m))
	}
	m, _ = press(t, m, "enter")
	if m.screen != screenDocument || m.focus != paneForm || m.sections[m.sectionCursor].Fields[m.fieldCursor].Label != "Sources" {
		t.Fatalf("enter went to %v %q", m.screen, m.sections[m.sectionCursor].Title)
	}
}

func TestExplainView(t *testing.T) {
	m := sizedEditor(t, fixture(t, "signer_key_full.json"), 160, 40)
	m, _ = press(t, m, "x")
	if m.screen != screenExplain || !strings.Contains(view(m), "Signer key document for") {
		t.Fatalf("explain:\n%s", view(m))
	}
	m, _ = press(t, m, "G")
	if m.page.offset == 0 && len(m.page.lines) > m.pageHeight() {
		t.Fatal("end did not scroll")
	}
	m, _ = press(t, m, "esc")
	if m.screen != screenDocument {
		t.Fatal("esc did not return to the document")
	}

	bad := sizedEditor(t, fixture(t, "semantic_invalid/signer_route_unknown_address_set.json"), 120, 30)
	bad, _ = press(t, bad, "x")
	if bad.screen != screenDocument || !strings.Contains(view(bad), "Explain needs a valid document") {
		t.Fatalf("explain of an invalid file: screen %v\n%s", bad.screen, view(bad))
	}
}

func TestHelpAndPagesFitTheTerminal(t *testing.T) {
	m := sizedEditor(t, fixture(t, "signer_key_full.json"), 60, 16)
	for _, key := range []string{"?", "x", "p"} {
		page, _ := press(t, m, key)
		if page.screen == screenDocument {
			t.Fatalf("%s did not open a page", key)
		}
		for _, line := range strings.Split(page.View(), "\n") {
			if w := lipgloss.Width(line); w > 60 {
				t.Fatalf("%s: line %d wide: %q", key, w, line)
			}
		}
		if lines := strings.Count(page.View(), "\n") + 1; lines > 16 {
			t.Fatalf("%s: %d lines in a 16-line window", key, lines)
		}
		if key == "?" && !strings.Contains(strings.Join(page.page.lines, "\n"), "nothing is stored until you apply it") {
			t.Fatal("help does not say a check stores nothing")
		}
	}
}

// TestEmptyProblemsListIgnoresMoves: a clean file's problems list takes
// up/down/enter without moving the cursor out of range.
func TestEmptyProblemsListIgnoresMoves(t *testing.T) {
	m := sizedEditor(t, fixture(t, "signer_default.json"), 120, 30)
	m, _ = press(t, m, "p", "down", "enter", "up", "enter")
	if m.screen != screenProblems || m.problemCursor != 0 || !strings.Contains(view(m), "No problems.") {
		t.Fatalf("screen %v cursor %d\n%s", m.screen, m.problemCursor, view(m))
	}
	bad := sizedEditor(t, fixture(t, "semantic_invalid/signer_route_unknown_address_set.json"), 120, 30)
	bad, _ = press(t, bad, "p", "down", "down", "up", "up", "up")
	if bad.problemCursor != 0 {
		t.Fatalf("cursor = %d after moving past both ends of a one-item list", bad.problemCursor)
	}
}

// TestLongFieldValuesAreReadableInFull: v on a field opens it in full.
func TestLongFieldValuesAreReadableInFull(t *testing.T) {
	long := strings.Repeat("treasury policy note ", 45) + "END-OF-DESCRIPTION"
	doc := strings.Replace(string(fixture(t, "signer_key_full.json")), `"description": "Operations key"`, `"description": "`+long+`"`, 1)
	m := sizedEditor(t, []byte(doc), 80, 16)
	m, _ = press(t, m, "enter", "down", "down", "down")
	if label := m.sections[m.sectionCursor].Fields[m.fieldCursor].Label; label != "Description" {
		t.Fatalf("cursor on %q", label)
	}
	m, _ = press(t, m, "v")
	if m.screen != screenField {
		t.Fatalf("v in the form opened screen %v", m.screen)
	}
	if body := strings.Join(m.page.lines, " "); !strings.Contains(body, "END-OF-DESCRIPTION") || !strings.Contains(body, "/description") {
		t.Fatal("the field page does not hold the whole value")
	}
	m, _ = press(t, m, "G")
	if !strings.Contains(view(m), "END-OF-DESCRIPTION") {
		t.Fatalf("the end of the value is not reachable:\n%s", view(m))
	}
	m, _ = press(t, m, "esc")
	if m.screen != screenDocument || m.focus != paneForm {
		t.Fatalf("esc returned to %v", m.screen)
	}
}

// TestRekeyEdgesShowWholeAddresses: a rekey edge's sender and targets are
// values, wrapped rather than cut, not truncated labels.
func TestRekeyEdgesShowWholeAddresses(t *testing.T) {
	m := sizedEditor(t, fixture(t, "cosigner_key_full.json"), 100, 40)
	for m.sections[m.sectionCursor].ID != "rekey" {
		m, _ = press(t, m, "down")
	}
	lines, _ := m.formLines(40)
	joined := strings.ReplaceAll(ansi.Strip(strings.Join(lines, "")), " ", "")
	if !strings.Contains(joined, "Edge1senderCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM") || !strings.Contains(joined, "@new_auth") {
		t.Fatalf("rekey edge not laid out in full: %q", joined)
	}
	if out := view(m); !strings.Contains(out, "EI7JH2AYM") {
		t.Fatalf("the end of the sender is not on screen:\n%s", out)
	}
}
