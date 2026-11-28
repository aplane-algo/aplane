// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authortui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/asa"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test", "contracts", "policy", "v1", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// sizedEditor opens data as apadmin does, with the built-in networks and
// assets, at width x height.
func sizedEditor(t *testing.T, data []byte, width, height int) Model {
	t.Helper()
	ws := policyauthor.NewInMemory(policyauthor.ParseBytes("ops.json", data), nil)
	m, err := New(ws, asa.BuiltinMetadata, policyauthor.BuiltinNetworks())
	if err != nil {
		t.Fatal(err)
	}
	return m.SetSize(width, height)
}

func editor(t *testing.T, data []byte) Model { return sizedEditor(t, data, 140, 40) }

func keyMsg(k string) tea.KeyMsg {
	switch k {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "pgup":
		return tea.KeyMsg{Type: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyMsg{Type: tea.KeyPgDown}
	case "ctrl+s":
		return tea.KeyMsg{Type: tea.KeyCtrlS}
	case "ctrl+g":
		return tea.KeyMsg{Type: tea.KeyCtrlG}
	case "ctrl+c":
		return tea.KeyMsg{Type: tea.KeyCtrlC}
	case " ":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune(" ")}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
}

// press sends keys in turn and returns the editor and the last key's action.
func press(t *testing.T, m Model, keys ...string) (Model, Action) {
	t.Helper()
	action := ActionNone
	for _, k := range keys {
		m, action, _ = m.Update(keyMsg(k))
	}
	return m, action
}

func view(m Model) string { return ansi.Strip(m.View()) }

func TestOpensOnTheDocument(t *testing.T) {
	m := editor(t, fixture(t, "signer_key_full.json"))
	if m.screen != screenDocument {
		t.Fatalf("screen = %v, want the document", m.screen)
	}
	out := view(m)
	for _, want := range []string{"Summary", "Guards", "Routes (5)", "Route treasury-to-ops", "Format", "aplane.policy.v1"} {
		if !strings.Contains(out, want) {
			t.Errorf("view lacks %q:\n%s", want, out)
		}
	}
	if errs, warns := m.Counts(); errs != 0 || warns != 1 {
		t.Fatalf("counts = %d error(s), %d warning(s); want 0 and 1", errs, warns)
	}
	if m.Modified() {
		t.Fatal("a document just opened is modified")
	}
}

// A document that is not JSON has no draft to edit; the host shows its text.
func TestUnparsableDocumentIsNotEditable(t *testing.T) {
	ws := policyauthor.NewInMemory(policyauthor.ParseBytes("broken.json", []byte(`{"format": `)), nil)
	if _, err := New(ws, nil, policyauthor.BuiltinNetworks()); err == nil {
		t.Fatal("New accepted a document that is not JSON")
	}
}

func TestMissingFieldsAreShown(t *testing.T) {
	m := editor(t, []byte(`{"format": "aplane.policy.v1", "role": "signer", "key": "default"}`))
	m, _ = press(t, m, "down", "enter")
	if out := view(m); !strings.Contains(out, "(missing)") || !strings.Contains(out, "missing required field") {
		t.Fatalf("missing fields:\n%s", out)
	}
}

func TestNavigationAndClose(t *testing.T) {
	m := sizedEditor(t, fixture(t, "semantic_invalid/signer_route_unknown_address_set.json"), 160, 40)
	if out := view(m); !strings.Contains(out, "✗1") {
		t.Fatalf("the outline does not mark the error:\n%s", out)
	}
	// Move to the section holding the error and into its form.
	target := -1
	for i, s := range m.sections {
		if _, errs := s.ProblemCount(); errs > 0 {
			target = i
		}
	}
	for m.sectionCursor < target {
		m, _ = press(t, m, "down")
	}
	m, _ = press(t, m, "enter")
	if m.focus != paneForm {
		t.Fatal("enter did not move into the form")
	}
	if out := view(m); !strings.Contains(out, `unknown address set "nobody"`) {
		t.Fatalf("the form does not show the problem:\n%s", out)
	}
	m, _ = press(t, m, "down", "down")
	if m.fieldCursor != 2 {
		t.Fatalf("field cursor = %d", m.fieldCursor)
	}
	m, _ = press(t, m, "tab")
	if m.focus != paneOutline || m.fieldCursor != 2 {
		t.Fatalf("tab: focus %v field %d", m.focus, m.fieldCursor)
	}
	m, _ = press(t, m, "up")
	if m.fieldCursor != 0 {
		t.Fatal("changing section kept the field cursor")
	}
	// esc in the form returns to the outline; at the outline it closes.
	m, _ = press(t, m, "tab")
	if m.focus != paneForm {
		t.Fatal("tab did not move into the form")
	}
	if m, action := press(t, m, "esc"); action != ActionNone || m.focus != paneOutline {
		t.Fatalf("esc in the form: action %v, focus %v", action, m.focus)
	}
	if _, action := press(t, m, "esc", "esc"); action != ActionClose {
		t.Fatalf("esc at the outline: action %v, want close", action)
	}
	if _, action := press(t, m, "q"); action != ActionClose {
		t.Fatalf("q: action %v, want close", action)
	}
}

// The keys the editor leaves to its host come back as actions, and only from
// the document itself: inside an edit they are typed, and on a page q
// returns to the document.
func TestHostKeys(t *testing.T) {
	m := editor(t, fixture(t, "signer_key_full.json"))
	for key, want := range map[string]Action{"s": ActionSubmit, "ctrl+s": ActionSubmit, "ctrl+g": ActionSwitchJSON, "J": ActionSwitchJSON, "q": ActionClose} {
		if _, action := press(t, m, key); action != want {
			t.Errorf("%s: action %v, want %v", key, action, want)
		}
	}
	if _, action := press(t, m, "ctrl+c"); action != ActionNone {
		t.Errorf("ctrl+c: action %v; it is the host's", action)
	}
	for _, page := range []string{"p", "x", "?"} {
		opened, _ := press(t, m, page)
		if opened.screen == screenDocument {
			t.Fatalf("%s opened no page", page)
		}
		back, action := press(t, opened, "q")
		if action != ActionNone || back.screen != screenDocument {
			t.Errorf("q on page %s: action %v, screen %v", page, action, back.screen)
		}
	}
	edit := selectField(t, m, "/max_fee_microalgos")
	edit, _ = press(t, edit, "enter")
	if edit.prompt.kind != promptEdit {
		t.Fatal("enter did not open the edit")
	}
	for _, key := range []string{"J", "s", "q"} {
		if _, action := press(t, edit, key); action != ActionNone {
			t.Errorf("%s inside an edit: action %v, want it typed", key, action)
		}
	}
}

// The document is bound to one target on one node, so its format, role and
// key can be neither edited nor removed.
func TestBindingFieldsAreReadOnly(t *testing.T) {
	m := editor(t, fixture(t, "signer_key_full.json"))
	for pointer := range readOnlyPointers {
		found := false
		for _, s := range m.sections {
			for _, f := range s.Fields {
				if f.Pointer == pointer {
					found = true
					if f.Edit != nil || f.Remove != nil {
						t.Errorf("%s can be edited or removed", pointer)
					}
				}
			}
		}
		if !found {
			t.Errorf("%s is not in the outline", pointer)
		}
	}
	m = selectField(t, m, "/key")
	before, _ := m.Document()
	// enter on a field that cannot be edited shows it in full instead.
	m, _ = press(t, m, "enter")
	if m.screen != screenField {
		t.Fatalf("enter on the key opened screen %v, want it shown in full", m.screen)
	}
	m, _ = press(t, m, "esc", "d", "y")
	if m.screen != screenDocument {
		t.Fatalf("screen %v after esc, want the document", m.screen)
	}
	if after, _ := m.Document(); string(after) != string(before) || m.Modified() {
		t.Fatal("the key was edited or removed")
	}
}

// The node's check problems show at the fields their pointers name, beside
// the document's own, until the next call replaces them.
func TestCheckProblemsShowAtTheirFields(t *testing.T) {
	m := editor(t, fixture(t, "signer_key_full.json"))
	m = m.WithCheckProblems([]policyauthor.Problem{{Path: "ops.json", Pointer: "/max_fee_microalgos", Severity: policyauthor.SeverityError, Message: "the node refuses this fee cap"}})
	if errs, _ := m.Counts(); errs != 1 {
		t.Fatalf("errors = %d, want the check's one", errs)
	}
	m = selectField(t, m, "/max_fee_microalgos")
	if out := view(m); !strings.Contains(out, "the node refuses this fee cap") {
		t.Fatalf("the check problem is not at its field:\n%s", out)
	}
	if errs, _ := m.WithCheckProblems(nil).Counts(); errs != 0 {
		t.Fatalf("errors = %d after the problems were cleared", errs)
	}
}

// A JSON edit taken back in is one undo step, and one that says the same as
// the document is none.
func TestReplaceDraftIsOneUndoStep(t *testing.T) {
	m := editor(t, fixture(t, "signer_key_full.json"))
	before, _ := m.Document()
	same, err := policy.ParseDraft([]byte(strings.ReplaceAll(string(before), "\n", "\n  ")))
	if err != nil {
		t.Fatal(err)
	}
	m, changed, err := m.ReplaceDraft(same)
	if err != nil || changed || m.Modified() {
		t.Fatalf("a re-indented copy: changed %v, err %v, modified %v", changed, err, m.Modified())
	}
	edited, err := policy.ParseDraft([]byte(strings.Replace(string(before), `"max_fee_microalgos": "10000"`, `"max_fee_microalgos": "5000"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	m, changed, err = m.ReplaceDraft(edited)
	if err != nil || !changed || !m.Modified() {
		t.Fatalf("an edit: changed %v, err %v, modified %v", changed, err, m.Modified())
	}
	m, _ = press(t, m, "u")
	if after, _ := m.Document(); string(after) != string(before) || m.Modified() {
		t.Fatal("one undo did not revert the JSON edit")
	}
}

// TestViewFitsItsSize: no rendered line is wider than the size, and the
// view is never taller.
func TestViewFitsItsSize(t *testing.T) {
	for _, doc := range []string{"signer_key_full.json", "cosigner_key_full.json"} {
		for _, size := range [][2]int{{60, 12}, {80, 14}, {100, 30}, {160, 50}} {
			m := sizedEditor(t, fixture(t, doc), size[0], size[1])
			check := func(where string) {
				out := m.View()
				for _, line := range strings.Split(out, "\n") {
					if w := lipgloss.Width(line); w > size[0] {
						t.Fatalf("%s %dx%d %s: line is %d wide: %q", doc, size[0], size[1], where, w, ansi.Strip(line))
					}
				}
				if lines := strings.Count(out, "\n") + 1; lines > size[1] {
					t.Fatalf("%s %dx%d %s: %d lines", doc, size[0], size[1], where, lines)
				}
			}
			for range m.sections {
				check("outline")
				m, _ = press(t, m, "down")
			}
			m, _ = press(t, m, "enter")
			for i := 0; i < 30; i++ {
				check("form")
				m, _ = press(t, m, "down")
			}
			m, _ = press(t, m, "enter")
			check("edit")
			m, _ = press(t, m, "esc")
			// The other edit bars: the add picker and a removal to confirm.
			for _, bar := range []string{"a", "d"} {
				opened, _ := press(t, m, bar)
				m = opened
				check("bar " + bar)
				m, _ = press(t, m, "esc")
			}
			for _, page := range []string{"p", "x", "?", "t"} {
				opened, _ := press(t, m, page)
				m = opened
				check("page " + page)
				m, _ = press(t, m, "esc")
			}
		}
	}
}
