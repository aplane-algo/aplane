// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func TestSelectionWindow(t *testing.T) {
	for _, tc := range []struct{ selected, total, visible, start, end int }{
		{0, 5, 10, 0, 5},
		{0, 20, 5, 0, 5},
		{10, 20, 5, 8, 13},
		{19, 20, 5, 15, 20},
		{-3, 20, 5, 0, 5},
		{99, 20, 5, 15, 20},
	} {
		start, end := selectionWindow(tc.selected, tc.total, tc.visible)
		if start != tc.start || end != tc.end {
			t.Errorf("selectionWindow(%d, %d, %d) = %d, %d; want %d, %d",
				tc.selected, tc.total, tc.visible, start, end, tc.start, tc.end)
		}
	}
}

// manyServerKeyTypes registers n key types, each importable from a mnemonic.
func manyServerKeyTypes(t *testing.T, n int) []string {
	t.Helper()
	var names []string
	var infos []protocol.KeyTypeInfo
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("test.keytype-%02d.v1", i)
		names = append(names, name)
		infos = append(infos, protocol.KeyTypeInfo{KeyType: name, DisplayName: name, MnemonicImport: true, MnemonicWordCount: 25})
	}
	setServerKeyTypes(infos)
	t.Cleanup(func() { setServerKeyTypes(nil) })
	return names
}

// assertFitsWindow fails when the rendered view is taller than the window.
func assertFitsWindow(t *testing.T, m Model) string {
	t.Helper()
	view := m.View()
	if lines := strings.Count(view, "\n") + 1; lines > m.height {
		t.Fatalf("view is %d lines in a %d-line window:\n%s", lines, m.height, view)
	}
	return view
}

func TestGenerateFormKeepsSelectionAndDescriptionVisible(t *testing.T) {
	names := manyServerKeyTypes(t, 20)
	m := Model{viewState: ViewGenerateForm, width: 90, height: MinHeight - 1, standalone: true}

	view := assertFitsWindow(t, m)
	if !strings.Contains(view, "> "+names[0]) || !strings.Contains(view, "more below") || strings.Contains(view, names[19]) {
		t.Fatalf("the first screen should show the top of the list and how much is below:\n%s", view)
	}
	if strings.Contains(view, "Select Key Type") {
		t.Fatal("the generate form still shows the list heading")
	}

	for i := 0; i < 19; i++ {
		next, _ := m.handleKeyPress(tea.KeyMsg{Type: tea.KeyDown})
		m = next.(Model)
	}
	view = assertFitsWindow(t, m)
	if !strings.Contains(view, "> "+names[19]) || !strings.Contains(view, "more above") || strings.Contains(view, "more below") {
		t.Fatalf("the last key type is not shown selected at the end of the list:\n%s", view)
	}
	// The description of the selection sits below the list, after a blank line.
	if strings.Count(view, names[19]) < 2 {
		t.Fatalf("the selected key type's description is not shown:\n%s", view)
	}

	m.height = 60
	if view := assertFitsWindow(t, m); strings.Contains(view, "more above") || !strings.Contains(view, names[0]) {
		t.Fatalf("a tall window should show the whole list:\n%s", view)
	}
}

func TestImportFormKeepsButtonVisible(t *testing.T) {
	names := manyServerKeyTypes(t, 20)
	m := Model{viewState: ViewImportForm, width: 90, height: 26, standalone: true,
		forms: formsState{importMnemonicInput: newImportMnemonicInput(), importKeyType: 6}}
	view := assertFitsWindow(t, m)
	if !strings.Contains(view, "IMPORT KEY") {
		t.Fatalf("the import button is off screen:\n%s", view)
	}
	if !strings.Contains(view, "> "+names[6]) {
		t.Fatalf("the selected key type is off screen:\n%s", view)
	}
}

// In a window with room for it, the selected key type's name sits in a box
// under the list, as the bounds preset screen boxes its descriptions; the box
// follows the selection.
func TestGenerateFormBoxesTheSelectedName(t *testing.T) {
	setServerKeyTypes([]protocol.KeyTypeInfo{
		{KeyType: "ed25519", DisplayName: "Ed25519"},
		{KeyType: "aplane.falcon1024.v1", DisplayName: "Falcon-1024"},
	})
	t.Cleanup(func() { setServerKeyTypes(nil) })
	for selected, name := range []string{"Ed25519", "Falcon-1024"} {
		m := Model{viewState: ViewGenerateForm, width: 80, height: 24}
		m.forms.generateKeyType = selected
		view := stripANSI(m.renderGenerateForm())
		boxed := false
		for _, line := range strings.Split(view, "\n") {
			if strings.Contains(line, "│ "+name+" ") {
				boxed = true
			}
		}
		if !boxed || !strings.Contains(view, "╭") {
			t.Fatalf("selection %d: %q is not in a box:\n%s", selected, name, view)
		}
	}
}

// With room for the title, one row, and the selection's description, a long
// list scrolls instead of pushing the description out of the box: the
// description stays below the selected row, and the box never falls back to
// the panel scroller. The form is rendered directly, below the window floor,
// because a long footer (a wrapped error) can leave it that little room even
// in a window at the floor.
func TestGenerateFormKeepsDescriptionAtBottomInEveryWindow(t *testing.T) {
	var infos []protocol.KeyTypeInfo
	for i := 0; i < 30; i++ {
		infos = append(infos, protocol.KeyTypeInfo{
			KeyType:     fmt.Sprintf("test.keytype-%02d.v1", i),
			DisplayName: fmt.Sprintf("Description %02d", i),
		})
	}
	setServerKeyTypes(infos)
	t.Cleanup(func() { setServerKeyTypes(nil) })

	for height := 11; height <= 30; height++ {
		for selected, info := range infos {
			m := Model{viewState: ViewGenerateForm, width: 90, height: height}
			m.forms.generateKeyType = selected
			view := stripANSI(m.renderGenerateForm())
			if lines := strings.Count(view, "\n") + 1; lines > m.windowBodyHeight() {
				t.Fatalf("height %d, selection %d: form is %d lines for %d body rows:\n%s",
					height, selected, lines, m.windowBodyHeight(), view)
			}
			row := strings.Index(view, "> "+info.KeyType)
			label := strings.Index(view, info.DisplayName)
			if row < 0 || label < row {
				t.Fatalf("height %d, selection %d: selected row at %d, description at %d:\n%s",
					height, selected, row, label, view)
			}
			if strings.Contains(view, "Panel lines") {
				t.Fatalf("height %d, selection %d: the box fell back to the panel scroller:\n%s",
					height, selected, view)
			}
		}
	}
}

// A deprecated key type stays in the generate list, labelled, and its
// description names the type new accounts should use. The KeyType Library
// labels its row too, and says in its details that accounts still sign.
func TestDeprecatedKeyTypesAreLabelled(t *testing.T) {
	setServerKeyTypes([]protocol.KeyTypeInfo{
		{KeyType: "aplane.slhdsa128s.v1", DisplayName: "SLH-DSA-SHA2-128s", DeprecatedBy: "aplane.slhdsa128s.v2"},
		{KeyType: "aplane.slhdsa128s.v2", DisplayName: "SLH-DSA-SHA2-128s (group)"},
	})
	t.Cleanup(func() { setServerKeyTypes(nil) })
	m := Model{viewState: ViewGenerateForm, width: 80, height: 24}
	view := stripANSI(m.renderGenerateForm())
	if !strings.Contains(view, "aplane.slhdsa128s.v1 (deprecated)") || strings.Contains(view, "aplane.slhdsa128s.v2 (deprecated)") {
		t.Fatalf("generate list labels:\n%s", view)
	}
	// The description wraps inside its box; read it without the borders.
	unboxed := strings.Join(strings.Fields(strings.NewReplacer("│", " ", "║", " ").Replace(view)), " ")
	if !strings.Contains(unboxed, "Deprecated: new accounts should use aplane.slhdsa128s.v2") {
		t.Fatalf("the selected deprecated type's description does not name its successor:\n%s", view)
	}

	tmpl := LibraryTemplateInfo{KeyType: "aplane.slhdsa128s.v1", TemplateType: libraryTypeCompiledProvider, DeprecatedBy: "aplane.slhdsa128s.v2"}
	if got := templateLibraryTitle(tmpl); got != "aplane.slhdsa128s.v1 (deprecated)" || len(got) > libraryNameColumnWidth {
		t.Fatalf("library title = %q", got)
	}
	if details := stripANSI(m.renderTemplateDetails(tmpl)); !strings.Contains(details, "Deprecated for new accounts: use aplane.slhdsa128s.v2") {
		t.Fatalf("library details:\n%s", details)
	}

	// A full library at the window floor, the deprecated entry selected: its
	// details fit the width, and none of their lines is pushed off.
	entries := []protocol.LibraryTemplateInfo{{KeyType: "aplane.leansphincs-beta.v1", TemplateType: libraryTypeCompiledProvider, DisplayName: "leanSPHINCS (beta)", Description: "leanSPHINCS plain host", DeprecatedBy: "aplane.leansphincs-beta.v2"}}
	for i := 0; i < 12; i++ {
		entries = append(entries, protocol.LibraryTemplateInfo{KeyType: fmt.Sprintf("aplane.filler%02d.v1", i), TemplateType: libraryTypeCompiledProvider})
	}
	library := sizedForTest(t, Model{viewState: ViewTemplateLibrary, library: libraryState{templates: entries}}, MinWidth, MinHeight)
	screen := stripANSI(library.View())
	for _, want := range []string{"Deprecated for new accounts: use aplane.leansphincs-beta.v2", "Source: built-in key type"} {
		if !strings.Contains(screen, want) {
			t.Errorf("the library at %dx%d does not show %q:\n%s", MinWidth, MinHeight, want, screen)
		}
	}
	for _, line := range strings.Split(screen, "\n") {
		if width := lipgloss.Width(line); width > MinWidth {
			t.Errorf("line %q is %d wide, window is %d", line, width, MinWidth)
		}
	}
}

// The review's one-line summary of the signer's deprecation warning keeps the
// word that matters.
func TestDeprecationWarningSummaryNamesTheDeprecation(t *testing.T) {
	warning := "aplane.leansphincs-beta.v1 is deprecated. New accounts should use aplane.leansphincs-beta.v2."
	if line := reviewWarningLine(warning); !strings.Contains(line, "aplane.leansphincs-beta.v1 is deprecated.") {
		t.Fatalf("review summary = %q", line)
	}
}
