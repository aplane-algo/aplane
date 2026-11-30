// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authortui

import (
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/termsafe"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// The views reached from a document: its problems, its explanation, one
// field in full, and help. Each is a scrollable page; esc and q return to
// the document.

// location is where a problem shows in the document: a section, and a field
// in it or -1 for the section itself.
type location struct {
	section, field int
	problem        policyauthor.Problem
}

// problemLocations lists every problem in outline order.
func (m Model) problemLocations() []location {
	var out []location
	for si, s := range m.sections {
		for _, p := range s.Problems {
			out = append(out, location{section: si, field: -1, problem: p})
		}
		for fi, f := range s.Fields {
			for _, p := range f.Problems {
				out = append(out, location{section: si, field: fi, problem: p})
			}
		}
	}
	return out
}

// goTo puts the cursor on a location.
func (m Model) goTo(l location) Model {
	m.screen = screenDocument
	m.sectionCursor = l.section
	if l.field >= 0 {
		m.fieldCursor, m.focus = l.field, paneForm
	} else {
		m.fieldCursor, m.focus = 0, paneOutline
	}
	return m
}

// jump moves to the next (dir 1) or previous (dir -1) problem after the
// cursor, wrapping around.
func (m Model) jump(dir int) Model {
	locs := m.problemLocations()
	if len(locs) == 0 {
		m.status = "No problems in this document"
		return m
	}
	cur := location{section: m.sectionCursor, field: -1}
	if m.focus == paneForm {
		cur.field = m.fieldCursor
	}
	before := func(a, b location) bool {
		return a.section < b.section || (a.section == b.section && a.field < b.field)
	}
	if dir > 0 {
		for _, l := range locs {
			if before(cur, l) {
				return m.goTo(l)
			}
		}
		return m.goTo(locs[0])
	}
	for i := len(locs) - 1; i >= 0; i-- {
		if before(locs[i], cur) {
			return m.goTo(locs[i])
		}
	}
	return m.goTo(locs[len(locs)-1])
}

// page is a scrollable text view.
type page struct {
	title  string
	lines  []string
	offset int
}

// pageHeight is the rows a page's lines get under its title and blank line.
func (m Model) pageHeight() int { return max(1, m.bodyHeight()-3) }

func (m Model) openPage(s screen, title string, lines []string) Model {
	m.screen = s
	m.page = page{title: title, lines: lines}
	return m
}

func (m Model) pageKeys(msg tea.KeyMsg) Model {
	h := m.pageHeight()
	maxOffset := max(0, len(m.page.lines)-h)
	switch msg.String() {
	case "esc", "q":
		m.screen = screenDocument
		return m
	case "up", "k":
		m.page.offset--
	case "down", "j":
		m.page.offset++
	case "pgup":
		m.page.offset -= h
	case "pgdown", " ":
		m.page.offset += h
	case "home", "g":
		m.page.offset = 0
	case "end", "G":
		m.page.offset = maxOffset
	}
	m.page.offset = max(0, min(m.page.offset, maxOffset))
	return m
}

func (m Model) pageView() string {
	h := m.pageHeight()
	end := min(len(m.page.lines), m.page.offset+h)
	var b strings.Builder
	b.WriteString(m.styles.title.Render(ansi.Truncate(termsafe.Line(m.page.title), m.width, "…")) + "\n\n")
	for _, line := range m.page.lines[m.page.offset:end] {
		b.WriteString(ansi.Truncate(line, m.width, "…") + "\n")
	}
	if end < len(m.page.lines) {
		b.WriteString(m.styles.subtle.Render(fmt.Sprintf("… %d more line(s)", len(m.page.lines)-end)) + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// Problems list.

func (m Model) openProblems() Model {
	m.screen = screenProblems
	m.problemCursor = 0
	return m
}

func (m Model) problemsKeys(msg tea.KeyMsg) Model {
	locs := m.problemLocations()
	switch msg.String() {
	case "esc", "q":
		m.screen = screenDocument
		return m
	}
	if len(locs) == 0 {
		return m
	}
	switch msg.String() {
	case "up", "k":
		m.problemCursor--
	case "down", "j":
		m.problemCursor++
	case "enter":
		if m.problemCursor >= 0 && m.problemCursor < len(locs) {
			return m.goTo(locs[m.problemCursor])
		}
	}
	m.problemCursor = max(0, min(len(locs)-1, m.problemCursor))
	return m
}

func (m Model) problemsView() string {
	locs := m.problemLocations()
	var b strings.Builder
	b.WriteString(m.styles.title.Render("Problems") + "\n\n")
	if len(locs) == 0 {
		b.WriteString("No problems.\n")
	}
	var lines []string
	for i, l := range locs {
		where := m.sections[l.section].Title
		if l.field >= 0 {
			where += " › " + m.sections[l.section].Fields[l.field].Label
		}
		mark := "⚠"
		if l.problem.Severity == policyauthor.SeverityError {
			mark = "✗"
		}
		text := fmt.Sprintf("%s %s: %s", mark, where, l.problem.Message)
		if l.problem.Pointer != "" {
			text += "  (" + l.problem.Pointer + ")"
		}
		text = ansi.Truncate(termsafe.Line(text), m.width-2, "…")
		if i == m.problemCursor {
			text = m.styles.selected.Render("> " + text)
		} else {
			text = "  " + text
		}
		lines = append(lines, text)
	}
	b.WriteString(strings.Join(window(lines, m.problemCursor, m.pageHeight()), "\n"))
	return strings.TrimSuffix(b.String(), "\n")
}

// Explain.

func (m Model) openExplain() Model {
	f := m.shown()
	if f.Document == nil {
		m.status = "Explain needs a valid document; this one is " + f.State.String()
		return m
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(policyauthor.Explain(f.Document, m.lookup), "\n"), "\n") {
		lines = append(lines, wrap(line, max(20, m.width-2))...)
	}
	return m.openPage(screenExplain, "Explain", lines)
}

// openField shows the selected field in full: its value wrapped to the
// window, its note, its pointer and its problems, for values longer than the
// form can show.
func (m Model) openField() Model {
	s := m.sections[m.sectionCursor]
	if m.fieldCursor >= len(s.Fields) {
		return m
	}
	f := s.Fields[m.fieldCursor]
	width := max(20, m.width-2)
	var lines []string
	if f.Pointer != "" {
		lines = append(lines, m.styles.subtle.Render(ansi.Truncate(termsafe.Line(f.Pointer), width, "…")), "")
	}
	lines = append(lines, wrap(f.Value, width)...)
	if f.Note != "" {
		lines = append(lines, "")
		for _, line := range wrap(f.Note, width) {
			lines = append(lines, m.styles.subtle.Render(line))
		}
	}
	if len(f.Problems) > 0 {
		lines = append(lines, "")
		for _, p := range f.Problems {
			lines = append(lines, m.problemLines(p, width)...)
		}
	}
	return m.openPage(screenField, s.Title+" › "+f.Label, lines)
}

// Help.

func (m Model) openHelp() Model {
	return m.openPage(screenHelp, "Policy editor keys", []string{
		"Document",
		"  up/down    move in the focused pane",
		"  tab        switch between the outline and the form",
		"  left/right outline / form; enter opens a section's form",
		"  enter      in the form: edit the selected field;",
		"             on an address list's name row, add an address to it",
		"  space      toggle a yes/no field",
		"  tab        while editing a list: insert a suggestion (*, self, @sets, networks...)",
		"  v          show the selected field in full",
		"  a          add to the selected section (a route, a set, a limit...)",
		"  d          remove the selected field, or a route from the outline",
		"  C          copy the selected address or rekey edge, or a route from the outline",
		"  u ctrl+r   undo / redo",
		"  ] [        next / previous problem",
		"  p          list every problem; enter jumps to it",
		"  x          explain the document in plain language",
		"  t          try a transaction: what the document, as edited, decides",
		"  s ctrl+s   check and review the document; nothing is stored until you apply it",
		"  ctrl+g J   edit the document as JSON (ctrl+g returns to the form)",
		"  esc q      leave the editor",
		"",
		"Pages (problems, explain, field, help)",
		"  up/down pgup/pgdown home/end   scroll",
		"  esc q      back to the document",
	})
}
