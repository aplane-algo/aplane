// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package authortui

import (
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/internal/theme"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type styles struct {
	title, subtle, selected, err, warn, label, pane, paneFocused lipgloss.Style
}

func newStyles() styles {
	p := theme.Current()
	border := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1)
	return styles{
		title:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(p.Title)),
		subtle:      lipgloss.NewStyle().Foreground(lipgloss.Color(p.Subtitle)),
		selected:    lipgloss.NewStyle().Background(lipgloss.Color(p.Selected)).Foreground(lipgloss.Color(p.SelectedFg)),
		err:         lipgloss.NewStyle().Foreground(lipgloss.Color(p.Error)).Bold(true),
		warn:        lipgloss.NewStyle().Foreground(lipgloss.Color(p.Warning)),
		label:       lipgloss.NewStyle().Bold(true),
		pane:        border.BorderForeground(lipgloss.Color(p.InputInactive)),
		paneFocused: border.BorderForeground(lipgloss.Color(p.InputActive)),
	}
}

// A policy document may have come from anyone, and a JSON string can decode
// to any control character. A view escapes such text with termsafe where it
// lays it out (wrap does it for the text it wraps), so widths are measured as
// shown, and View escapes the whole body once more, keeping its styling, for
// anything a view leaves raw: an edit's input, for one, shows the value as it
// is.
//
// View draws within the size SetSize gave: the screen's body, then one
// status line. The host draws the title and the keys around it.
func (m Model) View() string {
	var body string
	switch m.screen {
	case screenProblems:
		body = m.problemsView()
	case screenExplain, screenHelp, screenField:
		body = m.pageView()
	case screenTry:
		body = m.tryView()
	default:
		body = m.documentView()
	}
	status := ansi.Truncate(m.statusText(), m.width, "…")
	return termsafe.Screen(lipgloss.NewStyle().MaxHeight(max(1, m.height-1)).Render(body) + "\n" + status)
}

// bodyHeight is the rows a screen's body has: all but the status line.
func (m Model) bodyHeight() int { return max(1, m.height-1) }

// statusText is the status line: the last message. On the document it starts
// with whether the document passes check, so a draft's state stays in view.
func (m Model) statusText() string {
	text := termsafe.Line(m.status)
	if m.screen != screenDocument || !m.failsCheck() {
		return text
	}
	badge := m.styles.err.Render("✗ does not pass check")
	if text == "" {
		return badge
	}
	return badge + " · " + text
}

// failsCheck reports whether the document, as edited, has an error among the
// problems it shows. Warnings alone do not count.
func (m Model) failsCheck() bool {
	for _, l := range m.problemLocations() {
		if l.problem.Severity == policyauthor.SeverityError {
			return true
		}
	}
	return false
}

// FooterKeys are the keys of the screen shown, for the host's footer. On the
// document they include the keys that come back as an Action; inside an
// edit the edit bar shows its own, and there are none.
func (m Model) FooterKeys() string {
	switch m.screen {
	case screenProblems:
		return "up/down: Select | enter: Go to | esc: Back"
	case screenExplain, screenHelp, screenField:
		return "up/down/pgup/pgdown: Scroll | esc: Back"
	case screenTry:
		return "enter: Try | up/down/tab: Field | space: Toggle | pgup/pgdown: Scroll the answer | esc: Back"
	}
	if m.prompt.kind != promptNone {
		return ""
	}
	enter := "enter: Edit"
	if m.focus == paneForm && m.sectionCursor < len(m.sections) {
		if fs := m.sections[m.sectionCursor].Fields; m.fieldCursor < len(fs) && fs[m.fieldCursor].Edit == nil && fs[m.fieldCursor].Add != nil {
			enter = "enter: Add an address"
		}
	}
	return "tab: Pane | " + enter + " | a: Add | d: Remove | u: Undo | p: Problems | x: Explain | t: Try | ?: Help | s: " + m.submitLabel + " | ctrl+g: JSON | esc: Close"
}

func (m Model) documentView() string {
	// A pane's style width includes its padding (one column each side); its
	// border adds one more each side and a row above and below. Content is
	// laid out at the inner width and cut to it, so lipgloss never wraps it.
	var bar []string
	if m.prompt.kind != promptNone {
		bar = m.promptLines()
	}
	inner := max(1, m.bodyHeight()-2-len(bar))
	leftW := max(20, min(40, m.width/3))
	rightW := max(20, m.width-leftW-4)
	outline := m.paneStyle(paneOutline).Width(leftW).Height(inner).Render(fit(window(m.outlineLines(leftW-2), m.sectionCursor, inner), leftW-2))
	formLines, selected := m.formLines(rightW - 2)
	form := m.paneStyle(paneForm).Width(rightW).Height(inner).Render(fit(window(formLines, selected, inner), rightW-2))
	out := lipgloss.JoinHorizontal(lipgloss.Top, outline, form)
	if len(bar) > 0 {
		out += "\n" + strings.Join(bar, "\n")
	}
	return out
}

func (m Model) paneStyle(p pane) lipgloss.Style {
	if m.focus == p {
		return m.styles.paneFocused
	}
	return m.styles.pane
}

func (m Model) outlineLines(width int) []string {
	lines := make([]string, 0, len(m.sections))
	for i, s := range m.sections {
		all, errs := s.ProblemCount()
		mark := ""
		switch {
		case errs > 0:
			mark = m.styles.err.Render(fmt.Sprintf(" ✗%d", errs))
		case all > 0:
			mark = m.styles.warn.Render(fmt.Sprintf(" ⚠%d", all))
		}
		text := ansi.Truncate(strings.Repeat("  ", s.Depth)+termsafe.Line(s.Title), width-lipgloss.Width(mark), "…")
		if i == m.sectionCursor {
			text = m.styles.selected.Render(text)
		}
		lines = append(lines, text+mark)
	}
	return lines
}

// formLines renders the selected section's fields and returns the index of
// the selected field's first line.
func (m Model) formLines(width int) ([]string, int) {
	s := m.sections[m.sectionCursor]
	lines := []string{m.styles.title.Render(ansi.Truncate(termsafe.Line(s.Title), width, "…")), ""}
	for _, p := range s.Problems {
		lines = append(lines, m.problemLines(p, width)...)
	}
	selected := 0
	labelW := 0
	for _, f := range s.Fields {
		labelW = max(labelW, lipgloss.Width(termsafe.Line(f.Label)))
	}
	labelW = min(labelW, width/2)
	for i, f := range s.Fields {
		if i == m.fieldCursor {
			selected = len(lines)
		}
		// A member's list name row above shows the label; the mark is where
		// each wrapped address starts.
		label := strings.Repeat(" ", max(0, labelW-1)) + "·"
		if !f.Member {
			label = ansi.Truncate(termsafe.Line(f.Label), labelW, "…")
			label += strings.Repeat(" ", labelW-lipgloss.Width(label))
		}
		value := termsafe.Line(f.Value)
		switch {
		case f.Missing:
			value = m.styles.err.Render(value)
		case f.Unknown:
			value = m.styles.warn.Render(value)
		}
		valueLines := wrap(f.Value, max(10, width-labelW-2))
		first := m.styles.label.Render(label) + "  "
		if len(valueLines) > 0 {
			if f.Missing || f.Unknown {
				first += value
				valueLines = nil
			} else {
				first += valueLines[0]
				valueLines = valueLines[1:]
			}
		}
		if i == m.fieldCursor && m.focus == paneForm {
			first = m.styles.selected.Render(ansi.Strip(first))
		}
		lines = append(lines, first)
		for _, more := range valueLines {
			lines = append(lines, strings.Repeat(" ", labelW+2)+more)
		}
		if f.Note != "" {
			lines = append(lines, strings.Repeat(" ", labelW+2)+m.styles.subtle.Render(ansi.Truncate(termsafe.Line(f.Note), max(10, width-labelW-2), "…")))
		}
		for _, p := range f.Problems {
			lines = append(lines, m.problemLines(p, width)...)
		}
	}
	if len(s.Fields) == 0 && len(s.Problems) == 0 {
		lines = append(lines, m.styles.subtle.Render("(nothing to show)"))
	}
	return lines, selected
}

func (m Model) problemLines(p policyauthor.Problem, width int) []string {
	mark, style := "⚠ ", m.styles.warn
	if p.Severity == policyauthor.SeverityError {
		mark, style = "✗ ", m.styles.err
	}
	text := p.Message
	if p.Pointer != "" {
		text = p.Pointer + ": " + text
	}
	var out []string
	for i, line := range wrap(text, max(10, width-2)) {
		if i == 0 {
			out = append(out, style.Render(mark+line))
		} else {
			out = append(out, style.Render("  "+line))
		}
	}
	return out
}

// fit joins lines, each cut to width cells.
func fit(lines []string, width int) string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = ansi.Truncate(line, width, "…")
	}
	return strings.Join(out, "\n")
}

// window returns the lines that fit in height, scrolled so line focus shows.
func window(lines []string, focus, height int) []string {
	if len(lines) <= height {
		return lines
	}
	start := max(0, min(focus-height/2, len(lines)-height))
	return lines[start : start+height]
}

// wrap breaks text into lines of at most width cells: at spaces and commas
// when it can, and inside a word longer than a line, such as an address,
// when it must, so no part of a value is cut off. text is one line of plain
// text, escaped here: a newline in it shows as \n.
func wrap(text string, width int) []string {
	if text == "" {
		return []string{""}
	}
	return strings.Split(ansi.Hardwrap(ansi.Wrap(termsafe.Line(text), width, " ,"), width, true), "\n")
}
