// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package neteditor is a text editor for one network file, which says what is
// wrong with the text as it is typed. A host gives it keys and a size and draws
// it, full screen or in a pane of its own.
package neteditor

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/internal/textkeys"
	"github.com/aplane-algo/aplane/internal/theme"
)

const (
	// maxLines is the most lines a textarea holds. It drops the rest without a
	// word, so nothing longer is given to it.
	maxLines = 10000
	// numberedLines is the textarea's MaxHeight, which it also takes the width of
	// its line numbers from: three digits.
	numberedLines = 999
)

// ErrNotEditable refuses a file whose text the editor cannot hold as it is.
var ErrNotEditable = errors.New("it can't be edited here: use another editor")

// File is the network file an editor works on.
type File interface {
	// Name is the file's name, without its directory.
	Name() string
	// Text is what the file holds, or empty if there is none yet.
	Text() string
	// Check returns what is wrong with text, by line, and what it lacks.
	Check(text string) netlang.Problems
	// Save makes text what the file holds.
	Save(text string) error
}

// Model is an open editor. Its methods return the model as it is after them.
type Model struct {
	file          File
	input         textarea.Model
	width, height int
	// held is the text the editor opened with, or last saved.
	held string
	// status is where the text stands beside the file, while it is as held.
	status   string
	problems netlang.Problems
	// notice is what became of the last key, if that needs saying.
	notice string
	// leaving is set while the person is asked whether to save the changes.
	leaving bool
	// forms is set while the language's statements are shown.
	forms bool
	done  bool
}

// New opens file. One that holds nothing starts with the language's version.
func New(file File) (Model, error) {
	m := Model{file: file, input: newInput()}
	text := strings.ReplaceAll(file.Text(), "\r\n", "\n")
	if strings.TrimSpace(text) == "" {
		m.status = "new file"
		m.input.SetValue(netlang.Header + "\n")
	} else {
		// The textarea shows a tab as spaces, which mean the same.
		text = strings.ReplaceAll(text, "\t", "    ")
		m.input.SetValue(text)
		if m.input.Value() != text {
			return Model{}, fmt.Errorf("%w (it has a control character, a character that is not UTF-8, or more than %d lines)", ErrNotEditable, maxLines)
		}
		m.input, _ = m.input.Update(tea.KeyMsg{Type: tea.KeyCtrlHome})
	}
	m.held = m.input.Value()
	m.problems = m.file.Check(m.text())
	return m, nil
}

func newInput() textarea.Model {
	input := textarea.New()
	input.CharLimit = 0
	input.MaxHeight = numberedLines
	input.MaxWidth = 0
	input.Cursor.SetMode(cursor.CursorStatic)
	// A terminal pastes as typed text. This binding would run a clipboard program
	// of this machine instead.
	input.KeyMap.Paste.SetEnabled(false)
	_ = input.Focus()
	return input
}

// Name is the name of the file being edited.
func (m Model) Name() string { return m.file.Name() }

// Modified reports whether the text has changes that are not saved.
func (m Model) Modified() bool { return m.input.Value() != m.held }

// Done reports whether the person has left the editor.
func (m Model) Done() bool { return m.done }

// Key takes one key, or a paste.
func (m Model) Key(msg tea.KeyMsg) Model {
	m.notice = ""
	switch {
	case m.forms:
		m.forms = false
		return m
	case m.leaving:
		return m.answer(msg)
	}
	switch msg.Type {
	case tea.KeyCtrlS:
		return m.save()
	case tea.KeyCtrlX, tea.KeyCtrlC:
		m.leaving = m.Modified()
		m.done = !m.leaving
		return m
	case tea.KeyCtrlG:
		m.forms = true
		return m
	case tea.KeyPgUp:
		for range m.input.Height() {
			m.input.CursorUp()
		}
	case tea.KeyPgDown:
		for range m.input.Height() {
			m.input.CursorDown()
		}
	case tea.KeyEnter:
		// The textarea takes no new line past its MaxHeight, unless pasted.
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("\n"), Paste: true}
	}
	if msg.Paste {
		text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(msg.Runes))
		if m.input.LineCount()+strings.Count(text, "\n") > maxLines {
			m.notice = fmt.Sprintf("Not added: the editor holds at most %d lines.", maxLines)
			return m
		}
		msg.Runes = []rune(text)
	}
	before := m.input.Value()
	m.input, _ = textkeys.Update(m.input, msg)
	if m.input.Value() != before {
		m.problems = m.file.Check(m.text())
	}
	return m.follow()
}

// answer takes a key as the answer to whether to save before leaving.
func (m Model) answer(msg tea.KeyMsg) Model {
	m.leaving = false
	switch msg.String() {
	case "y", "Y":
		m = m.save()
		m.done = !m.Modified()
	case "n", "N":
		m.done = true
	}
	return m
}

func (m Model) save() Model {
	if err := m.file.Save(m.text()); err != nil {
		m.notice = "Not saved: " + err.Error()
		return m
	}
	m.held, m.status = m.input.Value(), "saved"
	return m
}

// text is what a save writes: whole lines.
func (m Model) text() string {
	return strings.TrimSuffix(m.input.Value(), "\n") + "\n"
}

// SetSize fits the editor to width columns and height rows, with the cursor in
// view.
func (m Model) SetSize(width, height int) Model {
	m.width, m.height = width, height
	// The textarea keeps four columns for a line's number and draws five for
	// three digits. A prompt of one column while it measures leaves room for it.
	m.input.Prompt = " "
	m.input.SetWidth(width)
	m.input.Prompt = ""
	m.input.SetHeight(height - 3 - m.messageRows())
	return m.follow()
}

// follow brings the cursor into view. The textarea scrolls when it is updated,
// and only as far as the text it last drew goes, so it draws first.
func (m Model) follow() Model {
	_ = m.input.View()
	m.input, _ = m.input.Update(nil)
	return m
}

// messageRows are the rows under the text. Their number does not change with
// what they say, so the text stays where it is.
func (m Model) messageRows() int { return min(max(m.height/4, 2), 8) }

// View draws the editor in exactly the rows and columns it was given.
func (m Model) View() string {
	if m.width <= 0 || m.height <= 0 {
		return ""
	}
	colors := theme.Current()
	faint := lipgloss.NewStyle().Foreground(lipgloss.Color(colors.Subtitle))
	rows := []string{m.title(), m.input.View(), faint.Render(strings.Repeat("─", m.width))}
	rows = append(rows, m.messages(m.messageRows())...)
	if m.forms {
		rows = append([]string{m.title(), ""}, wrap(netlang.StatementForms, m.width)...)
	}
	lines := strings.Split(strings.Join(rows, "\n"), "\n")
	lines = append(lines, make([]string, m.height)...)[:m.height-1]
	lines = append(lines, faint.Render(m.keys()))
	for i, line := range lines {
		lines[i] = ansi.Truncate(termsafe.Screen(line), m.width, "")
	}
	return strings.Join(lines, "\n")
}

func (m Model) title() string {
	colors := theme.Current()
	status, color := m.status, colors.Subtitle
	if m.Modified() {
		status, color = "modified", colors.Warning
	}
	name := " " + termsafe.Line(m.Name())
	name = ansi.Truncate(name, max(m.width-len(status)-2, 0), "…")
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(colors.Title)).Render(name) +
		strings.Repeat(" ", max(m.width-lipgloss.Width(name)-len(status)-1, 1)) +
		lipgloss.NewStyle().Foreground(lipgloss.Color(color)).Render(status)
}

func (m Model) keys() string {
	switch {
	case m.forms:
		return "any key: back to the text"
	case m.leaving:
		return "y: save · n: discard · other keys: keep editing"
	}
	return "ctrl+s: save · ctrl+x: leave · ctrl+g: syntax"
}

// messages are the lines under the text, at most rows of them, the last saying
// how many are left out.
func (m Model) messages(rows int) []string {
	colors := theme.Current()
	color := colors.Warning
	var texts []string
	switch {
	case m.leaving:
		texts = []string{"Save the changes to " + termsafe.Line(m.Name()) + "?"}
	case m.notice != "":
		texts = []string{m.notice}
	case len(m.problems) > 0:
		texts = describe(m.problems)
	default:
		texts, color = []string{"The network is complete."}, colors.StatusConnected
	}
	style := lipgloss.NewStyle().Foreground(lipgloss.Color(color))
	var lines []string
	for i, text := range texts {
		wrapped := wrap(termsafe.Lines(text), m.width)
		room := rows - len(lines)
		if i < len(texts)-1 {
			room--
		}
		// The first is shown as far as it goes, since it is the one to act on.
		if len(wrapped) > room && i > 0 {
			lines = append(lines, style.Render(fmt.Sprintf("… and %d more", len(texts)-i)))
			break
		}
		for _, line := range wrapped[:min(len(wrapped), max(room, 1))] {
			lines = append(lines, style.Render(line))
		}
	}
	return lines
}

// describe says what is wrong with a file, a problem each, then what it lacks,
// once for all the accounts that lack the same.
func describe(problems netlang.Problems) []string {
	var out, accounts []string
	lacks := map[string][]string{}
	for _, problem := range problems {
		switch {
		case problem.Lacks != "":
			if !slices.Contains(accounts, problem.Account) {
				accounts = append(accounts, problem.Account)
			}
			lacks[problem.Account] = append(lacks[problem.Account], problem.Lacks)
		case problem.Unread:
			out = append(out, fmt.Sprintf("line %d: %s (ctrl+g lists them)", problem.Line, problem.Detail))
		case problem.Line > 0:
			out = append(out, fmt.Sprintf("line %d: %s", problem.Line, problem.Detail))
		default:
			out = append(out, problem.Detail)
		}
	}
	for len(accounts) > 0 {
		what := lacks[accounts[0]]
		same := func(account string) bool { return slices.Equal(lacks[account], what) }
		var of []string
		for _, account := range accounts {
			if same(account) && account != "" {
				of = append(of, account)
			}
		}
		about := ""
		if len(of) > 0 {
			about = " for " + strings.Join(of, ", ")
		}
		out = append(out, "still needed"+about+": "+strings.Join(what, ", "))
		accounts = slices.DeleteFunc(accounts, same)
	}
	return out
}

// wrap breaks text's lines to width.
func wrap(text string, width int) []string {
	return strings.Split(ansi.Wrap(text, width, ""), "\n")
}
