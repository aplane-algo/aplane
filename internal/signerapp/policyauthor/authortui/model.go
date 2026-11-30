// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package authortui is apadmin's structured policy editor: it presents one
// policy document as an outline beside a form of fields, edits it through a
// policyauthor session, and shows its problems, its explanation and what it
// decides for a transaction. All policy logic lives in policyauthor; this
// package lays out what the core returns and turns keys into edits. It
// writes nothing, and reads only the answer files a try names: apadmin
// supplies the document and the node it is checked against, and takes it back
// to check, review and apply.
package authortui

import (
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	tea "github.com/charmbracelet/bubbletea"
)

type screen int

const (
	screenDocument screen = iota
	screenProblems
	screenExplain
	screenHelp
	screenField
	screenTry
)

type pane int

const (
	paneOutline pane = iota
	paneForm
)

// Action is a key the editor leaves to its host.
type Action int

const (
	ActionNone Action = iota
	// ActionSubmit asks the host to do what WithSubmit names (s, ctrl+s).
	ActionSubmit
	// ActionClose asks the host to leave the editor (q, or esc at the outline).
	ActionClose
	// ActionSwitchJSON asks the host for the document's JSON (ctrl+g, or J at
	// the document level).
	ActionSwitchJSON
)

// readOnlyPointers are the fields no edit may change: the editor works on one
// document, bound to one target on one node.
var readOnlyPointers = map[string]bool{"/format": true, "/role": true, "/key": true}

// Model edits one policy document. It is a bubbletea value model whose
// Update also returns the Action a key asks of the host.
type Model struct {
	// ws is the document as a workspace of one file, checked against the
	// node; session holds its edits.
	ws      *policyauthor.Workspace
	session *policyauthor.Session
	lookup  policyauthor.AssetLookup
	styles  styles

	width, height int
	screen        screen

	// sections is the document's outline.
	sections      []policyauthor.Section
	sectionCursor int
	fieldCursor   int
	focus         pane

	// page is the scrollable view shown on the explain, field and help
	// screens; problemCursor selects in the problems list.
	page          page
	problemCursor int

	prompt prompt

	// checked are the problems the node's last check reported, shown with
	// the document's own until the host's next check.
	checked []policyauthor.Problem

	// networks maps genesis hashes for tries; try is the try form.
	networks policyauthor.Networks
	try      tryForm

	// submitLabel and submitHelp name what s and ctrl+s ask the host to do,
	// in the footer and on the help page.
	submitLabel, submitHelp string

	status string
}

// New returns an editor for the one document in ws, a workspace from
// policyauthor.NewInMemory. lookup supplies ASA metadata for display units
// and networks the mapping a try uses. A document that is not JSON cannot be
// edited: the host shows it as text instead.
func New(ws *policyauthor.Workspace, lookup policyauthor.AssetLookup, networks policyauthor.Networks) (Model, error) {
	session, err := policyauthor.NewSession(ws.Files[0])
	if err != nil {
		return Model{}, err
	}
	m := Model{ws: ws, session: session, lookup: lookup, styles: newStyles(), width: 100, height: 30, networks: networks,
		submitLabel: "Check and review", submitHelp: "check and review the document; nothing is stored until you apply it"}
	m = m.relayout()
	return m, nil
}

// WithSubmit names what s and ctrl+s ask the host to do: label in the
// footer, help on the help page. New names a check and review.
func (m Model) WithSubmit(label, help string) Model {
	m.submitLabel, m.submitHelp = label, help
	return m
}

// SetSize sets the area View draws in.
func (m Model) SetSize(width, height int) Model {
	m.width, m.height = width, height
	return m
}

// SetNodeContext checks the document against a node context that arrived
// after the editor opened.
func (m Model) SetNodeContext(node *policyauthor.NodeContext, lookup policyauthor.AssetLookup, networks policyauthor.Networks) Model {
	m.ws = m.ws.WithNode(node)
	m.lookup, m.networks = lookup, networks
	return m.relayout()
}

// WithCheckProblems shows the node's check problems beside the document's
// own, at the fields their pointers name, until the next call.
func (m Model) WithCheckProblems(problems []policyauthor.Problem) Model {
	m.checked = append([]policyauthor.Problem(nil), problems...)
	return m.relayout()
}

// ReplaceDraft makes the document d, as one edit that undo reverts, and
// reports whether it changed anything.
func (m Model) ReplaceDraft(d *policy.Draft) (Model, bool, error) {
	changed, err := m.session.ReplaceDraft(d)
	if err != nil || !changed {
		return m, changed, err
	}
	return m.relayout(), true, nil
}

// Document is the document as edited, in the canonical form apply stores.
func (m Model) Document() ([]byte, error) { return m.session.Current().Canonical() }

// Modified reports whether the document differs from the one opened.
func (m Model) Modified() bool { return m.session.Modified() }

// Counts are the errors and warnings among the document's problems.
func (m Model) Counts() (errors, warnings int) {
	for _, p := range m.problems() {
		if p.Severity == policyauthor.SeverityError {
			errors++
		} else {
			warnings++
		}
	}
	return errors, warnings
}

func (m Model) Init() tea.Cmd { return nil }

// problems are the document's problems as edited: its own, what the node
// would refuse to admit, and those of the last check that the editor does not
// already find itself. A checked problem keeps its pointer until the next
// check, so after an edit it may mark a field it no longer describes.
func (m Model) problems() []policyauthor.Problem {
	f := m.shown()
	out := append([]policyauthor.Problem(nil), f.Problems...)
	for _, p := range m.ws.With(0, f).Problems {
		if p.Path == f.Path {
			out = append(out, p)
		}
	}
	type at struct{ pointer, message string }
	found := make(map[at]bool, len(out))
	for _, p := range out {
		found[at{p.Pointer, p.Message}] = true
	}
	for _, p := range m.checked {
		if !found[at{p.Pointer, p.Message}] {
			out = append(out, p)
		}
	}
	return out
}

// shown is the document as edited.
func (m Model) shown() *policyauthor.File { return m.session.Current() }

// Update handles one message. ctrl+c is the host's, never a quit here.
func (m Model) Update(msg tea.Msg) (Model, Action, tea.Cmd) {
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, ActionNone, nil
	}
	m.status = ""
	var cmd tea.Cmd
	switch m.screen {
	case screenDocument:
		if m.prompt.kind != promptNone {
			m, cmd = m.promptKeys(key)
			return m, ActionNone, cmd
		}
		return m.documentKeys(key)
	case screenProblems:
		m = m.problemsKeys(key)
	case screenExplain, screenHelp, screenField:
		m = m.pageKeys(key)
	case screenTry:
		m, cmd = m.tryKeys(key)
	}
	return m, ActionNone, cmd
}

func (m Model) documentKeys(msg tea.KeyMsg) (Model, Action, tea.Cmd) {
	switch msg.String() {
	case "q":
		return m, ActionClose, nil
	case "esc":
		if m.focus == paneForm {
			m.focus = paneOutline
			return m, ActionNone, nil
		}
		return m, ActionClose, nil
	case "s", "ctrl+s":
		return m, ActionSubmit, nil
	case "ctrl+g", "J":
		return m, ActionSwitchJSON, nil
	case "tab":
		if m.focus == paneOutline {
			m.focus = paneForm
		} else {
			m.focus = paneOutline
		}
	case "left", "h":
		m.focus = paneOutline
	case "right", "l", "enter":
		if m.focus == paneOutline && len(m.sections[m.sectionCursor].Fields) > 0 {
			m.focus = paneForm
		} else if m.focus == paneForm && msg.String() == "enter" {
			return m.editField(), ActionNone, nil
		}
	case "v":
		if m.focus == paneForm {
			return m.openField(), ActionNone, nil
		}
	case " ":
		if m.focus == paneForm {
			return m.toggle(), ActionNone, nil
		}
	case "a":
		return m.startAdd(), ActionNone, nil
	case "d":
		return m.startRemove(), ActionNone, nil
	case "C":
		return m.startCopy(), ActionNone, nil
	case "u":
		return m.undo(), ActionNone, nil
	case "ctrl+r":
		return m.redo(), ActionNone, nil
	case "up", "k":
		m = m.move(-1)
	case "down", "j":
		m = m.move(1)
	case "home", "g":
		m = m.move(-1 << 20)
	case "end", "G":
		m = m.move(1 << 20)
	case "]":
		return m.jump(1), ActionNone, nil
	case "[":
		return m.jump(-1), ActionNone, nil
	case "p":
		return m.openProblems(), ActionNone, nil
	case "x":
		return m.openExplain(), ActionNone, nil
	case "t":
		return m.startTry(), ActionNone, nil
	case "?":
		return m.openHelp(), ActionNone, nil
	}
	return m, ActionNone, nil
}

// move steps the cursor of the focused pane by delta, clamped.
func (m Model) move(delta int) Model {
	if m.focus == paneOutline {
		next := max(0, min(len(m.sections)-1, m.sectionCursor+delta))
		if next != m.sectionCursor {
			m.sectionCursor, m.fieldCursor = next, 0
		}
		return m
	}
	fields := m.sections[m.sectionCursor].Fields
	m.fieldCursor = max(0, min(len(fields)-1, m.fieldCursor+delta))
	return m
}
