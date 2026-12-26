// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor/authortui"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/signerapp/policytext"
	"github.com/aplane-algo/aplane/internal/textkeys"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/policyschema"
	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
)

// The policy editor changes one policy document in place. It is a second
// source for the workflow in policy_apply.go: the edited document goes
// through the same daemon check, diff review, and confirmed apply as a loaded
// file, and nothing is stored until that apply. A key that has no document
// of its own opens on the node default with its key filled in, so an edit
// always starts from exactly what the key was already doing.
//
// The document is edited in one of two views. The form (authortui) lays it
// out as an outline beside the fields of a section, checked against the
// node's networks and ASA set as it is edited; it opens there whenever the
// document is JSON. The JSON view is a text area on the document's JSON,
// reached with ctrl+g; ctrl+g there returns to the form. The text there may
// carry // and /* */ comments, which the form, like policyreview before the
// document reaches the node, removes.

// policyEditMaxLines is the text area's fixed capacity for inserted text.
// Setting its value or pasting drops every line past this count without
// notice, whatever its height settings, so the editor refuses a document that
// does not fit and reports a paste that was cut short.
const policyEditMaxLines = 10000

// policyEditMaxProblemLines bounds the lines of check problems shown under
// the editor, so a long list cannot push the text off the screen. The first
// problem is always shown in full.
const policyEditMaxProblemLines = 8

// policyEditState is the editor half of the apply workflow.
type policyEditState struct {
	// active reports that the candidate comes from the editor, not a file.
	active bool
	// loading reports that the editor is waiting for the active document.
	loading bool
	// key is the document being edited: "default" or a key selector.
	key string
	// isNew reports that the key had no document of its own.
	isNew bool
	// preset names the preset the editor opened on; empty when it opened on
	// the key's own document or the node default with the key filled in.
	preset string
	// templateFor, while loading, names the key a template is being built
	// for from the default document being fetched.
	templateFor string
	// original is the text the editor opened with; opened is that document
	// in canonical form, nil when it is not JSON. They decide what counts as
	// modified.
	original string
	opened   []byte
	// mode is the view the document is edited in. form is the structured
	// editor, set once hasForm; input is the JSON view's text area.
	mode    policyEditMode
	form    authortui.Model
	hasForm bool
	input   textarea.Model
	// notice is what the last switch of view reports: why it was refused,
	// or that it removed comments. A switch or a check replaces it.
	notice string
	// confirmDiscard reports that esc was pressed once on changed text.
	confirmDiscard bool
	// pendingDocumentID names the document request the editor is waiting on.
	pendingDocumentID string
	// opening is what that request is for when it opens a node preset, or a
	// new one's source; nil for a policy's own document.
	opening *nodePresetOpen
	// nodePreset is the node preset the editor saves to, or nil when it
	// edits a policy.
	nodePreset *nodePresetTarget
}

// policyEditMode is the view the policy editor shows. The JSON view is the
// zero value: an editor has the form only once it built one.
type policyEditMode int

const (
	policyEditJSON policyEditMode = iota
	policyEditForm
)

func newPolicyEditorInput() textarea.Model {
	input := textarea.New()
	input.Prompt = ""
	input.ShowLineNumbers = true
	input.EndOfBufferCharacter = ' '
	input.CharLimit = policyreview.MaxPolicyBytes
	// The defaults cap the displayed editor at 99 rows and 500 columns. They
	// do not lift policyEditMaxLines.
	input.MaxHeight = 0
	input.MaxWidth = 0
	input.Cursor.SetMode(cursor.CursorStatic)
	// Pasted text arrives from the terminal as key input. The component's own
	// ctrl+v binding would instead read this machine's clipboard through an
	// external helper program, and its answer is a message this view never
	// receives; an admin console should not run that helper at all.
	input.KeyMap.Paste.SetEnabled(false)
	return input
}

// policyTextEquivalent reports whether the editor holds the whole document.
// The text area may normalize whitespace, which changes nothing a policy
// says, so JSON documents are compared without it or their comments.
func policyTextEquivalent(document, held string) bool {
	var want, got bytes.Buffer
	if json.Compact(&want, policyJSONBytes(document)) != nil || json.Compact(&got, policyJSONBytes(held)) != nil {
		return strings.TrimSpace(document) == strings.TrimSpace(held)
	}
	return bytes.Equal(want.Bytes(), got.Bytes())
}

// policyJSONBytes is text with its comments blanked, for JSON tools that
// only need to see the JSON. Text whose comments cannot be blanked is
// returned as is, for the tool to reject.
func policyJSONBytes(text string) []byte {
	blanked, err := policytext.BlankComments([]byte(text))
	if err != nil {
		return []byte(text)
	}
	return blanked
}

// policyEditLabel names the edited document in problems, diffs, and status.
func policyEditLabel(key string) string {
	return key + ".json"
}

// editablePolicyText lays a stored document out for editing. The node stores
// exact bytes, which may be one long line; whitespace does not change what a
// policy allows, so a single-line document is indented.
func editablePolicyText(document string) string {
	trimmed := strings.TrimSpace(document)
	if !strings.Contains(trimmed, "\n") {
		var indented bytes.Buffer
		if err := json.Indent(&indented, []byte(trimmed), "", "  "); err == nil {
			return indented.String()
		}
	}
	return strings.TrimRight(document, "\n")
}

// policySummaryReady reports whether the policy summary is loaded and usable.
func (m Model) policySummaryReady() bool {
	return !m.policies.loading && m.policies.err == "" && m.policies.policy.Success
}

// openPolicyEditForRow edits the document of the selected list row. A key
// without a document of its own opens on the node default with the key
// filled in, fetched from the daemon so it is the node's current default.
func (m Model) openPolicyEditForRow(row policyRow) (tea.Model, tea.Cmd) {
	if !m.policySummaryReady() {
		return m, nil
	}
	key := row.key
	if key != policy.DefaultKey && !m.policyKeyHeld(key) {
		m.policies.status = fmt.Sprintf("This node does not hold key %s; generate or import the key before editing its policy.", key)
		return m, nil
	}
	edit := policyEditState{active: true, loading: true, key: key, pendingDocumentID: newRequestID("policy-edit-doc")}
	fetchKey := key
	if row.doc == nil {
		edit.templateFor = key
		fetchKey = policy.DefaultKey
	}
	m.policies.apply = policyApplyState{edit: edit}
	m.policies.status = ""
	m.viewState = ViewPolicyEdit
	id := edit.pendingDocumentID
	return m, m.sendGetPolicyDocumentCmd(fetchKey, "", id)
}

// policySelector is the document key a held key's own policy is stored
// under: its address on a signer and its Witness Key ID on a cosigner. It is
// false for a key no policy on this node names.
func (m Model) policySelector(keyType, address string) (string, bool) {
	isCosignerKey := witness.IsKeyType(keyType)
	switch {
	case m.isCosignerNode() && isCosignerKey:
		key, err := witness.NormalizeID(address)
		return key, err == nil
	case !m.isCosignerNode() && !isCosignerKey && address != "":
		return address, true
	}
	return "", false
}

// openKeyPolicyEdit edits the policy of the key Key Details shows. The
// editor waits on its loading screen for the policy summary and context.
func (m Model) openKeyPolicyEdit() (tea.Model, tea.Cmd) {
	key, ok := m.policySelector(m.details.keyType, m.details.address)
	if !ok {
		return m, nil
	}
	m.details.status = ""
	m.policies = policiesState{keyEdit: key, keyEditWaiting: true}
	m.policies.apply.edit = policyEditState{active: true, loading: true, key: key}
	m.viewState = ViewPolicyEdit
	return m.requestPolicy()
}

// continueKeyPolicyEdit opens the key's policy once the summary has arrived.
func (m Model) continueKeyPolicyEdit() (tea.Model, tea.Cmd) {
	m.policies.keyEditWaiting = false
	if !m.policySummaryReady() {
		return m.closePolicyApply("Could not open the policy for editing: " + m.policies.err), nil
	}
	key := m.policies.keyEdit
	for _, row := range m.policyRows() {
		if row.key == key && m.policyKeyHeld(key) {
			m.policies.apply = policyApplyState{}
			return m.openPolicyPresetPick(row)
		}
	}
	return m.closePolicyApply(fmt.Sprintf("The node's policy does not list key %s; its policy cannot be edited.", key)), nil
}

// openPolicyEditForDocument edits the document shown in the document view.
func (m Model) openPolicyEditForDocument() (tea.Model, tea.Cmd) {
	doc := m.policies.document
	if !m.policySummaryReady() || m.policies.docLoading || !doc.Success {
		return m, nil
	}
	if doc.Key != policy.DefaultKey && !m.policyKeyHeld(doc.Key) {
		m.policies.status = fmt.Sprintf("This node does not hold key %s; generate or import the key before editing its policy.", doc.Key)
		m.viewState = ViewPolicies
		return m, nil
	}
	return m.startPolicyEditor(doc.Key, doc.Document, false), nil
}

func (m Model) handlePolicyEditDocumentLoaded(msg PolicyDocumentLoadedMsg) (tea.Model, tea.Cmd) {
	edit := m.policies.apply.edit
	if edit.opening != nil {
		if !msg.Document.Success {
			return m.closePolicyApply("Could not open " + edit.opening.subject() + ": " + policyResultError(msg.Document.Code, msg.Document.Error, "document is unavailable")), nil
		}
		return m.finishPresetEditorOpen(msg.Document.Document, "")
	}
	if !msg.Document.Success {
		detail := policyResultError(msg.Document.Code, msg.Document.Error, "document is unavailable")
		return m.closePolicyApply("Could not open the policy for editing: " + detail), nil
	}
	if edit.templateFor != "" {
		role, err := noderole.ParseRole(m.policies.policy.NodeRole)
		var template string
		if err == nil {
			template, err = policytext.Template(role, edit.templateFor, []byte(msg.Document.Document))
		}
		if err != nil {
			return m.closePolicyApply("Cannot start a policy for this key from the node default: " + err.Error()), nil
		}
		return m.startPolicyEditor(edit.templateFor, template, true), nil
	}
	return m.startPolicyEditor(edit.key, msg.Document.Document, false), nil
}

// startPolicyEditor opens the editor on a document: in the form when it is
// JSON, otherwise in the JSON view with the cursor at the top.
func (m Model) startPolicyEditor(key, document string, isNew bool) Model {
	text := editablePolicyText(document)
	edit := policyEditState{active: true, key: key, isNew: isNew, original: text}
	file := policyauthor.ParseBytes(policyEditLabel(key), []byte(text))
	if file.Draft != nil && file.Draft.Root().Kind() == "object" {
		if opened, err := file.Draft.Canonical(); err == nil {
			edit.opened = opened
		}
		node, lookup, networks := m.livePolicyAuthorContext()
		if form, err := authortui.New(policyauthor.NewInMemory(file, node), lookup, networks); err == nil {
			edit.form, edit.hasForm, edit.mode = form, true, policyEditForm
		}
	}
	if !edit.hasForm {
		input, ok := policyEditorInputFor(text)
		if !ok {
			return m.refusePolicyEditTooLarge()
		}
		edit.input, edit.mode = input, policyEditJSON
	}
	m.policies.apply = policyApplyState{edit: edit}
	m.policies.status = ""
	m.viewState = ViewPolicyEdit
	return m
}

// policyEditorInputFor is a focused text area holding text with the cursor at
// the top, and false when the text area cannot hold all of it: editing a
// silently shortened copy would look unmodified and could be applied.
func policyEditorInputFor(text string) (textarea.Model, bool) {
	input := newPolicyEditorInput()
	input.SetValue(text)
	if !policyTextEquivalent(text, input.Value()) {
		return input, false
	}
	_ = input.Focus()
	input, _ = input.Update(tea.KeyMsg{Type: tea.KeyCtrlHome})
	return input, true
}

func (m Model) refusePolicyEditTooLarge() Model {
	return m.closePolicyApply(fmt.Sprintf(
		"This policy is too large to edit here (more than %d lines). Export it with apadmin policy export, edit the file, and load it with a on Policy Defaults.",
		policyEditMaxLines,
	))
}

// livePolicyAuthorContext is what the form checks a document against: the
// node's own networks and ASA set, from the policy context Policy Defaults
// loaded, or the built-in tables while none is loaded.
func (m Model) livePolicyAuthorContext() (*policyauthor.NodeContext, policyauthor.AssetLookup, policyauthor.Networks) {
	var node *policyauthor.NodeContext
	if live := m.policies.loadedContext; live != nil && live.Success {
		if ctx, err := apadminapp.PolicyContextFromView(apadminapp.PolicyContextViewFromMessage(*live)); err == nil {
			node = policyauthor.LiveNodeContext(ctx)
		}
	}
	networks, err := node.Networks(time.Now())
	if err != nil {
		node, networks = nil, policyauthor.BuiltinNetworks()
	}
	return node, node.Lookup(), networks
}

// refreshPolicyEditContext checks the form against a policy context that
// arrived after it opened.
func (m Model) refreshPolicyEditContext() Model {
	edit := &m.policies.apply.edit
	if !edit.active || !edit.hasForm {
		return m
	}
	edit.form = edit.form.SetNodeContext(m.livePolicyAuthorContext())
	return m
}

// policyEditModified reports whether the document differs from the one the
// editor opened. Layout and comments are not a change.
func (m Model) policyEditModified() bool {
	edit := m.policies.apply.edit
	if edit.mode == policyEditForm {
		return edit.opened == nil || edit.form.Modified()
	}
	text := edit.input.Value()
	if edit.opened == nil {
		return text != edit.original
	}
	file := policyauthor.ParseBytes(policyEditLabel(edit.key), []byte(text))
	if file.Draft == nil {
		return true
	}
	current, err := file.Draft.Canonical()
	return err != nil || !bytes.Equal(current, edit.opened)
}

// policyEditText is the document as the editor holds it, for a check.
func (m Model) policyEditText() (string, error) {
	edit := m.policies.apply.edit
	if edit.mode == policyEditForm {
		data, err := edit.form.Document()
		return string(data), err
	}
	return strings.TrimRight(edit.input.Value(), "\n") + "\n", nil
}

// switchPolicyEditToJSON shows the form's document as JSON.
func (m Model) switchPolicyEditToJSON() Model {
	edit := &m.policies.apply.edit
	edit.confirmDiscard = false
	data, err := edit.form.Document()
	if err != nil {
		edit.notice = err.Error()
		return m
	}
	input, ok := policyEditorInputFor(strings.TrimRight(string(data), "\n"))
	if !ok {
		edit.notice = fmt.Sprintf("This policy is too large for the JSON view (more than %d lines); keep editing it in the form.", policyEditMaxLines)
		return m
	}
	edit.input, edit.mode, edit.notice = input, policyEditJSON, ""
	return m
}

// switchPolicyEditToForm takes the JSON back into the form. JSON that does
// not parse, or that changes the document's key or role, stays in the JSON
// view with the reason, so it can be fixed where it was changed.
func (m Model) switchPolicyEditToForm() Model {
	edit := &m.policies.apply.edit
	edit.confirmDiscard = false
	text := edit.input.Value()
	if _, err := policytext.BlankComments([]byte(text)); err != nil {
		edit.notice = "Invalid JSON: " + err.Error()
		return m
	}
	if problem := policyJSONSyntaxError(text); problem != "" {
		edit.notice = problem
		return m
	}
	file := policyauthor.ParseBytes(policyEditLabel(edit.key), []byte(text))
	if file.Draft == nil {
		edit.notice = "The form cannot open this JSON"
		if len(file.Problems) > 0 {
			edit.notice += ": " + file.Problems[0].Pointer + ": " + file.Problems[0].Message
		}
		return m
	}
	if file.Draft.Root().Kind() != "object" {
		edit.notice = "The form edits a JSON object; this text is not one."
		return m
	}
	if format := file.Draft.At("/format"); format.Kind() != "string" || format.Text() != policyschema.FormatV1 {
		edit.notice = fmt.Sprintf("The \"format\" field must stay %s.", policyschema.FormatV1)
		return m
	}
	if file.Key != edit.key {
		edit.notice = keyChangeRefusal(*edit)
		return m
	}
	if role, err := noderole.ParseRole(m.policies.policy.NodeRole); err == nil && file.Role != role {
		edit.notice = fmt.Sprintf("The \"role\" field must stay %s, this node's role.", role)
		return m
	}
	if edit.hasForm {
		form, _, err := edit.form.ReplaceDraft(file.Draft)
		if err != nil {
			edit.notice = err.Error()
			return m
		}
		edit.form = form
	} else {
		node, lookup, networks := m.livePolicyAuthorContext()
		form, err := authortui.New(policyauthor.NewInMemory(file, node), lookup, networks)
		if err != nil {
			edit.notice = err.Error()
			return m
		}
		if edit.nodePreset != nil {
			form = withPresetSubmit(form)
		}
		edit.form, edit.hasForm = form, true
	}
	// The last check's problems stay until the next check.
	edit.form = edit.form.WithCheckProblems(m.policies.apply.checkProblems)
	edit.mode, edit.notice = policyEditForm, ""
	if file.HadComments {
		edit.notice = "Comments removed"
	}
	return m
}

// returnToPolicyEditor leaves the review for the editor with the text intact.
func (m Model) returnToPolicyEditor() Model {
	apply := &m.policies.apply
	apply.warnings = nil
	apply.diffLines = nil
	apply.unchanged = false
	apply.applying = false
	apply.applyErr = ""
	apply.scrollOffset = 0
	apply.pendingApplyID = ""
	m.viewState = ViewPolicyEdit
	return m
}

func (m Model) handlePolicyEditKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	edit := &apply.edit
	if edit.loading {
		if msg.String() == "esc" {
			return m.closePolicyApply(""), nil
		}
		return m, nil
	}
	if apply.busy != "" {
		// A preset's save may commit; its answer says what happened, so it
		// is waited for.
		if msg.String() == "esc" && m.policies.nodePresets.pendingSaveID == "" {
			// Stop waiting for the check; the text stays for another attempt.
			apply.busy = ""
			apply.pendingCheckID = ""
			apply.pendingDocumentID = ""
		}
		return m, nil
	}
	if edit.confirmDiscard {
		if msg.String() == "esc" {
			return m.closePolicyApply(""), nil
		}
		// Any other key keeps editing. The form drops it, so it cannot
		// start an edit unseen; the JSON view types it, as it always has.
		edit.confirmDiscard = false
		if edit.mode == policyEditForm {
			return m, nil
		}
	}
	if edit.mode == policyEditForm {
		return m.handlePolicyFormKeys(msg)
	}
	switch msg.String() {
	case "ctrl+s":
		return m.submitPolicyEdit()
	case "ctrl+g":
		return m.switchPolicyEditToForm(), nil
	case "esc":
		return m.closeOrConfirmPolicyEdit(), nil
	}
	if msg.Type == tea.KeySpace {
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}}
	}
	input := m.sizedPolicyEditor()
	linesBefore := input.LineCount()
	breaks := lineBreaksTyped(msg)
	var cmd tea.Cmd
	edit.input, cmd = textkeys.Update(input, msg)
	switch {
	// Only text that adds lines can have been cut short. Other edits, such
	// as a backspace that joins two lines, change the line count on their own.
	case breaks > 0 && edit.input.LineCount() < linesBefore+breaks:
		apply.problems, apply.checkProblems = nil, nil
		apply.err = fmt.Sprintf("That paste would take the text past %d lines, so its end was not inserted. Check the end of the text.", policyEditMaxLines)
	case edit.input.Length() >= policyreview.MaxPolicyBytes:
		apply.problems, apply.checkProblems = nil, nil
		apply.err = fmt.Sprintf("The editor is full: a policy document is at most %d bytes.", policyreview.MaxPolicyBytes)
	}
	return m, cmd
}

// handlePolicyFormKeys gives a key to the form, and does what the form leaves
// to apadmin: check and review, the JSON view, or leaving the editor.
func (m Model) handlePolicyFormKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	edit := &m.policies.apply.edit
	form, action, cmd := edit.form.Update(msg)
	edit.form = form
	switch action {
	case authortui.ActionSubmit:
		return m.submitPolicyEdit()
	case authortui.ActionSwitchJSON:
		return m.switchPolicyEditToJSON(), nil
	case authortui.ActionClose:
		return m.closeOrConfirmPolicyEdit(), nil
	}
	return m, cmd
}

// closeOrConfirmPolicyEdit leaves an unmodified editor at once, and asks first
// when there are changes.
func (m Model) closeOrConfirmPolicyEdit() Model {
	if !m.policyEditModified() {
		return m.closePolicyApply("")
	}
	m.policies.apply.edit.confirmDiscard = true
	return m
}

// lineBreaksTyped counts the line breaks msg types, as the text area counts
// them: it turns every carriage return and every newline into one, so "\r\n"
// adds two. A key that is not text input types none.
func lineBreaksTyped(msg tea.KeyMsg) int {
	if msg.Type != tea.KeyRunes {
		return 0
	}
	text := string(msg.Runes)
	return strings.Count(text, "\n") + strings.Count(text, "\r")
}

// submitPolicyEdit sends the edited text to the daemon's policy check. Syntax
// and the key binding are checked here first, where the answer is immediate
// and can name a line.
func (m Model) submitPolicyEdit() (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	edit := &apply.edit
	apply.problems, apply.checkProblems = nil, nil
	apply.err = ""
	edit.notice = ""
	if edit.hasForm {
		edit.form = edit.form.WithCheckProblems(nil)
	}
	// The review is built from the policy summary: whether the key has an
	// active document to diff against, and the policy set the apply names. A
	// summary that is still reloading is not yet the node's current state.
	// A preset is saved without a review.
	if m.policies.loading && edit.nodePreset == nil {
		apply.err = "The policy summary is reloading; press ctrl+s again in a moment."
		return m, nil
	}
	if edit.nodePreset == nil && (m.policies.err != "" || !m.policies.policy.Success) {
		reopen := "reopen Policy Defaults"
		if m.policies.keyEdit != "" {
			reopen = "press p on Key Details again"
		}
		apply.err = "The policy summary is unavailable; press esc and " + reopen + "."
		return m, nil
	}
	text, err := m.policyEditText()
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	if _, err := policytext.BlankComments([]byte(text)); err != nil {
		apply.err = "Invalid JSON: " + err.Error()
		return m, nil
	}
	if problem := policyJSONSyntaxError(text); problem != "" {
		apply.err = problem
		return m, nil
	}
	label := policyEditLabel(edit.key)
	if edit.nodePreset != nil {
		label = "preset.json"
	}
	doc, err := policyreview.DocumentFromText(label, text)
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	if doc.Key != edit.key {
		apply.err = keyChangeRefusal(*edit)
		return m, nil
	}
	apply.file = label
	if edit.nodePreset != nil {
		return m.submitNodePreset(doc)
	}
	apply.doc = doc
	apply.busy = "Checking policy..."
	apply.pendingCheckID = newRequestID("policy-check")
	return m, m.sendCheckPolicyCmd(doc, apply.pendingCheckID)
}

// keyChangeRefusal is why the edited document may not change its "key".
func keyChangeRefusal(edit policyEditState) string {
	if edit.nodePreset != nil {
		return fmt.Sprintf("A preset is stored as a node default: its \"key\" field must stay %s.", policy.DefaultKey)
	}
	return fmt.Sprintf("The \"key\" field must stay %s. This editor changes that document; load a file to set another key's.", edit.key)
}

// policyJSONSyntaxError reports a JSON syntax error with its line and column,
// or "" when text parses. Comments are blanked in place first, so the line
// and column are those of the text as the operator sees it.
func policyJSONSyntaxError(text string) string {
	var value any
	err := json.Unmarshal(policyJSONBytes(text), &value)
	if err == nil {
		return ""
	}
	var syntax *json.SyntaxError
	if !errors.As(err, &syntax) {
		return "Invalid JSON: " + err.Error()
	}
	offset := int(min(max(syntax.Offset, 0), int64(len(text))))
	before := text[:offset]
	line := strings.Count(before, "\n") + 1
	column := len([]rune(before[strings.LastIndex(before, "\n")+1:]))
	if column < 1 {
		column = 1
	}
	return fmt.Sprintf("Invalid JSON at line %d, column %d: %v", line, column, err)
}

// policyEditMessages is what the editor shows under the text: a pending
// discard, the request in flight, and the last check's error and problems.
func (m Model) policyEditMessages() []policyApplyReviewLine {
	apply := m.policies.apply
	width := m.policyApplyReviewWidth()
	var out []policyApplyReviewLine
	if apply.edit.confirmDiscard {
		for _, line := range strings.Split(wrapPlainText("Discard your changes? Press esc again to discard, or any other key to keep editing.", width), "\n") {
			out = append(out, policyApplyReviewLine{text: line, attention: true})
		}
	}
	if apply.busy != "" {
		out = append(out, policyApplyReviewLine{text: apply.busy})
	}
	// The check's problems point at the operator's text, unknown keys and
	// all, so they are escaped as the form escapes them.
	for _, text := range []string{apply.edit.notice, apply.err} {
		if text == "" {
			continue
		}
		for _, line := range strings.Split(wrapPlainText(terminalSafeLines(text), width), "\n") {
			out = append(out, policyApplyReviewLine{text: line, attention: true})
		}
	}
	// The form shows the check's problems at their fields and lists them
	// with p, so only the JSON view lists them here.
	if apply.edit.mode == policyEditForm {
		return out
	}
	// Problems are wrapped, not cut: the end of the line is the explanation.
	shown := 0
	for i, problem := range apply.problems {
		wrapped := wrapIndentedLine(terminalSafe(problem), width)
		if shown > 0 && shown+len(wrapped) > policyEditMaxProblemLines {
			out = append(out, policyApplyReviewLine{text: fmt.Sprintf("… and %d more; fix these and check again", len(apply.problems)-i)})
			break
		}
		for _, line := range wrapped {
			out = append(out, policyApplyReviewLine{text: line})
		}
		shown += len(wrapped)
	}
	return out
}

// policyEditBodyHeight is the rows the header above the editor and the
// messages under it leave in the window body.
func (m Model) policyEditBodyHeight() int {
	if m.height <= 0 {
		return 20
	}
	return m.windowBodyHeight() - strings.Count(m.policyEditHeader(m.policyApplyReviewWidth()), "\n") - len(m.policyEditMessages())
}

// sizedPolicyEditor returns the JSON view's text area fitted to the window.
func (m Model) sizedPolicyEditor() textarea.Model {
	input := m.policies.apply.edit.input
	input.SetWidth(m.policyApplyReviewWidth())
	input.SetHeight(max(m.policyEditBodyHeight(), 5))
	return input
}

// fitPolicyEditor keeps the open editor at its size and, in the JSON view,
// the cursor's line in view. Update runs it after every message, as it keeps
// an approval on top, since what a message changes, a status bar that grows
// above all, can take rows from the editor, and the text area moves its view
// to the cursor only when it is updated. Drawing then reads the fitted
// editor.
func (m Model) fitPolicyEditor() Model {
	edit := &m.policies.apply.edit
	if m.viewState != ViewPolicyEdit || edit.loading {
		return m
	}
	if edit.mode == policyEditForm {
		edit.form = edit.form.SetSize(m.policyApplyReviewWidth(), max(m.policyEditBodyHeight(), 3))
		return m
	}
	// An update scrolls the text area to its cursor; the editor is focused
	// from the moment it opens.
	edit.input, _ = m.sizedPolicyEditor().Update(nil)
	return m
}

// policyEditHeader is what the editor draws above the document: the title
// with the view and the document's state, the target, and what applying the
// edit does.
func (m Model) policyEditHeader(width int) string {
	edit := m.policies.apply.edit
	hint := "Nothing is stored until the edit is checked, reviewed, and applied."
	title, target := "Edit Policy", policyTargetLabel(edit.key)
	switch preset := edit.nodePreset; {
	case preset != nil && preset.name == "":
		title, target = "New Preset", "node preset, named when saved"
		hint = "Nothing is stored until ctrl+s saves it. Started from " + terminalSafe(preset.from) + "."
	case preset != nil:
		title, target = "Edit Preset", "node preset "+terminalSafe(preset.name)
		hint = "Saving replaces the preset."
	case edit.preset != "" && edit.isNew:
		hint = fmt.Sprintf("Started from the %q preset. Applying it gives the key its own policy.", edit.preset)
	case edit.preset != "":
		hint = fmt.Sprintf("Started from the %q preset. Applying it replaces the current document.", edit.preset)
	case edit.isNew:
		hint = "No policy of its own yet: this is the node default with the key filled in. Applying it gives the key its own policy."
	}
	view := "JSON view"
	switch {
	case edit.mode == policyEditForm:
		view = "Form view"
	case edit.nodePreset != nil:
		hint += " Comments are removed on save."
	case edit.preset != "" || edit.isNew:
		hint += " Comments are removed on apply."
	}
	// The title shares its line with the view and the state, so it takes no
	// margin below it.
	title = titleStyle.MarginBottom(0).Render(title) + "  " + subtitleStyle.Render(view)
	if m.policyEditModified() {
		title += "  " + warningStyle.Render("modified")
	}
	if edit.mode == policyEditForm {
		if errs, warns := edit.form.Counts(); errs > 0 {
			title += "  " + errorStyle.Render(policyCountLabel(errs, warns))
		} else if warns > 0 {
			title += "  " + warningStyle.Render(policyCountLabel(errs, warns))
		}
	}
	return title + "\n" +
		subtitleStyle.Render(ellipsize(target, width)) + "\n" +
		helpStyle.Render(ellipsize(hint, width)) + "\n"
}

// policyCountLabel counts a document's errors and warnings.
func policyCountLabel(errors, warnings int) string {
	var parts []string
	if errors > 0 {
		parts = append(parts, fmt.Sprintf("%d error(s)", errors))
	}
	if warnings > 0 {
		parts = append(parts, fmt.Sprintf("%d warning(s)", warnings))
	}
	return strings.Join(parts, " · ")
}

func (m Model) renderPolicyEdit() string {
	width := m.policyApplyReviewWidth()
	var sb strings.Builder
	if m.policies.apply.edit.loading {
		sb.WriteString(titleStyle.Render("Edit Policy"))
		sb.WriteString("\n")
		sb.WriteString(subtitleStyle.Render("Loading document..."))
		return sb.String()
	}
	sb.WriteString(m.policyEditHeader(width))
	if m.policies.apply.edit.mode == policyEditForm {
		sb.WriteString(m.policies.apply.edit.form.View())
	} else {
		sb.WriteString(m.policies.apply.edit.input.View())
	}
	sb.WriteString("\n")
	for _, line := range m.policyEditMessages() {
		if line.attention {
			sb.WriteString(warningStyle.Render(line.text))
		} else {
			sb.WriteString(subtitleStyle.Render(line.text))
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// policyTargetLabel names the document a workflow acts on.
func policyTargetLabel(key string) string {
	if key == policy.DefaultKey {
		return "node default policy"
	}
	return "key " + terminalSafe(key)
}

func (m Model) policyEditFooterText() string {
	apply := m.policies.apply
	switch {
	case apply.edit.loading:
		return "esc: Cancel"
	case apply.busy != "" && m.policies.nodePresets.pendingSaveID != "":
		return "Saving..."
	case apply.busy != "":
		return "esc: Stop waiting"
	case apply.edit.confirmDiscard:
		return "esc: Discard changes | any other key: Keep editing"
	case apply.edit.mode == policyEditForm:
		return apply.edit.form.FooterKeys()
	case apply.edit.nodePreset != nil:
		return "ctrl+s: Save | ctrl+g: Form view | esc: Cancel"
	default:
		return "ctrl+s: Check and review | ctrl+g: Form view | esc: Cancel"
	}
}
