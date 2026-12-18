// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/keyinput"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/policyexport"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// The policies view takes one candidate document through the same check,
// diff, confirm, and apply steps as apadmin policy apply. The candidate is a
// policy file, or text from the editor in policy_edit.go; either way the node
// stores exactly the bytes that were reviewed. Unlike the batch command, a
// document for a key the node does not hold is an error here.

// policyApplyState is the check, review, and apply workflow for one candidate.
type policyApplyState struct {
	// edit is the in-place editor; when edit.active the candidate comes from it
	// rather than from a file, and leaving the review returns to it.
	edit policyEditState

	path string
	// busy names the request the form is waiting for; keys other than esc are
	// ignored until it resolves.
	busy string
	err  string
	// problems are the check errors and warnings for a rejected file;
	// checkProblems are the same, with the JSON pointers the editor's form
	// marks them at.
	problems      []string
	checkProblems []policyauthor.Problem

	doc       adminproto.PolicyDocument
	file      string
	warnings  []string
	diffLines []string
	unchanged bool
	// reviewedSetSHA256 is the policy set the review was built against: the
	// summary that decided whether the key has a document of its own to diff.
	// The apply names this set, never a later summary, so a policy that
	// changed after the review was built is rejected by the node instead of
	// replaced unseen.
	reviewedSetSHA256 string
	// reviewedSnapshot is the composite snapshot taken with it: the ASA set
	// and network mapping the review was checked against.
	reviewedSnapshot string
	// ownCurrent reports that the document the candidate is diffed against
	// is the key's own, not the node default it follows.
	ownCurrent bool
	// export is the export a loaded file comes from, if it does: the review
	// is refused when the node has moved on from it.
	export *policyexport.Selected
	// reviewContext is the node's context at the reviewed snapshot, checked
	// against its digests; the review's ASA amounts are rendered in it.
	reviewContext *policycontext.Context

	applying     bool
	applyErr     string
	scrollOffset int

	// Responses to any request other than these are stale and ignored.
	pendingCheckID    string
	pendingDocumentID string
	pendingApplyID    string
}

// PolicyCheckResultMsg carries the daemon's check_policy response.
type PolicyCheckResultMsg struct {
	Result protocol.CheckPolicyResultMessage
}

// PolicyApplyResultMsg carries the daemon's apply_policy response.
type PolicyApplyResultMsg struct {
	Result protocol.ApplyPolicyResultMessage
}

func (m Model) openPolicyApply() (tea.Model, tea.Cmd) {
	if !m.policySummaryReady() {
		return m, nil
	}
	m.policies.apply = policyApplyState{}
	m.policies.status = ""
	m.viewState = ViewPolicyApplyForm
	return m, nil
}

// closePolicyApply ends the apply workflow, or the edit, with status: on the
// Policy Defaults list, or on Key Details when that is where the edit was opened.
func (m Model) closePolicyApply(status string) Model {
	if m.policies.keyEdit != "" {
		m.policies = policiesState{}
		m.details.status = status
		m.viewState = ViewKeyDetails
		return m
	}
	m.policies.apply = policyApplyState{}
	m.policies.nodePresets.name = nodePresetNameState{}
	m.policies.status = status
	m.viewState = ViewPolicies
	return m
}

func (m Model) handlePolicyApplyFormKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "esc" {
		return m.closePolicyApply(""), nil
	}
	if m.policies.apply.busy != "" {
		return m, nil
	}
	switch msg.String() {
	case "enter":
		return m.submitPolicyApplyFile()
	case fileBrowserKey:
		return m.openFileBrowser(browsePolicyFile, m.policies.apply.path, ""), nil
	case "backspace", "delete":
		m.policies.apply.path = trimLastRune(m.policies.apply.path)
		m.policies.apply.err = ""
		m.policies.apply.problems = nil
		return m, nil
	}
	if text, ok := keyinput.Text(msg); ok {
		m.policies.apply.path += text
		m.policies.apply.err = ""
		m.policies.apply.problems = nil
	}
	return m, nil
}

// submitPolicyApplyFile reads the file and asks the daemon to check it.
func (m Model) submitPolicyApplyFile() (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	apply.problems = nil
	path := strings.TrimSpace(apply.path)
	switch path {
	case "":
		apply.err = "Policy file is required"
		return m, nil
	case "-":
		apply.err = "The interactive TUI requires a file path; use batch apadmin policy apply - for stdin"
		return m, nil
	}
	path, err := expandHomePath(path)
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	// Regular files only: this runs inside the event loop, where opening a
	// FIFO or device would block every key, timer, and daemon message.
	docs, _, err := policyreview.ReadRegularDocuments([]string{path})
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	doc := docs[0]
	if doc.Key != policy.DefaultKey && !m.policyKeyHeld(doc.Key) {
		apply.err = fmt.Sprintf("this node does not hold key %s; generate or import the key before loading its policy", doc.Key)
		return m, nil
	}
	// A file from an export is reviewed only while the node is still what was
	// exported, as apadmin policy apply does. An unfinished or damaged export
	// is refused here, never loaded as a file without one.
	export, err := policyexport.Discover([]string{path}, "")
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	apply.export = export
	apply.doc = doc
	apply.file = filepath.Base(path)
	apply.err = ""
	apply.busy = "Checking policy..."
	apply.pendingCheckID = newRequestID("policy-check")
	return m, m.sendCheckPolicyCmd(doc, apply.pendingCheckID)
}

// policyKeyHeld reports whether the loaded policy summary lists key as a key
// the node holds.
func (m Model) policyKeyHeld(key string) bool {
	for _, st := range m.policies.policy.Keys {
		if st.Key == key {
			return st.Status != adminproto.PolicyKeyNotHeld
		}
	}
	return false
}

// policyHasActiveDocument reports whether the loaded policy summary lists a
// document of its own for key.
func (m Model) policyHasActiveDocument(key string) bool {
	for _, doc := range m.policies.policy.Documents {
		if doc.Key == key {
			return true
		}
	}
	return false
}

func policyProblemLines(label string, problems []protocol.PolicyProblemWire, names map[string]string) []string {
	var sb strings.Builder
	policyreview.PrintProblems(&sb, label, policyreview.ProblemsFromWire(problems), names)
	return splitPolicyLines(sb.String())
}

// policyAuthorProblems are a check's problems as the editor's form shows
// them: at the field each one's pointer names.
func policyAuthorProblems(severity policyauthor.Severity, problems []protocol.PolicyProblemWire, path string) []policyauthor.Problem {
	out := make([]policyauthor.Problem, 0, len(problems))
	for _, problem := range problems {
		out = append(out, policyauthor.Problem{Path: path, Pointer: problem.Pointer, Severity: severity, Message: problem.Message})
	}
	return out
}

func splitPolicyLines(text string) []string {
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func policyResultError(code, msg, fallback string) string {
	if msg == "" {
		msg = fallback
	}
	if code == "" {
		return msg
	}
	return fmt.Sprintf("%s (%s)", msg, code)
}

func (m Model) handlePolicyCheckResult(msg PolicyCheckResultMsg) (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	if msg.Result.ID == "" || msg.Result.ID != apply.pendingCheckID {
		return m, nil
	}
	apply.pendingCheckID = ""
	apply.busy = ""
	if !msg.Result.Success {
		apply.err = policyResultError(msg.Result.Code, msg.Result.Error, "policy check failed")
		return m, nil
	}
	names := map[string]string{apply.doc.Key: apply.file}
	warnings := policyProblemLines("warning", msg.Result.Warnings, names)
	if !msg.Result.Valid {
		apply.problems = append(policyProblemLines("error", msg.Result.Errors, names), warnings...)
		apply.err = "Policy is invalid"
		if apply.edit.active {
			// Kept for the form, now or once the JSON view is taken into one.
			apply.checkProblems = append(policyAuthorProblems(policyauthor.SeverityError, msg.Result.Errors, apply.file),
				policyAuthorProblems(policyauthor.SeverityWarning, msg.Result.Warnings, apply.file)...)
			if apply.edit.hasForm {
				apply.edit.form = apply.edit.form.WithCheckProblems(apply.checkProblems)
			}
		}
		return m, nil
	}
	apply.warnings = warnings
	if problem := m.policyContextProblem(); problem != "" {
		apply.err = problem
		return m, nil
	}
	if apply.export != nil {
		live := m.policies.loadedContext
		if err := apply.export.Compare(live.ContextSHA256, live.PolicySetSHA256, live.SnapshotSHA256); err != nil {
			apply.err = err.Error()
			return m, nil
		}
	}
	reviewContext, err := apadminapp.PolicyContextFromView(apadminapp.PolicyContextViewFromMessage(*m.policies.loadedContext))
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	apply.reviewContext = reviewContext
	apply.reviewedSetSHA256 = m.policies.policy.PolicySetSHA256
	apply.reviewedSnapshot = m.policies.snapshot
	// The candidate is diffed against the document that governs the key now:
	// its own, or the node default it follows.
	key := apply.doc.Key
	apply.ownCurrent = m.policyHasActiveDocument(key)
	if !apply.ownCurrent {
		key = policy.DefaultKey
	}
	apply.busy = "Loading active policy..."
	apply.pendingDocumentID = newRequestID("policy-apply-doc")
	id := apply.pendingDocumentID
	return m, m.sendGetPolicyDocumentCmd(key, apply.reviewedSnapshot, id)
}

// handlePolicyApplyDocumentLoaded receives the active document the candidate
// is diffed against.
func (m Model) handlePolicyApplyDocumentLoaded(msg PolicyDocumentLoadedMsg) (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	apply.pendingDocumentID = ""
	apply.busy = ""
	if !msg.Document.Success {
		apply.err = policyResultError(msg.Document.Code, msg.Document.Error, "active policy is unavailable")
		return m, nil
	}
	return m.reviewPolicyApply(msg.Document.Document)
}

// reviewPolicyApply diffs the checked candidate against the document that
// governs its key now and opens the review.
func (m Model) reviewPolicyApply(current string) (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	role, err := noderole.ParseRole(m.policies.policy.NodeRole)
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	changes, identical, err := policyreview.DiffCandidate(role, apply.doc.Key, current, apply.doc.Document, apply.ownCurrent, policyreview.ContextLabel(apply.reviewContext))
	if err != nil {
		apply.err = err.Error()
		return m, nil
	}
	var sb strings.Builder
	policyreview.PrintDiffs(&sb, []policyreview.DocumentDiff{{Label: apply.file, Changes: changes, Identical: identical}})
	apply.diffLines = splitPolicyLines(sb.String())
	apply.unchanged = identical
	apply.scrollOffset = 0
	apply.applyErr = ""
	m.viewState = ViewPolicyApplyReview
	return m, nil
}

func (m Model) handlePolicyApplyReviewKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	if apply.applying {
		return m, nil
	}
	switch msg.String() {
	case "esc", "n", "q":
		failed := apply.applyErr != ""
		if apply.edit.active {
			// Keep the text: the operator may want to change it and try again.
			m = m.returnToPolicyEditor()
		} else {
			m = m.closePolicyApply("")
		}
		if failed {
			// A failed apply may mean the active policy moved; reload the
			// summary so what shows next, and the next attempt, name the
			// current policy set.
			return m.requestPolicy()
		}
		return m, nil
	case "y":
		if apply.unchanged || apply.applyErr != "" {
			return m, nil
		}
		apply.applying = true
		apply.pendingApplyID = newRequestID("policy-apply")
		return m, m.sendApplyPolicyCmd(apply.doc, apply.reviewedSetSHA256, apply.reviewedSnapshot, apply.pendingApplyID)
	}
	scrollPager(&apply.scrollOffset, msg.String(), len(m.policyApplyReviewLines()), m.policyApplyVisibleLines())
	return m, nil
}

func (m Model) handlePolicyApplyResult(msg PolicyApplyResultMsg) (tea.Model, tea.Cmd) {
	apply := &m.policies.apply
	if msg.Result.ID == "" {
		return m, nil
	}
	if msg.Result.ID != apply.pendingApplyID {
		// The daemon enters recovery, and pushes the status that clears the
		// workflow and the apply with it, before it answers an apply that
		// may have committed.
		if msg.Result.CommitUncertain && apply.pendingApplyID == "" {
			return m.showRecoveryBlockedReply("Policy apply: " + policyResultError(msg.Result.Code, msg.Result.Error, "policy apply failed"))
		}
		return m, nil
	}
	apply.pendingApplyID = ""
	apply.applying = false
	if !msg.Result.Success {
		detail := policyResultError(msg.Result.Code, msg.Result.Error, "policy apply failed")
		if msg.Result.CommitUncertain {
			// The daemon has entered recovery without announcing it: the
			// commit may be visible but signing is blocked. Open the recovery
			// screen, where reconcile and rollback live, instead of leaving
			// the operator on a view that believes the signer is unlocked.
			m.applySignerRecoveryState()
			m.restore.recoveryError = "Policy apply: " + detail
			return m, tea.Batch(m.sendGetAdminSettingsCmd(), m.armLocalIdleTimer())
		}
		lines := policyProblemLines("error", msg.Result.Errors, map[string]string{apply.doc.Key: apply.file})
		lines = append(lines, "Apply failed: "+detail)
		apply.applyErr = strings.Join(lines, "\n")
		apply.scrollOffset = 0
		return m, nil
	}
	status := "Policy unchanged"
	if msg.Result.Policy != nil && msg.Result.Policy.GenerationID != "" {
		status = fmt.Sprintf("Applied %s as generation %s", apply.file, msg.Result.Policy.GenerationID)
	}
	if m.policies.keyEdit != "" {
		m = m.closePolicyApply(status)
		// The key's sources may have changed with its policy.
		return m, tea.Batch(m.requestSourceTokens(), m.requestKeyListPolicy())
	}
	m = m.closePolicyApply(status)
	keyList := m.requestKeyListPolicy()
	next, cmd := m.requestPolicy()
	return next, tea.Batch(cmd, keyList)
}

// failPendingPolicyApply routes an untyped failure (authorization denial, a
// send error) to the request the workflow is waiting on, so the operator is
// not left on a screen that ignores keys. id must name that request: an error
// for any other request, such as a background refresh, leaves the workflow
// waiting for its own response.
func (m Model) failPendingPolicyApply(id string, err error) (Model, bool) {
	apply := &m.policies.apply
	if id != "" && id == apply.edit.pendingDocumentID {
		subject := "the policy for editing"
		if apply.edit.opening != nil {
			subject = apply.edit.opening.subject()
		}
		return m.closePolicyApply("Could not open " + subject + ": " + err.Error()), true
	}
	if id == "" || (id != apply.pendingCheckID && id != apply.pendingDocumentID && id != apply.pendingApplyID) {
		return m, false
	}
	switch {
	case (m.viewState == ViewPolicyApplyForm || m.viewState == ViewPolicyEdit) && apply.busy != "":
		apply.busy = ""
		apply.pendingCheckID = ""
		apply.pendingDocumentID = ""
		apply.err = err.Error()
	case m.viewState == ViewPolicyApplyReview && apply.applying:
		apply.applying = false
		apply.pendingApplyID = ""
		apply.applyErr = "Apply failed: " + err.Error()
		apply.scrollOffset = 0
	default:
		return m, false
	}
	return m, true
}

// policyApplyReviewLine is one wrapped line of the review body.
type policyApplyReviewLine struct {
	text      string
	attention bool
}

func (m Model) policyApplyReviewWidth() int {
	if m.width < 20 {
		return 80
	}
	return m.width
}

// policyApplyReviewLines is the scrollable review body: an apply failure if
// there is one, then the check warnings, then the diff.
func (m Model) policyApplyReviewLines() []policyApplyReviewLine {
	apply := m.policies.apply
	width := m.policyApplyReviewWidth()
	var out []policyApplyReviewLine
	// The lines name the policy file and quote the check, as the form does.
	add := func(line string, attention bool) {
		for _, wrapped := range wrapIndentedLine(terminalSafe(line), width) {
			out = append(out, policyApplyReviewLine{text: wrapped, attention: attention})
		}
	}
	if apply.applyErr != "" {
		for _, line := range strings.Split(apply.applyErr, "\n") {
			add(line, true)
		}
		add("", false)
	}
	for _, line := range apply.warnings {
		add(line, true)
	}
	if len(apply.warnings) > 0 {
		add("", false)
	}
	for _, line := range apply.diffLines {
		add(line, strings.HasPrefix(strings.TrimSpace(line), "loosened"))
	}
	return out
}

// continuationMark starts each row a pager line is wrapped onto, after the
// line's indent, so the row cannot pass for a line of its own, such as a
// diff row an agent's text spells out: no line the pagers show starts with
// it.
const continuationMark = "| "

// wrapIndentedLine wraps one line to width, keeping its indentation and
// marking each continuation row (continuationMark).
func wrapIndentedLine(line string, width int) []string {
	trimmed := strings.TrimLeft(line, " ")
	indent := line[:len(line)-len(trimmed)]
	if trimmed == "" || ansi.StringWidth(line) <= width || width <= len(indent)+10 {
		return []string{line}
	}
	room := width - len(indent) - len(continuationMark)
	var parts []string
	for _, part := range strings.Split(wrapPlainText(trimmed, room), "\n") {
		// A word wider than the room, a long URL, is broken across lines:
		// a pager line is cut at the window's edge with no mark.
		parts = append(parts, breakWideWords([]string{part}, room)...)
	}
	for i := range parts {
		if i == 0 {
			parts[i] = indent + parts[i]
		} else {
			parts[i] = indent + continuationMark + parts[i]
		}
	}
	return parts
}

// policyApplyVisibleLines is how many review lines the apply review shows,
// with its header above them and the gap and prompt below.
func (m Model) policyApplyVisibleLines() int {
	width := m.policyApplyReviewWidth()
	chrome := m.policyApplyReviewHeader(width) + "\n" + m.policyApplyReviewPrompt(width) + "\n"
	return m.pagerVisibleLines(chrome, m.policyApplyReviewKeys()+" | "+pagerScrollKeys)
}

func (m Model) renderPolicyApplyForm() string {
	apply := m.policies.apply
	var body strings.Builder
	body.WriteString(titleStyle.Render("Load Policy File"))
	body.WriteString("\n\n")
	body.WriteString(subtitleStyle.Render("The file's \"key\" field names the document: \"default\" for the node default, or a key the node holds."))
	body.WriteString("\n\n")
	body.WriteString("Policy file:\n")
	body.WriteString(inputActiveStyle.Width(m.constrainParameterFieldWidth(60)).Render(terminalSafe(apply.path)))
	body.WriteString("\n" + helpStyle.Render("ctrl+o browses"))
	body.WriteString("\n")
	if apply.busy != "" {
		body.WriteString("\n")
		body.WriteString(subtitleStyle.Render(apply.busy))
		body.WriteString("\n")
	}
	if apply.err != "" {
		body.WriteString("\n")
		body.WriteString(errorStyle.Render(wrapPlainText(terminalSafeLines(apply.err), m.popupBodyWidth(90))))
		body.WriteString("\n")
	}
	for _, line := range apply.problems {
		body.WriteString(wrapPlainText(terminalSafeLines(line), m.popupBodyWidth(90)))
		body.WriteString("\n")
	}
	return m.renderPopup(90, body.String())
}

// policyApplyReviewHeader is what the apply review draws above the review
// lines.
func (m Model) policyApplyReviewHeader(width int) string {
	apply := m.policies.apply
	return titleStyle.Render("Review Policy Change") + "\n" +
		subtitleStyle.Render(ellipsize(terminalSafe(apply.file)+"  →  "+policyTargetLabel(apply.doc.Key), width)) + "\n\n"
}

// policyApplyReviewPrompt is what the apply review draws under the review
// lines: what y does, or why it does nothing.
func (m Model) policyApplyReviewPrompt(width int) string {
	apply := m.policies.apply
	switch {
	case apply.applying:
		return subtitleStyle.Render("Applying policy...")
	case apply.applyErr != "" && apply.edit.active:
		return errorStyle.Render(wrapPlainText("Nothing more can be applied from this review; go back to the editor and check again.", width))
	case apply.applyErr != "":
		return errorStyle.Render(wrapPlainText("Nothing more can be applied from this review; go back and load the file again.", width))
	case apply.unchanged:
		return subtitleStyle.Render("Policy unchanged; there is nothing to apply.")
	case apply.edit.active:
		return warningStyle.Render(wrapPlainText("Apply these changes? The node stores the edited text exactly and activates it immediately.", width))
	default:
		return warningStyle.Render(wrapPlainText("Apply these changes? The node stores the file's exact bytes and activates them immediately.", width))
	}
}

func (m Model) renderPolicyApplyReview() string {
	width := m.policyApplyReviewWidth()
	var sb strings.Builder
	sb.WriteString(m.policyApplyReviewHeader(width))
	writePagerLines(&sb, m.policyApplyReviewLines(), m.policies.apply.scrollOffset, m.policyApplyVisibleLines(), func(line policyApplyReviewLine) string {
		if line.attention {
			return warningStyle.Render(line.text)
		}
		return line.text
	})
	sb.WriteString("\n")
	sb.WriteString(m.policyApplyReviewPrompt(width))
	sb.WriteString("\n")
	return sb.String()
}

func (m Model) policyApplyFooterText() string {
	apply := m.policies.apply
	if m.viewState == ViewPolicyApplyForm {
		if apply.busy != "" {
			return "Esc: Cancel"
		}
		return "Enter: Check and review | ctrl+o: Browse | Esc: Back"
	}
	if apply.applying {
		return "Applying..."
	}
	footer := m.policyApplyReviewKeys()
	if len(m.policyApplyReviewLines()) > m.policyApplyVisibleLines() {
		footer += " | " + pagerScrollKeys
	}
	return footer
}

// policyApplyReviewKeys is the apply review's footer, but for one while it
// applies, without its scroll keys.
func (m Model) policyApplyReviewKeys() string {
	apply := m.policies.apply
	back := "n/esc: Cancel"
	if apply.edit.active {
		back = "n/esc: Back to editor"
	}
	if apply.unchanged || apply.applyErr != "" {
		if apply.edit.active {
			return "esc: Back to editor"
		}
		return "esc: Back"
	}
	return "y: Apply | " + back
}

// sendCheckPolicyCmd asks the daemon to validate one candidate document.
func (m Model) sendCheckPolicyCmd(doc adminproto.PolicyDocument, id string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.CheckPolicyMessage{
			BaseMessage: BaseMessage{Type: protocol.MsgTypeCheckPolicy, ID: id},
			Documents:   []protocol.PolicyDocumentWire{{Key: doc.Key, Document: doc.Document}},
		})
	})
}

// sendApplyPolicyCmd asks the daemon to install one document against the
// policy set the operator reviewed.
func (m Model) sendApplyPolicyCmd(doc adminproto.PolicyDocument, expectedPolicySetSHA256, expectedSnapshot, id string) tea.Cmd {
	return operationCmd(m.adminClient, id, func(c *IPCClient) error {
		return c.sendMessage(protocol.ApplyPolicyMessage{
			BaseMessage:             BaseMessage{Type: protocol.MsgTypeApplyPolicy, ID: id},
			Documents:               []protocol.PolicyDocumentWire{{Key: doc.Key, Document: doc.Document}},
			ExpectedPolicySetSHA256: expectedPolicySetSHA256,
			ExpectedSnapshotSHA256:  expectedSnapshot,
		})
	})
}
