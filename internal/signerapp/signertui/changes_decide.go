// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/aplane-algo/aplane/internal/keyinput"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// An approval names each change by its ID and the content digest the
// operator saw, at most approvalMarks of them, so the confirmation shows
// every one whole. It fixes the list when it opens: a change filed
// while it is open is not on it. The approvals then run one at a time, each
// its own commit, and the run stops at the first that does not apply,
// leaving the rest unapproved. There is no way to approve every change at
// once. A lock or a move into recovery ends the run; the reply to the
// approval it left in flight is still shown (handleLateApproval).
// Disconnecting ends it too, and no reply arrives: the queue, read again,
// shows whether the change applied.

// approvalMarks is the most changes one approval names: as many as its
// confirmation shows whole, with its buttons, in the smallest window
// (MinHeight, less a standalone title row) under the tallest status bar
// (its line and maxErrorLines rows). Each takes two rows, its ID and its
// whole digest.
const approvalMarks = 2

// changeApproval is one change an approval names, and its outcome once the
// node answered.
type changeApproval struct {
	id, digest, client, kind string
	result                   *protocol.ApproveChangeResultMessage
	// failure is why its request failed before the node answered it.
	failure string
}

// landed reports whether the change applied and its receipt was recorded,
// so the run goes on to the next.
func (a changeApproval) landed() bool {
	return a.failure == "" && a.result != nil && a.result.Success && a.result.ReceiptError == ""
}

// changeApprovalState is the confirmation of an approval and, once
// confirmed, its run.
type changeApprovalState struct {
	entries []changeApproval
	focus   int
	// next is the entry whose approval is in flight, or the next to send.
	next      int
	pendingID string
	started   bool
	ended     bool
	// returnView is where a cancelled confirmation returns.
	returnView ViewState
}

// approvalEffect is what approving a change of kind does, as the review and
// the confirmation say it.
func approvalEffect(kind string) string {
	switch kind {
	case string(changequeue.KindAsset):
		return "The node reads the asset again and, if nothing changed, adds it to its ASA set."
	case string(changequeue.KindReference):
		return "The node imports the reference under its name; accounts generated later may name it as their cosigner."
	}
	return "The node applies its documents and activates them immediately."
}

// approvalRank orders the changes one approval names: an asset added to the
// ASA set changes the policy context every pending policy change was filed
// on, which makes those stale, so policy changes go first and assets last.
// A reference stales neither, nor is staled by them.
func approvalRank(change protocol.ChangeSummaryWire) int {
	switch change.Kind {
	case string(changequeue.KindReference):
		return 1
	case string(changequeue.KindAsset):
		return 2
	}
	return 0
}

func (m Model) openChangeApprove(changes []protocol.ChangeSummaryWire, returnView ViewState) (tea.Model, tea.Cmd) {
	changes = slices.Clone(changes)
	slices.SortStableFunc(changes, func(a, b protocol.ChangeSummaryWire) int { return approvalRank(a) - approvalRank(b) })
	entries := make([]changeApproval, 0, len(changes))
	for _, change := range changes {
		entries = append(entries, changeApproval{id: change.ID, digest: change.ContentSHA256, client: change.FilerLabel, kind: change.Kind})
	}
	m.changes.approve = changeApprovalState{entries: entries, returnView: returnView}
	m.viewState = ViewChangeApprove
	return m, nil
}

func (m Model) handleChangeApproveKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	a := &m.changes.approve
	switch {
	case a.ended:
		if msg.String() == "esc" || msg.String() == "enter" {
			return m.closeChangeApprovals()
		}
		return m, nil
	case a.started:
		return m, nil
	}
	switch msg.String() {
	case "esc", "n":
		m.viewState = a.returnView
		m.changes.approve = changeApprovalState{}
	case "tab", "left", "right", "h", "l":
		a.focus = (a.focus + 1) % 2
	case "enter", " ":
		if a.focus == 0 {
			m.viewState = a.returnView
			m.changes.approve = changeApprovalState{}
			return m, nil
		}
		return m.startChangeApprovals()
	case "y":
		return m.startChangeApprovals()
	}
	return m, nil
}

func (m Model) startChangeApprovals() (Model, tea.Cmd) {
	m.changes.approve.started = true
	m.changes.marked = nil
	return m.sendNextChangeApproval()
}

func (m Model) sendNextChangeApproval() (Model, tea.Cmd) {
	a := &m.changes.approve
	entry := a.entries[a.next]
	a.pendingID = newRequestID("change-approve")
	return m, m.sendApproveChangeCmd(a.pendingID, entry.id, entry.digest)
}

// closeChangeApprovals returns from an ended run to the list, read again:
// the review a single approval came from is out of date.
func (m Model) closeChangeApprovals() (Model, tea.Cmd) {
	m.changes.approve = changeApprovalState{}
	m.changes.review = changeReviewState{}
	m.viewState = ViewChanges
	return m.refreshChanges()
}

func (m Model) handleApproveChangeResult(msg ApproveChangeResultMsg) (tea.Model, tea.Cmd) {
	result := msg.Result
	a := &m.changes.approve
	if result.ID == "" || result.ID != a.pendingID {
		return m.handleLateApproval(result)
	}
	a.pendingID = ""
	entry := &a.entries[a.next]
	entry.result = &result
	if result.CommitUncertain {
		return m.showUncertainApproval(entry.id, result)
	}
	return m.advanceChangeApprovals()
}

// showUncertainApproval opens the recovery screen, where the store an
// approval may have changed is resolved, naming the change.
func (m Model) showUncertainApproval(id string, result protocol.ApproveChangeResultMessage) (tea.Model, tea.Cmd) {
	return m.showRecoveryBlockedReply("Change " + termsafe.ASCII(id) + " approval: " + approvalDetail(result))
}

// handleLateApproval takes the reply to the approval a run left in flight
// when a lock or a move into recovery ended it. The run ends there, with
// that reply, as it stood: what it applied before, and what the node said
// of the last, are held and shown once the operator is back on the key
// list of an unlocked signer, as a late generate is. A commit_uncertain
// reply, whose recovery the daemon entered before it answered, is named on
// the recovery screen instead.
func (m Model) handleLateApproval(result protocol.ApproveChangeResultMessage) (tea.Model, tea.Cmd) {
	run := m.lateApproval
	if result.ID == "" || result.ID != run.pendingID {
		return m, nil
	}
	m.lateApproval = changeApprovalState{}
	run.pendingID, run.ended = "", true
	entry := &run.entries[run.next]
	entry.result = &result
	if result.CommitUncertain {
		return m.showUncertainApproval(entry.id, result)
	}
	if entry.landed() {
		run.next++
	}
	m.heldResult = run
	return m, nil
}

// advanceChangeApprovals sends the next approval after one that landed, or
// ends the run.
func (m Model) advanceChangeApprovals() (Model, tea.Cmd) {
	a := &m.changes.approve
	if !a.entries[a.next].landed() {
		a.ended = true
		return m, nil
	}
	a.next++
	if a.next == len(a.entries) {
		a.ended = true
		return m, nil
	}
	return m.sendNextChangeApproval()
}

// failChangeDecision settles an approval or a rejection whose request
// failed before the node answered it.
func (m Model) failChangeDecision(id string, err error) (Model, tea.Cmd, bool) {
	switch id {
	case m.changes.approve.pendingID:
		a := &m.changes.approve
		a.pendingID = ""
		a.entries[a.next].failure = err.Error()
		next, cmd := m.advanceChangeApprovals()
		return next, cmd, true
	case m.changes.reject.pendingID:
		m.changes.reject.pendingID = ""
		m.changes.reject.err = err.Error()
		return m, nil, true
	}
	return m, nil, false
}

// approvalOutcome is what an entry's row says of it.
func (a changeApprovalState) approvalOutcome(i int) string {
	entry := a.entries[i]
	r := entry.result
	switch {
	case entry.failure != "":
		return "not sent"
	case r == nil && i == a.next && a.pendingID != "":
		return "approving..."
	case r == nil && a.ended:
		return "not approved"
	case r == nil:
		return ""
	case r.Success && r.GenerationID == "":
		// A reference's import mints no generation.
		return "imported"
	case r.Success:
		return "applied as " + termsafe.ASCII(r.GenerationID)
	}
	code := ""
	if r.Code != "" {
		code = " (" + termsafe.ASCII(r.Code) + ")"
	}
	switch r.Change.State {
	case string(changequeue.StatePending):
		return "returned to pending" + code
	case string(changequeue.StateFailed):
		return "failed" + code
	case string(changequeue.StateApplying):
		return "outcome unknown" + code
	}
	return "refused" + code
}

// applied counts the entries the node applied, those whose outcome it could
// not record included.
func (a changeApprovalState) applied() int {
	n := 0
	for _, entry := range a.entries {
		if entry.result != nil && entry.result.Success {
			n++
		}
	}
	return n
}

// approvalDetail is what the node said of an approval that did not land.
func approvalDetail(r protocol.ApproveChangeResultMessage) string {
	var parts []string
	if !r.Success {
		parts = append(parts, policyResultError(r.Code, r.Error, "the approval failed"))
	}
	if r.ReceiptError != "" {
		parts = append(parts, "receipt_error: "+r.ReceiptError)
	}
	return strings.Join(parts, "; ")
}

func (m Model) renderChangeApprove() string {
	a := m.changes.approve
	width := m.popupBodyWidth(80)
	n := len(a.entries)
	applied := a.applied()
	var sb strings.Builder
	switch {
	case !a.started && n == 1:
		sb.WriteString(warningStyle.Render("APPROVE CHANGE"))
	case !a.started:
		sb.WriteString(warningStyle.Render(fmt.Sprintf("APPROVE %d CHANGES", n)))
	case !a.ended:
		sb.WriteString(warningStyle.Render(fmt.Sprintf("APPROVING %d OF %d", a.next+1, n)))
	case applied == n:
		sb.WriteString(statusUnlockedStyle.Render("APPROVED"))
	default:
		sb.WriteString(errorStyle.Render(fmt.Sprintf("STOPPED: %d OF %d APPROVED", applied, n)))
	}
	sb.WriteString("\n\n")
	if !a.started {
		var text string
		switch n {
		case 1:
			text = approvalEffect(a.entries[0].kind)
		default:
			text = "The node applies each change in this order, as its own commit, and stops at the first that does not apply."
		}
		sb.WriteString(wrapPlainText(text, width))
		sb.WriteString("\n\n")
	}
	for i, entry := range a.entries {
		// The digest is shown whole: it is what the approval names.
		line := termsafe.ASCII(entry.id)
		if outcome := a.approvalOutcome(i); outcome != "" {
			line += "  " + outcome
		} else if entry.client != "" {
			line = termsafe.QuotedField(line+"  ", entry.client, width)
		}
		sb.WriteString(ellipsize(line, width) + "\n")
		sb.WriteString("  sha256 " + termsafe.ASCII(entry.digest) + "\n")
	}
	if a.ended && a.next < n {
		entry := a.entries[a.next]
		detail := entry.failure
		switch {
		case entry.result != nil:
			detail = approvalDetail(*entry.result)
		case detail == "":
			detail = "the run stopped before this change was sent, when the signer was locked or entered recovery"
		}
		sb.WriteString("\n")
		sb.WriteString(errorStyle.Render(wrapPlainText(termsafe.ASCII(entry.id)+": "+terminalSafe(detail), width)))
		sb.WriteString("\n")
	}
	sb.WriteString("\n")
	switch {
	case !a.started:
		sb.WriteString(buttonPair(a.focus, "CANCEL", "APPROVE", buttonCaution))
	case !a.ended:
		sb.WriteString(subtitleStyle.Render("Approving..."))
	default:
		sb.WriteString(helpStyle.Render("enter: Back to the changes"))
	}
	return m.renderPopup(80, sb.String())
}

func (m Model) changeApproveFooterText() string {
	a := m.changes.approve
	switch {
	case a.ended:
		return "enter/esc: Back to the changes"
	case a.started:
		return "Approving..."
	}
	return "left/right/tab: Focus | enter/space: Select | y: Approve | n/esc: Cancel"
}

// changeRejectState is the rejection of one change.
type changeRejectState struct {
	change protocol.ChangeSummaryWire
	// reason is the operator's, which the change's client reads.
	reason    string
	focus     int
	pendingID string
	err       string
	// returnView is where a cancelled rejection returns.
	returnView ViewState
}

func (m Model) openChangeReject(change protocol.ChangeSummaryWire, returnView ViewState) (tea.Model, tea.Cmd) {
	m.changes.reject = changeRejectState{change: change, returnView: returnView}
	m.viewState = ViewChangeReject
	return m, nil
}

// The reason field takes every key that types; tab and the arrows move
// between the buttons, and enter presses the focused one.
func (m Model) handleChangeRejectKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	r := &m.changes.reject
	if r.pendingID != "" {
		return m, nil
	}
	switch msg.String() {
	case "esc":
		m.viewState = r.returnView
		m.changes.reject = changeRejectState{}
		return m, nil
	case "tab", "shift+tab", "left", "right":
		r.focus = (r.focus + 1) % 2
		return m, nil
	case "enter":
		if r.focus == 0 {
			m.viewState = r.returnView
			m.changes.reject = changeRejectState{}
			return m, nil
		}
		r.err = ""
		r.pendingID = newRequestID("change-reject")
		return m, m.sendRejectChangeCmd(r.pendingID, r.change.ID, r.reason)
	case "backspace", "delete":
		r.reason = trimLastRune(r.reason)
		return m, nil
	}
	if text, ok := keyinput.Text(msg); ok {
		r.reason = appendWithin(r.reason, text, changequeue.MaxReasonBytes)
	}
	return m, nil
}

// appendWithin appends what of text fits in limit bytes after s, whole
// characters only.
func appendWithin(s, text string, limit int) string {
	for _, r := range text {
		if len(s)+utf8.RuneLen(r) > limit {
			break
		}
		s += string(r)
	}
	return s
}

func (m Model) handleRejectChangeResult(msg RejectChangeResultMsg) (tea.Model, tea.Cmd) {
	r := &m.changes.reject
	if msg.Result.ID == "" || msg.Result.ID != r.pendingID {
		return m, nil
	}
	r.pendingID = ""
	if !msg.Result.Success {
		r.err = policyResultError(msg.Result.Code, msg.Result.Error, "the rejection failed")
		return m, nil
	}
	id := r.change.ID
	m.changes.reject = changeRejectState{}
	m.changes.review = changeReviewState{}
	m.changes.status = "Rejected " + termsafe.ASCII(id) + "."
	m.viewState = ViewChanges
	return m.refreshChanges()
}

func (m Model) renderChangeReject() string {
	r := m.changes.reject
	width := m.popupBodyWidth(80)
	name := func(label string) string { return fmt.Sprintf("%-8s", label) }
	var sb strings.Builder
	sb.WriteString(warningStyle.Render("REJECT CHANGE"))
	sb.WriteString("\n\n")
	sb.WriteString(termsafe.Field(name("Change"), r.change.ID, width) + "\n")
	if r.change.FilerLabel != "" {
		sb.WriteString(termsafe.QuotedField(name("Client"), r.change.FilerLabel, width) + "\n")
	}
	sb.WriteString(termsafe.Field(name("sha256"), r.change.ContentSHA256, width) + "\n\n")
	sb.WriteString(wrapPlainText(fmt.Sprintf("Reason (optional, at most %d bytes; the client reads it):", changequeue.MaxReasonBytes), width))
	sb.WriteString("\n")
	field := m.constrainParameterFieldWidth(width)
	// The field shows the end of the reason, where typing goes.
	shown, room := terminalSafe(r.reason)+"_", field-inputActiveStyle.GetHorizontalPadding()
	if ansi.StringWidth(shown) > room {
		shown = "..." + ansi.TruncateLeft(shown, ansi.StringWidth(shown)-room+3, "")
	}
	sb.WriteString(inputActiveStyle.Width(field).Render(shown))
	sb.WriteString("\n")
	if r.err != "" {
		sb.WriteString("\n")
		sb.WriteString(errorStyle.Render(wrapPlainText(terminalSafeLines(r.err), width)))
		sb.WriteString("\n")
	}
	sb.WriteString("\n")
	if r.pendingID != "" {
		sb.WriteString(subtitleStyle.Render("Rejecting..."))
	} else {
		sb.WriteString(buttonPair(r.focus, "CANCEL", "REJECT", buttonDanger))
	}
	return m.renderPopup(80, sb.String())
}

func (m Model) changeRejectFooterText() string {
	if m.changes.reject.pendingID != "" {
		return "Rejecting..."
	}
	return "Type a reason | tab: Focus | enter: Select | esc: Cancel"
}
