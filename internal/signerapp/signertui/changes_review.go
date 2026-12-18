// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"errors"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// A change's review is the text apadmin changes show prints
// (policyreview.PrintChange), each line escaped, in the pager the policy
// apply review uses. It compares the change's documents with those
// governing their keys the way the batch command does: the node's policy
// summary and context, read together and checked to describe one policy
// set, then the governing documents read against that snapshot.

// changeReviewState is one change's review and the reads it takes.
type changeReviewState struct {
	// change is the reviewed change's ID; reviewID names its read while in
	// flight.
	change   string
	reviewID string
	review   protocol.ChangeReviewMessage
	// err is why the change could not be read.
	err string

	// The comparison's reads, each named by its request ID while in
	// flight. proposedReads and currentReads map a document read to its
	// key; currentReads is nil until the summary and context arrived.
	policyID, contextID         string
	policy                      *protocol.PolicyMessage
	context                     *PolicyContextMessage
	proposedReads, currentReads map[string]string
	proposed, current           map[string]string
	diffs                       []policyreview.DocumentDiff
	// diffErr is why the documents could not be compared.
	diffErr error

	// text is the review's lines, once every read settled.
	text   []string
	ready  bool
	scroll int
}

func (m Model) openChangeReview(id string) (tea.Model, tea.Cmd) {
	m.changes.review = changeReviewState{change: id, reviewID: newRequestID("change-review")}
	m.viewState = ViewChangeReview
	return m, m.sendGetChangeReviewCmd(m.changes.review.reviewID, id)
}

func (m Model) handleChangeReview(msg ChangeReviewMsg) (tea.Model, tea.Cmd) {
	r := &m.changes.review
	if msg.Review.ID == "" || msg.Review.ID != r.reviewID {
		return m, nil
	}
	r.reviewID = ""
	if !msg.Review.Success {
		r.err = policyResultError(msg.Review.Code, msg.Review.Error, "the change could not be read")
		return m, nil
	}
	r.review = msg.Review
	if len(msg.Review.Documents) == 0 {
		return m.finishChangeReview(), nil
	}
	r.policyID, r.contextID = newRequestID("change-review-policy"), newRequestID("change-review-context")
	r.proposedReads, r.proposed, r.current = map[string]string{}, map[string]string{}, map[string]string{}
	cmds := []tea.Cmd{m.sendGetPolicyCmd(r.policyID), m.sendGetPolicyContextCmd(r.contextID)}
	for _, doc := range msg.Review.Documents {
		id := newRequestID("change-review-document")
		r.proposedReads[id] = doc.Key
		cmds = append(cmds, m.sendGetChangeDocumentCmd(id, r.change, doc.Key))
	}
	return m, tea.Batch(cmds...)
}

// handleChangeDocument takes one document the change proposes.
func (m Model) handleChangeDocument(msg ChangeDocumentMsg) (tea.Model, tea.Cmd) {
	r := &m.changes.review
	key, ok := r.proposedReads[msg.Document.ID]
	if msg.Document.ID == "" || !ok {
		return m, nil
	}
	delete(r.proposedReads, msg.Document.ID)
	if !msg.Document.Success {
		return m.failChangeComparison(errors.New(policyResultError(msg.Document.Code, msg.Document.Error, "a document of the change could not be read"))), nil
	}
	r.proposed[key] = msg.Document.Document
	return m.settleChangeReview(), nil
}

// takeChangeReviewPolicy takes the policy summary the comparison reads.
func (m Model) takeChangeReviewPolicy(msg PolicyLoadedMsg) (Model, tea.Cmd, bool) {
	r := &m.changes.review
	if msg.Policy.ID == "" || msg.Policy.ID != r.policyID {
		return m, nil, false
	}
	r.policyID = ""
	if !msg.Policy.Success {
		return m.failChangeComparison(errors.New(policyResultError(msg.Policy.Code, msg.Policy.Error, "the node's policy could not be read"))), nil, true
	}
	summary := msg.Policy
	r.policy = &summary
	next, cmd := m.readGoverningDocuments()
	return next, cmd, true
}

// takeChangeReviewContext takes the policy context the comparison reads.
func (m Model) takeChangeReviewContext(msg PolicyContextLoadedMsg) (Model, tea.Cmd, bool) {
	r := &m.changes.review
	if msg.Context.ID == "" || msg.Context.ID != r.contextID {
		return m, nil, false
	}
	r.contextID = ""
	if !msg.Context.Success {
		return m.failChangeComparison(errors.New(policyResultError(msg.Context.Code, msg.Context.Error, "the node's policy context could not be read"))), nil, true
	}
	ctx := msg.Context
	r.context = &ctx
	next, cmd := m.readGoverningDocuments()
	return next, cmd, true
}

// readGoverningDocuments reads the documents governing the change's keys
// once the summary and the context both arrived, against their snapshot.
// They describe one state only when the context names the summary's
// policy set; otherwise the policy moved between the reads and both are
// read again.
func (m Model) readGoverningDocuments() (Model, tea.Cmd) {
	r := &m.changes.review
	if r.policy == nil || r.context == nil {
		return m, nil
	}
	if r.context.PolicySetSHA256 != r.policy.PolicySetSHA256 {
		r.policy, r.context = nil, nil
		r.policyID, r.contextID = newRequestID("change-review-policy"), newRequestID("change-review-context")
		return m, tea.Batch(m.sendGetPolicyCmd(r.policyID), m.sendGetPolicyContextCmd(r.contextID))
	}
	docs := make([]adminproto.PolicyDocument, 0, len(r.review.Documents))
	for _, doc := range r.review.Documents {
		docs = append(docs, adminproto.PolicyDocument{Key: doc.Key})
	}
	r.currentReads = map[string]string{}
	var cmds []tea.Cmd
	for _, key := range policyreview.GoverningKeys(apadminapp.PolicyViewFromMessage(*r.policy), docs, nil) {
		id := newRequestID("change-review-current")
		r.currentReads[id] = key
		cmds = append(cmds, m.sendGetPolicyDocumentCmd(key, r.context.SnapshotSHA256, id))
	}
	return m, tea.Batch(cmds...)
}

// takeChangeReviewCurrent takes one document governing a key of the change.
func (m Model) takeChangeReviewCurrent(msg PolicyDocumentLoadedMsg) (Model, bool) {
	r := &m.changes.review
	key, ok := r.currentReads[msg.Document.ID]
	if msg.Document.ID == "" || !ok {
		return m, false
	}
	delete(r.currentReads, msg.Document.ID)
	if !msg.Document.Success {
		return m.failChangeComparison(errors.New(policyResultError(msg.Document.Code, msg.Document.Error, "the node's policy could not be read"))), true
	}
	r.current[key] = msg.Document.Document
	return m.settleChangeReview(), true
}

// settleChangeReview finishes the review once its last read arrived.
func (m Model) settleChangeReview() Model {
	r := m.changes.review
	if r.policyID != "" || r.contextID != "" || len(r.proposedReads) > 0 || r.currentReads == nil || len(r.currentReads) > 0 {
		return m
	}
	return m.finishChangeReview()
}

// failChangeComparison finishes the review without the comparison, saying
// why, as the batch command does; replies to the reads still in flight are
// dropped.
func (m Model) failChangeComparison(err error) Model {
	r := &m.changes.review
	r.diffErr = err
	r.policyID, r.contextID, r.proposedReads, r.currentReads = "", "", nil, nil
	return m.finishChangeReview()
}

// failChangeReviewRead settles a review read that failed before the node
// answered it.
func (m Model) failChangeReviewRead(id string, err error) (Model, bool) {
	r := &m.changes.review
	_, proposed := r.proposedReads[id]
	_, current := r.currentReads[id]
	switch {
	case id == r.reviewID:
		r.reviewID, r.err = "", err.Error()
		return m, true
	case id == r.policyID, id == r.contextID, proposed, current:
		return m.failChangeComparison(err), true
	}
	return m, false
}

func (m Model) finishChangeReview() Model {
	r := &m.changes.review
	if len(r.review.Documents) > 0 && r.diffErr == nil {
		r.diffs, r.diffErr = r.compare()
	}
	r.writeText()
	r.ready = true
	r.scroll = 0
	return m
}

// writeText writes the review as apadmin changes show prints it, in
// printable ASCII (policyreview.EscapeChange).
func (r *changeReviewState) writeText() {
	var sb strings.Builder
	policyreview.PrintChange(&sb, r.review, r.diffs, r.diffErr)
	r.text = splitPolicyLines(policyreview.EscapeChange(sb.String()))
}

// followChange takes a new read of the reviewed change from the queue: once
// it ended or went stale, the review says so and offers no approval. What
// it proposes cannot change, so nothing is read again. A list that arrives
// before the review's own read is older than it, since the session answers
// in order, and is ignored; one that arrives while the comparison's reads
// are out is kept for the text written when they settle.
func (r *changeReviewState) followChange(changes []protocol.ChangeSummaryWire) {
	if r.review.Change.ID == "" {
		return
	}
	i := slices.IndexFunc(changes, func(c protocol.ChangeSummaryWire) bool { return c.ID == r.change })
	if i < 0 || (changes[i].State == r.review.Change.State && changes[i].Stale == r.review.Change.Stale) {
		return
	}
	r.review.Change = changes[i]
	if r.ready {
		r.writeText()
		r.scroll = min(r.scroll, max(len(r.text)-1, 0))
	}
}

// compare compares the change's documents with those governing their keys,
// in the context of the snapshot they were read at.
func (r changeReviewState) compare() ([]policyreview.DocumentDiff, error) {
	nodeContext, err := apadminapp.PolicyContextFromView(apadminapp.PolicyContextViewFromMessage(*r.context))
	if err != nil {
		return nil, err
	}
	docs := make([]adminproto.PolicyDocument, 0, len(r.review.Documents))
	for _, doc := range r.review.Documents {
		docs = append(docs, adminproto.PolicyDocument{Key: doc.Key, Document: r.proposed[doc.Key]})
	}
	names := map[string]string{policy.DefaultKey: policyreview.NodeDefaultName}
	return policyreview.DiffChange(apadminapp.PolicyViewFromMessage(*r.policy), nodeContext, r.current, docs, nil, names)
}

func (m Model) handleChangeReviewKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	r := m.changes.review
	switch msg.String() {
	case "esc", "q":
		m.changes.review = changeReviewState{}
		m.viewState = ViewChanges
		return m, nil
	case "a":
		if r.ready && policyreview.ChangeApprovable(r.review, r.diffErr) {
			return m.openChangeApprove([]protocol.ChangeSummaryWire{r.review.Change}, ViewChangeReview)
		}
		return m, nil
	case "x":
		if r.ready && r.review.Change.State == string(changequeue.StatePending) {
			return m.openChangeReject(r.review.Change, ViewChangeReview)
		}
		return m, nil
	}
	scrollPager(&m.changes.review.scroll, msg.String(), len(m.changeReviewLines()), m.changeReviewVisibleLines())
	return m, nil
}

// changeReviewAttention reports the review lines drawn to the operator's
// eye: what loosens the policy, the node's check, an asset's collisions,
// and a stale change of kind.
func changeReviewAttention(line, kind string) bool {
	trimmed := strings.TrimSpace(line)
	for _, prefix := range []string{"loosened", "error: ", "warning: "} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return line == policyreview.StaleChangeNote(kind)
}

func (m Model) changeReviewLines() []policyApplyReviewLine {
	width := m.policyApplyReviewWidth()
	var out []policyApplyReviewLine
	for _, line := range m.changes.review.text {
		attention := changeReviewAttention(line, m.changes.review.review.Change.Kind)
		for _, wrapped := range wrapIndentedLine(line, width) {
			out = append(out, policyApplyReviewLine{text: wrapped, attention: attention})
		}
	}
	return out
}

func (m Model) changeReviewVisibleLines() int {
	width := m.policyApplyReviewWidth()
	chrome := m.changeReviewHeader(width) + "\n" + m.changeReviewPrompt(width) + "\n"
	return m.pagerVisibleLines(chrome, m.changeReviewKeys()+" | "+pagerScrollKeys)
}

func (m Model) changeReviewHeader(width int) string {
	r := m.changes.review
	subtitle := termsafe.ASCII(r.change)
	if label := r.review.Change.FilerLabel; label != "" {
		subtitle = termsafe.QuotedField(subtitle+"  from ", label, width)
	}
	return titleStyle.Render("Review Change") + "\n" + subtitleStyle.Render(subtitle) + "\n\n"
}

// changeReviewPrompt is what the review draws under its lines: what a
// approves, or why it approves nothing.
func (m Model) changeReviewPrompt(width int) string {
	r := m.changes.review
	switch {
	case r.err != "":
		return errorStyle.Render(wrapPlainText("The change could not be read: "+terminalSafe(r.err), width))
	case !r.ready:
		return subtitleStyle.Render("Reading the change...")
	case policyreview.ChangeApprovable(r.review, r.diffErr):
		return warningStyle.Render(wrapPlainText("Approve this change? "+approvalEffect(r.review.Change.Kind), width))
	case r.review.Change.State == string(changequeue.StatePending):
		return errorStyle.Render("This change cannot be approved.")
	}
	return subtitleStyle.Render("This change is " + termsafe.ASCII(r.review.Change.State) + ".")
}

// changeReviewKeys is the review's footer without its scroll keys.
func (m Model) changeReviewKeys() string {
	r := m.changes.review
	var keys []string
	if r.ready && policyreview.ChangeApprovable(r.review, r.diffErr) {
		keys = append(keys, "a: Approve")
	}
	if r.ready && r.review.Change.State == string(changequeue.StatePending) {
		keys = append(keys, "x: Reject")
	}
	return strings.Join(append(keys, "esc: Back"), " | ")
}

func (m Model) changeReviewFooterText() string {
	footer := m.changeReviewKeys()
	if len(m.changeReviewLines()) > m.changeReviewVisibleLines() {
		footer += " | " + pagerScrollKeys
	}
	return footer
}

func (m Model) renderChangeReview() string {
	width := m.policyApplyReviewWidth()
	var sb strings.Builder
	sb.WriteString(m.changeReviewHeader(width))
	writePagerLines(&sb, m.changeReviewLines(), m.changes.review.scroll, m.changeReviewVisibleLines(), func(line policyApplyReviewLine) string {
		if line.attention {
			return warningStyle.Render(line.text)
		}
		return line.text
	})
	sb.WriteString("\n")
	sb.WriteString(m.changeReviewPrompt(width))
	sb.WriteString("\n")
	return sb.String()
}
