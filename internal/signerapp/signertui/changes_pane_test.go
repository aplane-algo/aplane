// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/policyreview"
)

const (
	changeAgent   = "SHA256:Abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	changeOther   = "SHA256:Zbcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	changeKey     = "SGCU7MLRXQ4H227YCRTTT6MHL2N64WGJPHH3OTPID2CK4JNGJU6DITLIUQ"
	changeDigest  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	changeDigest2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

// pendingChange is a pending change of the builder agent's, its time
// counted from now.
func pendingChange(id string, keys ...string) protocol.ChangeSummaryWire {
	now := time.Now()
	return protocol.ChangeSummaryWire{ID: id, Filer: "agent:" + changeAgent, FilerLabel: "builder", Kind: "policies",
		State: string(changequeue.StatePending), Keys: keys, ContentSHA256: changeDigest,
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(changequeue.TTL - time.Hour), StateChangedAt: now.Add(-time.Hour)}
}

// changesModel is the Changes pane, sized, with changes read.
func changesModel(t *testing.T, changes ...protocol.ChangeSummaryWire) Model {
	t.Helper()
	m := Model{viewState: ViewChanges, connectionState: ConnectionConnected, signerState: signerRuntimeUnlocked,
		keylist: keyListState{keys: []KeyInfo{{Address: changeKey, Label: "mine"}}}}
	m.changes.loaded = true
	m.signerStatusKnown = true
	m.installChanges(changes)
	return sizedForTest(t, m, MinWidth, MinHeight)
}

// deliverChangesPage answers the list read m waits on.
func deliverChangesPage(t *testing.T, m Model, next string, changes ...protocol.ChangeSummaryWire) (Model, tea.Cmd) {
	t.Helper()
	if m.changes.listID == "" {
		t.Fatal("no change list read pending")
	}
	return updateForTest(t, m, ChangesListMsg{List: protocol.ChangesListMessage{
		BaseMessage: BaseMessage{ID: m.changes.listID}, Success: true, Changes: changes, NextCursor: next,
	}})
}

func pressKeys(t *testing.T, m Model, keys ...string) (Model, tea.Cmd) {
	t.Helper()
	var cmd tea.Cmd
	for _, key := range keys {
		msg := runes(key)
		switch key {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		case " ":
			msg = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
		}
		m, cmd = updateForTest(t, m, msg)
	}
	return m, cmd
}

// The key list's a opens the pane, which reads every page of the queue and
// shows each agent's changes under a heading naming its whole fingerprint
// and label: those still open first, a stale one marked, then the receipts.
func TestChangesPaneListsEachAgentsChanges(t *testing.T) {
	m, rec := withRecordingClient(sizedForTest(t, Model{viewState: ViewKeyList, connectionState: ConnectionConnected,
		signerState: signerRuntimeUnlocked, keylist: keyListState{keys: []KeyInfo{{Address: changeKey, Label: "mine"}}}}, MinWidth, MinHeight))
	if !strings.Contains(stripANSI(m.View()), "a: Agent changes") {
		t.Fatal("the key list does not name the Changes pane's key")
	}
	m, cmd := pressKeys(t, m, "a")
	if m.viewState != ViewChanges {
		t.Fatalf("a opened view %v", m.viewState)
	}
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeListChanges); sent["cursor"] != nil {
		t.Fatalf("the first page names a cursor: %v", sent)
	}
	if view := stripANSI(m.View()); !strings.Contains(view, "Reading the change queue") {
		t.Fatalf("no reading notice:\n%s", view)
	}

	ended := pendingChange("chg-3000000000000003", changeKey)
	ended.State, ended.Reason, ended.StateChangedAt = string(changequeue.StateRejected), "keep the fee ceiling", time.Now().Add(-30*time.Hour)
	stale := pendingChange("chg-2000000000000002", policy.DefaultKey, changeKey)
	stale.Stale = true
	other := pendingChange("chg-4000000000000004", policy.DefaultKey)
	other.Filer, other.FilerLabel = "agent:"+changeOther, ""
	m, cmd = deliverChangesPage(t, m, ended.ID, ended, pendingChange("chg-1000000000000001", changeKey))
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeListChanges); sent["cursor"] != ended.ID {
		t.Fatalf("the next page's read = %v", sent)
	}
	m, _ = deliverChangesPage(t, m, "", stale, other)
	if !m.changes.loaded || len(m.changes.changes) != 4 {
		t.Fatalf("installed %d changes, loaded %v", len(m.changes.changes), m.changes.loaded)
	}

	view := requireFits(t, m, MinWidth, MinHeight)
	lines := strings.Split(view, "\n")
	index := func(text string) int {
		return slices.IndexFunc(lines, func(line string) bool { return strings.Contains(line, text) })
	}
	order := []int{
		index(`Agent ` + changeAgent + `  "builder"`), index("chg-1000000000000001  pending  "), index("chg-2000000000000002  pending (stale)"),
		index("chg-3000000000000003  rejected"), index("Agent " + changeOther), index("chg-4000000000000004  pending"),
	}
	for i, at := range order {
		if at < 0 || (i > 0 && at <= order[i-1]) {
			t.Fatalf("rows out of order or missing (%v):\n%s", order, view)
		}
	}
	for _, want := range []string{`"mine"`, "expires in 6d", "1d 6h ago", "3 pending", "[ ] chg-1000000000000001", "    chg-2000000000000002",
		"Key:        " + changeKey + `  "mine"`} {
		if !strings.Contains(view, want) {
			t.Errorf("%q missing from:\n%s", want, view)
		}
	}
	// The receipt's details name its reason.
	m, _ = pressKeys(t, m, "down", "down")
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, `Reason:     "keep the fee ceiling"`) {
		t.Fatalf("the receipt's reason is not shown:\n%s", view)
	}
}

// Every agent-supplied string the pane draws is escaped: a label, a reason,
// a key label.
func TestChangesPaneEscapesAgentText(t *testing.T) {
	hostile := pendingChange("chg-1000000000000001", changeKey)
	hostile.FilerLabel = "bu\u202eilder\x1b[2J"
	hostile.Reason = "re\u202eason\x1b]0;x\a"
	m := changesModel(t, hostile)
	m.keylist.keys[0].Label = "mi\u202ene"
	for name, view := range map[string]string{
		"list": m.renderViewContent(),
		"reject": func() string {
			next, _ := m.openChangeReject(hostile, ViewChanges)
			return next.(Model).renderViewContent()
		}(),
		"approve": func() string {
			next, _ := m.openChangeApprove([]protocol.ChangeSummaryWire{hostile}, ViewChanges)
			return next.(Model).renderViewContent()
		}(),
	} {
		if strings.ContainsAny(view, "\u202e\a") || strings.Contains(view, "\x1b[2J") || strings.Contains(view, "\x1b]0;") {
			t.Errorf("%s draws agent text raw:\n%s", name, stripANSI(view))
		}
		if !strings.Contains(stripANSI(view), `bu\u202eilder`) {
			t.Errorf("%s does not show the agent's label escaped:\n%s", name, stripANSI(view))
		}
	}
	list := stripANSI(m.renderViewContent())
	for _, want := range []string{`re\u202eason`, `mi\u202ene`} {
		if !strings.Contains(list, want) {
			t.Errorf("%q missing from the list:\n%s", want, list)
		}
	}
}

// The pane reads the queue again on changes_changed and on r; off the pane
// the notification reads nothing.
func TestChangesPaneRefreshesOnNotificationAndR(t *testing.T) {
	m, rec := withRecordingClient(changesModel(t, pendingChange("chg-1000000000000001", changeKey)))
	for _, view := range []ViewState{ViewChanges, ViewChangeReview, ViewChangeApprove, ViewChangeReject} {
		m.viewState = view
		next, cmd := updateForTest(t, m, ChangesChangedMsg{})
		sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
		if next.changes.listID == "" {
			t.Fatalf("view %v: no read pending after the notification", view)
		}
	}
	m.viewState = ViewChanges
	next, cmd := pressKeys(t, m, "r")
	sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
	// A refresh replaces the rows and keeps the selection on its change.
	next.changes.selected = 0
	next, _ = deliverChangesPage(t, next, "", pendingChange("chg-0000000000000009", changeKey), pendingChange("chg-1000000000000001", changeKey))
	if change, _ := next.selectedChange(); change.ID != "chg-1000000000000001" {
		t.Fatalf("the selection moved to %s", change.ID)
	}

	m.viewState = ViewKeyList
	if _, cmd := updateForTest(t, m, ChangesChangedMsg{}); cmd != nil {
		t.Fatalf("the notification read the queue off the pane: %v", sentBy(t, rec, cmd))
	}
}

// A list read that fails says so; the rows read before stay.
func TestChangesPaneShowsAFailedRead(t *testing.T) {
	m := changesModel(t, pendingChange("chg-1000000000000001", changeKey))
	m, _ = m.refreshChanges()
	m, _ = m.handleFailure(m.changes.listID, errors.New("authorization denied"))
	view := requireFits(t, m, MinWidth, MinHeight)
	if !strings.Contains(view, "could not be read: authorization denied") || !strings.Contains(view, "chg-1000000000000001") {
		t.Fatalf("failed read:\n%s", view)
	}
}

// reviewWorld is what a node answers a change's review with: the change's
// document for a key on the node default.
type reviewWorld struct {
	review   protocol.ChangeReviewMessage
	proposed string
	current  string
	summary  protocol.PolicyMessage
}

func newReviewWorld(t *testing.T) reviewWorld {
	t.Helper()
	change := pendingChange("chg-1000000000000001", changeKey)
	return reviewWorld{
		review: protocol.ChangeReviewMessage{Success: true, Change: change,
			Documents: []protocol.ChangeDocumentReviewWire{{Key: changeKey, KeyLabel: "mi\u202ene", SHA256: changeDigest2, Size: 120}},
			Warnings:  []protocol.PolicyProblemWire{{Key: changeKey, Pointer: "/max_fee_microalgos", Message: "a high ceiling"}},
		},
		proposed: policytest.Signer(t, changeKey, `{"max_fee_microalgos":"5000"}`),
		current:  policytest.EmbeddedDefault(t, noderole.RoleSigner),
		summary: protocol.PolicyMessage{Success: true, NodeRole: "signer", PolicySetSHA256: "set-1",
			Documents: []protocol.PolicyDocumentInfoWire{{Key: policy.DefaultKey}},
			Keys:      []protocol.PolicyKeyStatusWire{{Key: changeKey, Status: adminproto.PolicyKeyDefault}}},
	}
}

// answer answers every read sent, as the node would.
func (w reviewWorld) answer(t *testing.T, m Model, rec *recordedStream, cmd tea.Cmd) Model {
	t.Helper()
	for range 10 {
		sent := sentBy(t, rec, cmd)
		if len(sent) == 0 {
			return m
		}
		var cmds []tea.Cmd
		for _, msg := range sent {
			id, _ := msg["id"].(string)
			var reply tea.Msg
			switch msg["type"] {
			case protocol.MsgTypeGetChangeReview:
				review := w.review
				review.ID = id
				reply = ChangeReviewMsg{Review: review}
			case protocol.MsgTypeGetChangeDocument:
				reply = ChangeDocumentMsg{Document: protocol.ChangeDocumentMessage{BaseMessage: BaseMessage{ID: id}, Success: true, Key: changeKey, Document: w.proposed}}
			case protocol.MsgTypeGetPolicy:
				summary := w.summary
				summary.ID = id
				reply = PolicyLoadedMsg{Policy: summary}
			case protocol.MsgTypeGetPolicyContext:
				reply = PolicyContextLoadedMsg{Context: testContextMessage("signer", id, "set-1")}
			case protocol.MsgTypeGetPolicyDocument:
				if msg["key"] != policy.DefaultKey || msg["expected_snapshot_sha256"] != snapshotOf("signer", "set-1") {
					t.Fatalf("read of the governing document = %v", msg)
				}
				reply = PolicyDocumentLoadedMsg{Document: protocol.PolicyDocumentMessage{BaseMessage: BaseMessage{ID: id}, Success: true, Key: policy.DefaultKey, Document: w.current}}
			default:
				t.Fatalf("unexpected read %v", msg)
			}
			var next tea.Cmd
			m, next = updateForTest(t, m, reply)
			cmds = append(cmds, next)
		}
		cmd = tea.Batch(cmds...)
	}
	t.Fatal("the review's reads did not settle")
	return m
}

// A change's review is apadmin changes show's text: the change, each
// document beside its key's label, the documents compared with the one
// governing the key now (read against the summary's snapshot), and the
// node's check. Every line is escaped.
func TestChangeReviewShowsWhatTheBatchCommandPrints(t *testing.T) {
	w := newReviewWorld(t)
	m, rec := withRecordingClient(changesModel(t, w.review.Change))
	m, cmd := pressKeys(t, m, "enter")
	if m.viewState != ViewChangeReview {
		t.Fatalf("enter opened view %v", m.viewState)
	}
	m = w.answer(t, m, rec, cmd)
	if !m.changes.review.ready {
		t.Fatalf("review not ready: %+v", m.changes.review)
	}

	ctx, err := apadminapp.PolicyContextFromView(apadminapp.PolicyContextViewFromMessage(testContextMessage("signer", "", "set-1")))
	if err != nil {
		t.Fatal(err)
	}
	diffs, err := policyreview.DiffChange(apadminapp.PolicyViewFromMessage(w.summary), ctx, map[string]string{policy.DefaultKey: w.current},
		[]adminproto.PolicyDocument{{Key: changeKey, Document: w.proposed}}, nil, map[string]string{policy.DefaultKey: policyreview.NodeDefaultName})
	if err != nil {
		t.Fatal(err)
	}
	var printed strings.Builder
	policyreview.PrintChange(&printed, w.review, diffs, nil)
	if got, want := strings.Join(m.changes.review.text, "\n")+"\n", policyreview.EscapeChange(printed.String()); got != want {
		t.Fatalf("review text:\n%s\nwant:\n%s", got, want)
	}

	m = sizedForTest(t, m, MinWidth, 200)
	view := stripANSI(m.renderViewContent())
	for _, want := range []string{"document for " + changeKey, `key label "mi\u202ene"`, "policy of its own", "warning: " + changeKey,
		"content sha256", changeDigest, "Approve this change?"} {
		if !strings.Contains(view, want) {
			t.Errorf("%q missing from:\n%s", want, view)
		}
	}
	if strings.ContainsRune(view, '\u202e') {
		t.Errorf("the review draws a key label raw:\n%s", view)
	}
	if footer := m.viewFooterText(); !strings.Contains(footer, "a: Approve") || !strings.Contains(footer, "x: Reject") {
		t.Errorf("footer = %q", footer)
	}
	requireFits(t, sizedForTest(t, m, MinWidth, MinHeight), MinWidth, MinHeight)
}

// An open review follows its change: once the queue shows it ended, the
// review says so and offers no approval or rejection.
func TestChangeReviewFollowsTheQueue(t *testing.T) {
	w := newReviewWorld(t)
	m, rec := withRecordingClient(changesModel(t, w.review.Change))
	m, cmd := pressKeys(t, m, "enter")
	m = w.answer(t, m, rec, cmd)
	m, cmd = updateForTest(t, m, ChangesChangedMsg{})
	sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
	withdrawn := w.review.Change
	withdrawn.State = string(changequeue.StateWithdrawn)
	m, _ = deliverChangesPage(t, m, "", withdrawn)
	if m.viewState != ViewChangeReview || policyreview.ChangeApprovable(m.changes.review.review, m.changes.review.diffErr) {
		t.Fatalf("view %v, approvable %v", m.viewState, policyreview.ChangeApprovable(m.changes.review.review, m.changes.review.diffErr))
	}
	if text := strings.Join(m.changes.review.text, "\n"); !strings.Contains(text, "withdrawn") {
		t.Fatalf("the review does not say the change ended:\n%s", text)
	}
	if footer := m.viewFooterText(); strings.Contains(footer, "a: Approve") || strings.Contains(footer, "x: Reject") {
		t.Fatalf("footer = %q", footer)
	}
	if m, cmd = pressKeys(t, m, "a"); cmd != nil || m.viewState != ViewChangeReview {
		t.Fatalf("a on an ended change opened view %v", m.viewState)
	}
}

// A comparison that cannot be made is reported in the review, as the batch
// command reports it, and the rest of the review still shows.
func TestChangeReviewReportsAComparisonItCannotMake(t *testing.T) {
	w := newReviewWorld(t)
	w.summary.Success, w.summary.Code, w.summary.Error = false, protocol.ErrCodeSignerLocked, "signer is locked"
	m, rec := withRecordingClient(changesModel(t, w.review.Change))
	m, cmd := pressKeys(t, m, "enter")
	m = w.answer(t, m, rec, cmd)
	text := strings.Join(m.changes.review.text, "\n")
	if !m.changes.review.ready || !strings.Contains(text, "the documents could not be compared with the node's policy: signer is locked") ||
		!strings.Contains(text, "document for "+changeKey) {
		t.Fatalf("review text:\n%s", text)
	}
}

// approvalOf runs m's approval confirmation from the list: it opens it and
// confirms it with y.
func confirmApproval(t *testing.T, m Model, rec *recordedStream) (Model, map[string]any) {
	t.Helper()
	m, cmd := pressKeys(t, m, "a")
	if cmd != nil || m.viewState != ViewChangeApprove {
		t.Fatalf("a opened view %v and sent %v", m.viewState, cmd != nil)
	}
	m, cmd = pressKeys(t, m, "y")
	return m, sentOne(t, rec, cmd, protocol.MsgTypeApproveChange)
}

func approveResult(id string, r protocol.ApproveChangeResultMessage) ApproveChangeResultMsg {
	r.ID = id
	return ApproveChangeResultMsg{Result: r}
}

// The confirmation fixes the marked changes, with their digests, when it
// opens: a change filed while it is open does not join. The approvals then
// run one at a time, each sent once the one before it applied, and the
// screen shows each outcome as it lands.
func TestApprovingMarkedChangesRunsTheFixedList(t *testing.T) {
	first, second := pendingChange("chg-1000000000000001", changeKey), pendingChange("chg-2000000000000002", changeKey)
	second.ContentSHA256 = changeDigest2
	m, rec := withRecordingClient(changesModel(t, first, second))
	m, _ = pressKeys(t, m, " ", "down", " ")
	if len(m.changes.marked) != 2 {
		t.Fatalf("marked %v", m.changes.marked)
	}
	m, _ = pressKeys(t, m, "a")
	view := requireFits(t, m, MinWidth, MinHeight)
	for _, want := range []string{"APPROVE 2 CHANGES", first.ID, second.ID, "sha256 " + changeDigest, "sha256 " + changeDigest2} {
		if !strings.Contains(view, want) {
			t.Errorf("%q missing from the confirmation:\n%s", want, view)
		}
	}

	// A change filed now is read into the list, but not into the approval.
	m, cmd := updateForTest(t, m, ChangesChangedMsg{})
	sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
	m, _ = deliverChangesPage(t, m, "", pendingChange("chg-3000000000000003", changeKey), first, second)
	m.changes.marked["chg-3000000000000003"] = true

	m, cmd = pressKeys(t, m, "y")
	sent := sentOne(t, rec, cmd, protocol.MsgTypeApproveChange)
	if sent["change_id"] != first.ID || sent["content_sha256"] != changeDigest {
		t.Fatalf("first approval = %v", sent)
	}
	if !strings.Contains(requireFits(t, m, MinWidth, MinHeight), "approving...") {
		t.Fatal("the first approval is not shown in flight")
	}
	m, cmd = updateForTest(t, m, approveResult(m.changes.approve.pendingID, protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1766000000-abcdef12"}))
	sent = sentOne(t, rec, cmd, protocol.MsgTypeApproveChange)
	if sent["change_id"] != second.ID || sent["content_sha256"] != changeDigest2 {
		t.Fatalf("second approval = %v", sent)
	}
	if !strings.Contains(requireFits(t, m, MinWidth, MinHeight), first.ID+"  applied as gen-1766000000-abcdef12") {
		t.Fatal("the first outcome is not shown as it lands")
	}
	m, cmd = updateForTest(t, m, approveResult(m.changes.approve.pendingID, protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1766000001-abcdef12"}))
	if cmd != nil || !m.changes.approve.ended {
		t.Fatalf("the run went on past its list: %v", sentBy(t, rec, cmd))
	}
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "APPROVED") {
		t.Fatalf("finished run:\n%s", view)
	}
	m, cmd = pressKeys(t, m, "enter")
	if m.viewState != ViewChanges {
		t.Fatalf("enter returned to view %v", m.viewState)
	}
	sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
}

// An approval names at most approvalMarks changes, so its confirmation
// shows each whole: a further mark is refused, with a status saying why,
// until one is unmarked.
func TestAMarkPastTheApprovalCapIsRefused(t *testing.T) {
	var changes []protocol.ChangeSummaryWire
	for i := range approvalMarks + 1 {
		changes = append(changes, pendingChange(fmt.Sprintf("chg-%016d", i), changeKey))
	}
	m := changesModel(t, changes...)
	for range approvalMarks {
		m, _ = pressKeys(t, m, " ", "down")
	}
	m, _ = pressKeys(t, m, " ")
	if len(m.changes.marked) != approvalMarks || m.changes.marked[changes[approvalMarks].ID] {
		t.Fatalf("marked %v", m.changes.marked)
	}
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, fmt.Sprintf("At most %d changes can be approved together.", approvalMarks)) {
		t.Fatalf("the refusal is not said:\n%s", view)
	}
	m, _ = pressKeys(t, m, "up", " ", "down", " ")
	if len(m.changes.marked) != approvalMarks || !m.changes.marked[changes[approvalMarks].ID] {
		t.Fatalf("a mark after an unmark: %v", m.changes.marked)
	}
}

// The run stops at the first approval that does not apply and leaves the
// rest unapproved, whatever stopped it. A change applied whose receipt the
// node could not record stops the run too, and counts as approved.
func TestApprovalRunStopsAtTheFirstFailure(t *testing.T) {
	changes := []protocol.ChangeSummaryWire{pendingChange("chg-1000000000000001", changeKey), pendingChange("chg-2000000000000002", changeKey)}
	for name, test := range map[string]struct {
		result  protocol.ApproveChangeResultMessage
		failure error
		outcome string
		header  string
	}{
		"failed":       {result: protocol.ApproveChangeResultMessage{Code: protocol.ResultCodeChangeApplyFailed, Error: "commit refused", Change: protocol.ChangeSummaryWire{State: "failed"}}, outcome: "failed (" + protocol.ResultCodeChangeApplyFailed + ")"},
		"pending":      {result: protocol.ApproveChangeResultMessage{Code: protocol.ResultCodeAuditWriteFailed, Error: "audit log full", Change: protocol.ChangeSummaryWire{State: "pending"}}, outcome: "returned to pending (" + protocol.ResultCodeAuditWriteFailed + ")"},
		"refused":      {result: protocol.ApproveChangeResultMessage{Code: protocol.ResultCodePolicySnapshotChanged, Error: "stale", Change: protocol.ChangeSummaryWire{State: "stale"}}, outcome: "refused (" + protocol.ResultCodePolicySnapshotChanged + ")"},
		"receipt":      {result: protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1766000000-abcdef12", ReceiptError: "the outcome could not be recorded"}, outcome: "applied as gen-1766000000-abcdef12", header: "STOPPED: 1 OF 2 APPROVED"},
		"send failure": {failure: errors.New("not connected"), outcome: "not sent"},
	} {
		t.Run(name, func(t *testing.T) {
			m, rec := withRecordingClient(changesModel(t, changes...))
			for i := range changes {
				m.changes.selected = i
				m, _ = pressKeys(t, m, " ")
			}
			m, _ = confirmApproval(t, m, rec)
			var cmd tea.Cmd
			if test.failure != nil {
				m, cmd = m.handleFailure(m.changes.approve.pendingID, test.failure)
			} else {
				m, cmd = updateForTest(t, m, approveResult(m.changes.approve.pendingID, test.result))
			}
			if cmd != nil {
				t.Fatalf("the run went on: %v", sentBy(t, rec, cmd))
			}
			if !m.changes.approve.ended || m.changes.approve.next != 0 {
				t.Fatalf("run ended %v at %d", m.changes.approve.ended, m.changes.approve.next)
			}
			header := test.header
			if header == "" {
				header = "STOPPED: 0 OF 2 APPROVED"
			}
			view := requireFits(t, m, MinWidth, MinHeight)
			for _, want := range []string{header, changes[0].ID + "  " + test.outcome, changes[1].ID + "  not approved"} {
				if !strings.Contains(view, want) {
					t.Errorf("%q missing from:\n%s", want, view)
				}
			}
			if test.result.ReceiptError != "" && !strings.Contains(strings.Join(strings.Fields(view), " "), "receipt_error: the outcome could not be recorded") {
				t.Errorf("the receipt error is not shown:\n%s", view)
			}
		})
	}
}

// An approval whose commit is uncertain leaves signing blocked: the
// recovery screen opens, naming the change and what the node said.
func TestAnUncertainApprovalOpensRecovery(t *testing.T) {
	m, rec := withRecordingClient(changesModel(t, pendingChange("chg-1000000000000001", changeKey), pendingChange("chg-2000000000000002", changeKey)))
	m, _ = pressKeys(t, m, " ", "down", " ")
	m, _ = confirmApproval(t, m, rec)
	m, _ = updateForTest(t, m, approveResult(m.changes.approve.pendingID, protocol.ApproveChangeResultMessage{
		CommitUncertain: true, Code: protocol.ResultCodePolicyReloadFailed, Error: "reload failed"}))
	if m.viewState != ViewStoreRecovery || !strings.Contains(m.restore.recoveryError, "chg-1000000000000001") ||
		!strings.Contains(m.restore.recoveryError, protocol.ResultCodePolicyReloadFailed) || m.changes.approve.entries != nil {
		t.Fatalf("view %v, recovery error %q, run %+v", m.viewState, m.restore.recoveryError, m.changes.approve)
	}
}

// A cancelled confirmation approves nothing; a stale or ended change is
// neither marked nor approved.
func TestOnlyApprovableChangesAreApproved(t *testing.T) {
	stale := pendingChange("chg-1000000000000001", changeKey)
	stale.Stale = true
	m, rec := withRecordingClient(changesModel(t, stale, pendingChange("chg-2000000000000002", changeKey)))
	m, _ = pressKeys(t, m, " ")
	if len(m.changes.marked) != 0 || !strings.Contains(m.changes.status, "not stale can be marked") {
		t.Fatalf("a stale change was marked: %v %q", m.changes.marked, m.changes.status)
	}
	m, cmd := pressKeys(t, m, "a")
	if cmd != nil || m.viewState != ViewChanges {
		t.Fatalf("a stale change's approval opened view %v", m.viewState)
	}
	m, _ = pressKeys(t, m, "down", "a")
	if m.viewState != ViewChangeApprove || len(m.changes.approve.entries) != 1 {
		t.Fatalf("the selected change's approval: view %v entries %d", m.viewState, len(m.changes.approve.entries))
	}
	for _, key := range []string{"esc", "n"} {
		m.viewState = ViewChangeApprove
		next, cmd := pressKeys(t, m, key)
		if next.viewState != ViewChanges || cmd != nil {
			t.Fatalf("%s: view %v, sent %v", key, next.viewState, sentBy(t, rec, cmd))
		}
	}
}

// A rejection sends the operator's reason, cut at the bytes the node keeps,
// once the reject button is pressed, and returns to the list read again.
func TestRejectingAChangeSendsItsReason(t *testing.T) {
	m, rec := withRecordingClient(changesModel(t, pendingChange("chg-1000000000000001", changeKey)))
	m, _ = pressKeys(t, m, "x")
	if m.viewState != ViewChangeReject {
		t.Fatalf("x opened view %v", m.viewState)
	}
	m, _ = updateForTest(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(strings.Repeat("ж", 200)), Paste: true})
	if len(m.changes.reject.reason) != changequeue.MaxReasonBytes {
		t.Fatalf("reason is %d bytes", len(m.changes.reject.reason))
	}
	requireFits(t, m, MinWidth, MinHeight)
	m.changes.reject.reason = ""
	m, _ = updateForTest(t, m, runes("keep the fee ceiling"))
	m, cmd := pressKeys(t, m, "enter")
	if cmd != nil || m.viewState != ViewChanges {
		t.Fatalf("enter on CANCEL: view %v", m.viewState)
	}

	m, _ = pressKeys(t, m, "x")
	m, _ = updateForTest(t, m, runes("keep the fee ceiling"))
	m, cmd = pressKeys(t, m, "tab", "enter")
	sent := sentOne(t, rec, cmd, protocol.MsgTypeRejectChange)
	if sent["change_id"] != "chg-1000000000000001" || sent["reason"] != "keep the fee ceiling" {
		t.Fatalf("rejection = %v", sent)
	}
	failed, _ := updateForTest(t, m, RejectChangeResultMsg{Result: protocol.RejectChangeResultMessage{
		BaseMessage: BaseMessage{ID: m.changes.reject.pendingID}, Code: protocol.ResultCodeChangeNotPending, Error: "the change is not pending"}})
	if failed.viewState != ViewChangeReject || !strings.Contains(requireFits(t, failed, MinWidth, MinHeight), protocol.ResultCodeChangeNotPending) {
		t.Fatal("a refused rejection is not shown")
	}
	m, cmd = updateForTest(t, m, RejectChangeResultMsg{Result: protocol.RejectChangeResultMessage{BaseMessage: BaseMessage{ID: m.changes.reject.pendingID}, Success: true}})
	if m.viewState != ViewChanges || !strings.Contains(m.changes.status, "Rejected chg-1000000000000001") {
		t.Fatalf("after the rejection: view %v status %q", m.viewState, m.changes.status)
	}
	sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
}

// A lock, recovery or the session's end closes the pane and drops what it
// waits for.
func TestLockClearsTheChangesPane(t *testing.T) {
	m := changesModel(t, pendingChange("chg-1000000000000001", changeKey))
	m, _ = pressKeys(t, m, " ", "a")
	m.applySignerLockedState()
	if m.changes.loaded || m.changes.approve.entries != nil || m.changes.marked != nil {
		t.Fatalf("the pane outlived the lock: %+v", m.changes)
	}
}

// Every view of the pane fits the minimum window with realistic content,
// standalone too and under the tallest status bar: a long queue follows its
// selection, its details shown whole, and the longest approval shows every
// change it names, with its buttons, before and during its run.
func TestChangesViewsFitAtMinSize(t *testing.T) {
	keyB := strings.Repeat("B", 58)
	long := strings.Repeat("a long label ", 6)
	var pending, ended []protocol.ChangeSummaryWire
	for i := range 30 {
		change := pendingChange(fmt.Sprintf("chg-a%015d", i), policy.DefaultKey, changeKey, changeKey)
		change.Reason = strings.Repeat("a long reason ", 20)
		pending = append(pending, change)
		change = pendingChange(fmt.Sprintf("chg-b%015d", i), changeKey, keyB, policy.DefaultKey)
		change.Filer, change.FilerLabel = "agent:"+changeOther, long
		change.State, change.GenerationID = string(changequeue.StateFailed), "gen-1766000000-abcdef12"
		change.DecidedBy, change.Reason = adminproto.ChangeDecidedByOperator, strings.Repeat("a long reason ", 20)
		ended = append(ended, change)
	}
	for name, window := range map[string]func(m Model) Model{
		"plain": func(m Model) Model { return m },
		"standalone, tallest status bar": func(m Model) Model {
			m.standalone = true
			m.notificationsLost = 2
			m.signerWarnings = []string{strings.Repeat("rotating alert ", 8), strings.Repeat("second alert ", 8)}
			m.lastError = strings.Repeat("an error on the status bar ", 8)
			return sizedForTest(t, m, MinWidth, MinHeight)
		},
	} {
		t.Run(name, func(t *testing.T) {
			for rows, mark := range map[*[]protocol.ChangeSummaryWire]string{&pending: "[ ] ", &ended: "    "} {
				for _, selected := range []int{0, 15, 29} {
					m := changesModel(t, (*rows)...)
					m.keylist.keys = []KeyInfo{{Address: changeKey, Label: long}, {Address: keyB, Label: long}}
					m = window(m)
					m.changes.selected = selected
					m.changes.status = strings.Repeat("A status long enough to wrap. ", 4)
					if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "> "+mark+(*rows)[selected].ID) {
						t.Fatalf("selection %d not in view:\n%s", selected, view)
					}
				}
			}

			m := window(changesModel(t, pending...))
			longest := pending[:approvalMarks]
			for i := range longest {
				longest[i].ContentSHA256 = fmt.Sprintf("%064d", i)
				longest[i].FilerLabel = long
			}
			next, _ := m.openChangeApprove(longest, ViewChanges)
			confirm := requireFits(t, next.(Model), MinWidth, MinHeight)
			if !strings.Contains(confirm, "CANCEL") || !strings.Contains(confirm, "APPROVE  ") {
				t.Fatalf("the buttons are not in view:\n%s", confirm)
			}
			run := next.(Model)
			run.changes.approve.started, run.changes.approve.next, run.changes.approve.pendingID = true, approvalMarks-1, "x"
			running := requireFits(t, run, MinWidth, MinHeight)
			if !strings.Contains(running, longest[approvalMarks-1].ID+"  approving...") {
				t.Fatalf("the approval in flight is not in view:\n%s", running)
			}
			run.changes.approve.pendingID, run.changes.approve.ended = "", true
			run.changes.approve.entries[approvalMarks-1].result = &protocol.ApproveChangeResultMessage{Code: protocol.ResultCodeChangeApplyFailed,
				Error: "commit refused", ReceiptError: "the outcome could not be recorded", Change: protocol.ChangeSummaryWire{State: "pending"}}
			stopped := requireFits(t, run, MinWidth, MinHeight)
			if !strings.Contains(stopped, "Back to the changes") {
				t.Fatalf("the stopped run's help is not in view:\n%s", stopped)
			}
			for _, change := range longest {
				for _, view := range []string{confirm, running, stopped} {
					if !strings.Contains(view, change.ID) || !strings.Contains(view, "sha256 "+change.ContentSHA256) {
						t.Fatalf("%s is not shown whole:\n%s", change.ID, view)
					}
				}
			}

			next, _ = m.openChangeReject(pending[0], ViewChanges)
			reject := next.(Model)
			reject.changes.reject.reason = strings.Repeat("r", changequeue.MaxReasonBytes)
			reject.changes.reject.err = strings.Repeat("the node refused the rejection ", 5)
			requireFits(t, reject, MinWidth, MinHeight)
		})
	}
}

// A destination the operator judges is shown whole and in ASCII, as
// apadmin changes show prints it: a host longer than the window is broken
// across lines rather than cut at its edge, and a lookalike letter shows
// escaped.
func TestChangeReviewShowsADestinationWholeAndEscaped(t *testing.T) {
	host := "api.example.com." + strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".evil.net"
	long := "https://" + host + "/v1"
	w := newReviewWorld(t)
	w.review.ExternalSources = []protocol.ChangeExternalSourceWire{
		{Key: changeKey, Name: "oracle", BaseURL: long},
		{Key: changeKey, Name: "screen", BaseURL: "https://ex\u0430mple.com/v1"},
	}
	m, rec := withRecordingClient(changesModel(t, w.review.Change))
	m, cmd := pressKeys(t, m, "enter")
	m = w.answer(t, m, rec, cmd)

	lines := m.changeReviewLines()
	var joined strings.Builder
	for _, line := range lines {
		for _, r := range strings.ReplaceAll(line.text, "\u2192", "") {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("the review draws %U raw: %q", r, line.text)
			}
		}
		joined.WriteString(strings.TrimPrefix(strings.TrimSpace(line.text), continuationMark))
	}
	for _, want := range []string{long, `https://ex\u0430mple.com/v1`} {
		if !strings.Contains(joined.String(), want) {
			t.Fatalf("%q is not in the review:\n%s", want, strings.Join(m.changes.review.text, "\n"))
		}
	}
	// Every line is on some screen of the minimum window, none wider.
	var screens strings.Builder
	for range len(lines) {
		screens.WriteString(requireFits(t, m, MinWidth, MinHeight))
		m, _ = pressKeys(t, m, "down")
	}
	for _, line := range lines {
		if !strings.Contains(screens.String(), line.text) {
			t.Fatalf("%q is never on screen", line.text)
		}
	}
}

// An agent's description cannot put a row on the review that reads as one
// of its diff rows, at any window width: its text is quoted in ASCII, the
// arrow escaped, and a row it wraps onto is marked as a continuation.
func TestADescriptionCannotForgeADiffRow(t *testing.T) {
	forged := "tightened /reject_close_remainder: false \u2192 true"
	w := newReviewWorld(t)
	w.proposed = policytest.Signer(t, changeKey, fmt.Sprintf(`{"max_fee_microalgos":"5000","description":%q}`,
		"routine "+strings.Repeat("-", 200)+" "+forged+" "+strings.Repeat("-", 200)))
	for _, width := range []int{MinWidth, 100, 132} {
		m, rec := withRecordingClient(sizedForTest(t, changesModel(t, w.review.Change), width, MinHeight))
		m, cmd := pressKeys(t, m, "enter")
		m = w.answer(t, m, rec, cmd)
		if !m.changes.review.ready || m.changes.review.diffErr != nil {
			t.Fatalf("review not ready: %v", m.changes.review.diffErr)
		}
		described := false
		for _, line := range m.changeReviewLines() {
			text := strings.TrimSpace(line.text)
			if strings.HasPrefix(text, "tightened /reject_close_remainder") || strings.Count(text, "\u2192") > 1 {
				t.Fatalf("width %d: the agent's row is drawn: %q", width, line.text)
			}
			described = described || strings.Contains(text, `false \u2192 true`)
		}
		if !described {
			t.Fatalf("width %d: the description is not shown escaped:\n%s", width, strings.Join(m.changes.review.text, "\n"))
		}
	}
}

// A review that becomes ready follows the queue read while its reads were
// out: a change withdrawn meanwhile is not offered for approval.
func TestChangeReviewFollowsAQueueReadWhileItLoads(t *testing.T) {
	w := newReviewWorld(t)
	m, rec := withRecordingClient(changesModel(t, w.review.Change))
	m, cmd := pressKeys(t, m, "enter")
	sent := sentOne(t, rec, cmd, protocol.MsgTypeGetChangeReview)
	review := w.review
	review.ID = sent["id"].(string)
	m, cmd = updateForTest(t, m, ChangeReviewMsg{Review: review})
	m, refresh := updateForTest(t, m, ChangesChangedMsg{})
	sentOne(t, rec, refresh, protocol.MsgTypeListChanges)
	withdrawn := w.review.Change
	withdrawn.State = string(changequeue.StateWithdrawn)
	m, _ = deliverChangesPage(t, m, "", withdrawn)
	m = w.answer(t, m, rec, cmd)
	r := m.changes.review
	if !r.ready || policyreview.ChangeApprovable(r.review, r.diffErr) {
		t.Fatalf("ready %v, approvable %v", r.ready, policyreview.ChangeApprovable(r.review, r.diffErr))
	}
	if text := strings.Join(r.text, "\n"); !strings.Contains(text, "withdrawn") {
		t.Fatalf("the review does not say the change ended:\n%s", text)
	}
}

// The selected change's details name its agent, whole, with its label: the
// agent's heading scrolls away above a long list.
func TestTheSelectedChangeNamesItsAgent(t *testing.T) {
	var changes []protocol.ChangeSummaryWire
	for i := range 16 {
		changes = append(changes, pendingChange(fmt.Sprintf("chg-a%015d", i), changeKey))
	}
	for i := range 16 {
		change := pendingChange(fmt.Sprintf("chg-b%015d", i), policy.DefaultKey, changeKey, changeKey)
		change.Filer, change.FilerLabel = "agent:"+changeOther, strings.Repeat("a long label ", 6)
		change.Reason = strings.Repeat("a long reason ", 20)
		changes = append(changes, change)
	}
	m := changesModel(t, changes...)
	m.changes.selected = 28
	view := requireFits(t, m, MinWidth, MinHeight)
	if strings.Contains(view, "Agent "+changeOther) {
		t.Fatalf("the heading is still in view, so this proves nothing:\n%s", view)
	}
	for _, want := range []string{"Agent:      " + changeOther, `"a long label a long label`} {
		if !strings.Contains(view, want) {
			t.Fatalf("%q missing from:\n%s", want, view)
		}
	}
}

// The selected change's details say who decided it on the row of when it
// ended, as apadmin changes list prints it, so they are no taller than
// those of a change no one decided: in the smallest window, standalone
// under a signer's alert, the tallest receipt, a policies change of a
// labelled agent naming three keys with a long reason, still leaves its
// reason and the pane's answer to a key on screen. A decider apadmin does
// not know names no one, and a pending change has no end to name one on.
func TestTheDetailsSayWhoDecided(t *testing.T) {
	keyB := strings.Repeat("B", 58)
	long := strings.Repeat("a long label ", 6)
	const answer = "Only a pending change that is not stale can be approved."
	oneAlert := func(m Model) Model {
		m.keylist.keys = []KeyInfo{{Address: changeKey, Label: long}, {Address: keyB, Label: long}}
		m.standalone = true
		m.signerWarnings = []string{strings.Repeat("rotating alert ", 8)}
		return sizedForTest(t, m, MinWidth, MinHeight)
	}
	endedRow := func(t *testing.T, view string) string {
		t.Helper()
		for _, line := range strings.Split(view, "\n") {
			if strings.HasPrefix(line, "Ended:") {
				return strings.TrimRight(line, " ")
			}
		}
		t.Fatalf("no Ended row:\n%s", view)
		return ""
	}
	heights := map[int]bool{}
	for decidedBy, decided := range map[string]string{"": "", adminproto.ChangeDecidedByOperator: ", decided by the operator",
		adminproto.ChangeDecidedByAgent: ", decided by its agent (direct)", "someone": ""} {
		rejected := pendingChange("chg-2000000000000002", changeKey, keyB, policy.DefaultKey)
		rejected.State, rejected.DecidedBy = string(changequeue.StateRejected), decidedBy
		rejected.Reason, rejected.FilerLabel = strings.Repeat("a long reason ", 20), long
		m := oneAlert(changesModel(t, rejected))
		heights[len(m.selectedChangeDetails(m.tableWidth()))] = true
		m, _ = pressKeys(t, m, "a")
		view := requireFits(t, m, MinWidth, MinHeight)
		if want := "Ended:      " + rejected.StateChangedAt.Local().Format("2006-01-02 15:04") + decided; endedRow(t, view) != want {
			t.Errorf("decided_by %q: the Ended row is %q, want %q", decidedBy, endedRow(t, view), want)
		}
		if !strings.Contains(view, `Reason:     "a long reason`) || !strings.Contains(view, answer) {
			t.Errorf("decided_by %q: the reason or the pane's answer is off screen:\n%s", decidedBy, view)
		}
	}
	if len(heights) != 1 {
		t.Fatalf("the details' heights differ by decider: %v", heights)
	}
	if view := requireFits(t, oneAlert(changesModel(t, pendingChange("chg-1000000000000001", changeKey))), MinWidth, MinHeight); strings.Contains(view, "decided") {
		t.Fatalf("a pending change names a decider:\n%s", view)
	}
}

// A notification during a read of many pages lets the read finish, then
// reads the queue again once; a stream of notifications cannot keep the
// read from completing. A read that fails is followed by the same read.
func TestANotificationDuringAReadReadsAgainAfterIt(t *testing.T) {
	m, rec := withRecordingClient(sizedForTest(t, Model{viewState: ViewKeyList, connectionState: ConnectionConnected, signerState: signerRuntimeUnlocked}, MinWidth, MinHeight))
	m, cmd := pressKeys(t, m, "a")
	sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
	for range 3 {
		m, cmd = updateForTest(t, m, ChangesChangedMsg{})
		if cmd != nil {
			t.Fatalf("the notification restarted the read: %v", sentBy(t, rec, cmd))
		}
		m, cmd = deliverChangesPage(t, m, "chg-cursor", pendingChange("chg-1000000000000001", changeKey))
		if sent := sentOne(t, rec, cmd, protocol.MsgTypeListChanges); sent["cursor"] != "chg-cursor" {
			t.Fatalf("the next page's read = %v", sent)
		}
	}
	m, cmd = deliverChangesPage(t, m, "", pendingChange("chg-2000000000000002", changeKey))
	if !m.changes.loaded || len(m.changes.changes) != 4 {
		t.Fatalf("loaded %v with %d changes", m.changes.loaded, len(m.changes.changes))
	}
	if sent := sentOne(t, rec, cmd, protocol.MsgTypeListChanges); sent["cursor"] != nil {
		t.Fatalf("the read again = %v", sent)
	}
	m, cmd = deliverChangesPage(t, m, "", pendingChange("chg-1000000000000001", changeKey))
	if cmd != nil || len(m.changes.changes) != 1 {
		t.Fatalf("read on after a read with no notification: %d changes", len(m.changes.changes))
	}

	m, _ = m.refreshChanges()
	m, _ = updateForTest(t, m, ChangesChangedMsg{})
	m, cmd = m.handleFailure(m.changes.listID, errors.New("not connected"))
	sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
}

// An unlocked signer pushes its status when its alerts change. That leaves
// the operator's screen, and an approval run on it, where they are.
func TestAStatusPushLeavesAnApprovalRunOnScreen(t *testing.T) {
	m, rec := withRecordingClient(changesModel(t, pendingChange("chg-1000000000000001", changeKey), pendingChange("chg-2000000000000002", changeKey)))
	m, _ = pressKeys(t, m, " ", "down", " ")
	m, _ = confirmApproval(t, m, rec)
	m, cmd := updateForTest(t, m, SignerStatusMsg{State: "unlocked", KeyCount: 3, Warnings: []string{"rotating alert"}})
	if cmd != nil || m.viewState != ViewChangeApprove || m.changes.approve.pendingID == "" {
		t.Fatalf("the status moved the screen to %v: %v", m.viewState, sentBy(t, rec, cmd))
	}
	if m.keyCount != 3 || len(m.signerWarnings) != 1 {
		t.Fatalf("the status is not taken: %d keys, warnings %v", m.keyCount, m.signerWarnings)
	}
	m, cmd = updateForTest(t, m, approveResult(m.changes.approve.pendingID, protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1"}))
	sentOne(t, rec, cmd, protocol.MsgTypeApproveChange)
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "chg-2000000000000002  approving...") {
		t.Fatalf("the run is not on screen:\n%s", view)
	}
}

// A lock or a move into recovery ends an approval run and sends nothing
// more, but the approval it left in flight still lands. Whatever that reply
// says, the run is shown as it stood once the signer is unlocked again, so
// the changes it applied before are reported; a commit_uncertain reply is
// named on the recovery screen. A reply after the session ended shows
// nothing: none can arrive.
func TestAnInterruptedApprovalRunShowsItsLateReply(t *testing.T) {
	first, second := pendingChange("chg-1000000000000001", changeKey), pendingChange("chg-2000000000000002", changeKey)
	start := func(t *testing.T, interrupt tea.Msg) (Model, *recordedStream, string) {
		t.Helper()
		m, rec := withRecordingClient(changesModel(t, first, second))
		m, _ = pressKeys(t, m, " ", "down", " ")
		m, _ = confirmApproval(t, m, rec)
		id := m.changes.approve.pendingID
		m, _ = updateForTest(t, m, interrupt)
		if m.changes.approve.entries != nil {
			t.Fatalf("the run outlived %T", interrupt)
		}
		return m, rec, id
	}
	applied := protocol.ApproveChangeResultMessage{Success: true, GenerationID: "gen-1766000000-abcdef12"}

	t.Run("applied after a lock", func(t *testing.T) {
		m, rec, id := start(t, SignerStatusMsg{State: "locked"})
		m, cmd := updateForTest(t, m, approveResult(id, applied))
		if cmd != nil || m.viewState != ViewUnlock {
			t.Fatalf("the late reply sent %v and showed view %v", sentBy(t, rec, cmd), m.viewState)
		}
		m, _ = updateForTest(t, m, UnlockResultMsg{Success: true, KeyCount: 1})
		if m.viewState != ViewChangeApprove {
			t.Fatalf("after the unlock: view %v", m.viewState)
		}
		view := requireFits(t, m, MinWidth, MinHeight)
		for _, want := range []string{"STOPPED: 1 OF 2 APPROVED", first.ID + "  applied as gen-1766000000-abcdef12", second.ID + "  not approved", "the run stopped before"} {
			if !strings.Contains(strings.Join(strings.Fields(view), " "), strings.Join(strings.Fields(want), " ")) {
				t.Errorf("%q missing from:\n%s", want, view)
			}
		}
		m, cmd = pressKeys(t, m, "enter")
		if m.viewState != ViewChanges {
			t.Fatalf("enter showed view %v", m.viewState)
		}
		sentOne(t, rec, cmd, protocol.MsgTypeListChanges)
	})
	t.Run("uncertain after recovery", func(t *testing.T) {
		m, _, id := start(t, SignerStatusMsg{State: "recovery"})
		m, _ = updateForTest(t, m, approveResult(id, protocol.ApproveChangeResultMessage{CommitUncertain: true, Code: protocol.ResultCodePolicyReloadFailed, Error: "reload failed"}))
		if m.viewState != ViewStoreRecovery || !strings.Contains(m.restore.recoveryError, first.ID) || !strings.Contains(m.restore.recoveryError, protocol.ResultCodePolicyReloadFailed) {
			t.Fatalf("view %v, recovery error %q", m.viewState, m.restore.recoveryError)
		}
	})
	t.Run("applied after disconnect", func(t *testing.T) {
		m, rec, id := start(t, DisconnectedMsg{})
		view := m.viewState
		m, cmd := updateForTest(t, m, approveResult(id, applied))
		if cmd != nil || m.viewState != view || m.heldResult != nil {
			t.Fatalf("the late reply sent %v, showed view %v, held %v", sentBy(t, rec, cmd), m.viewState, m.heldResult != nil)
		}
	})
	// The first change applied before the lock; the second is refused as
	// locked, or refused with a receipt it could not record.
	for name, refusal := range map[string]protocol.ApproveChangeResultMessage{
		"refused as locked": {Code: protocol.ErrCodeSignerLocked, Error: "identity is locked"},
		"refused, no receipt": {Code: protocol.ResultCodeChangeApplyFailed, Error: "commit refused",
			ReceiptError: "the outcome could not be recorded", Change: protocol.ChangeSummaryWire{State: "pending"}},
	} {
		t.Run(name+" after one applied", func(t *testing.T) {
			m, rec := withRecordingClient(changesModel(t, first, second))
			m, _ = pressKeys(t, m, " ", "down", " ")
			m, _ = confirmApproval(t, m, rec)
			m, cmd := updateForTest(t, m, approveResult(m.changes.approve.pendingID, applied))
			sentOne(t, rec, cmd, protocol.MsgTypeApproveChange)
			id := m.changes.approve.pendingID
			m, _ = updateForTest(t, m, SignerStatusMsg{State: "locked"})
			m, cmd = updateForTest(t, m, approveResult(id, refusal))
			if cmd != nil || m.viewState != ViewUnlock {
				t.Fatalf("the late reply sent %v and showed view %v", sentBy(t, rec, cmd), m.viewState)
			}
			m, _ = updateForTest(t, m, UnlockResultMsg{Success: true, KeyCount: 1})
			if m.viewState != ViewChangeApprove {
				t.Fatalf("after the unlock: view %v", m.viewState)
			}
			view := strings.Join(strings.Fields(strings.ReplaceAll(requireFits(t, m, MinWidth, MinHeight), "\u2551", "")), " ")
			wants := []string{"STOPPED: 1 OF 2 APPROVED", first.ID + " applied as gen-1766000000-abcdef12", second.ID + " ", refusal.Error}
			if refusal.ReceiptError != "" {
				wants = append(wants, "receipt_error: "+refusal.ReceiptError)
			}
			for _, want := range wants {
				if !strings.Contains(view, want) {
					t.Errorf("%q missing from:\n%s", want, view)
				}
			}
		})
	}
}
