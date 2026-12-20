// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strconv"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// relabelled is the signer's refusal of the approval id because the request
// of fingerprint carries label now.
func relabelled(id, fingerprint, label string) ApproveEnrollmentResultMsg {
	return ApproveEnrollmentResultMsg{ID: id, Code: protocol.ResultCodeEnrollmentLabelChanged, Error: "another label", Fingerprint: fingerprint,
		Waiting: &protocol.WaitingEnrollment{Label: label, RemoteAddr: "10.0.0.2:2", RequestedAt: 1790000000}}
}

// pressThrough is m after each key has gone through Update, so popups are
// raised and closed as they are for the operator.
func pressThrough(t *testing.T, m Model, keys ...string) Model {
	t.Helper()
	for _, key := range keys {
		m = updateModel(t, m, typed(key))
	}
	return m
}

// tallStatusBar is m in the smallest window, standalone, under the tallest
// status bar.
func tallStatusBar(t *testing.T, m Model) Model {
	t.Helper()
	m.standalone = true
	m.notificationsLost = 2
	m.signerWarnings = []string{strings.Repeat("rotating alert ", 8), strings.Repeat("second alert ", 8)}
	m.lastError = strings.Repeat("an error on the status bar ", 8)
	return sizedForTest(t, m, MinWidth, MinHeight)
}

// A client's approval from the popup names the label the popup showed.
// Refused because the request carries another now, the popup comes back with
// the request as it waits, saying why, on Reject and unarmed, over whatever
// screen is up; approving it names the label now. It fits the smallest
// window under the tallest status bar, and a request that lost its label
// says so.
func TestTheClientPopupComesBackUnderItsNewLabel(t *testing.T) {
	for now, says := range map[string]string{
		"ops-root":      "The signer refused: the request's label is now the one shown.",
		"":              "The signer refused: the request no longer has a label.",
		hostileKeyLabel: "The signer refused: the request's label is now the one shown.",
	} {
		clock := stoppedClock(t)
		client, written := wireClient(t)
		m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24, adminClient: client}
		m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{
			SSHFingerprint: "SHA256:one", Role: "client", Label: "laptop", RemoteAddr: "10.0.0.1:1"}})
		*clock = clock.Add(approvalArmDelay)
		next, cmd := m.Update(typed("y"))
		m = next.(Model)
		sent := sentApprovalMessage(t, written, cmd)
		if sent.ShownLabel != "laptop" || m.viewState != ViewEnrolledClients {
			t.Fatalf("sent %+v with view %v, want the label shown sent and the popup closed", sent, m.viewState)
		}

		m = updateModel(t, m, relabelled(sent.ID, "SHA256:one", now))
		for name, sized := range map[string]Model{"plain": m, "tall status bar": tallStatusBar(t, m)} {
			view := requireFits(t, sized, MinWidth, MinHeight)
			for _, want := range []string{says, "Address: 10.0.0.2:2", "Fingerprint: SHA256:one", "APPROVE", "REJECT"} {
				if !strings.Contains(view, want) {
					t.Fatalf("%s, label %q: the popup lacks %q:\n%s", name, now, want, view)
				}
			}
			if strings.Contains(view, "laptop") || strings.Contains(view, "Label:") != (now != "") {
				t.Fatalf("%s, label %q: the popup does not show the label now:\n%s", name, now, view)
			}
		}
		if m.viewState != ViewClientEnrollmentPopup || m.enrollmentApproval.focus != 1 || len(m.enrollmentApproval.answering) != 0 {
			t.Fatalf("the refusal left view %v, focus %d, %d in flight", m.viewState, m.enrollmentApproval.focus, len(m.enrollmentApproval.answering))
		}
		// An announcement of the same request does not raise a second one.
		m = updateModel(t, m, enrollmentRequest("one"))
		if len(m.enrollmentApproval.queue) != 0 {
			t.Fatal("the request is queued behind itself")
		}

		m = updateModel(t, m, typed("y"))
		if m.enrollmentApproval.request == nil || len(m.enrollmentApproval.answering) != 0 {
			t.Fatal("a key repeated from the refused approval approved the new label")
		}
		*clock = clock.Add(approvalArmDelay)
		m.adminClient, written = wireClient(t)
		_, cmd = m.Update(typed("y"))
		if sent := sentApprovalMessage(t, written, cmd); sent.ShownLabel != now || sent.Fingerprint != "SHA256:one" {
			t.Fatalf("sent %+v, want the label shown now, %q", sent, now)
		}
	}
}

// Refused while another request has the popup, the relabelled one waits
// behind it.
func TestARelabelledRequestWaitsBehindThePopup(t *testing.T) {
	armImmediately(t)
	m := approvalTestModel(ViewKeyList)
	one := enrollmentRequest("one")
	one.Request.Role = "client"
	m = updateModel(t, m, one)
	m = updateModel(t, m, enrollmentRequest("two"))
	m = updateModel(t, m, typed("y"))
	m = updateModel(t, m, relabelled(m.enrollmentApproval.answering[0].id, "SHA256:one", "ops"))
	if m.enrollmentApproval.request.SSHFingerprint != "SHA256:two" || len(m.enrollmentApproval.queue) != 1 || m.enrollmentApproval.queue[0].Label != "ops" {
		t.Fatalf("popup %+v, queue %+v, want two shown and one behind it under its label now", m.enrollmentApproval.request, m.enrollmentApproval.queue)
	}
}

// An agent's confirmation sends the label it shows, opened from the popup
// or the list, and a refusal because the request carries another now keeps
// it open with that label and what the approval gives, on Cancel and
// unarmed; approving it names the label now.
func TestTheAgentConfirmationShowsTheNewLabel(t *testing.T) {
	for _, from := range []string{"popup", "list"} {
		clock := stoppedClock(t)
		client, written := wireClient(t)
		m := confirmFromClients(t, client, twoGivenKeys())
		if from == "popup" {
			two := 2
			m = Model{viewState: ViewKeyList, connectionState: ConnectionConnected, width: 80, height: 24, adminClient: client}
			m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{
				SSHFingerprint: confirmAgent, Role: "agent", Label: "builder", GeneratedKeys: &two, Delegation: twoGivenKeys()}})
			*clock = clock.Add(approvalArmDelay)
			m = updateModel(t, m, typed("y"))
		}
		*clock = clock.Add(approvalArmDelay)
		// Sent with the focus on approve, which the refusal takes back.
		m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyTab})
		next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		m = next.(Model)
		sent := sentApprovalMessage(t, written, cmd)
		if sent.ShownLabel != "builder" || sent.DelegationDigest != "DIGEST" {
			t.Fatalf("%s: sent %+v, want the label and the digest shown", from, sent)
		}
		m = updateModel(t, m, relabelled(sent.ID, confirmAgent, "builder-2"))
		for name, sized := range map[string]Model{"plain": m, "tall status bar": tallStatusBar(t, m)} {
			view := requireFits(t, sized, MinWidth, MinHeight)
			for _, want := range []string{"The signer refused: the request's label is now the one shown.", `Label: "builder-2"`, "Fingerprint: " + confirmAgent, "GIVENONE", "APPROVE"} {
				if !strings.Contains(view, want) {
					t.Fatalf("%s, %s: the confirmation lacks %q:\n%s", from, name, want, view)
				}
			}
		}
		if m.agentEnrollment.focus != 0 {
			t.Fatalf("%s: the refusal left the focus on approve", from)
		}
		m = updateModel(t, m, typed("y"))
		if m.agentEnrollment.requestID != "" {
			t.Fatalf("%s: a key repeated from the refused approval approved the new label", from)
		}
		*clock = clock.Add(approvalArmDelay)
		m.adminClient, written = wireClient(t)
		_, cmd = m.Update(typed("y"))
		if sent := sentApprovalMessage(t, written, cmd); sent.ShownLabel != "builder-2" || sent.DelegationDigest != "DIGEST" {
			t.Fatalf("%s: sent %+v, want the label shown now with the same digest", from, sent)
		}
	}
}

// A confirmation opened while the signer was locked, so without what the
// approval gives, still says so after a refusal for the label.
func TestTheNewLabelKeepsWhatWasNotRead(t *testing.T) {
	armImmediately(t)
	m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24}
	m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: confirmAgent, Role: "agent", Label: "builder"}}
	m = pressThrough(t, m, "a", "y")
	m = updateModel(t, m, relabelled(m.agentEnrollment.requestID, confirmAgent, "builder-2"))
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, `Label: "builder-2"`) || !strings.Contains(view, "could not be read while the signer was locked") {
		t.Fatalf("the confirmation after the refusal:\n%s", view)
	}
}

// The refusal's request as it waits is read from the wire.
func TestTheLabelRefusalDecodesTheWaitingRequest(t *testing.T) {
	msg, err := signerMessageDecoders[protocol.MsgTypeApproveEnrollmentResult]([]byte(`{"kind":"response","type":"approve_enrollment_result","id":"a",` +
		`"success":false,"code":"enrollment_label_changed","waiting":{"label":"ops","remote_addr":"10.0.0.2:2","requested_at":1790000000}}`))
	if result, ok := msg.(ApproveEnrollmentResultMsg); err != nil || !ok || result.Waiting == nil ||
		*result.Waiting != (protocol.WaitingEnrollment{Label: "ops", RemoteAddr: "10.0.0.2:2", RequestedAt: 1790000000}) {
		t.Fatalf("decoded %#v, %v", msg, err)
	}
}

// a on a client's row opens its request's popup over the list, with the
// request as the row had it, on Reject and unarmed: nothing is sent until
// the operator answers there, however long the row stood. What changes in
// the list under it, its own row included, neither changes nor re-arms the
// popup, and another key's request waits behind it; the approval names the
// label the popup shows. Esc sends nothing, and each way out returns to the
// list.
func TestApprovingAClientFromItsRowOpensThePopup(t *testing.T) {
	clock := stoppedClock(t)
	client, written := wireClient(t)
	four := 4
	listed := func(label, role string) PendingEnrollmentsListMsg {
		return PendingEnrollmentsListMsg{Requests: []protocol.PendingEnrollmentInfo{
			{Fingerprint: "SHA256:one", Role: role, Label: label, RemoteAddr: "10.0.0.1:1", GeneratedKeys: &four},
			{Fingerprint: "SHA256:other", Role: "client", Label: "x"},
		}}
	}
	m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24, adminClient: client}
	m = updateModel(t, m, listed("laptop", "agent"))
	*clock = clock.Add(time.Hour)
	// The row changed, role and label, as the key was pressed.
	m = updateModel(t, m, listed("ops-root", "client"))
	m = pressThrough(t, m, "a", "a")
	if m.viewState != ViewClientEnrollmentPopup || m.enrollmentApproval.focus != 1 || len(m.enrollmentApproval.answering) != 0 || m.lastNotice != "One moment..." {
		t.Fatalf("a on the row left view %v, focus %d, %d in flight, notice %q; want the popup, unarmed",
			m.viewState, m.enrollmentApproval.focus, len(m.enrollmentApproval.answering), m.lastNotice)
	}
	shows := func(m Model) {
		t.Helper()
		view := requireFits(t, m, MinWidth, MinHeight)
		for _, want := range []string{"Client Enrollment Request", "Fingerprint: SHA256:one", `Label: "ops-root"`, "Address: 10.0.0.1:1", "Generated: 4 aplane key(s)", "REJECT"} {
			if !strings.Contains(view, want) {
				t.Fatalf("the popup lacks %q:\n%s", want, view)
			}
		}
	}
	shows(m)
	shows(tallStatusBar(t, m))
	if left := updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc}); left.viewState != ViewEnrolledClients || left.enrollmentApproval.request != nil || len(left.enrollmentApproval.answering) != 0 {
		t.Fatalf("Esc left view %v, popup %+v", left.viewState, left.enrollmentApproval.request)
	}

	// Requests that change, repeat and arrive meanwhile leave it alone.
	*clock = clock.Add(approvalArmDelay / 2)
	for _, label := range []string{"b", "a", "b"} {
		m = updateModel(t, m, EnrollmentChangedMsg{})
		m = updateModel(t, m, listed(label, "client"))
	}
	m = updateModel(t, m, enrollmentRequest("two"))
	m = updateModel(t, m, enrollmentRequest("one"))
	m = updateModel(t, m, enrollmentRequest("two"))
	shows(m)
	if len(m.enrollmentApproval.queue) != 1 {
		t.Fatalf("queue %+v, want only the other key's request", m.enrollmentApproval.queue)
	}
	*clock = clock.Add(approvalArmDelay / 2)
	next, cmd := m.Update(typed("y"))
	m = next.(Model)
	sent := sentApprovalMessage(t, written, cmd)
	if sent.ShownLabel != "ops-root" || sent.Fingerprint != "SHA256:one" || sent.Role != "client" {
		t.Fatalf("sent %+v, want the request the popup showed", sent)
	}
	if m.enrollmentApproval.request == nil || m.enrollmentApproval.request.SSHFingerprint != "SHA256:two" {
		t.Fatalf("popup %+v, want the request that waited", m.enrollmentApproval.request)
	}
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})

	// While the answer is in flight the row says so rather than send another.
	m = pressThrough(t, m, "a")
	if m.viewState != ViewEnrolledClients || len(m.enrollmentApproval.answering) != 1 || !strings.Contains(requireFits(t, m, 80, 24), "waiting for the signer") {
		t.Fatalf("a on a request being answered left view %v, %d in flight, status %q", m.viewState, len(m.enrollmentApproval.answering), m.clients.status)
	}
	// Refused, the popup comes back over the list, and leaves to it.
	m = updateModel(t, m, relabelled(sent.ID, "SHA256:one", "third"))
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, `Label: "third"`) || !strings.Contains(view, "The signer refused") {
		t.Fatalf("the refusal did not bring the popup back:\n%s", view)
	}
	if m = pressThrough(t, m, "n"); m.viewState != ViewEnrolledClients {
		t.Fatalf("rejecting left view %v", m.viewState)
	}
}

// A refusal for the label settles its own answer and shows its own request,
// whatever other answers are in flight.
func TestALabelRefusalShowsItsOwnRequest(t *testing.T) {
	armImmediately(t)
	m := Model{viewState: ViewKeyList, connectionState: ConnectionConnected, width: 80, height: 24}
	for _, id := range []string{"one", "two", "three"} {
		request := enrollmentRequest(id)
		request.Request.Role = "client"
		m = pressThrough(t, updateModel(t, m, request), "y")
	}
	m = updateModel(t, m, relabelled(m.enrollmentApproval.answering[1].id, "SHA256:two", "ops"))
	if m.enrollmentApproval.request == nil || m.enrollmentApproval.request.SSHFingerprint != "SHA256:two" || len(m.enrollmentApproval.answering) != 2 {
		t.Fatalf("popup %+v, %d in flight; want two's popup and the other answers kept", m.enrollmentApproval.request, len(m.enrollmentApproval.answering))
	}
}

// A refusal for the label that brings no popup back, since the request was
// answered again meanwhile, is said on the screen: never silent.
func TestALabelRefusalWithNoPopupIsReported(t *testing.T) {
	armImmediately(t)
	m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24}
	m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: "SHA256:one", Role: "client", Label: "laptop"}}
	m = pressThrough(t, m, "a", "y", "x")
	if len(m.enrollmentApproval.answering) != 2 {
		t.Fatalf("setup: %d answers in flight", len(m.enrollmentApproval.answering))
	}
	m = updateModel(t, m, relabelled(m.enrollmentApproval.answering[0].id, "SHA256:one", "ops"))
	if view := requireFits(t, m, 80, 24); m.viewState != ViewEnrolledClients || !strings.Contains(view, "Approval of SHA256:one failed: another label") {
		t.Fatalf("the refusal is not on the screen:\n%s", view)
	}

	// An agent's, once its confirmation was left, is reported too, and
	// raises no popup of the agent's.
	m = Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24}
	m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: confirmAgent, Role: "agent", Label: "builder"}}
	m = updateModel(t, pressThrough(t, m, "a", "y"), tea.KeyMsg{Type: tea.KeyEsc})
	m = updateModel(t, m, relabelled(m.enrollmentApproval.answering[0].id, confirmAgent, "builder-2"))
	if view := requireFits(t, m, 80, 24); m.viewState != ViewEnrolledClients || m.enrollmentApproval.request != nil || !strings.Contains(view, "Approval of "+confirmAgent+" failed") {
		t.Fatalf("the agent's refusal left view %v, popup %+v:\n%s", m.viewState, m.enrollmentApproval.request, view)
	}
}

// After a refusal for the label it is shown whole, each part quoted on as
// many rows as it needs, so a change where one row would cut it shows; the
// widest a node admits, all escapes, fits the smallest window under the
// tallest status bar, an agent's with keys to scroll.
func TestAChangedLabelIsShownWhole(t *testing.T) {
	armImmediately(t)
	for _, label := range []string{strings.Repeat(`\`, 64), strings.Repeat(`"`, 30) + "BBBB" + strings.Repeat(`"`, 30)} {
		whole := func(what string, m Model) {
			t.Helper()
			for name, sized := range map[string]Model{"plain": m, "tall status bar": tallStatusBar(t, m)} {
				view := requireFits(t, sized, MinWidth, MinHeight)
				shown := ""
				for _, line := range popupLines(stripANSI(view)) {
					part, labelled := strings.CutPrefix(line, "Label: ")
					if !labelled {
						part, labelled = strings.CutPrefix(strings.TrimLeft(line, " "), "+ ")
					}
					if !labelled {
						continue
					}
					text, err := strconv.Unquote(part)
					if err != nil {
						t.Fatalf("%s, %s: row %q is not quoted: %v", what, name, line, err)
					}
					shown += text
				}
				if shown != label || !strings.Contains(view, "APPROVE") {
					t.Fatalf("%s, %s: shown %q, want %q whole above the buttons:\n%s", what, name, shown, label, view)
				}
			}
		}
		m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24}
		fingerprint := "SHA256:" + strings.Repeat("A", 43)
		m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: fingerprint, Role: "client", Label: "laptop"}}
		m = pressThrough(t, m, "a", "y")
		m = updateModel(t, m, relabelled(m.enrollmentApproval.answering[0].id, fingerprint, label))
		whole("popup", m)

		given := twoGivenKeys()
		given.DelegatedOmitted = 900
		two := 2
		m = Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24}
		m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: confirmAgent, Role: "agent", Label: "builder", GeneratedKeys: &two, EnrollmentDelegation: given}}
		m = pressThrough(t, m, "a", "y")
		m = updateModel(t, m, relabelled(m.agentEnrollment.requestID, confirmAgent, label))
		whole("confirmation", m)
	}
}
