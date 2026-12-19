// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const confirmAgent = "SHA256:AgentAgentAgentAgentAgentAgentAgentAgent12"

// hostileKeyLabel would, drawn raw, end its row and start one that reads
// as another key, then clear the screen.
const hostileKeyLabel = "x\n  FAKEFAKEFAKE\n    native.ed25519\x1b[2J\u202e"

// manyGivenKeys is a listing's 64 keys with more counted, every label
// hostile and long. The signer names the selectors and key types, but the
// screen escapes them as it does a label, so two of them are hostile too.
func manyGivenKeys() protocol.EnrollmentDelegation {
	given := protocol.EnrollmentDelegation{DelegatedOmitted: 7, AgentChanges: "direct", DelegationDigest: "MANY"}
	for i := range 64 {
		given.Delegated = append(given.Delegated, protocol.EnrollmentKey{
			Selector: fmt.Sprintf("KEY%02d%s", i, strings.Repeat("K", 53)), KeyType: "aplane.leansphincs-beta.v2",
			Label: hostileKeyLabel + strings.Repeat(" long", 20),
		})
	}
	given.Delegated[1].Selector = "KEY01\x1b[2J\u202e"
	given.Delegated[2].KeyType = "native.ed25519\x1b[2J\u202e"
	return given
}

// confirmFromClients is the Enrolled Clients screen with an agent's request
// selected and its confirmation open.
func confirmFromClients(t *testing.T, client *IPCClient, given protocol.EnrollmentDelegation) Model {
	t.Helper()
	two := len(given.Delegated) + given.DelegatedOmitted
	m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24, adminClient: client}
	m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: confirmAgent, Role: "agent", Label: "builder", GeneratedKeys: &two, EnrollmentDelegation: given}}
	m = press(t, m, "a")
	if m.viewState != ViewAgentEnrollmentConfirm {
		t.Fatalf("a on an agent's request left view %v", m.viewState)
	}
	return m
}

// The confirmation fits the smallest window, in the TUI and standalone
// under the tallest status bar, with the most keys a listing names, every
// label hostile, a refusal's line and the agent_changes mode's row: each
// key's label is quoted in ASCII on a row of its own, the keys scroll a
// page at a time, and the buttons stay in view, as does the approval in
// flight.
func TestAgentConfirmationFitsTheSmallestWindow(t *testing.T) {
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
			m := window(confirmFromClients(t, nil, manyGivenKeys()))
			m.agentEnrollment.label = hostileKeyLabel
			m.agentEnrollment.refused = true
			view := requireFits(t, m, MinWidth, MinHeight)
			for _, want := range []string{"Fingerprint: " + confirmAgent, "Role: agent", "The signer refused",
				"Role: agent, changes applied without your review (agent_changes direct)", "KEY00", "listed; up/down to scroll", "and 7 more not listed", "CANCEL", "APPROVE"} {
				if !strings.Contains(view, want) {
					t.Fatalf("the confirmation lacks %q:\n%s", want, view)
				}
			}
			for _, line := range strings.Split(view, "\n") {
				if strings.Contains(line, "\x1b") || strings.ContainsRune(line, '\u202e') {
					t.Fatalf("a label reached the screen raw: %q", line)
				}
				if strings.Contains(line, "FAKEFAKE") && !strings.Contains(line, `label "`) && !strings.Contains(line, `Label: "`) {
					t.Fatalf("a label drew a row of its own: %q", line)
				}
			}
			for range 70 {
				m = press(t, m, "down")
			}
			if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "KEY63") || !strings.Contains(view, "of 64 listed") {
				t.Fatalf("scrolling does not reach the last key:\n%s", view)
			}
			m.agentEnrollment.requestID = "approve-agent-1"
			if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "Approving...") {
				t.Fatalf("the approval in flight is not in view:\n%s", view)
			}
		})
	}
}

// A refusal for what the approval gives keeps the confirmation open, now
// showing what it gives and saying why, with Cancel focused; its APPROVE
// sends the refusal's digest, and a success returns to the Enrolled
// Clients screen with the outcome on its status line.
func TestARefusalForWhatItGivesShowsWhatItGivesNow(t *testing.T) {
	armImmediately(t)
	client, written := wireClient(t)
	m := confirmFromClients(t, client, twoGivenKeys())
	next, cmd := m.handleKeyPress(browserKey("y"))
	m = next.(Model)
	if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != "DIGEST" || sent.ID != m.agentEnrollment.requestID {
		t.Fatalf("sent %+v, want the listing's digest under the confirmation's request", sent)
	}
	for _, key := range []string{"n", "y", "enter"} {
		if next, cmd := m.handleKeyPress(browserKey(key)); cmd != nil || next.(Model).viewState != ViewAgentEnrollmentConfirm {
			t.Fatalf("%s left the confirmation, or sent, while its approval was in flight", key)
		}
	}

	now := protocol.EnrollmentDelegation{
		Delegated:    append(twoGivenKeys().Delegated, protocol.EnrollmentKey{Selector: "RESTOREDRESTOREDRESTOREDRESTOREDRESTOREDRESTOREDRESTORED00", KeyType: "native.ed25519"}),
		AgentChanges: "direct", DelegationDigest: "NOW",
	}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Code: protocol.ResultCodeEnrollmentDelegationMismatch,
		Error: "differ", Fingerprint: confirmAgent, Delegation: now})
	view := requireFits(t, m, 80, 24)
	if m.viewState != ViewAgentEnrollmentConfirm || m.agentEnrollment.focus != 0 || !strings.Contains(view, "RESTORED") ||
		!strings.Contains(view, "agent_changes direct") || !strings.Contains(view, "The signer refused: the approval gives what is shown now") {
		t.Fatalf("the refusal left view %v, focus %d:\n%s", m.viewState, m.agentEnrollment.focus, view)
	}
	// An announcement of the request meanwhile does not cover the
	// confirmation with its popup.
	m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-" + confirmAgent, SSHFingerprint: confirmAgent, Role: "agent"}})
	if m.viewState != ViewAgentEnrollmentConfirm {
		t.Fatalf("the request's announcement covered its confirmation: view %v", m.viewState)
	}

	// The wire client reads one line; the second approval goes on another.
	m.adminClient, written = wireClient(t)
	next, cmd = m.handleKeyPress(browserKey("y"))
	m = next.(Model)
	if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != "NOW" {
		t.Fatalf("sent %+v, want the refusal's digest", sent)
	}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Success: true, Fingerprint: confirmAgent, Label: "builder", Delegation: now})
	if m.viewState != ViewEnrolledClients || !strings.Contains(m.clients.status, "Enrolled "+confirmAgent) || m.agentEnrollment.fingerprint != "" {
		t.Fatalf("the approval left view %v, status %q", m.viewState, m.clients.status)
	}
}

// Any other refusal closes the confirmation and is reported where it
// returns to.
func TestAnotherRefusalClosesTheConfirmation(t *testing.T) {
	armImmediately(t)
	client, written := wireClient(t)
	m := confirmFromClients(t, client, twoGivenKeys())
	next, cmd := m.handleKeyPress(browserKey("y"))
	m = next.(Model)
	written(cmd)
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Code: protocol.ErrCodeSignerLocked,
		Error: "the signer is locked", Fingerprint: confirmAgent})
	if m.viewState != ViewEnrolledClients || !strings.Contains(m.clients.status, "Approval of "+confirmAgent+" failed: the signer is locked") {
		t.Fatalf("the refusal left view %v, status %q", m.viewState, m.clients.status)
	}
}

// Cancel leaves the request waiting: it returns to where it was opened,
// sends nothing, and the request's next announcement raises its popup. A
// confirmation opened while the keys could not be read says so and sends
// no digest.
func TestCancellingTheConfirmationLeavesTheRequestWaiting(t *testing.T) {
	armImmediately(t)
	m := confirmFromClients(t, nil, twoGivenKeys())
	next, cmd := m.handleKeyPress(browserKey("esc"))
	m = next.(Model)
	if cmd != nil || m.viewState != ViewEnrolledClients {
		t.Fatalf("cancel sent %v or left view %v", cmd, m.viewState)
	}
	m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "agent"}})
	if m.viewState != ViewClientEnrollmentPopup {
		t.Fatalf("the cancelled request's announcement was not shown: view %v", m.viewState)
	}

	client, written := wireClient(t)
	m = Model{viewState: ViewKeyList, connectionState: ConnectionConnected, width: 80, height: 24, adminClient: client}
	m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "agent"}})
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "What it gives could not be read while the signer was locked;") || strings.Contains(view, "agent_changes") {
		t.Fatalf("the confirmation does not say what it gives was not read:\n%s", view)
	}
	_, cmd = m.handleKeyPress(browserKey("y"))
	if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != "" || sent.Role != "agent" {
		t.Fatalf("sent %+v, want an agent approval with no digest", sent)
	}
}

// A refusal for what the approval gives puts the focus back on Cancel, as
// the confirmation opens: an Enter meant for the approval that was refused
// does not confirm what the confirmation shows now.
func TestARefusalPutsTheFocusBackOnCancel(t *testing.T) {
	armImmediately(t)
	client, written := wireClient(t)
	m := confirmFromClients(t, client, twoGivenKeys())
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyTab})
	if m.agentEnrollment.focus != 1 {
		t.Fatalf("tab left the focus on %d, want APPROVE", m.agentEnrollment.focus)
	}
	next, cmd := m.handleKeyPress(browserKey("enter"))
	m = next.(Model)
	if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != "DIGEST" {
		t.Fatalf("enter on APPROVE sent %+v, want the listing's digest", sent)
	}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Code: protocol.ResultCodeEnrollmentDelegationMismatch,
		Error: "differ", Fingerprint: confirmAgent, Delegation: protocol.EnrollmentDelegation{AgentChanges: "direct", DelegationDigest: "NOW"}})
	if m.viewState != ViewAgentEnrollmentConfirm || m.agentEnrollment.focus != 0 {
		t.Fatalf("the refusal left view %v, focus %d, want the confirmation with Cancel focused", m.viewState, m.agentEnrollment.focus)
	}
	next, cmd = m.handleKeyPress(browserKey("enter"))
	if cmd != nil || next.(Model).viewState == ViewAgentEnrollmentConfirm {
		t.Fatalf("enter after the refusal sent an approval or kept the confirmation (view %v)", next.(Model).viewState)
	}
}

// Under direct the confirmation's role row is drawn as a warning, since the
// agent's changes then apply without the operator's review; under review it
// is not.
func TestUnderDirectTheRoleRowIsAWarning(t *testing.T) {
	// The style only shows under a colour profile, which is the whole
	// process's: no test in this package may run in parallel with this one.
	profile := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.TrueColor)
	defer lipgloss.SetColorProfile(profile)

	direct := termsafe.Field("Role: ", "agent, changes applied without your review (agent_changes direct)", 80)
	if got, want := agentRoleRow(adminproto.AgentChangesDirect, false, 80), warningStyle.Render(direct); got != want || got == direct {
		t.Fatalf("role row under direct = %q, want the warning %q", got, want)
	}
	review := termsafe.Field("Role: ", "agent, changes held for your review (agent_changes review)", 80)
	if got := agentRoleRow(adminproto.AgentChangesReview, false, 80); got != review {
		t.Fatalf("role row under review = %q, want the plain %q", got, review)
	}
}

// While agent_changes is not saved, the signer refuses an agent's approval,
// so the confirmation's role row says so as a warning, under either mode,
// and the request's popup and the Enrolled Clients list mark the mode not
// saved; each fits the smallest window with the tallest status bar.
func TestAnUnsavedModeIsShownBeforeTheApproval(t *testing.T) {
	profile := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.TrueColor)
	defer lipgloss.SetColorProfile(profile)
	for _, mode := range []string{adminproto.AgentChangesReview, adminproto.AgentChangesDirect} {
		text := termsafe.Field("Role: ", "agent, agent_changes "+mode+" not saved; save it in Settings first", 80)
		if got := agentRoleRow(mode, true, 80); got != warningStyle.Render(text) || got == text {
			t.Fatalf("role row under %s not saved = %q", mode, got)
		}
	}

	given := manyGivenKeys()
	given.AgentChanges, given.AgentChangesUnsaved = adminproto.AgentChangesReview, true
	m := confirmFromClients(t, nil, given)
	m.standalone = true
	m.notificationsLost = 2
	m.signerWarnings = []string{strings.Repeat("rotating alert ", 8), strings.Repeat("second alert ", 8)}
	m.lastError = strings.Repeat("an error on the status bar ", 8)
	m = sizedForTest(t, m, MinWidth, MinHeight)
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "Role: agent, agent_changes review not saved; save it in Settings first") ||
		!strings.Contains(view, "APPROVE") {
		t.Fatalf("the confirmation under review not saved:\n%s", view)
	}

	none := 0
	m = Model{viewState: ViewKeyList, connectionState: ConnectionConnected, width: MinWidth, height: MinHeight}
	m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{
		ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "agent", GeneratedKeys: &none,
		Delegation: protocol.EnrollmentDelegation{AgentChanges: "review", AgentChangesUnsaved: true, DelegationDigest: "REVIEW"}}})
	if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, "no aplane key, agent_changes review (not saved)") {
		t.Fatalf("the popup does not mark the mode not saved:\n%s", view)
	}
}

// Every agent's confirmation shows the agent_changes mode it enrolls the
// agent under and what that does with the agent's changes, an agent given
// no key included, and sends the digest of the mode: from the popup and
// from the Enrolled Clients list. Under direct it says the changes apply
// without the operator's review. A refusal after the mode changed shows the
// mode now, and confirming it sends the refusal's digest.
func TestTheConfirmationShowsTheModeForEveryAgent(t *testing.T) {
	armImmediately(t)
	underDirect := protocol.EnrollmentDelegation{AgentChanges: "direct", DelegationDigest: "DIRECT"}
	client, written := wireClient(t)
	m := Model{viewState: ViewKeyList, connectionState: ConnectionConnected, width: 80, height: 24, adminClient: client}
	none := 0
	m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{
		ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "agent", GeneratedKeys: &none, Delegation: underDirect}})
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "no aplane key, agent_changes direct") {
		t.Fatalf("the popup of an agent given no key does not name the mode:\n%s", view)
	}
	m = updateModel(t, m, typed("y"))
	view := requireFits(t, m, 80, 24)
	if m.viewState != ViewAgentEnrollmentConfirm || !strings.Contains(view, "Role: agent, changes applied without your review (agent_changes direct)") ||
		!strings.Contains(view, "Gives this agent no aplane key.") {
		t.Fatalf("the confirmation of an agent given no key under direct (view %v):\n%s", m.viewState, view)
	}
	next, cmd := m.handleKeyPress(browserKey("y"))
	m = next.(Model)
	if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != "DIRECT" || sent.Role != "agent" {
		t.Fatalf("sent %+v, want the digest of direct", sent)
	}

	underReview := protocol.EnrollmentDelegation{AgentChanges: "review", DelegationDigest: "REVIEW"}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Code: protocol.ResultCodeEnrollmentDelegationMismatch,
		Error: "differ", Fingerprint: confirmAgent, Delegation: underReview})
	view = requireFits(t, m, 80, 24)
	if m.viewState != ViewAgentEnrollmentConfirm || !strings.Contains(view, "The signer refused") ||
		!strings.Contains(view, "Role: agent, changes held for your review (agent_changes review)") || strings.Contains(view, "without your review") {
		t.Fatalf("the refusal after a switch to review (view %v):\n%s", m.viewState, view)
	}
	m.adminClient, written = wireClient(t)
	_, cmd = m.handleKeyPress(browserKey("y"))
	if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != "REVIEW" {
		t.Fatalf("sent %+v, want the refusal's digest", sent)
	}

	client, written = wireClient(t)
	m = confirmFromClients(t, client, underDirect)
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "Role: agent, changes applied without your review (agent_changes direct)") {
		t.Fatalf("the confirmation from the list does not name the mode:\n%s", view)
	}
	_, cmd = m.handleKeyPress(browserKey("y"))
	if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != "DIRECT" {
		t.Fatalf("sent %+v from the list, want the digest of direct", sent)
	}
}

func typed(key string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)} }

// agentAnnounced is the announcement of agent id's request, whose approval
// gives it one key under review; with given false, it gives it none, under
// review all the same.
func agentAnnounced(id string, given bool) ClientEnrollmentRequestReceivedMsg {
	count := 0
	delegation := protocol.EnrollmentDelegation{AgentChanges: "review", DelegationDigest: "DIGEST-" + id}
	if given {
		count = 1
		delegation.Delegated = []protocol.EnrollmentKey{{Selector: "KEY" + strings.Repeat(id, 55), KeyType: "native.ed25519"}}
	}
	return ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{
		ID: "enroll-" + id, SSHFingerprint: "SHA256:agent" + id, Role: "agent", GeneratedKeys: &count, Delegation: delegation,
	}}
}

// One confirmation at a time: while an agent's confirmation is open, no
// enrollment popup is raised over it. The requests waiting behind its popup,
// and those announced meanwhile, wait unshown, and none is dropped: the
// next appears when the confirmation closes, whether its approval was
// confirmed, cancelled, or refused for another cause than what it gives.
func TestRequestsWaitBehindTheConfirmation(t *testing.T) {
	armImmediately(t)
	client, written := wireClient(t)
	m := approvalTestModel(ViewKeyList)
	m.adminClient = client
	m = updateModel(t, m, agentAnnounced("A", true))
	m = updateModel(t, m, agentAnnounced("B", true))
	m = updateModel(t, m, typed("y"))
	waiting := func(what, fingerprint string) {
		t.Helper()
		if m.viewState != ViewAgentEnrollmentConfirm || m.agentEnrollment.fingerprint != fingerprint {
			t.Fatalf("%s: view %v, confirmation %q, want %s's confirmation", what, m.viewState, m.agentEnrollment.fingerprint, fingerprint)
		}
	}
	popupFor := func(what, id string) {
		t.Helper()
		if m.viewState != ViewClientEnrollmentPopup || m.enrollmentApproval.request == nil || m.enrollmentApproval.request.ID != id {
			t.Fatalf("%s: view %v, popup %+v, want %s's popup", what, m.viewState, m.enrollmentApproval.request, id)
		}
	}
	waiting("A's APPROVE", "SHA256:agentA")
	m = updateModel(t, m, agentAnnounced("B", true))
	m = updateModel(t, m, agentAnnounced("C", false))
	waiting("B and C announced", "SHA256:agentA")

	// The y meant for a popup confirms A, the agent on screen.
	next, cmd := m.Update(typed("y"))
	m = next.(Model)
	if sent := sentApprovalMessage(t, written, cmd); sent.Fingerprint != "SHA256:agentA" || sent.DelegationDigest != "DIGEST-A" {
		t.Fatalf("sent %+v, want A's approval", sent)
	}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Success: true, Fingerprint: "SHA256:agentA"})
	popupFor("A confirmed", "enroll-B")

	m = updateModel(t, m, typed("y"))
	waiting("B's APPROVE", "SHA256:agentB")
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	popupFor("B cancelled", "enroll-C")

	m = updateModel(t, m, typed("y"))
	waiting("C's APPROVE", "SHA256:agentC")
	if view := requireFits(t, m, 100, 40); !strings.Contains(view, "Gives this agent no aplane key.") ||
		!strings.Contains(view, "Role: agent, changes held for your review (agent_changes review)") {
		t.Fatalf("the confirmation of an agent given no key:\n%s", view)
	}
	m = updateModel(t, m, agentAnnounced("D", true))
	m.adminClient, written = wireClient(t)
	next, cmd = m.Update(typed("y"))
	m = next.(Model)
	if sent := sentApprovalMessage(t, written, cmd); sent.Fingerprint != "SHA256:agentC" || sent.DelegationDigest != "DIGEST-C" {
		t.Fatalf("sent %+v, want C's approval with the digest of its mode", sent)
	}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Code: protocol.ErrCodeInvalidRequest,
		Error: "no enrollment request is waiting", Fingerprint: "SHA256:agentC"})
	popupFor("C refused", "enroll-D")
	m = updateModel(t, m, typed("n"))
	if m.viewState != ViewKeyList || m.agentEnrollment.fingerprint != "" {
		t.Fatalf("answering the last request left view %v, confirmation %q", m.viewState, m.agentEnrollment.fingerprint)
	}

	// B, cancelled, still waits in the signer, and its next announcement
	// shows it.
	m = updateModel(t, m, agentAnnounced("B", true))
	popupFor("B announced again", "enroll-B")
}

// A key that confirms, y or Enter on APPROVE, waits approvalArmDelay after
// what the confirmation shows came into view, as a popup's approval does:
// after it opens, and after a refusal replaces what it gives. Nothing is
// raised over it: a signing request waits behind it and arms when it comes
// up. A y that opened it from the popup does not confirm it at once, and
// nothing confirms keys the operator has not had in view for the delay.
func TestTheConfirmationArmsWhenWhatItShowsComesIntoView(t *testing.T) {
	clock := stoppedClock(t)
	client, written := wireClient(t)
	m := Model{viewState: ViewKeyList, connectionState: ConnectionConnected, width: 80, height: 24, adminClient: client}
	two := 2
	m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{
		ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "agent", GeneratedKeys: &two, Delegation: twoGivenKeys()}})
	*clock = clock.Add(approvalArmDelay)
	m = updateModel(t, m, typed("y"))
	if m.viewState != ViewAgentEnrollmentConfirm {
		t.Fatalf("the popup's APPROVE left view %v", m.viewState)
	}
	unarmed := func(what string) {
		t.Helper()
		if m.agentEnrollment.focus == 0 {
			m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyTab})
		}
		for _, key := range []tea.KeyMsg{typed("y"), typed("Y"), {Type: tea.KeyEnter}} {
			m.lastNotice = ""
			m = updateModel(t, m, key)
			if m.agentEnrollment.requestID != "" || m.viewState != ViewAgentEnrollmentConfirm || m.lastNotice != "One moment..." {
				t.Fatalf("%s: %q was taken: in flight %q, view %v, notice %q", what, key, m.agentEnrollment.requestID, m.viewState, m.lastNotice)
			}
		}
		*clock = clock.Add(approvalArmDelay - time.Nanosecond)
		if m = updateModel(t, m, typed("y")); m.agentEnrollment.requestID != "" {
			t.Fatalf("%s: y was taken before the delay had passed", what)
		}
		*clock = clock.Add(time.Nanosecond)
	}
	confirmed := func(what, digest string) {
		t.Helper()
		next, cmd := m.Update(typed("y"))
		m = next.(Model)
		if sent := sentApprovalMessage(t, written, cmd); sent.DelegationDigest != digest {
			t.Fatalf("%s: sent %+v, want digest %s", what, sent, digest)
		}
	}

	unarmed("opened from the popup")
	confirmed("opened from the popup", "DIGEST")

	now := protocol.EnrollmentDelegation{
		Delegated:    []protocol.EnrollmentKey{{Selector: "OTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHE", KeyType: "native.falcon1024"}},
		AgentChanges: "direct", DelegationDigest: "NOW",
	}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Code: protocol.ResultCodeEnrollmentDelegationMismatch,
		Error: "differ", Fingerprint: confirmAgent, Delegation: now})
	unarmed("a refusal replaced what it gives")

	m = updateModel(t, m, SignRequestReceivedMsg{Request: signRequest("sign-1")})
	if m.viewState != ViewAgentEnrollmentConfirm || m.signing.request == nil {
		t.Fatalf("the signing request did not wait behind the confirmation: view %v", m.viewState)
	}
	m.adminClient, written = wireClient(t)
	confirmed("a signing request waiting behind it", "NOW")
	*clock = clock.Add(time.Second)
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: m.agentEnrollment.requestID, Success: true, Fingerprint: confirmAgent})
	if m.viewState != ViewSigningPopup || !m.signing.shownAt.Equal(*clock) || m.agentEnrollment.fingerprint != "" {
		t.Fatalf("the reply left view %v, the signing popup shown at %v (now %v), confirmation %q",
			m.viewState, m.signing.shownAt, *clock, m.agentEnrollment.fingerprint)
	}

	// Opened from the Enrolled Clients list, it arms the same way.
	m = confirmFromClients(t, nil, twoGivenKeys())
	unarmed("opened from the list")
}

// Recovery closes the confirmation, as a lock and a session's end do: the
// signer refuses an agent's approval in recovery. Every way into recovery
// closes it: the signer's status, and a result that finds the signer
// recovery-blocked, which shows its cause. The request is left waiting,
// and its next announcement raises its popup.
func TestRecoveryClosesTheConfirmation(t *testing.T) {
	armImmediately(t)
	for _, entry := range []struct {
		name  string
		msg   tea.Msg
		view  ViewState
		cause string
	}{
		{"status", SignerStatusMsg{State: "recovery"}, ViewStoreRecovery, ""},
		{"reconcile failure", ReconcileStoreResultMsg{Result: ReconcileStoreResultMessage{Error: "reload failed"}}, ViewStoreRecovery, "reload failed"},
		{"rollback failure", RollbackRestoreResultMsg{Result: RollbackRestoreResultMessage{
			Code: protocol.ResultCodeRestoreRollbackFailed, Error: "rollback failed"}}, ViewStoreRecovery, "rollback failed"},
		{"restore failure", RestoreBackupResultMsg{Result: RestoreBackupResultMessage{
			Code: protocol.ResultCodeRecoveryBlocked, Error: "recovery blocked"}}, ViewRestoreDisplay, ""},
	} {
		t.Run(entry.name, func(t *testing.T) {
			m := confirmFromClients(t, nil, twoGivenKeys())
			m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
			m = updateModel(t, m, entry.msg)
			if m.viewState != entry.view || m.signerState != signerRuntimeRecovery || m.restore.recoveryError != entry.cause ||
				m.agentEnrollment.fingerprint != "" || m.enrollmentAnswerInFlight(confirmAgent) {
				t.Fatalf("recovery left view %v, state %v, cause %q, confirmation %+v, answering %v",
					m.viewState, m.signerState, m.restore.recoveryError, m.agentEnrollment, m.enrollmentApproval.answering)
			}
			m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "agent"}})
			if m.viewState != ViewClientEnrollmentPopup {
				t.Fatalf("the request's announcement in recovery was not shown: view %v", m.viewState)
			}
		})
	}
}

// The confirmation is an approval view: an operation's reply that arrives
// while it is open goes to the screen under it, as under a popup, and
// closing the confirmation shows that screen with the reply applied, never
// the progress screen still waiting for it.
func TestAReplyUnderTheConfirmationReachesTheScreenUnderIt(t *testing.T) {
	for _, reply := range []struct {
		name string
		msg  func(id string) tea.Msg
		view ViewState
	}{
		{"success", func(id string) tea.Msg {
			return GenerateResultMsg{ID: id, Success: true, Address: "ADDR", KeyType: "native.ed25519"}
		}, ViewGenerateDisplay},
		{"failure", func(id string) tea.Msg { return GenerateResultMsg{ID: id, Error: "TEAL compile timed out"} }, ViewGenerateForm},
	} {
		t.Run(reply.name, func(t *testing.T) {
			armImmediately(t)
			m := approvalTestModel(ViewGenerateForm)
			id := m.beginOperation(ViewGenerating)
			m = updateModel(t, m, agentAnnounced("A", true))
			m = updateModel(t, m, typed("y"))
			if m.viewState != ViewAgentEnrollmentConfirm || m.screenUnderApproval() != ViewGenerating {
				t.Fatalf("APPROVE left view %v over %v, want A's confirmation over the progress screen", m.viewState, m.screenUnderApproval())
			}
			m = updateModel(t, m, reply.msg(id))
			if m.viewState != ViewAgentEnrollmentConfirm || m.screenUnderApproval() != reply.view || m.operation.id != "" {
				t.Fatalf("the reply left view %v over %v, operation %q; want the confirmation over %v",
					m.viewState, m.screenUnderApproval(), m.operation.id, reply.view)
			}
			m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
			if m.viewState != reply.view {
				t.Fatalf("cancelling the confirmation left view %v, want %v", m.viewState, reply.view)
			}
		})
	}
}

// A result whose handler picks the screen picks the one under the
// confirmation, which stays in view over it with its state, and closes
// onto it, raising the request that waited behind it.
func TestAResultThatPicksTheScreenKeepsTheConfirmationOnTop(t *testing.T) {
	armImmediately(t)
	m := approvalTestModel(ViewRestoring)
	m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
	m = updateModel(t, m, agentAnnounced("A", true))
	m = updateModel(t, m, agentAnnounced("B", true))
	m = updateModel(t, m, typed("y"))
	m = updateModel(t, m, RestoreBackupResultMsg{Result: RestoreBackupResultMessage{Success: true}})
	if m.viewState != ViewAgentEnrollmentConfirm || m.agentEnrollment.fingerprint != "SHA256:agentA" || m.screenUnderApproval() != ViewRestoreDisplay {
		t.Fatalf("the restore's result left view %v over %v, confirmation %q; want A's confirmation over the result",
			m.viewState, m.screenUnderApproval(), m.agentEnrollment.fingerprint)
	}
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.viewState != ViewClientEnrollmentPopup || m.enrollmentApproval.request == nil || m.enrollmentApproval.request.ID != "enroll-B" ||
		m.enrollmentAnswerInFlight("SHA256:agentA") {
		t.Fatalf("cancelling A's confirmation left view %v, popup %+v, answering %v; want B's popup", m.viewState, m.enrollmentApproval.request, m.enrollmentApproval.answering)
	}
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.viewState != ViewRestoreDisplay {
		t.Fatalf("deferring B left view %v, want the restore's result", m.viewState)
	}
}

// An untyped failure of an answer, the signer's error or a send that
// failed, is its result: an agent's confirmation stops waiting and closes,
// and every answer, from the confirmation, the popup or the list, is
// settled and its failure reported, so the request's next announcement
// raises its popup.
func TestAnUntypedFailureSettlesTheAnswer(t *testing.T) {
	armImmediately(t)
	clientRequest := ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "client"}}
	answers := map[string]struct {
		answer func(t *testing.T) (Model, tea.Cmd)
		view   ViewState
		status func(m Model) string
	}{
		"an agent's confirmation": {func(t *testing.T) (Model, tea.Cmd) {
			next, cmd := confirmFromClients(t, nil, twoGivenKeys()).handleKeyPress(typed("y"))
			return next.(Model), cmd
		}, ViewEnrolledClients, func(m Model) string { return m.clients.status }},
		"a client's popup": {func(t *testing.T) (Model, tea.Cmd) {
			m := updateModel(t, approvalTestModel(ViewKeyList), clientRequest)
			next, cmd := m.handleKeyPress(typed("y"))
			return next.(Model), cmd
		}, ViewKeyList, func(m Model) string { return m.lastWarning }},
		"a rejection from the list": {func(t *testing.T) (Model, tea.Cmd) {
			m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24}
			m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: confirmAgent, Role: "client"}}
			next, cmd := m.handleKeyPress(typed("x"))
			return next.(Model), cmd
		}, ViewEnrolledClients, func(m Model) string { return m.clients.status }},
	}
	failures := map[string]func(t *testing.T, id string, cmd tea.Cmd) tea.Msg{
		"the signer's error": func(_ *testing.T, id string, _ tea.Cmd) tea.Msg {
			return ErrorMsg{ID: id, Error: errors.New("signer node is fail-closed")}
		},
		// With no connection the send fails, naming the answer.
		"a failed send": func(t *testing.T, _ string, cmd tea.Cmd) tea.Msg {
			if cmd == nil {
				t.Fatal("nothing was sent")
			}
			return cmd()
		},
	}
	for answerName, kind := range answers {
		for failureName, failure := range failures {
			t.Run(answerName+", "+failureName, func(t *testing.T) {
				m, cmd := kind.answer(t)
				if len(m.enrollmentApproval.answering) != 1 || m.enrollmentApproval.answering[0].id == "" {
					t.Fatalf("the answer is not in flight under an id: %+v", m.enrollmentApproval.answering)
				}
				// A failure of another request is that request's: it settles
				// nothing here and is reported as itself.
				other := updateModel(t, m, ErrorMsg{ID: "list-keys-1", Error: errors.New("authorization denied")})
				if !other.enrollmentAnswerInFlight(confirmAgent) || other.agentEnrollment.requestID != m.agentEnrollment.requestID ||
					other.lastError != "authorization denied" || other.clients.status != m.clients.status || other.lastWarning != m.lastWarning {
					t.Fatalf("an error for another request was taken as the answer's: answering %v, confirmation %+v, error %q, status %q, warning %q",
						other.enrollmentApproval.answering, other.agentEnrollment, other.lastError, other.clients.status, other.lastWarning)
				}
				failed := failure(t, m.enrollmentApproval.answering[0].id, cmd)
				if sent, ok := failed.(sendFailedMsg); ok && sent.ID != m.enrollmentApproval.answering[0].id {
					t.Fatalf("the failed send names %q, not the answer", sent.ID)
				}
				m = updateModel(t, m, failed)
				if m.viewState != kind.view || m.agentEnrollment.fingerprint != "" || m.enrollmentAnswerInFlight(confirmAgent) {
					t.Fatalf("the failure left view %v, confirmation %+v, answering %v", m.viewState, m.agentEnrollment, m.enrollmentApproval.answering)
				}
				if status := kind.status(m); !strings.Contains(status, "failed") {
					t.Fatalf("the failure was reported as %q", status)
				}
				m = updateModel(t, m, clientRequest)
				if m.enrollmentApproval.request == nil || m.viewState != ViewClientEnrollmentPopup {
					t.Fatalf("the request announced again was not shown: view %v", m.viewState)
				}
			})
		}
	}
}

// No reply settles an answer sent on an admin session that has ended, so
// none is left marked as being answered: the request's announcement at the
// next login raises its popup, an agent's approval or a client's.
func TestAnAnswerInFlightWhenTheSessionEndsIsForgotten(t *testing.T) {
	armImmediately(t)
	for name, answer := range map[string]func(t *testing.T, client *IPCClient) (Model, tea.Cmd){
		"agent": func(t *testing.T, client *IPCClient) (Model, tea.Cmd) {
			next, cmd := confirmFromClients(t, client, twoGivenKeys()).handleKeyPress(browserKey("y"))
			return next.(Model), cmd
		},
		"client": func(t *testing.T, client *IPCClient) (Model, tea.Cmd) {
			m := approvalTestModel(ViewKeyList)
			m.adminClient = client
			m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "client"}})
			next, cmd := m.Update(typed("y"))
			return next.(Model), cmd
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, written := wireClient(t)
			m, cmd := answer(t, client)
			if sent := sentApprovalMessage(t, written, cmd); sent.Role != name || !m.enrollmentAnswerInFlight(confirmAgent) {
				t.Fatalf("sent %+v, answering %v", sent, m.enrollmentApproval.answering)
			}
			m = updateModel(t, m, DisconnectedMsg{})
			if m.enrollmentAnswerInFlight(confirmAgent) {
				t.Fatalf("the ended session left the answer in flight: %v", m.enrollmentApproval.answering)
			}
			m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-1", SSHFingerprint: confirmAgent, Role: auth.Role(name)}})
			if m.enrollmentApproval.request == nil || m.enrollmentApproval.request.SSHFingerprint != confirmAgent {
				t.Fatalf("the request announced at the next login was not shown: popup %+v", m.enrollmentApproval.request)
			}
		})
	}
}

// An admin session that ends closes the confirmation, back to the screen
// it was opened from, and leaves the request waiting, to be announced
// again at the next login.
func TestAnEndedSessionClosesTheConfirmation(t *testing.T) {
	for name, msg := range map[string]tea.Msg{
		"disconnected": DisconnectedMsg{},
		"reconnecting": ReconnectingMsg{},
		"displaced":    DisplacedMsg{Reason: "another apadmin"},
	} {
		t.Run(name, func(t *testing.T) {
			next, _ := confirmFromClients(t, nil, twoGivenKeys()).Update(msg)
			m := next.(Model)
			if m.viewState != ViewEnrolledClients || m.agentEnrollment.fingerprint != "" || m.enrollmentAnswerInFlight(confirmAgent) {
				t.Fatalf("the session's end left view %v, confirmation %+v, answering %v", m.viewState, m.agentEnrollment, m.enrollmentApproval.answering)
			}
		})
	}
}

// A lock closes the confirmation and leaves the request waiting, to be
// shown again.
func TestALockClosesTheConfirmation(t *testing.T) {
	m := confirmFromClients(t, nil, twoGivenKeys())
	m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
	m.applySignerLockedState()
	if m.viewState != ViewUnlock || m.agentEnrollment.fingerprint != "" || m.enrollmentAnswerInFlight(confirmAgent) {
		t.Fatalf("the lock left view %v, confirmation %+v, answering %v", m.viewState, m.agentEnrollment, m.enrollmentApproval.answering)
	}
}

// Every reply settles only the answer its request ID names: two answers to
// one request, each by its own reply, and a late reply to an approval that a
// lock left in flight does not settle a newer approval of the same agent,
// whose untyped failure then closes its confirmation.
func TestAReplySettlesOnlyTheAnswerItNames(t *testing.T) {
	armImmediately(t)
	t.Run("two answers to one request", func(t *testing.T) {
		m := Model{viewState: ViewEnrolledClients, connectionState: ConnectionConnected, width: 80, height: 24}
		m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: confirmAgent, Role: "client"}}
		m = press(t, m, "a", "x")
		if len(m.enrollmentApproval.answering) != 2 {
			t.Fatalf("answers in flight = %+v, want the approval and the rejection", m.enrollmentApproval.answering)
		}
		approved, rejected := m.enrollmentApproval.answering[0], m.enrollmentApproval.answering[1]
		m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: approved.id, Success: true, Fingerprint: confirmAgent})
		if got := m.enrollmentApproval.answering; len(got) != 1 || got[0].id != rejected.id {
			t.Fatalf("the approval's result left %+v, want the rejection in flight", got)
		}
		m = updateModel(t, m, RejectEnrollmentResultMsg{ID: "reject-from-another-session", Error: "no waiting request", Fingerprint: confirmAgent})
		if got := m.enrollmentApproval.answering; len(got) != 1 || !strings.Contains(m.clients.status, "Rejection of") {
			t.Fatalf("a reply naming no recorded answer settled %+v or was not reported (%q)", got, m.clients.status)
		}
		m = updateModel(t, m, RejectEnrollmentResultMsg{ID: rejected.id, Error: "no waiting request", Fingerprint: confirmAgent})
		if got := m.enrollmentApproval.answering; len(got) != 0 {
			t.Fatalf("the rejection's result left %+v in flight", got)
		}
	})
	t.Run("a late reply to an earlier approval", func(t *testing.T) {
		m := confirmFromClients(t, nil, twoGivenKeys())
		m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
		m = press(t, m, "y")
		first := m.agentEnrollment.requestID
		m = updateModel(t, m, SignerStatusMsg{State: "locked"})
		m = updateModel(t, m, SignerStatusMsg{State: "unlocked"})
		two := 2
		m.viewState = ViewEnrolledClients
		m.clients.pending = []protocol.PendingEnrollmentInfo{{Fingerprint: confirmAgent, Role: "agent", GeneratedKeys: &two, EnrollmentDelegation: twoGivenKeys()}}
		m = press(t, m, "a", "y")
		second := m.agentEnrollment.requestID
		if first == "" || second == "" || second == first {
			t.Fatalf("approvals sent %q then %q", first, second)
		}
		m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: first, Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked", Fingerprint: confirmAgent})
		if got := m.enrollmentApproval.answering; m.viewState != ViewAgentEnrollmentConfirm || m.agentEnrollment.requestID != second ||
			len(got) != 1 || got[0].id != second || !strings.Contains(m.clients.status, "the signer is locked") {
			t.Fatalf("the late reply left view %v, in flight %q, answering %+v, status %q", m.viewState, m.agentEnrollment.requestID, got, m.clients.status)
		}
		m = updateModel(t, m, ErrorMsg{ID: second, Error: errors.New("signer node is fail-closed")})
		if m.viewState != ViewEnrolledClients || m.agentEnrollment.fingerprint != "" || m.enrollmentAnswerInFlight(confirmAgent) {
			t.Fatalf("the newer approval's failure left view %v, confirmation %+v, answering %+v", m.viewState, m.agentEnrollment, m.enrollmentApproval.answering)
		}
	})
}

// A lock or recovery that closes the confirmation, or Esc once its
// approval is sent, leaves the approval in flight: the request is not
// shown again before the reply, which is reported where the operator is.
func TestAClosedConfirmationKeepsItsApprovalInFlight(t *testing.T) {
	armImmediately(t)
	for name, closing := range map[string]tea.Msg{
		"lock":     SignerStatusMsg{State: "locked"},
		"recovery": SignerStatusMsg{State: "recovery"},
		"esc":      tea.KeyMsg{Type: tea.KeyEsc},
	} {
		t.Run(name, func(t *testing.T) {
			m := confirmFromClients(t, nil, twoGivenKeys())
			m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
			m = press(t, m, "y")
			id := m.agentEnrollment.requestID
			m = updateModel(t, m, closing)
			if m.viewState == ViewAgentEnrollmentConfirm || m.agentEnrollment.fingerprint != "" || !m.enrollmentAnswerInFlight(confirmAgent) {
				t.Fatalf("closing left view %v, confirmation %+v, answering %+v", m.viewState, m.agentEnrollment, m.enrollmentApproval.answering)
			}
			announced := updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{ID: "enroll-1", SSHFingerprint: confirmAgent, Role: "agent"}})
			if announced.enrollmentApproval.request != nil {
				t.Fatal("the request was shown again while its approval was in flight")
			}
			m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: id, Code: protocol.ErrCodeSignerLocked, Error: "the signer is locked", Fingerprint: confirmAgent})
			if m.enrollmentAnswerInFlight(confirmAgent) || !strings.Contains(m.lastWarning+m.clients.status, "the signer is locked") {
				t.Fatalf("the late reply left answering %+v, reported %q / %q", m.enrollmentApproval.answering, m.lastWarning, m.clients.status)
			}
		})
	}
}

// Once its approval is sent the confirmation does not hold the screen: its
// other keys are still ignored, but Esc leaves it, a signing request that
// waited behind it comes up, and the approval's reply is reported over
// that popup.
func TestAnApprovalInFlightDoesNotHoldTheScreen(t *testing.T) {
	armImmediately(t)
	m := approvalTestModel(ViewKeyList)
	m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
	m = updateModel(t, m, agentAnnounced("A", true))
	m = updateModel(t, m, typed("y"))
	m = updateModel(t, m, typed("y"))
	id := m.agentEnrollment.requestID
	if id == "" {
		t.Fatal("the approval was not sent")
	}
	if footer := m.viewFooterText(); !strings.Contains(footer, "esc: Leave") {
		t.Fatalf("the footer in flight says %q", footer)
	}
	m = updateModel(t, m, SignRequestReceivedMsg{Request: signRequest("sign-1")})
	for _, key := range []tea.Msg{typed("n"), typed("y"), tea.KeyMsg{Type: tea.KeyEnter}} {
		if m = updateModel(t, m, key); m.viewState != ViewAgentEnrollmentConfirm || m.agentEnrollment.requestID != id {
			t.Fatalf("%v left view %v, in flight %q", key, m.viewState, m.agentEnrollment.requestID)
		}
	}
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.viewState != ViewSigningPopup || m.agentEnrollment.fingerprint != "" || !m.enrollmentAnswerInFlight("SHA256:agentA") {
		t.Fatalf("Esc left view %v, confirmation %+v, answering %+v", m.viewState, m.agentEnrollment, m.enrollmentApproval.answering)
	}
	m = updateModel(t, m, ApproveEnrollmentResultMsg{ID: id, Success: true, Fingerprint: "SHA256:agentA"})
	if m.viewState != ViewSigningPopup || m.enrollmentAnswerInFlight("SHA256:agentA") || !strings.Contains(m.lastNotice, "Enrolled") {
		t.Fatalf("the reply left view %v, answering %+v, notice %q", m.viewState, m.enrollmentApproval.answering, m.lastNotice)
	}
}

// A restore that fails into recovery shows its result, the only place its
// cause shows, even with an approval over it: leaving the popup lands on
// the result, and leaving that opens the recovery screen.
func TestARestoreFailingIntoRecoveryShowsItsResultUnderAPopup(t *testing.T) {
	armImmediately(t)
	m := approvalTestModel(ViewRestoring)
	m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
	m = updateModel(t, m, agentAnnounced("A", true))
	m = updateModel(t, m, agentAnnounced("B", true))
	m = updateModel(t, m, typed("y"))
	m = updateModel(t, m, RestoreBackupResultMsg{Result: RestoreBackupResultMessage{
		Code: protocol.ResultCodeRecoveryBlocked, Error: "the restore's reload entered recovery"}})
	if m.viewState != ViewClientEnrollmentPopup || m.screenUnderApproval() != ViewRestoreDisplay || m.signerState != signerRuntimeRecovery {
		t.Fatalf("the restore's failure left view %v over %v, state %v; want B's popup over its result, in recovery",
			m.viewState, m.screenUnderApproval(), m.signerState)
	}
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.viewState != ViewRestoreDisplay || m.restore.result.Error == "" {
		t.Fatalf("deferring B left view %v, result error %q; want the restore's result", m.viewState, m.restore.result.Error)
	}
	m = updateModel(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.viewState != ViewStoreRecovery {
		t.Fatalf("leaving the restore's result left view %v, want the recovery screen", m.viewState)
	}
}

// A restore's reply after the signer reported it is locked lets the lock
// stand, as a reconcile's and a rollback's do, whatever the reply: the
// unlock screen stays.
func TestARestoreReplyAfterALockLetsTheLockStand(t *testing.T) {
	for name, result := range map[string]RestoreBackupResultMessage{
		"recovery blocked": {Code: protocol.ResultCodeRecoveryBlocked, Error: "entered recovery"},
		"conflict":         {Code: protocol.ResultCodeRestoreConflict, Error: "conflict"},
		"failure":          {Error: "restore failed"},
		"success":          {Success: true},
	} {
		t.Run(name, func(t *testing.T) {
			m := approvalTestModel(ViewRestoring)
			m.signerStatusKnown, m.signerState = true, signerRuntimeUnlocked
			m = updateModel(t, m, SignerStatusMsg{State: "locked"})
			m = updateModel(t, m, RestoreBackupResultMsg{Result: result})
			if m.viewState != ViewUnlock || m.signerState != signerRuntimeLocked || m.restore.recoveryError != result.Error {
				t.Fatalf("the reply moved view to %v, state %v, recorded %q", m.viewState, m.signerState, m.restore.recoveryError)
			}
		})
	}
}

// Both answers' results carry their request's ID from the wire, so each
// settles the answer it names.
func TestEnrollmentAnswerResultsDecodeTheirID(t *testing.T) {
	for msgType, id := range map[string]func(tea.Msg) string{
		protocol.MsgTypeApproveEnrollmentResult: func(msg tea.Msg) string { return msg.(ApproveEnrollmentResultMsg).ID },
		protocol.MsgTypeRejectEnrollmentResult:  func(msg tea.Msg) string { return msg.(RejectEnrollmentResultMsg).ID },
	} {
		raw := []byte(`{"kind":"response","type":"` + msgType + `","id":"answer-1","success":false,"error":"no waiting request","fingerprint":"SHA256:one"}`)
		msg, err := signerMessageDecoders[msgType](raw)
		if err != nil || id(msg) != "answer-1" {
			t.Fatalf("%s decoded as %#v, %v", msgType, msg, err)
		}
	}
}
