// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// agentEnrollmentConfirm is the confirmation every agent's approval opens,
// from the request's popup or the Enrolled Clients list: the agent's full
// fingerprint and role, the agent_changes mode it is enrolled under, and
// the aplane keys the approval gives it, none included, as the request's
// listing or a refusal reported them. The approval it sends carries their
// digest, and the label shown, and the signer refuses it if any of them has
// changed since; what the refusal reports then replaces it here. It is an
// approval view (approval_overlay.go): its state exists only while it is
// on screen, background results go to the screen under it, and it closes
// onto that screen.
type agentEnrollmentConfirm struct {
	fingerprint string
	label       string
	given       protocol.EnrollmentDelegation
	// unread is set when the keys were not read: the signer was locked when
	// the request was listed.
	unread bool
	// refusal says why the signer refused the approval sent from here, for
	// what it gives or for the label, which given or label now shows; empty
	// before any refusal.
	refusal string
	focus   int // 0 = cancel, 1 = approve
	// offset is the first listed key shown: the operator can scroll
	// through every key the listing names.
	offset int
	// shownAt is when what the confirmation shows came into view: when it
	// opened, or a refusal replaced what it gives. Nothing is raised over
	// it meanwhile (keepApprovalOnTop). Approval waits approvalArmDelay
	// after it.
	shownAt time.Time
	// requestID names the approval in flight, empty when none.
	requestID string
}

// openAgentEnrollmentConfirm asks the operator to confirm an agent's
// approval and what it gives, over the screen the operator is on, or the
// one under the popup it is opened from. The request counts as being
// answered while the confirmation is open (enrollmentAnswerInFlight), so
// an announcement of it again does not raise its popup. Only one
// confirmation is open at a time: no enrollment popup is raised over it
// (approvalPending), so none can open another.
func (m Model) openAgentEnrollmentConfirm(fingerprint, label string, given protocol.EnrollmentDelegation, unread bool) Model {
	m.dropQueuedEnrollment(fingerprint)
	m.agentEnrollment = agentEnrollmentConfirm{
		fingerprint: fingerprint, label: label, given: given, unread: unread, shownAt: signingNow(),
	}
	if !isApprovalView(m.viewState) {
		m.approval = approvalOverlay{returnView: m.viewState, hasReturn: true}
	}
	m.viewState = ViewAgentEnrollmentConfirm
	return m
}

// confirmAgentFromPopup opens the confirmation for the agent's request on
// the popup, over the screen under the popup. The next waiting request, if
// any, moves to the popup's place but waits unshown until the confirmation
// closes.
func (m Model) confirmAgentFromPopup(req PendingEnrollmentRequest) (Model, tea.Cmd) {
	m = m.openAgentEnrollmentConfirm(req.SSHFingerprint, req.Label, req.Delegation, req.GeneratedKeys == nil)
	m.nextEnrollmentRequest()
	return m, nil
}

func (m Model) handleAgentEnrollmentConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	confirm := &m.agentEnrollment
	if confirm.requestID != "" {
		// The approval is in flight, waiting on the signer's store lock
		// perhaps for long. Esc leaves the confirmation, as a popup's
		// approval moves on at once: the answer stays recorded, and its
		// reply is reported on whatever screen is up. What waited behind
		// the confirmation, a signing request included, then comes up.
		if msg.String() == "esc" {
			m.closeAgentEnrollmentConfirm()
		}
		return m, nil
	}
	switch msg.String() {
	case "esc", "n", "N":
		m.closeAgentEnrollmentConfirm()
		return m, nil
	case "tab", "shift+tab", "left", "right", "h", "l":
		confirm.focus = 1 - confirm.focus
	case "up", "k":
		confirm.offset = max(confirm.offset-1, 0)
	case "down", "j":
		confirm.offset = min(confirm.offset+1, max(len(confirm.given.Delegated)-m.agentKeysListed(), 0))
	case "enter", " ":
		if confirm.focus == 0 {
			m.closeAgentEnrollmentConfirm()
			return m, nil
		}
		return m.sendAgentApproval()
	case "y", "Y":
		return m.sendAgentApproval()
	}
	return m, nil
}

// sendAgentApproval approves the agent with the digest of what the
// confirmation shows, once that has been in view for approvalArmDelay, so
// a key pressed for the popup that opened it, or for what a refusal
// replaced, does not confirm what it shows now.
func (m Model) sendAgentApproval() (tea.Model, tea.Cmd) {
	confirm := &m.agentEnrollment
	if !approvalArmed(confirm.shownAt) {
		return m, m.setApprovalArmingNotice()
	}
	var cmd tea.Cmd
	confirm.requestID, cmd = m.sendEnrollmentAnswer(PendingEnrollmentRequest{
		SSHFingerprint: confirm.fingerprint, Role: auth.RoleAgent, Label: confirm.label, Delegation: confirm.given,
	}, true)
	return m, cmd
}

// givesChangedText says why the signer refused an approval for what it gives.
const givesChangedText = "The signer refused: the approval gives what is shown now."

// takeAgentApprovalResult takes the reply to the approval the confirmation
// sent, or the failure that stands for it. A refusal for what the approval
// gives, or for the request's label, keeps the confirmation open with that
// as it is now; any other reply closes it, and is reported on the screen
// under it.
func (m Model) takeAgentApprovalResult(msg ApproveEnrollmentResultMsg) (Model, bool) {
	confirm := &m.agentEnrollment
	if msg.ID == "" || msg.ID != confirm.requestID {
		return m, false
	}
	if !msg.Success && msg.Code == protocol.ResultCodeEnrollmentDelegationMismatch {
		*confirm = agentEnrollmentConfirm{
			fingerprint: confirm.fingerprint, label: confirm.label, given: msg.Delegation,
			refusal: givesChangedText, shownAt: signingNow(),
		}
		return m, true
	}
	if msg.Waiting != nil {
		*confirm = agentEnrollmentConfirm{
			fingerprint: confirm.fingerprint, label: msg.Waiting.Label, given: confirm.given, unread: confirm.unread,
			refusal: relabelledText(msg.Waiting.Label), shownAt: signingNow(),
		}
		return m, true
	}
	m.closeAgentEnrollmentConfirm()
	return m, false
}

// agentKeyRows is the rows the confirmation draws for each key: its
// address, then its key type and quoted label.
const agentKeyRows = 2

// agentKeysListed is how many keys the confirmation shows at once: as many
// as the window leaves room for after the rest of the confirmation, counted
// with its scroll line, at least one.
func (m Model) agentKeysListed() int {
	available := m.popupContentHeight()
	if available <= 0 {
		return confirmationListed
	}
	width := m.popupBodyWidth(80)
	fixed := wrappedHeight(m.agentConfirmHead(width), width) + wrappedHeight(m.agentConfirmTail(0), width)
	return max((available-fixed)/agentKeyRows, 1)
}

// agentConfirmHead is the confirmation above its list of keys. Every field
// is one row the agent's text cannot leave (termsafe.Field), as on the
// popup. It has no blank row: with a label, a refusal and a scroll line, it
// still leaves a key and the buttons room in the smallest window under the
// tallest status bar.
func (m Model) agentConfirmHead(width int) string {
	confirm := m.agentEnrollment
	var sb strings.Builder
	sb.WriteString(warningStyle.Render("APPROVE AGENT ENROLLMENT") + "\n")
	sb.WriteString(termsafe.Field("Fingerprint: ", confirm.fingerprint, width) + "\n")
	if confirm.unread {
		sb.WriteString(termsafe.Field("Role: ", string(auth.RoleAgent), width) + "\n")
	} else {
		sb.WriteString(agentRoleRow(confirm.given.AgentChanges, confirm.given.AgentChangesUnsaved, width) + "\n")
	}
	quoted := termsafe.QuotedField
	if confirm.refusal != "" {
		quoted = termsafe.QuotedRows
	}
	if confirm.label != "" {
		sb.WriteString(quoted("Label: ", confirm.label, width) + "\n")
	}
	if confirm.refusal != "" {
		sb.WriteString(warningStyle.Render(wrapPlainText(confirm.refusal, width)) + "\n")
	}
	if confirm.unread {
		sb.WriteString(wrapPlainText("What it gives could not be read while the signer was locked; unlock to approve.", width) + "\n")
		return sb.String()
	}
	if total := len(confirm.given.Delegated) + confirm.given.DelegatedOmitted; total > 0 {
		sb.WriteString(wrapPlainText(fmt.Sprintf("Gives %d aplane key(s) recorded as generated by it:", total), width))
	} else {
		sb.WriteString(wrapPlainText("Gives this agent no aplane key.", width))
	}
	sb.WriteString("\n")
	return sb.String()
}

// agentRoleRow is the role the approval enrolls the agent in, with the
// agent_changes mode it enrolls it under and what that does with the
// changes it files. They share a row: the smallest window, under the
// tallest status bar, has no room for another beside a label, a refusal
// and a key. It is drawn as a warning under direct, where the changes
// apply without the operator's review, and while the mode is not saved,
// when the row says so in place of the effect: the signer refuses the
// approval until it is saved.
func agentRoleRow(mode string, unsaved bool, width int) string {
	text := string(auth.RoleAgent) + ", agent_changes " + mode
	effect := apadminapp.AgentChangesEffect(mode)
	switch {
	case unsaved:
		text += " not saved; save it in Settings first"
	case effect != "":
		text = string(auth.RoleAgent) + ", changes " + effect + " (agent_changes " + mode + ")"
	}
	row := termsafe.Field("Role: ", text, width)
	if unsaved || mode == adminproto.AgentChangesDirect {
		return warningStyle.Render(row)
	}
	return row
}

// agentConfirmTail is the confirmation below the keys it shows: the scroll
// and omitted counts, then the buttons, or the approval in flight.
func (m Model) agentConfirmTail(shown int) string {
	confirm := m.agentEnrollment
	var counts []string
	if listed := len(confirm.given.Delegated); listed > shown {
		counts = append(counts, fmt.Sprintf("keys %d-%d of %d listed", confirm.offset+1, confirm.offset+shown, listed))
	}
	if confirm.given.DelegatedOmitted > 0 {
		counts = append(counts, fmt.Sprintf("and %d more not listed", confirm.given.DelegatedOmitted))
	}
	var sb strings.Builder
	if len(counts) > 0 {
		line := "  " + strings.Join(counts, ", ")
		if len(confirm.given.Delegated) > shown {
			line += "; up/down to scroll"
		}
		sb.WriteString(line + "\n")
	}
	sb.WriteString("\n")
	if confirm.requestID != "" {
		sb.WriteString(helpStyle.Render("Approving..."))
	} else {
		sb.WriteString(buttonPair(confirm.focus, "CANCEL", "APPROVE", buttonDanger))
	}
	return sb.String()
}

func (m Model) renderAgentEnrollmentConfirm() string {
	confirm := m.agentEnrollment
	width := m.popupBodyWidth(80)
	shown := min(len(confirm.given.Delegated)-confirm.offset, m.agentKeysListed())
	var keys strings.Builder
	for _, key := range confirm.given.Delegated[confirm.offset : confirm.offset+shown] {
		keys.WriteString(termsafe.Field("  ", key.Selector, width) + "\n")
		keyType := "    " + termsafe.ASCII(key.KeyType)
		if key.Label != "" {
			keys.WriteString(termsafe.QuotedField(ellipsize(keyType, width/2)+"  label ", key.Label, width) + "\n")
		} else {
			keys.WriteString(termsafe.Field("", keyType, width) + "\n")
		}
	}
	return m.renderPopup(80, m.agentConfirmHead(width)+keys.String()+m.agentConfirmTail(shown))
}
