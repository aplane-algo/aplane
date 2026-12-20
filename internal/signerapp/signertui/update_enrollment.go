// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/auth"
)

// queueEnrollmentRequest shows the popup of an enrollment request, announced
// or opened from the Enrolled Clients list, or queues it behind the one
// already on screen, which nothing replaces. It reports false, showing
// nothing, for a key whose request is on the popup or in its queue already
// (announced again at login, after it was shown) or is being answered.
func (m *Model) queueEnrollmentRequest(req PendingEnrollmentRequest) bool {
	if m.enrollmentAnswerInFlight(req.SSHFingerprint) {
		return false
	}
	if m.enrollmentApproval.request != nil {
		if m.enrollmentApproval.request.SSHFingerprint == req.SSHFingerprint {
			return false
		}
		for _, queued := range m.enrollmentApproval.queue {
			if queued.SSHFingerprint == req.SSHFingerprint {
				return false
			}
		}
		m.enrollmentApproval.queue = append(m.enrollmentApproval.queue, req)
		return true
	}
	m.enrollmentApproval.request = &req
	m.enrollmentApproval.shownAt = signingNow()
	m.enrollmentApproval.focus = 1 // Default to reject button (safety-first)
	return true
}

// enrollmentAnswer is an approve or reject sent for a request and not yet
// settled. id names it: its reply, or the signer's untyped failure or a
// send that failed, settles it and no other answer, the same request's
// included. request is the request as the operator was shown it.
type enrollmentAnswer struct {
	request PendingEnrollmentRequest
	id      string
	approve bool
}

// dropQueuedEnrollment drops every announcement of fingerprint's request
// waiting in the popup queue: it is being answered.
func (m *Model) dropQueuedEnrollment(fingerprint string) {
	queue := make([]PendingEnrollmentRequest, 0, len(m.enrollmentApproval.queue))
	for _, queued := range m.enrollmentApproval.queue {
		if queued.SSHFingerprint != fingerprint {
			queue = append(queue, queued)
		}
	}
	m.enrollmentApproval.queue = queue
}

// settleEnrollmentAnswer forgets the answer id names once its reply, or a
// failure standing for it, has come, and returns the request it answered. A
// reply whose id names no recorded answer settles nothing.
func (m *Model) settleEnrollmentAnswer(id string) PendingEnrollmentRequest {
	var settled PendingEnrollmentRequest
	answering := make([]enrollmentAnswer, 0, len(m.enrollmentApproval.answering))
	for _, answer := range m.enrollmentApproval.answering {
		if id == "" || answer.id != id {
			answering = append(answering, answer)
		} else {
			settled = answer.request
		}
	}
	m.enrollmentApproval.answering = answering
	return settled
}

// reshowRelabelled shows the popup of a client's request again, as it waits
// now, after the signer refused its approval because the request no longer
// carries the label the popup showed. It reports whether it did: an agent's
// confirmation shows its own (takeAgentApprovalResult), and a request
// answered again meanwhile is not shown.
func (m *Model) reshowRelabelled(request PendingEnrollmentRequest, msg ApproveEnrollmentResultMsg) bool {
	if msg.Waiting == nil || request.Role != auth.RoleClient {
		return false
	}
	request.Label, request.RemoteAddr = msg.Waiting.Label, msg.Waiting.RemoteAddr
	request.relabelled = true
	return m.queueEnrollmentRequest(request)
}

// relabelledText says, where a request is shown again, why its approval was
// refused.
func relabelledText(label string) string {
	if label == "" {
		return "The signer refused: the request no longer has a label."
	}
	return "The signer refused: the request's label is now the one shown."
}

// enrollmentAnswerInFlight reports whether fingerprint's request is being
// answered: an answer sent for it is not settled, or an agent's
// confirmation is open for it.
func (m Model) enrollmentAnswerInFlight(fingerprint string) bool {
	if m.approvalPending(ViewAgentEnrollmentConfirm) && m.agentEnrollment.fingerprint == fingerprint {
		return true
	}
	for _, answer := range m.enrollmentApproval.answering {
		if answer.request.SSHFingerprint == fingerprint {
			return true
		}
	}
	return false
}

// sendEnrollmentAnswer approves or rejects a request as the operator was
// shown it, recording the answer in flight until its reply, or a failure
// naming its id, settles it, and drops other announcements of the request.
func (m *Model) sendEnrollmentAnswer(shown PendingEnrollmentRequest, approve bool) (string, tea.Cmd) {
	answer := enrollmentAnswer{request: shown, approve: approve}
	var cmd tea.Cmd
	if approve {
		answer.id = newRequestID("approve-enrollment")
		cmd = m.sendApproveEnrollmentCmd(answer.id, shown)
	} else {
		answer.id = newRequestID("reject-enrollment")
		cmd = m.sendRejectEnrollmentCmd(answer.id, shown.SSHFingerprint)
	}
	m.enrollmentApproval.answering = append(append([]enrollmentAnswer(nil), m.enrollmentApproval.answering...), answer)
	m.dropQueuedEnrollment(shown.SSHFingerprint)
	return answer.id, cmd
}

// failEnrollmentAnswer takes an untyped failure of the answer id names, the
// signer's error or a send that failed, as that answer's result: it settles
// the answer, closes an agent's confirmation waiting on it, and is
// reported as a refusal is.
func (m Model) failEnrollmentAnswer(id string, err error) (Model, tea.Cmd, bool) {
	if id == "" {
		return m, nil, false
	}
	for _, answer := range m.enrollmentApproval.answering {
		if answer.id != id {
			continue
		}
		if answer.approve {
			next, cmd := m.handleApproveEnrollmentResult(ApproveEnrollmentResultMsg{ID: id, Fingerprint: answer.request.SSHFingerprint, Error: err.Error()})
			return next, cmd, true
		}
		next, cmd := m.handleRejectEnrollmentResult(RejectEnrollmentResultMsg{ID: id, Fingerprint: answer.request.SSHFingerprint, Error: err.Error()})
		return next, cmd, true
	}
	return m, nil, false
}

// nextEnrollmentRequest moves the next queued request onto the popup, if any.
func (m *Model) nextEnrollmentRequest() bool {
	if len(m.enrollmentApproval.queue) == 0 {
		m.enrollmentApproval.request = nil
		return false
	}
	next := m.enrollmentApproval.queue[0]
	m.enrollmentApproval.queue = m.enrollmentApproval.queue[1:]
	m.enrollmentApproval.request = &next
	// The popup stays up, so the next request is in view from now.
	m.enrollmentApproval.shownAt = signingNow()
	m.enrollmentApproval.focus = 1
	return true
}

// handleClientEnrollmentPopupKeys handles keyboard input on the enrollment
// request popup. The answer names the key; the request waits in the signer's
// queue until then, so there is nothing to time out. Esc defers the request:
// nothing is sent, the request stays in the signer's queue and on the
// Enrolled Clients screen, and the popup moves on to the next waiting request
// (or closes).
func (m Model) handleClientEnrollmentPopupKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "esc" {
		return m.leaveEnrollmentPopup(nil)
	}

	var req PendingEnrollmentRequest
	if m.enrollmentApproval.request != nil {
		req = *m.enrollmentApproval.request
	}
	m, cmd, focus, _ := m.handleApprovalKeys(msg, m.enrollmentApproval.focus, req.SSHFingerprint,
		func(m Model, _ string, approved bool) (Model, tea.Cmd) {
			// A key repeated from the request just answered must not
			// approve the one that replaces it. Rejecting is always
			// immediate.
			if approved && !approvalArmed(m.enrollmentApproval.shownAt) {
				return m, m.setApprovalArmingNotice()
			}
			// An agent's approval is sent from its confirmation, which
			// shows the keys it gives.
			if approved && req.Role == auth.RoleAgent {
				return m.confirmAgentFromPopup(req)
			}
			_, answer := m.sendEnrollmentAnswer(req, approved)
			return m.leaveEnrollmentPopup(answer)
		})
	// The focus moved for the request the key was pressed on. Once that
	// request is answered, the next one keeps the Reject focus it opened with.
	if shown := m.enrollmentApproval.request; shown != nil && shown.SSHFingerprint == req.SSHFingerprint {
		m.enrollmentApproval.focus = focus
	}
	return m, cmd
}

// leaveEnrollmentPopup moves the popup on from the request it showed, after
// an answer (sent by cmd) or a deferral (cmd is nil): the next waiting
// request takes the popup, or the popup closes onto the screen beneath it.
func (m Model) leaveEnrollmentPopup(cmd tea.Cmd) (Model, tea.Cmd) {
	if m.nextEnrollmentRequest() {
		// Another request is waiting; keep the popup up for it.
		return m, cmd
	}
	m.viewState = m.screenAfterApproval()
	return m, cmd
}
