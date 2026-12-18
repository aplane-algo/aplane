// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

// Approval views sit on top of every other screen: the signing and
// enrollment request popups, and an agent's confirmation. A request stays on
// screen until the operator answers it or apsigner withdraws it, and the
// confirmation until the operator or the signer's reply closes it.
// Background results that arrive meanwhile update the screen underneath,
// and closing the view returns to that screen.

// approvalOverlay remembers the screen under an approval view.
type approvalOverlay struct {
	returnView ViewState
	hasReturn  bool
}

func isApprovalView(view ViewState) bool {
	switch view {
	case ViewSigningPopup, ViewClientEnrollmentPopup, ViewAgentEnrollmentConfirm:
		return true
	}
	return false
}

// approvalPending reports whether view is an approval view still waiting
// for the operator. Enrollment requests wait unshown while an agent's
// confirmation is open: one confirmation at a time, and an APPROVE on a
// popup raised over it would open another in its place.
func (m Model) approvalPending(view ViewState) bool {
	switch view {
	case ViewSigningPopup:
		return m.signing.request != nil
	case ViewClientEnrollmentPopup:
		return m.enrollmentApproval.request != nil && m.agentEnrollment.fingerprint == ""
	case ViewAgentEnrollmentConfirm:
		return m.agentEnrollment.fingerprint != ""
	}
	return false
}

// screenUnderApproval returns the screen under the approval view.
func (m Model) screenUnderApproval() ViewState {
	if m.approval.hasReturn {
		return m.approval.returnView
	}
	return ViewKeyList
}

// screenAfterApproval is where the operator's answer, or leaving an
// approval view, returns to: the screen under it, or in recovery the
// blocking recovery screen, never ordinary navigation. A restore's result
// that failed into recovery stays, since it alone shows why; leaving it
// opens the recovery screen.
func (m Model) screenAfterApproval() ViewState {
	under := m.screenUnderApproval()
	if m.signerState == signerRuntimeRecovery && under != ViewRestoreDisplay {
		return ViewStoreRecovery
	}
	return under
}

// keepApprovalOnTop shows a pending approval view over whatever screen the
// last update selected, recording that screen as the one to return to.
// preferred is the view that was showing, which stays in front while it is
// pending. An agent's confirmation opens only from the operator's key and
// comes first: nothing is raised over it, so what it shows stays in view
// until it closes.
func (m Model) keepApprovalOnTop(preferred ViewState) Model {
	popup := preferred
	if !m.approvalPending(popup) {
		switch {
		case m.approvalPending(ViewAgentEnrollmentConfirm):
			popup = ViewAgentEnrollmentConfirm
		case m.signing.request != nil:
			popup = ViewSigningPopup
		case m.approvalPending(ViewClientEnrollmentPopup):
			popup = ViewClientEnrollmentPopup
		default:
			if isApprovalView(m.viewState) {
				m.viewState = m.screenUnderApproval()
			}
			m.approval = approvalOverlay{}
			return m
		}
	}
	if !isApprovalView(m.viewState) {
		m.approval = approvalOverlay{returnView: m.viewState, hasReturn: true}
	}
	if popup == ViewSigningPopup && preferred != ViewSigningPopup {
		// The arming delay runs from when the prompt can be seen, not from
		// when it arrived behind another popup. preferred is the screen
		// that was showing: Update moves a background message to the screen
		// under the popup, so the current view says nothing about whether
		// the popup was already visible.
		m.signing.shownAt = signingNow()
	}
	if popup == ViewClientEnrollmentPopup && preferred != ViewClientEnrollmentPopup {
		// The same for an enrollment request that waited behind another
		// popup or arrived over another screen.
		m.enrollmentApproval.shownAt = signingNow()
	}
	if popup == ViewSigningPopup && m.viewState != popup {
		// The screen under the popup has its own footer, and the popup's
		// panes were sized while that one showed.
		m.viewState = popup
		m.resizeSigningViewport()
	}
	m.viewState = popup
	return m
}

// clearPendingApprovals drops approval requests that apsigner has already
// failed: it rejects every pending approval when the admin session ends or the
// signer locks, without a per-request cancel.
func (m *Model) clearPendingApprovals() {
	m.signing.request = nil
	m.enrollmentApproval.request = nil
	m.enrollmentApproval.queue = nil
	m.closeAgentEnrollmentConfirm()
}

// closeAgentEnrollmentConfirm closes an agent's confirmation: the operator
// cancelled or left it, the signer can no longer take it, or the reply to
// its approval closed it. A request with no approval in flight stays
// waiting in the signer's queue, to be shown again; an approval in flight
// stays recorded until its reply, which is reported wherever the operator
// is. Closed by a key, it returns to the screen after it; closed by a
// background message, the screen under it is already the view, and
// keepApprovalOnTop raises whatever approval waited behind it.
func (m *Model) closeAgentEnrollmentConfirm() {
	if m.viewState == ViewAgentEnrollmentConfirm {
		m.viewState = m.screenAfterApproval()
	}
	m.agentEnrollment = agentEnrollmentConfirm{}
}
