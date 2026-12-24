// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

// Approval views sit on top of every other screen: the signing and
// enrollment request popups. A request stays on screen until the operator
// answers it or apsigner withdraws it.
// Background results that arrive meanwhile update the screen underneath,
// and closing the view returns to that screen.

// approvalOverlay remembers the screen under an approval view.
type approvalOverlay struct {
	returnView ViewState
	hasReturn  bool
}

func isApprovalView(view ViewState) bool {
	return view == ViewSigningPopup || view == ViewClientEnrollmentPopup
}

// approvalPending reports whether view is an approval view still waiting
// for the operator.
func (m Model) approvalPending(view ViewState) bool {
	switch view {
	case ViewSigningPopup:
		return m.signing.request != nil
	case ViewClientEnrollmentPopup:
		return m.enrollmentApproval.request != nil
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
// pending.
func (m Model) keepApprovalOnTop(preferred ViewState) Model {
	popup := preferred
	if !m.approvalPending(popup) {
		switch {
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
}
