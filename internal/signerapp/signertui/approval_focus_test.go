// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// A signing or enrollment request opens with neither button marked, so Enter
// and Space, which may have been pressed for what was on screen before,
// answer nothing and say which keys do. Tab goes to Approve first, then
// between the two, and Enter then gives the marked answer.
func TestApprovalPopupsOpenWithNeitherButtonMarked(t *testing.T) {
	enter, space := tea.KeyMsg{Type: tea.KeyEnter}, tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	tab := tea.KeyMsg{Type: tea.KeyTab}
	popups := map[string]struct {
		request tea.Msg
		view    ViewState
		focus   func(Model) approvalFocus
	}{
		"signing": {SignRequestReceivedMsg{Request: signRequest("one")}, ViewSigningPopup,
			func(m Model) approvalFocus { return m.signing.focus }},
		"enrollment": {enrollmentRequest("one"), ViewClientEnrollmentPopup,
			func(m Model) approvalFocus { return m.enrollmentApproval.focus }},
	}
	for name, popup := range popups {
		t.Run(name, func(t *testing.T) {
			clock := stoppedClock(t)
			m := approvalTestModel(ViewKeyList)
			m.width, m.height = MinWidth, MinHeight
			m = updateModel(t, m, popup.request)
			*clock = clock.Add(5 * time.Second)

			for _, key := range []tea.KeyMsg{enter, space} {
				m = updateModel(t, m, key)
				if !m.approvalPending(popup.view) || m.viewState != popup.view {
					t.Fatalf("%q answered the request", key.String())
				}
				if m.lastNotice != approvalChooseNotice {
					t.Fatalf("%q says %q, want %q", key.String(), m.lastNotice, approvalChooseNotice)
				}
			}
			view := requireFits(t, m, MinWidth, MinHeight)
			for _, want := range []string{"APPROVE", "REJECT", approvalChooseNotice} {
				if !strings.Contains(view, want) {
					t.Errorf("the popup lacks %q:\n%s", want, view)
				}
			}
			for _, marked := range []string{"> APPROVE", "> REJECT"} {
				if strings.Contains(view, marked) {
					t.Errorf("the popup opened with %q:\n%s", marked, view)
				}
			}

			for _, want := range []struct {
				focus  approvalFocus
				marked string
			}{{approvalFocusApprove, "> APPROVE"}, {approvalFocusReject, "> REJECT"}, {approvalFocusApprove, "> APPROVE"}} {
				m = updateModel(t, m, tab)
				if got := popup.focus(m); got != want.focus {
					t.Fatalf("Tab moved to %d, want %d", got, want.focus)
				}
				if view := requireFits(t, m, MinWidth, MinHeight); !strings.Contains(view, want.marked) {
					t.Fatalf("the popup lacks %q:\n%s", want.marked, view)
				}
			}
			m = updateModel(t, m, enter)
			if m.approvalPending(popup.view) {
				t.Fatal("Enter on Approve did not answer the request")
			}
		})
	}
}
