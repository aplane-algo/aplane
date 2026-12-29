// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

// Enrollment request popup view rendering.

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// renderClientEnrollmentPopup renders the enrollment approval popup, titled
// and explained by the role the request asks for.
func (m Model) renderClientEnrollmentPopup() string {
	if m.enrollmentApproval.request == nil {
		return m.renderKeyListView()
	}

	req := m.enrollmentApproval.request
	// Each field is one row the client's text cannot leave
	// (termsafe.Field): the fingerprint and the address keep names the client
	// cannot write, and the label is quoted in ASCII, so nothing the client
	// sent can draw a line that reads like a field.
	fields := func(width int) []string {
		rows := []string{
			termsafe.Field("Fingerprint: ", req.SSHFingerprint, width),
			termsafe.Field("Address: ", req.RemoteAddr, width),
		}
		quoted := termsafe.QuotedField
		if req.relabelled {
			quoted = termsafe.QuotedRows
		}
		if req.Label != "" {
			rows = append(rows, quoted("Label: ", req.Label, width))
		}
		if req.relabelled {
			rows = append(rows, warningStyle.Render(wrapPlainText(relabelledText(req.Label), width)))
		}
		return append(rows, termsafe.Field("Generated: ", generatedKeysText(req.GeneratedKeys), width))
	}
	var title, note string
	switch req.Role {
	case auth.RoleClient:
		title, note = "Client Enrollment Request", "Approving enrolls this key as a client; the client then connects on its own."
	default:
		title, note = "Enrollment Request", fmt.Sprintf("Approving enrolls this key in the %+q role.", string(req.Role))
	}
	note += " No credential is issued. Esc leaves the request waiting."
	queued := len(m.enrollmentApproval.queue)
	if queued > 0 {
		note += fmt.Sprintf(" %d more request(s) waiting.", queued)
	}
	// approvalFocusNone comes before Approve, so it marks neither button.
	buttons := buttonPair(int(m.enrollmentApproval.focus-approvalFocusApprove), "APPROVE", "REJECT", nil)
	popupWidth := enrollmentPopupWidth(append(append([]string{title}, fields(0)...), buttons))
	width := m.popupBodyWidth(popupWidth)

	// The title's margin is the gap under it.
	var head strings.Builder
	head.WriteString(titleStyle.Render(title))
	head.WriteString("\n")
	for _, row := range fields(width) {
		head.WriteString(row + "\n")
	}

	// The request and the buttons stay whole; the note takes the rows they
	// leave, cut in the middle so it still ends with the requests waiting.
	// A label on two rows under a tall status bar can leave it none.
	noteLines := strings.Split(wrapPlainText(note, width), "\n")
	if available := m.popupContentHeight(); available > 0 {
		room := available - wrappedHeight(head.String()+"\n"+buttons, width)
		if room <= 0 {
			return m.renderPopup(popupWidth, head.String()+"\n"+buttons)
		}
		noteLines = wrapCutLines(note, width, room)
	}
	return m.renderPopup(popupWidth, head.String()+subtitleStyle.Render(strings.Join(noteLines, "\n"))+"\n\n"+buttons)
}

// generatedKeysText says how many aplane keys on the node the principal an
// approval would create generated, as a key enrolled here before leaves
// them.
func generatedKeysText(count *int) string {
	if count == nil {
		return "unknown while the signer is locked"
	}
	return fmt.Sprintf("%d aplane key(s) on this node", *count)
}

// enrollmentPopupWidth is the popup width that holds the widest row inside
// the popup's padding, for a window whose size is not yet known.
func enrollmentPopupWidth(rows []string) int {
	width := 0
	for _, row := range rows {
		if w := lipgloss.Width(row); w > width {
			width = w
		}
	}
	return width + popupStyle.GetHorizontalPadding()
}
