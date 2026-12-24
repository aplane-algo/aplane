// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

// Enrolled-clients screen, its revocation dialog, and the key import form.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// renderEnrolledClients lists the enrollment requests waiting for approval
// and the enrolled keys, each list under a heading per role.
func (m Model) renderEnrolledClients() string {
	var header strings.Builder
	header.WriteString(titleStyle.Render("Enrolled Clients"))
	header.WriteString("\n")
	if m.clients.loading && len(m.clients.keys) == 0 && len(m.clients.pending) == 0 {
		header.WriteString(subtitleStyle.Render("Loading enrollment requests and enrolled client keys..."))
		return header.String()
	}
	header.WriteString("\n")

	labelWidth := m.clientLabelWidth()
	// A list that failed says so instead of reading as empty; the rows
	// shown are the last list read.
	listFailed := func(what, err string) []string {
		var rows []string
		for _, line := range strings.Split(wrapPlainText(what+" could not be listed: "+terminalSafe(err), m.tableWidth()-2), "\n") {
			rows = append(rows, "  "+errorStyle.Render(line))
		}
		return rows
	}
	var lines []string
	switch {
	case m.clients.pendingListErr != "":
		lines = append(lines, fmt.Sprintf("Waiting for approval (%d)", len(m.clients.pending)))
		lines = append(lines, listFailed("Enrollment requests", m.clients.pendingListErr)...)
	case len(m.clients.pending) == 0:
		lines = append(lines, "Waiting for approval (0)", "  none. Clients request enrollment with: enroll")
	}
	selectedLine := 0
	pendingRole := roleHeadings(m.clients.pending, func(req protocol.PendingEnrollmentInfo) string { return req.Role })
	for i, req := range m.clients.pending {
		if heading, starts := pendingRole(i, "%s waiting for approval (%d)"); starts {
			lines = append(lines, heading)
		}
		cursor := "  "
		if i == m.clients.selected {
			cursor = "> "
			selectedLine = len(lines)
		}
		lines = append(lines, strings.TrimRight(clientRow(cursor, req.Fingerprint, req.Label, labelWidth), " "))
	}

	lines = append(lines, "")
	switch {
	case m.clients.keysListErr != "":
		lines = append(lines, fmt.Sprintf("Enrolled (%d)", len(m.clients.keys)))
		lines = append(lines, listFailed("Enrolled keys", m.clients.keysListErr)...)
	case len(m.clients.keys) == 0:
		lines = append(lines, "Enrolled (0)", "  no enrolled keys")
	}
	enrolledRole := roleHeadings(m.clients.keys, func(key protocol.EnrolledKeyInfo) string { return key.Role })
	for i, key := range m.clients.keys {
		if heading, starts := enrolledRole(i, "Enrolled %s (%d)"); starts {
			lines = append(lines, heading)
		}
		cursor := "  "
		if i+len(m.clients.pending) == m.clients.selected {
			cursor = "> "
			selectedLine = len(lines)
		}
		line := clientRow(cursor, key.Fingerprint, key.Label, labelWidth)
		deploy := ""
		if key.MayDeploy {
			deploy = clientMayDeployFlag
		}
		line += "  " + warningStyle.Render(padRight(deploy, len(clientMayDeployFlag)))
		if key.Connected && m.clientsShowConnected() {
			line += "  " + clientConnectedFlag
		}
		lines = append(lines, strings.TrimRight(line, " "))
	}

	var footer strings.Builder
	if details := m.selectedClientDetails(); len(details) > 0 {
		footer.WriteString("\n" + strings.Join(details, "\n") + "\n")
	}
	footer.WriteString("\n")
	footer.WriteString(helpStyle.Render("a approve  x reject  d may deploy  r revoke  A revoke all  i import  esc back"))
	footer.WriteString("\n")
	if m.clients.status != "" {
		footer.WriteString("\n")
		footer.WriteString(wrapPlainText(terminalSafeLines(m.clients.status), m.tableWidth()))
		footer.WriteString("\n")
	}

	fixed := strings.Count(header.String(), "\n") + strings.Count(footer.String(), "\n")
	return header.String() + m.listWindow(lines, selectedLine, fixed) + footer.String()
}

// byRole orders rows by role, in auth.Roles() order, keeping each role's
// rows in the signer's order, so each role's rows sit under one heading.
func byRole[T any](rows []T, role func(T) string) []T {
	rank := func(row T) int {
		for i, known := range auth.Roles() {
			if string(known) == role(row) {
				return i
			}
		}
		return len(auth.Roles())
	}
	sorted := slices.Clone(rows)
	slices.SortStableFunc(sorted, func(a, b T) int { return rank(a) - rank(b) })
	return sorted
}

// roleHeadings returns, for the row at index i of rows ordered by byRole,
// the heading that starts its role's rows, if it is the first of them:
// format with the role's plural ("Clients" first in a heading, "clients"
// after a word) and its row count.
func roleHeadings[T any](rows []T, role func(T) string) func(i int, format string) (string, bool) {
	counts := map[string]int{}
	for _, row := range rows {
		counts[role(row)]++
	}
	return func(i int, format string) (string, bool) {
		current := role(rows[i])
		if i > 0 && role(rows[i-1]) == current {
			return "", false
		}
		plural := termsafe.Line(current) + "s"
		if strings.HasPrefix(format, "%s") {
			plural = strings.ToUpper(plural[:1]) + plural[1:]
		}
		return fmt.Sprintf(format, plural, counts[current]), true
	}
}

// A fingerprint is compared by eye and approving acts on the selected row at
// once, so rows keep it whole. The label gets the rest of the row after the
// flags; selectedClientDetails shows it in full with everything else that does
// not fit on a row, which in a narrow window is the connected flag too.
const (
	clientFingerprintWidth = 50 // "SHA256:" + 43 base64 characters
	clientMayDeployFlag    = "may deploy"
	clientConnectedFlag    = "connected"
	clientLabelMinWidth    = 8
)

// clientLabelWidth sizes the label column for every label quoted in ASCII,
// as clientRow draws it.
func (m Model) clientLabelWidth() int {
	longest := 0
	for _, req := range m.clients.pending {
		longest = max(longest, len(strconv.QuoteToASCII(req.Label)))
	}
	for _, key := range m.clients.keys {
		longest = max(longest, len(strconv.QuoteToASCII(key.Label)))
	}
	return min(longest, max(m.clientLabelRoom(), clientLabelMinWidth))
}

// clientsShowConnected reports whether the window has room on a row for the
// connected flag.
func (m Model) clientsShowConnected() bool {
	return m.tableWidth() >= clientRowFixedWidth+clientLabelMinWidth+2+len(clientConnectedFlag)
}

// clientRowFixedWidth is a row's cursor, fingerprint, may deploy flag and the
// gaps around its label.
const clientRowFixedWidth = 2 + clientFingerprintWidth + 2 + 2 + len(clientMayDeployFlag)

func (m Model) clientLabelRoom() int {
	room := m.tableWidth() - clientRowFixedWidth
	if m.clientsShowConnected() {
		room -= 2 + len(clientConnectedFlag)
	}
	return room
}

// clientRow is one row of the list. The label is the client's own text, so
// it is quoted in ASCII and cut in its column (termsafe.QuotedField).
func clientRow(cursor, fingerprint, label string, labelWidth int) string {
	cell := ""
	if label != "" {
		cell = termsafe.QuotedField("", label, labelWidth)
	}
	return fmt.Sprintf("%s%-*s  %s", cursor, clientFingerprintWidth, fingerprint, padRight(cell, labelWidth))
}

// selectedClientDetails describes the selected row below the list, each
// field one row the client's text cannot leave (termsafe.Field).
func (m Model) selectedClientDetails() []string {
	name := func(label string) string { return fmt.Sprintf("%-11s", label+":") }
	field := func(label, value string) string { return termsafe.Field(name(label), value, m.tableWidth()) }
	var lines []string
	addLabel := func(label string) {
		if label != "" {
			lines = append(lines, termsafe.QuotedField(name("Label"), label, m.tableWidth()))
		}
	}
	selected := m.clients.selected
	if selected >= 0 && selected < len(m.clients.pending) {
		req := m.clients.pending[selected]
		addLabel(req.Label)
		lines = append(lines, field("Key type", req.KeyType))
		lines = append(lines, field("Generated", generatedKeysText(req.GeneratedKeys)))
		if req.RemoteAddr != "" {
			lines = append(lines, field("From", req.RemoteAddr))
		}
		return append(lines, field("Requested", time.Unix(req.RequestedAt, 0).Local().Format("2006-01-02 15:04")))
	}
	if index := selected - len(m.clients.pending); index >= 0 && index < len(m.clients.keys) {
		key := m.clients.keys[index]
		addLabel(key.Label)
		lines = append(lines, field("Key type", key.KeyType))
		deploy, connected := "not allowed", "no"
		if key.MayDeploy {
			deploy = "allowed"
		}
		if key.Connected {
			connected = "yes"
		}
		lines = append(lines, field("Deploy", deploy), field("Connected", connected))
	}
	return lines
}

// renderRevokeClientConfirm renders the client key revocation dialog.
func (m Model) renderRevokeClientConfirm() string {
	var sb strings.Builder
	if m.clients.confirmAll {
		sb.WriteString(errorStyle.Render("REVOKE ALL CLIENT KEYS"))
		sb.WriteString("\n\n")
		sb.WriteString(fmt.Sprintf("This removes all %d enrolled client key(s).\n\n", len(m.clients.keys)))
		sb.WriteString(errorStyle.Render("Every connected client will be disconnected."))
	} else {
		sb.WriteString(errorStyle.Render("REVOKE CLIENT KEY"))
		sb.WriteString("\n\n")
		// The label is the client's own, sent before it was trusted, so each
		// field is one row its text cannot leave, as on the enrollment popup.
		width := m.popupBodyWidth(80)
		sb.WriteString(termsafe.Field("Key: ", m.clients.confirmKey, width) + "\n")
		if m.clients.confirmLabel != "" {
			sb.WriteString(termsafe.QuotedField("Label: ", m.clients.confirmLabel, width) + "\n")
		}
		sb.WriteString("\n")
		sb.WriteString(errorStyle.Render("This client's connections will be closed."))
	}
	sb.WriteString("\n")
	sb.WriteString(subtitleStyle.Render("A revoked client must request enrollment again with: enroll"))
	sb.WriteString("\n\n")

	sb.WriteString(buttonPair(m.clients.confirmFocus, "CANCEL", "REVOKE", buttonDanger))
	return m.renderPopup(80, sb.String())
}

// renderDeployConfirm renders what letting a client key deploy allows, as
// apadmin clients deploy on shows it.
func (m Model) renderDeployConfirm() string {
	width := m.popupBodyWidth(80)
	var sb strings.Builder
	sb.WriteString(warningStyle.Render("LET A CLIENT KEY DEPLOY") + "\n\n")
	sb.WriteString(termsafe.Field("Key: ", m.clients.confirmKey, width) + "\n")
	if m.clients.confirmLabel != "" {
		sb.WriteString(termsafe.QuotedField("Label: ", m.clients.confirmLabel, width) + "\n")
	}
	sb.WriteString("\n" + wrapPlainText(apadminapp.MayDeployEffect, width) + "\n\n")
	sb.WriteString(buttonPair(m.clients.confirmFocus, "CANCEL", "ALLOW", buttonDanger))
	return m.renderPopup(80, sb.String())
}

// renderImportClientKey renders the pre-enrollment form: a public-key file
// on this machine and an optional label.
func (m Model) renderImportClientKey() string {
	var body strings.Builder
	body.WriteString(titleStyle.Render("Import Client Key"))
	body.WriteString("\n")
	body.WriteString(subtitleStyle.Render(wrapPlainText("Enrolls a client's SSH public key directly; verify its fingerprint first.", m.popupBodyWidth(90))))
	body.WriteString("\n\nPublic key file (one OpenSSH line, e.g. id_ed25519.pub):  " + helpStyle.Render("ctrl+o browses") + "\n")
	pathStyle := inputInactiveStyle
	if m.clients.importFocus == importClientKeyFocusPath {
		pathStyle = inputActiveStyle
	}
	body.WriteString(pathStyle.Width(m.constrainParameterFieldWidth(60)).Render(terminalSafe(m.clients.importPath)))
	body.WriteString("\nLabel (optional; defaults to the file's comment):\n")
	labelStyle := inputInactiveStyle
	if m.clients.importFocus == importClientKeyFocusLabel {
		labelStyle = inputActiveStyle
	}
	body.WriteString(labelStyle.Width(m.constrainParameterFieldWidth(60)).Render(terminalSafe(m.clients.importLabel)))
	body.WriteString("\n\n")
	button := buttonInactiveStyle.Render("ENROLL KEY")
	if m.clients.importFocus == importClientKeyFocusButton {
		button = buttonActiveStyle.Render("ENROLL KEY")
	}
	body.WriteString(button)
	body.WriteString("\n")
	if m.clients.importError != "" {
		body.WriteString("\n" + errorStyle.Render(terminalSafeLines(m.clients.importError)) + "\n")
	}
	return m.renderPopup(90, body.String())
}
