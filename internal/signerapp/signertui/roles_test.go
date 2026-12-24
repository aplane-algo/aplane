// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// sentApproval is the fingerprint and role of the approval a command wrote.
func sentApproval(t *testing.T, written func(tea.Cmd) string, cmd tea.Cmd) (string, string) {
	t.Helper()
	sent := sentApprovalMessage(t, written, cmd)
	return sent.Fingerprint, sent.Role
}

// sentApprovalMessage is the approval a command wrote.
func sentApprovalMessage(t *testing.T, written func(tea.Cmd) string, cmd tea.Cmd) protocol.ApproveEnrollmentMessage {
	t.Helper()
	if cmd == nil {
		t.Fatal("nothing was sent")
	}
	var sent protocol.ApproveEnrollmentMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil || sent.Type != protocol.MsgTypeApproveEnrollment {
		t.Fatalf("sent %+v (%v), want an approval", sent, err)
	}
	return sent
}

// The Enrolled Clients screen lists each role's requests and keys under a
// heading of their own, clients first, whatever order the signer sent; a
// waiting request shows what its key generated; and approving a row sends
// that row's role. It fits the smallest window in both modes. The second
// role stands in for one a later signer adds.
func TestEnrolledClientsGroupsRowsByRole(t *testing.T) {
	armImmediately(t)
	two := 2
	for _, standalone := range []bool{false, true} {
		client, written := wireClient(t)
		m := Model{viewState: ViewEnrolledClients, standalone: standalone, connectionState: ConnectionConnected,
			width: 80, height: 24, adminClient: client}
		m, _ = update(t, m, PendingEnrollmentsListMsg{Requests: []protocol.PendingEnrollmentInfo{
			{Fingerprint: "SHA256:laterreq", Role: "later", KeyType: "ssh-ed25519", GeneratedKeys: &two},
			{Fingerprint: "SHA256:clientreq", Role: "client", KeyType: "ssh-ed25519"},
		}})
		m, _ = update(t, m, EnrolledKeysListMsg{Keys: []protocol.EnrolledKeyInfo{
			{Fingerprint: "SHA256:laterkey", Role: "later", KeyType: "ssh-ed25519"},
			{Fingerprint: "SHA256:clientkey", Role: "client", KeyType: "ssh-ed25519"},
		}})
		view := requireFits(t, m, 80, 24)
		order := []string{
			"Clients waiting for approval (1)", "SHA256:clientreq",
			"Laters waiting for approval (1)", "SHA256:laterreq",
			"Enrolled clients (1)", "SHA256:clientkey",
			"Enrolled laters (1)", "SHA256:laterkey",
		}
		at := 0
		for _, want := range order {
			i := strings.Index(view[at:], want)
			if i < 0 {
				t.Fatalf("standalone %v: %q missing or out of order:\n%s", standalone, want, view)
			}
			at += i + len(want)
		}
		if !strings.Contains(view, "Generated: unknown while the signer is locked") {
			t.Fatalf("standalone %v: the selected client request does not say its count is unknown:\n%s", standalone, view)
		}

		_, cmd := pressThrough(t, m, "a").Update(typed("y"))
		if fp, role := sentApproval(t, written, cmd); fp != "SHA256:clientreq" || role != "client" {
			t.Fatalf("standalone %v: approving the client row sent %s as %q", standalone, fp, role)
		}

		m = press(t, m, "down")
		if view = requireFits(t, m, 80, 24); !strings.Contains(view, "Generated: 2 aplane key(s)") {
			t.Fatalf("standalone %v: the selected request does not show what its key generated:\n%s", standalone, view)
		}
		// The popup says which role it enrolls the key in, and names it.
		m = pressThrough(t, m, "a")
		if view = requireFits(t, m, 80, 24); !strings.Contains(view, `enrolls this key in the "later" role`) || !strings.Contains(view, "Fingerprint: SHA256:laterreq") {
			t.Fatalf("standalone %v: the popup does not name the role:\n%s", standalone, view)
		}
		// The wire client reads one line; the second approval goes on another.
		m.adminClient, written = wireClient(t)
		_, cmd = m.Update(typed("y"))
		if fp, role := sentApproval(t, written, cmd); fp != "SHA256:laterreq" || role != "later" {
			t.Fatalf("standalone %v: approving the other row sent %s as %q", standalone, fp, role)
		}
	}
}
