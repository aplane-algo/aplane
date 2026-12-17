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
	if cmd == nil {
		t.Fatal("nothing was sent")
	}
	var sent struct {
		Type        string `json:"type"`
		Fingerprint string `json:"fingerprint"`
		Role        string `json:"role"`
	}
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil || sent.Type != protocol.MsgTypeApproveEnrollment {
		t.Fatalf("sent %+v (%v), want an approval", sent, err)
	}
	return sent.Fingerprint, sent.Role
}

// The Enrolled Clients screen lists each role's requests and keys under a
// heading of their own, clients first, whatever order the signer sent; a
// waiting request shows what its key generated; and approving a row sends
// that row's role. It fits the smallest window in both modes.
func TestEnrolledClientsGroupsRowsByRole(t *testing.T) {
	two := 2
	for _, standalone := range []bool{false, true} {
		client, written := wireClient(t)
		m := Model{viewState: ViewEnrolledClients, standalone: standalone, connectionState: ConnectionConnected,
			width: 80, height: 24, adminClient: client}
		m, _ = update(t, m, PendingEnrollmentsListMsg{Requests: []protocol.PendingEnrollmentInfo{
			{Fingerprint: "SHA256:agentreq", Role: "agent", KeyType: "ssh-ed25519", GeneratedKeys: &two},
			{Fingerprint: "SHA256:clientreq", Role: "client", KeyType: "ssh-ed25519"},
		}})
		m, _ = update(t, m, EnrolledKeysListMsg{Keys: []protocol.EnrolledKeyInfo{
			{Fingerprint: "SHA256:agentkey", Role: "agent", KeyType: "ssh-ed25519"},
			{Fingerprint: "SHA256:clientkey", Role: "client", KeyType: "ssh-ed25519"},
		}})
		view := requireFits(t, m, 80, 24)
		order := []string{
			"Clients waiting for approval (1)", "SHA256:clientreq",
			"Agents waiting for approval (1)", "SHA256:agentreq",
			"Enrolled clients (1)", "SHA256:clientkey",
			"Enrolled agents (1)", "SHA256:agentkey",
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

		m = press(t, m, "down")
		view = requireFits(t, m, 80, 24)
		if !strings.Contains(view, "Generated: 2 aplane key(s) on this node") {
			t.Fatalf("standalone %v: the selected agent request does not show its count:\n%s", standalone, view)
		}
		_, cmd := m.handleKeyPress(browserKey("a"))
		if fp, role := sentApproval(t, written, cmd); fp != "SHA256:agentreq" || role != "agent" {
			t.Fatalf("standalone %v: approving the agent row sent %s as %q", standalone, fp, role)
		}
	}
}

// An agent's request is titled and explained as one, shows what its key
// generated, fits the smallest window, and its approval names the agent
// role.
func TestAgentEnrollmentPopupNamesTheRole(t *testing.T) {
	armImmediately(t)
	three := 3
	for _, standalone := range []bool{false, true} {
		client, written := wireClient(t)
		m := Model{viewState: ViewKeyList, standalone: standalone, connectionState: ConnectionConnected,
			width: 80, height: 24, adminClient: client}
		m = updateModel(t, m, ClientEnrollmentRequestReceivedMsg{Request: PendingEnrollmentRequest{
			ID: "enroll-1", SSHFingerprint: "SHA256:agentreq", Role: "agent", Label: "builder",
			RemoteAddr: "203.0.113.9:51234", GeneratedKeys: &three}})
		view := requireFits(t, m, 80, 24)
		for _, want := range []string{"Agent Enrollment Request", "enrolls this key as an agent", "Generated: 3 aplane key(s) on this node", "REJECT"} {
			if !strings.Contains(view, want) {
				t.Fatalf("standalone %v: popup lacks %q:\n%s", standalone, want, view)
			}
		}
		_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
		if fp, role := sentApproval(t, written, cmd); fp != "SHA256:agentreq" || role != "agent" {
			t.Fatalf("standalone %v: approving sent %s as %q", standalone, fp, role)
		}
	}
}
