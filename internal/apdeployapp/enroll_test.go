// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// Enroll asks the node, over SSH with the agent's own key, to enroll that key
// in the agent role, and returns as soon as the node has the request.
func TestEnrollAsksForTheAgentRole(t *testing.T) {
	agent, identity := initAgent(t)
	node := serveNode(t, nil, true)
	addNode(t, agent, "vault", node)

	result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "builder"})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	want := EnrollResult{Node: "vault", Label: "builder", Fingerprint: identity.Fingerprint, Pending: true}
	if result != want {
		t.Fatalf("Enroll() = %+v, want %+v", result, want)
	}
	requests := node.EnrollmentRequests()
	wantRequests := []sshtest.EnrollmentRequest{{Fingerprint: identity.Fingerprint, Role: auth.RoleAgent, Label: "builder"}}
	if !reflect.DeepEqual(requests, wantRequests) {
		t.Fatalf("the node received %+v, want %+v", requests, wantRequests)
	}
	if !node.Pending(identity.Fingerprint) {
		t.Fatal("the request is not pending at the node")
	}
}

func TestEnrollLabelsTheRequestWithTheHostname(t *testing.T) {
	hostname, _ := os.Hostname()
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	addNode(t, agent, "vault", node)

	for _, label := range []string{"", "   "} {
		result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: label})
		if err != nil {
			t.Fatalf("Enroll: %v", err)
		}
		want := defaultEnrollmentLabel(hostname)
		if result.Label != want {
			t.Fatalf("Enroll() label = %q, want %q", result.Label, want)
		}
		if requests := node.EnrollmentRequests(); requests[len(requests)-1].Label != want {
			t.Fatalf("the node received %+v, want a request labelled %q", requests, want)
		}
	}
}

// The default label is one every node admits, whatever the hostname.
func TestDefaultEnrollmentLabel(t *testing.T) {
	long := strings.Repeat("build-host-", 10) + "example.com"
	for _, tc := range []struct{ hostname, want string }{
		{"builder", "apdeploy-builder"},
		{"Builder-01", "apdeploy-Builder-01"},
		{"builder.corp.example.", "apdeploy-builder.corp.example."},
		{long, ("apdeploy-" + long)[:64]},
		{strings.Repeat("a", 55), "apdeploy-" + strings.Repeat("a", 55)},
		{strings.Repeat("a", 56), "apdeploy-" + strings.Repeat("a", 55)},
		{"caf\u00e9-box", "apdeploy-caf-box"},
		{"build host\t1", "apdeploy-buildhost1"},
		{"\u30db\u30b9\u30c8", "apdeploy"},
		{" ", "apdeploy"},
		{"", "apdeploy"},
	} {
		got := defaultEnrollmentLabel(tc.hostname)
		if got != tc.want {
			t.Errorf("defaultEnrollmentLabel(%q) = %q, want %q", tc.hostname, got, tc.want)
		}
		if len(got) > sshtunnel.MaxEnrollmentLabelBytes || strings.TrimSpace(got) != got || !termsafe.PrintableASCII(got) {
			t.Errorf("defaultEnrollmentLabel(%q) = %q, which a node refuses", tc.hostname, got)
		}
	}
}

// The node records the label trimmed, and Enroll reports that label.
func TestEnrollReportsTheLabelTheNodeRecords(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	addNode(t, agent, "vault", node)
	result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "  release builder\t"})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	requests := node.EnrollmentRequests()
	if result.Label != "release builder" || len(requests) != 1 || requests[0].Label != result.Label {
		t.Fatalf("Enroll() label %q, the node recorded %+v; want both \"release builder\"", result.Label, requests)
	}
}

// A label the node would refuse is refused before anything is sent.
func TestEnrollRefusesALabelANodeRefuses(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	addNode(t, agent, "vault", node)
	for _, label := range []string{"bad\x1b[2Jlabel", "caf\u00e9", strings.Repeat("a", 65)} {
		if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: label}); err == nil {
			t.Errorf("Enroll(label %q) succeeded", label)
		}
	}
	if requests := node.EnrollmentRequests(); len(requests) != 0 {
		t.Fatalf("the node received %+v", requests)
	}
}

// A key the node holds already is reported enrolled, not pending.
func TestEnrollReportsAnEnrolledKey(t *testing.T) {
	agent, identity := initAgent(t)
	node := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)
	for range 2 {
		result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "builder"})
		if err != nil || result.Pending || result.Fingerprint != identity.Fingerprint {
			t.Fatalf("Enroll() = %+v, %v; want %s enrolled", result, err, identity.Fingerprint)
		}
	}
}

// Enroll never trusts a host key: only node add pins one.
func TestEnrollNeedsAPinnedHostKey(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	writeNodesFile(t, agent, "schema: aplane.apdeploy-nodes.v1\nnodes:\n  vault:\n    url: "+node.URL+"\n")

	_, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "builder"})
	if !errors.Is(err, sshtunnel.ErrUnknownHostKey) || !strings.Contains(err.Error(), "only apdeploy node add pins one") {
		t.Fatalf("Enroll() error = %v, want ErrUnknownHostKey and the advice to add the node", err)
	}
	if requests := node.EnrollmentRequests(); len(requests) != 0 {
		t.Fatalf("the node received %+v from an unpinned connection", requests)
	}
}

func TestEnrollRefusesAnUnknownNode(t *testing.T) {
	agent, _ := initAgent(t)
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("Enroll() error = %v, want ErrUnknownNode", err)
	}
}

// The identity is the agent's own key file; a missing one is refused, never
// replaced by a new key or the SSH agent's.
func TestEnrollNeedsTheIdentityFile(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	addNode(t, agent, "vault", node)
	if err := os.Remove(agent.path(identityFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "builder"}); !errors.Is(err, sshtunnel.ErrNoIdentityKey) {
		t.Fatalf("Enroll() error = %v, want ErrNoIdentityKey", err)
	}
	if _, err := os.Lstat(agent.path(identityFile)); !os.IsNotExist(err) {
		t.Fatalf("an identity was created: %v", err)
	}
	if requests := node.EnrollmentRequests(); len(requests) != 0 {
		t.Fatalf("the node received %+v", requests)
	}
}
