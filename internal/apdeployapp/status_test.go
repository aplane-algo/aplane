// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// statusHandler answers /status as a node does: its role and change mode,
// and the role the connection's key is enrolled in.
func statusHandler(nodeRole, changes string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		identity, ok := auth.ConnIdentityFromContext(r.Context())
		if !ok {
			http.Error(w, "no identity", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(signerapi.StatusResponse{
			NodeRole:     nodeRole,
			Role:         string(identity.Role),
			AgentChanges: changes,
			State:        "unlocked",
			BuildVersion: "test",
		})
	})
}

func TestStatusReadsANodeAsAnAgent(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, statusHandler("signer", "review"), false)
	addNode(t, agent, "vault", node)
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "builder"}); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	result, err := agent.Status(t.Context(), StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	want := NodeStatus{
		Node: "vault", Code: NodeOK,
		NodeRole: "signer", State: "unlocked", Role: "agent", AgentChanges: "review",
	}
	if len(result.Nodes) != 1 || result.Nodes[0] != want {
		t.Fatalf("Status() = %+v, want %+v", result.Nodes, want)
	}
	requireConnectionsClosed(t, node)
}

// A node that cannot be read is reported with why, and the others are still
// read.
func TestStatusReportsEachNodeItCannotRead(t *testing.T) {
	agent, identity := initAgent(t)

	ready := serveNode(t, statusHandler("cosigner", "direct"), false)
	addNode(t, agent, "ready", ready)
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "ready", Label: "builder"}); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	pending := serveNode(t, statusHandler("signer", "review"), true)
	addNode(t, agent, "pending", pending)
	if result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "pending", Label: "builder"}); err != nil || !result.Pending {
		t.Fatalf("Enroll() = %+v, %v; want pending", result, err)
	}

	// The agent's key enrolled in the client role, as an operator importing
	// it would.
	client := serveNode(t, statusHandler("signer", "review"), false)
	addNode(t, agent, "client", client)
	enrollAsClient := sshtunnel.NewClient(client.Host, client.Port, agent.path(identityFile), agent.path(knownHostsFile))
	if _, err := enrollAsClient.RequestEnrollment(t.Context(), auth.RoleClient, ""); err != nil {
		t.Fatalf("enroll as a client: %v", err)
	}

	moved := serveNode(t, statusHandler("signer", "review"), false)
	unpinned := serveNode(t, statusHandler("signer", "review"), false)
	nodes, err := agent.Nodes()
	if err != nil {
		t.Fatal(err)
	}
	for name, url := range map[string]string{"moved": moved.URL, "unpinned": unpinned.URL, "down": closedPortURL(t)} {
		node, err := parseNode(name, url)
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, node)
	}
	if err := agent.writeNodes(nodes); err != nil {
		t.Fatal(err)
	}
	// moved's host key is pinned, but not the one it presents.
	pins := readFile(t, agent.path(knownHostsFile))
	pinOtherHostKey(t, agent, moved)
	appendFile(t, agent.path(knownHostsFile), pins)

	result, err := agent.Status(t.Context(), StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	want := map[string]NodeStatusCode{
		"client":   NodeNotAgent,
		"down":     NodeUnavailable,
		"moved":    NodeHostKeyMismatch,
		"pending":  NodeNotEnrolled,
		"ready":    NodeOK,
		"unpinned": NodeHostKeyUnknown,
	}
	var names []string
	for _, status := range result.Nodes {
		names = append(names, status.Node)
		if status.Code != want[status.Node] {
			t.Errorf("%s: code %s (%s), want %s", status.Node, status.Code, status.Detail, want[status.Node])
		}
		// A node that answered sent no error.
		if answered := status.Code == NodeOK || status.Code == NodeNotAgent; answered == (status.Detail != "") {
			t.Errorf("%s: code %s with detail %q", status.Node, status.Code, status.Detail)
		}
	}
	if len(names) != len(want) || names[0] != "client" || names[len(names)-1] != "unpinned" {
		t.Fatalf("Status() read %v, want every node by name", names)
	}
	for _, status := range result.Nodes {
		switch status.Node {
		case "ready":
			if status.NodeRole != "cosigner" || status.Role != "agent" || status.AgentChanges != "direct" {
				t.Errorf("ready: %+v", status)
			}
		case "client":
			if status.Role != "client" {
				t.Errorf("client: role %q, want client", status.Role)
			}
		}
	}
	if pending.Enrolled(identity.Fingerprint) {
		t.Fatal("status enrolled the pending key")
	}
	// Only node add pins a host key, and the detail says so.
	for _, status := range result.Nodes {
		if status.Node == "unpinned" && !strings.Contains(status.Detail, "only apdeploy node add pins one") {
			t.Errorf("unpinned: detail %q does not name node add", status.Detail)
		}
	}
}

// A node whose /status cannot be read is unavailable, with the reason.
func TestStatusReportsAFailedRead(t *testing.T) {
	agent, _ := initAgent(t)
	failing := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "status is broken here", http.StatusInternalServerError)
	})
	node := serveNode(t, failing, false)
	addNode(t, agent, "vault", node)
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "builder"}); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	result, err := agent.Status(t.Context(), StatusRequest{})
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("Status() = %+v, %v", result, err)
	}
	if got := result.Nodes[0]; got.Code != NodeUnavailable || !strings.Contains(got.Detail, "status is broken here") || got.State != "" {
		t.Fatalf("Status() = %+v, want unavailable with the node's reason", got)
	}
}

func TestStatusOfOneNode(t *testing.T) {
	agent, _ := initAgent(t)
	vault := serveNode(t, statusHandler("signer", "review"), false)
	control := serveNode(t, statusHandler("cosigner", "review"), false)
	addNode(t, agent, "vault", vault)
	addNode(t, agent, "control", control)

	result, err := agent.Status(t.Context(), StatusRequest{Node: "vault"})
	if err != nil || len(result.Nodes) != 1 || result.Nodes[0].Node != "vault" || result.Nodes[0].Code != NodeNotEnrolled {
		t.Fatalf("Status(vault) = %+v, %v; want vault alone, not enrolled", result.Nodes, err)
	}
	if _, err := agent.Status(t.Context(), StatusRequest{Node: "treasury"}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("Status(treasury) error = %v, want ErrUnknownNode", err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func appendFile(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
