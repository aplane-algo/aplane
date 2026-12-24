// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
)

// approvals is a host key approval handler that answers with approve and
// records each fingerprint it was shown.
type approvals struct {
	approve bool
	shown   []string
}

func (a *approvals) handler(_ string, fingerprint string) (bool, error) {
	a.shown = append(a.shown, fingerprint)
	return a.approve, nil
}

// serveNode starts an in-process node with no key enrolled.
func serveNode(t *testing.T, handler http.Handler, queue bool) *sshtest.Node {
	t.Helper()
	if handler == nil {
		handler = http.NotFoundHandler()
	}
	return sshtest.ServeWithOptions(t, handler, sshtest.Options{Unenrolled: true, Queue: queue})
}

// addEndpoint adds url to the client data directory as apshell does.
func addEndpoint(t *testing.T, agent *Agent, name, url string) {
	t.Helper()
	plan, err := config.PlanStoredClientEndpointUpsert(agent.clientData, name,
		config.ClientEndpointConfig{Role: config.ClientEndpointRoleOtherSigner, URL: url}, true)
	if err == nil {
		err = config.SaveStoredClientEndpointRegistry(agent.clientData, plan.Registry)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// addNode adds node under name, with its host key pinned.
func addNode(t *testing.T, agent *Agent, name string, node *sshtest.Node) {
	t.Helper()
	addEndpoint(t, agent, name, node.URL)
	added, err := agent.node(name)
	if err != nil {
		t.Fatal(err)
	}
	trust := &approvals{approve: true}
	if _, err := agent.pinHostKey(t.Context(), added, trust.handler); err != nil {
		t.Fatalf("pin %s: %v", name, err)
	}
}

func hostFingerprint(node *sshtest.Node) string {
	return ssh.FingerprintSHA256(node.Server.HostPublicKey())
}

// writeEndpoints writes endpoints.yaml as given.
func writeEndpoints(t *testing.T, agent *Agent, content string) {
	t.Helper()
	if err := os.WriteFile(config.GetClientEndpointsPath(agent.clientData), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Every endpoint apshell has is a node, whatever its role, and no other is.
func TestNodesAreTheEndpoints(t *testing.T) {
	agent, _ := initAgent(t)
	if nodes, err := agent.Nodes(); err != nil || nodes == nil || len(nodes) != 0 {
		t.Fatalf("Nodes() with no endpoints.yaml = %+v, %v; want none", nodes, err)
	}
	writeEndpoints(t, agent, `schema_version: 2
endpoints:
  vault: {role: signer, url: "ssh://signer.example"}
  Recovery.1: {role: other-signer, url: "ssh://[::1]:2222", known_hosts_path: pins}
  control: {role: cosigner, url: "ssh://[fe80::1%25eth0]:2222"}
`)
	nodes, err := agent.Nodes()
	if err != nil || len(nodes) != 3 {
		t.Fatalf("Nodes() = %+v, %v", nodes, err)
	}
	for i, want := range []struct{ name, url, knownHosts string }{
		{"Recovery.1", "ssh://[::1]:2222", "pins"},
		{"control", "ssh://[fe80::1%25eth0]:2222", ".ssh/known_hosts"},
		{"vault", "ssh://signer.example:1127", ".ssh/known_hosts"},
	} {
		if node := nodes[i]; node.Name != want.name || node.URL != want.url || node.ssh.KnownHostsPath != filepath.Join(agent.clientData, want.knownHosts) {
			t.Errorf("node %d = %+v, want %+v", i, node, want)
		}
	}
	writeEndpoints(t, agent, "endpoints: [")
	if nodes, err := agent.Nodes(); err == nil {
		t.Fatalf("Nodes() of a broken endpoints.yaml = %+v", nodes)
	}
}

// requireConnectionsClosed waits for node to hold no SSH connection: the
// client closes its own, and the server sees that shortly after.
func requireConnectionsClosed(t *testing.T, node *sshtest.Node) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for node.Server.ActiveConnectionCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d SSH connections are still open", node.Server.ActiveConnectionCount())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// closedPortURL is the URL of a port nothing listens on.
func closedPortURL(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return "ssh://" + address
}

// A deployment names its nodes by endpoint, and binds one node once, however
// many aliases it has.
func TestDeploymentNodesAreEndpoints(t *testing.T) {
	agent, _ := initAgent(t)
	n := newExample(t, true)
	aliases := []string{n.bundle.Nodes[0].Endpoint, n.bundle.Nodes[1].Endpoint}
	problem := func() string {
		_, err := agent.deploymentNodes(n.bundle)
		if err == nil {
			return ""
		}
		return err.Error()
	}
	addEndpoint(t, agent, aliases[0], "ssh://signer.example:2222")
	if got := problem(); !strings.Contains(got, "apshell has no endpoint "+aliases[1]) || !strings.Contains(got, "endpoints create") || strings.Contains(got, aliases[0]+";") {
		t.Fatalf("with one endpoint missing: %q", got)
	}
	for one, other := range map[string]string{
		"ssh://signer.example": "ssh://Signer.example.:1127",
		"ssh://[::1]":          "ssh://[0:0:0:0:0:0:0:1]:1127",
	} {
		writeEndpoints(t, agent, "schema_version: 2\nendpoints:\n  "+aliases[0]+": {role: signer, url: \""+one+"\"}\n  "+
			aliases[1]+": {role: other-signer, url: \""+other+"\"}\n")
		if got := problem(); !strings.Contains(got, "which node "+n.bundle.Nodes[0].Name+" binds too") {
			t.Errorf("with %s and %s: %q", one, other, got)
		}
	}
	addEndpoint(t, agent, aliases[1], "ssh://cosigner.example")
	if got := problem(); got != "" {
		t.Fatalf("with both endpoints: %q", got)
	}
}
