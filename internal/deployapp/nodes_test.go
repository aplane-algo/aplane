// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
)

// addEndpoint adds an endpoint to the client data directory as apshell does.
func addEndpoint(t *testing.T, d *Deployer, alias string, endpoint config.ClientEndpointConfig) {
	t.Helper()
	plan, err := config.PlanStoredClientEndpointUpsert(d.dataDir, alias, endpoint, true)
	if err == nil {
		err = config.SaveStoredClientEndpointRegistry(d.dataDir, plan.Registry)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// signerAt is an endpoint for a signer at url, with the client's default key.
func signerAt(url string) config.ClientEndpointConfig {
	return config.ClientEndpointConfig{Role: config.ClientEndpointRoleOtherSigner, URL: url}
}

// endpointOf is an endpoint in role for node, with SSH settings of its own: the
// key the node was started with, and its pinned host key.
func endpointOf(role string, node *sshtest.Node) config.ClientEndpointConfig {
	return config.ClientEndpointConfig{Role: role, URL: node.URL, IdentityFile: node.IdentityFile, KnownHostsPath: node.KnownHostsPath}
}

// Every endpoint is a node, whatever its role, and no other is.
func TestNodesAreTheEndpoints(t *testing.T) {
	d := New(t.TempDir())
	if nodes, err := d.nodes(); err != nil || len(nodes) != 0 {
		t.Fatalf("nodes() with no endpoints.yaml = %+v, %v; want none", nodes, err)
	}
	write := func(content string) {
		if err := os.WriteFile(config.GetClientEndpointsPath(d.dataDir), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`schema_version: 2
endpoints:
  vault: {role: signer, url: "ssh://signer.example"}
  Recovery.1: {role: other-signer, url: "ssh://[::1]:2222", known_hosts_path: pins, identity_file: key}
  control: {role: cosigner, url: "ssh://[fe80::1%25eth0]:2222"}
`)
	nodes, err := d.nodes()
	if err != nil || len(nodes) != 3 {
		t.Fatalf("nodes() = %+v, %v", nodes, err)
	}
	for _, want := range []struct{ name, url, identity, knownHosts, enroll string }{
		{"Recovery.1", "ssh://[::1]:2222", "key", "pins", "enroll --endpoint Recovery.1"},
		{"control", "ssh://[fe80::1%25eth0]:2222", ".ssh/id_ed25519", ".ssh/known_hosts", "enroll --endpoint control"},
		{"vault", "ssh://signer.example:1127", ".ssh/id_ed25519", ".ssh/known_hosts", "enroll"},
	} {
		node := nodes[want.name]
		if node.Name != want.name || node.URL != want.url || node.ssh.KnownHostsPath != filepath.Join(d.dataDir, want.knownHosts) ||
			node.ssh.IdentityFile != filepath.Join(d.dataDir, want.identity) || node.enrollCommand() != want.enroll {
			t.Errorf("node = %+v, want %+v", node, want)
		}
	}
	write("endpoints: [")
	if nodes, err := d.nodes(); err == nil {
		t.Fatalf("nodes() of a broken endpoints.yaml = %+v", nodes)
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

// A file names its nodes by endpoint, and uses one node once, however many
// aliases it has.
func TestBundleNodesAreEndpoints(t *testing.T) {
	d := New(t.TempDir())
	n := newExample(t, false)
	aliases := []string{n.bundle.Nodes[0].Endpoint, n.bundle.Nodes[1].Endpoint}
	slices.Sort(aliases)
	problem := func() string {
		_, err := d.bundleNodes(n.bundle)
		if err == nil {
			return ""
		}
		if !errors.Is(err, ErrEndpoint) {
			t.Fatalf("bundleNodes() error = %v", err)
		}
		return err.Error()
	}
	addEndpoint(t, d, aliases[0], signerAt("ssh://signer.example:2222"))
	if got := problem(); !strings.Contains(got, "there is no endpoint "+aliases[1]+": add it with \"endpoints create --alias "+aliases[1]) || strings.Contains(got, "endpoint "+aliases[0]) {
		t.Fatalf("with one endpoint missing: %q", got)
	}
	for one, other := range map[string]string{
		"ssh://signer.example": "ssh://Signer.example.:1127",
		"ssh://[::1]":          "ssh://[0:0:0:0:0:0:0:1]:1127",
	} {
		addEndpoint(t, d, aliases[0], signerAt(one))
		addEndpoint(t, d, aliases[1], signerAt(other))
		if got := problem(); !strings.Contains(got, ", and so is ") {
			t.Errorf("with %s and %s: %q", one, other, got)
		}
	}
	addEndpoint(t, d, aliases[1], signerAt("ssh://cosigner.example"))
	if got := problem(); got != "" {
		t.Fatalf("with both endpoints: %q", got)
	}
}
