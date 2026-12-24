// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
)

// pinsPath is the known_hosts file apshell's endpoints use unless they name
// another.
func pinsPath(agent *Agent) string { return filepath.Join(agent.clientData, ".ssh", "known_hosts") }

// hostPattern is node's host as a known_hosts line names it.
func hostPattern(node *sshtest.Node) string {
	return knownhosts.Normalize(fmt.Sprintf("%s:%d", node.Host, node.Port))
}

func writePins(t *testing.T, agent *Agent, pins string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(pinsPath(agent)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinsPath(agent), []byte(pins), 0o600); err != nil {
		t.Fatal(err)
	}
}

// pinOtherHostKey pins a key that is not node's for node's address, and
// nothing else.
func pinOtherHostKey(t *testing.T, agent *Agent, node *sshtest.Node) {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writePins(t, agent, knownhosts.Line([]string{hostPattern(node)}, key)+"\n")
}

// Enrolling at a node with no pinned host key shows the key once and pins an
// approved one where apshell looks for it. One pinned already, by apshell or by
// an earlier enroll, is not asked about.
func TestEnrollPinsAnApprovedHostKey(t *testing.T) {
	agent, identity := initAgent(t)
	node := serveNode(t, nil, true)
	addEndpoint(t, agent, "vault", node.URL)
	writePins(t, agent, "# mine")

	trust := &approvals{approve: true}
	result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}, trust.handler)
	if err != nil || result.PinnedHostKey != hostFingerprint(node) || !result.Pending || result.Fingerprint != identity.Fingerprint {
		t.Fatalf("Enroll() = %+v, %v; want the host key pinned and the request pending", result, err)
	}
	if !slices.Equal(trust.shown, []string{hostFingerprint(node)}) {
		t.Fatalf("the approval was shown %v, want the host key once", trust.shown)
	}
	want := "# mine\n" + knownhosts.Line([]string{hostPattern(node)}, node.Server.HostPublicKey()) + "\n"
	if got := string(readFile(t, pinsPath(agent))); got != want {
		t.Fatalf("known_hosts = %q, want %q", got, want)
	}
	trust = &approvals{approve: true}
	result, err = agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}, trust.handler)
	if err != nil || result.PinnedHostKey != "" || len(trust.shown) != 0 {
		t.Fatalf("Enroll() again = %+v, %v, shown %v", result, err, trust.shown)
	}
	requireConnectionsClosed(t, node)
}

// The pin goes to the endpoint's own known_hosts file when it names one, and a
// node that holds the agent's key already is no different.
func TestEnrollPinsInTheEndpointsKnownHosts(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}, nil); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "pins")
	writeEndpoints(t, agent, "schema_version: 2\nendpoints:\n  vault: {role: signer, url: \""+node.URL+"\", known_hosts_path: "+other+"}\n")
	trust := &approvals{approve: true}
	result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}, trust.handler)
	if err != nil || result.PinnedHostKey != hostFingerprint(node) || result.Pending {
		t.Fatalf("Enroll() = %+v, %v", result, err)
	}
	if !strings.HasPrefix(string(readFile(t, other)), hostPattern(node)+" ") {
		t.Fatalf("the pin is not in %s", other)
	}
	requireConnectionsClosed(t, node)
}

// A host key the person does not trust is not pinned, and nothing is asked of
// the node.
func TestEnrollWithARefusedHostKey(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	addEndpoint(t, agent, "vault", node.URL)
	refuse := &approvals{}
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}, refuse.handler); err == nil || !strings.Contains(err.Error(), "host key rejected by user") || len(refuse.shown) != 1 {
		t.Fatalf("Enroll() error = %v, shown %v", err, refuse.shown)
	}
	if _, err := os.Lstat(pinsPath(agent)); !os.IsNotExist(err) {
		t.Fatalf("known_hosts exists after a refused host key: %v", err)
	}
	if requests := node.EnrollmentRequests(); len(requests) != 0 {
		t.Fatalf("the node received %+v", requests)
	}
}

// A pinned key that is not the node's is refused, never asked about or
// replaced, and the error says what a person does.
func TestEnrollRefusesAChangedHostKey(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	addEndpoint(t, agent, "vault", node.URL)
	pinOtherHostKey(t, agent, node)
	pins := readFile(t, pinsPath(agent))
	trust := &approvals{approve: true}
	_, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}, trust.handler)
	if !errors.Is(err, sshtunnel.ErrHostKeyMismatch) || !strings.Contains(err.Error(), "removes the old one from the known_hosts file") || len(trust.shown) != 0 {
		t.Fatalf("Enroll() error = %v, shown %v", err, trust.shown)
	}
	if got := readFile(t, pinsPath(agent)); string(got) != string(pins) {
		t.Fatalf("known_hosts = %q, want %q", got, pins)
	}
}

// What a model is told of a known_hosts file apdeploy cannot read names the file
// and not where it is, wherever an endpoint keeps it.
func TestConnectErrorsNameNoDirectory(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	elsewhere := t.TempDir()
	writeFile(t, filepath.Join(elsewhere, "pins"), "not a pin\n")
	writeEndpoints(t, agent, "schema_version: 2\nendpoints:\n  vault: {role: signer, url: \""+node.URL+"\", known_hosts_path: "+elsewhere+"/pins}\n")
	result, err := agent.Status(t.Context(), StatusRequest{})
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("Status() = %+v, %v", result, err)
	}
	if detail := result.Nodes[0].Detail; !strings.Contains(detail, "pins") || strings.Contains(detail, elsewhere) {
		t.Fatalf("detail = %q", detail)
	}
}

// Every key pinned for the node is told, a hashed line's too, and a file that
// cannot be read is an error, never no pin.
func TestPinnedFingerprints(t *testing.T) {
	agent, _ := initAgent(t)
	vault, control := serveNode(t, nil, false), serveNode(t, nil, false)
	addEndpoint(t, agent, "vault", vault.URL)
	node, err := agent.node("vault")
	if err != nil {
		t.Fatal(err)
	}
	pin := func(node *sshtest.Node) string {
		return knownhosts.Line([]string{hostPattern(node)}, node.Server.HostPublicKey()) + "\n"
	}
	if prints, err := pinnedFingerprints(node); err != nil || len(prints) != 0 {
		t.Fatalf("with no known_hosts: %v, %v", prints, err)
	}
	writePins(t, agent, pin(control))
	if prints, err := pinnedFingerprints(node); err != nil || len(prints) != 0 {
		t.Fatalf("with another node's pin: %v, %v", prints, err)
	}
	writePins(t, agent, pin(control)+strings.Replace(pin(vault), hostPattern(vault), knownhosts.HashHostname(hostPattern(vault)), 1))
	if prints, err := pinnedFingerprints(node); err != nil || !slices.Equal(prints, []string{hostFingerprint(vault)}) {
		t.Fatalf("with a hashed pin: %v, %v", prints, err)
	}
	writePins(t, agent, "not a pin\n")
	if prints, err := pinnedFingerprints(node); err == nil {
		t.Fatalf("with a broken known_hosts: %v", prints)
	}
}

// A host key pinned stays pinned when the enrollment request then fails, and
// the result says so with the error.
func TestEnrollReportsAPinWhenTheRequestFails(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, true)
	addEndpoint(t, agent, "vault", node.URL)
	yes := &approvals{approve: true}
	result, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: strings.Repeat("x", 500)}, yes.handler)
	if err == nil || result.PinnedHostKey != hostFingerprint(node) || result.Fingerprint != "" {
		t.Fatalf("Enroll() = %+v, %v; want the pin and an error", result, err)
	}
}
