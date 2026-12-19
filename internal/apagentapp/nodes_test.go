// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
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

// addNode adds node under name, trusting its host key.
func addNode(t *testing.T, agent *Agent, name string, node *sshtest.Node) {
	t.Helper()
	trust := &approvals{approve: true}
	if _, err := agent.AddNode(t.Context(), AddNodeRequest{Name: name, URL: node.URL}, trust.handler); err != nil {
		t.Fatalf("AddNode(%s): %v", name, err)
	}
}

func hostFingerprint(node *sshtest.Node) string {
	return ssh.FingerprintSHA256(node.Server.HostPublicKey())
}

func TestParseNode(t *testing.T) {
	for _, tc := range []struct{ name, url, want string }{
		{"vault", "ssh://signer.example:2222", "ssh://signer.example:2222"},
		{"vault", "ssh://signer.example", "ssh://signer.example:1127"},
		{"v-1_a", "ssh://10.0.0.1:22", "ssh://10.0.0.1:22"},
		{"vault", "ssh://[::1]:2222", "ssh://[::1]:2222"},
		{"vault", "ssh://[::1]", "ssh://[::1]:1127"},
		// One host has one URL.
		{"vault", "ssh://Signer.EXAMPLE:2222", "ssh://signer.example:2222"},
		{"vault", "ssh://signer.example.:2222", "ssh://signer.example:2222"},
		{"vault", "ssh://signer.example.", "ssh://signer.example:1127"},
		{"vault", "ssh://[0:0:0:0:0:0:0:1]:2222", "ssh://[::1]:2222"},
		{"vault", "ssh://[2001:DB8::0001]", "ssh://[2001:db8::1]:1127"},
		{"vault", "ssh://signer_1.internal:22", "ssh://signer_1.internal:22"},
	} {
		node, err := parseNode(tc.name, tc.url)
		if err != nil || node.URL != tc.want {
			t.Errorf("parseNode(%q, %q) = %q, %v; want %q", tc.name, tc.url, node.URL, err, tc.want)
		}
	}
	for _, tc := range []struct{ name, url string }{
		{"Vault", "ssh://signer.example:2222"},
		{"1vault", "ssh://signer.example:2222"},
		{"vault node", "ssh://signer.example:2222"},
		{"", "ssh://signer.example:2222"},
		{strings.Repeat("v", 65), "ssh://signer.example:2222"},
		{"vault", ""},
		{"vault", "http://signer.example:2222"},
		{"vault", "signer.example:2222"},
		{"vault", "ssh://"},
		{"vault", "ssh://signer.example:0"},
		{"vault", "ssh://signer.example:65536"},
		{"vault", "ssh://admin@signer.example:2222"},
		{"vault", "ssh://signer.example:2222/"},
		{"vault", "ssh://signer.example:2222/path"},
		{"vault", "ssh://signer.example:2222?x=1"},
		{"vault", "ssh://signer.example:2222#frag"},
		{"vault", " ssh://signer.example:2222"},
		// No known_hosts pattern, list or zone, and nothing a DNS name
		// cannot hold.
		{"vault", "ssh://*:2222"},
		{"vault", "ssh://*.example:2222"},
		{"vault", "ssh://signer?.example:2222"},
		{"vault", "ssh://!signer.example:2222"},
		{"vault", "ssh://signer.example,other.example:2222"},
		{"vault", "ssh://[fe80::1%25eth0]:2222"},
		{"vault", "ssh://[fe80::1%eth0]:2222"},
		{"vault", "ssh://signer..example:2222"},
		{"vault", "ssh://.:2222"},
		{"vault", "ssh://sig%1Bner.example:2222"},
		{"vault", "ssh://sig%20ner.example:2222"},
		{"vault", "ssh://" + strings.Repeat("a", 64) + ".example:2222"},
		{"vault", "ssh://" + strings.Repeat("a.", 127) + "ab:2222"},
	} {
		if _, err := parseNode(tc.name, tc.url); !errors.Is(err, ErrInvalidNode) {
			t.Errorf("parseNode(%q, %q) error = %v, want ErrInvalidNode", tc.name, tc.url, err)
		}
	}
}

func TestAddNodePinsTheHostKeyAndRecordsTheNode(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	trust := &approvals{approve: true}
	result, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: node.URL}, trust.handler)
	if err != nil {
		t.Fatalf("AddNode: %v", err)
	}
	want := hostFingerprint(node)
	if !result.Pinned || result.HostKeyFingerprint != want || result.Node.Name != "vault" || result.Node.URL != node.URL {
		t.Fatalf("AddNode() = %+v, want vault at %s pinned with %s", result, node.URL, want)
	}
	if len(trust.shown) != 1 || trust.shown[0] != want {
		t.Fatalf("the approval was shown %v, want %s once", trust.shown, want)
	}
	nodes, err := agent.Nodes()
	if err != nil || len(nodes) != 1 || nodes[0].Name != "vault" || nodes[0].URL != node.URL {
		t.Fatalf("Nodes() = %+v, %v; want vault at %s", nodes, err, node.URL)
	}
	requireMode(t, agent.path(nodesFile), 0o600)
	requireMode(t, agent.path(knownHostsFile), 0o600)
	pins, err := os.ReadFile(agent.path(knownHostsFile))
	if err != nil {
		t.Fatal(err)
	}
	if want := knownhosts.Line([]string{fmt.Sprintf("[%s]:%d", node.Host, node.Port)}, node.Server.HostPublicKey()); strings.TrimSpace(string(pins)) != want {
		t.Fatalf("known_hosts = %q, want %q", pins, want)
	}
	if _, err := Open(agent.dir); err != nil {
		t.Fatalf("Open after node add: %v", err)
	}
}

// A node is added once, under one name: a second name for its URL or a
// second URL for its name is refused before anything connects.
func TestAddNodeRefusesADuplicate(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	other := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)

	for _, req := range []AddNodeRequest{
		{Name: "vault", URL: other.URL},
		{Name: "vault-again", URL: node.URL},
		{Name: "vault", URL: node.URL},
	} {
		trust := &approvals{approve: true}
		if _, err := agent.AddNode(t.Context(), req, trust.handler); !errors.Is(err, ErrNodeExists) {
			t.Fatalf("AddNode(%+v) error = %v, want ErrNodeExists", req, err)
		}
		if len(trust.shown) != 0 {
			t.Fatalf("AddNode(%+v) asked to trust %v", req, trust.shown)
		}
	}
	if nodes, err := agent.Nodes(); err != nil || len(nodes) != 1 {
		t.Fatalf("Nodes() = %+v, %v; want vault alone", nodes, err)
	}
}

func TestAddNodeRefusesAnInvalidNodeBeforeConnecting(t *testing.T) {
	agent, _ := initAgent(t)
	trust := &approvals{approve: true}
	for _, req := range []AddNodeRequest{
		{Name: "Vault", URL: "ssh://127.0.0.1:1"},
		{Name: "vault", URL: "https://127.0.0.1:1"},
	} {
		if _, err := agent.AddNode(t.Context(), req, trust.handler); !errors.Is(err, ErrInvalidNode) {
			t.Fatalf("AddNode(%+v) error = %v, want ErrInvalidNode", req, err)
		}
	}
	if len(trust.shown) != 0 {
		t.Fatalf("an invalid node was connected to: %v", trust.shown)
	}
}

// A host key the caller does not trust is neither pinned nor recorded.
func TestAddNodeWithARefusedHostKeyRecordsNothing(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	refuse := &approvals{approve: false}
	if _, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: node.URL}, refuse.handler); err == nil {
		t.Fatal("AddNode with the host key refused succeeded")
	}
	if len(refuse.shown) != 1 {
		t.Fatalf("the approval was shown %v, want once", refuse.shown)
	}
	if nodes, err := agent.Nodes(); err != nil || len(nodes) != 0 {
		t.Fatalf("Nodes() = %+v, %v; want none", nodes, err)
	}
	if _, err := os.Lstat(agent.path(knownHostsFile)); !os.IsNotExist(err) {
		t.Fatalf("known_hosts exists after a refused host key: %v", err)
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

// A node that holds the agent's key lets node add in; node add closes the
// connection it opened.
func TestAddNodeClosesItsConnection(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault", Label: "builder"}); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	writeNodesFile(t, agent, "schema: aplane.apagent-nodes.v1\nnodes: {}\n")
	requireConnectionsClosed(t, node)
	trust := &approvals{approve: true}
	if _, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: node.URL}, trust.handler); err != nil {
		t.Fatalf("AddNode of an enrolled key: %v", err)
	}
	requireConnectionsClosed(t, node)
}

// A host already pinned is not asked about again.
func TestAddNodeUsesAnExistingPin(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	pins, err := os.ReadFile(node.KnownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent.path(knownHostsFile), pins, 0o600); err != nil {
		t.Fatal(err)
	}
	trust := &approvals{approve: true}
	result, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: node.URL}, trust.handler)
	if err != nil || result.Pinned || len(trust.shown) != 0 {
		t.Fatalf("AddNode() = %+v, %v, shown %v; want the existing pin used", result, err, trust.shown)
	}
	if result.HostKeyFingerprint != hostFingerprint(node) {
		t.Fatalf("AddNode() reports host key %q, want the pinned %s", result.HostKeyFingerprint, hostFingerprint(node))
	}
}

// The approved host key is pinned before the node is recorded, so a node
// add that then fails leaves the pin; the retry uses it and still reports
// the host key.
func TestAddNodeRetriedAfterAFailedWriteReportsThePin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	approveThenLock := func(host, fingerprint string) (bool, error) {
		// known_hosts is opened for the pin after this; nodes.yaml's temp
		// file cannot be created.
		if err := os.WriteFile(agent.path(knownHostsFile), nil, 0o600); err != nil {
			return false, err
		}
		return true, os.Chmod(agent.dir, 0o500)
	}
	_, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: node.URL}, approveThenLock)
	if err := os.Chmod(agent.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err == nil {
		t.Fatal("AddNode succeeded with nodes.yaml unwritable")
	}
	if nodes, err := agent.Nodes(); err != nil || len(nodes) != 0 {
		t.Fatalf("Nodes() = %+v, %v; want none recorded", nodes, err)
	}

	trust := &approvals{approve: true}
	result, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: node.URL}, trust.handler)
	if err != nil || result.Pinned || result.HostKeyFingerprint != hostFingerprint(node) || len(trust.shown) != 0 {
		t.Fatalf("retry = %+v, %v, shown %v; want the pin from the failed add reported", result, err, trust.shown)
	}
}

// nodes.yaml in place but not synced is a node recorded, with a warning.
func TestAddNodeReportsAnUnsyncedWrite(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	pins, err := os.ReadFile(node.KnownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent.path(knownHostsFile), pins, 0o600); err != nil {
		t.Fatal(err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	trust := &approvals{approve: true}
	result, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: node.URL}, trust.handler)
	fsutil.TestHook = nil
	if err != nil || !result.NotDurable {
		t.Fatalf("AddNode() = %+v, %v; want the node recorded, not durably", result, err)
	}
	if nodes, err := agent.Nodes(); err != nil || len(nodes) != 1 {
		t.Fatalf("Nodes() = %+v, %v; want vault", nodes, err)
	}
}

// addDuringPrompt is an approval handler that, while the prompt waits,
// adds req through another opening of agent's directory, as a second apagent
// would, then approves.
func addDuringPrompt(t *testing.T, agent *Agent, req AddNodeRequest) sshtunnel.HostKeyApprovalHandler {
	return func(string, string) (bool, error) {
		other, err := Open(agent.dir)
		if err != nil {
			return false, err
		}
		trust := &approvals{approve: true}
		if _, err := other.AddNode(t.Context(), req, trust.handler); err != nil {
			return false, fmt.Errorf("the other node add: %w", err)
		}
		return true, nil
	}
}

// nodes.yaml is read again after the prompt, which may wait long: a node
// another apagent added meanwhile is kept, and its name or URL refused.
func TestAddNodeRereadsTheNodesAfterThePrompt(t *testing.T) {
	vault := serveNode(t, nil, false)
	control := serveNode(t, nil, false)

	t.Run("another node", func(t *testing.T) {
		agent, _ := initAgent(t)
		during := addDuringPrompt(t, agent, AddNodeRequest{Name: "control", URL: control.URL})
		if _, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: vault.URL}, during); err != nil {
			t.Fatalf("AddNode(vault): %v", err)
		}
		nodes, err := agent.Nodes()
		if err != nil || len(nodes) != 2 || nodes[0].Name != "control" || nodes[1].Name != "vault" {
			t.Fatalf("Nodes() = %+v, %v; want control and vault", nodes, err)
		}
	})
	t.Run("the same name", func(t *testing.T) {
		agent, _ := initAgent(t)
		during := addDuringPrompt(t, agent, AddNodeRequest{Name: "vault", URL: control.URL})
		if _, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: vault.URL}, during); !errors.Is(err, ErrNodeExists) {
			t.Fatalf("AddNode(vault) error = %v, want ErrNodeExists", err)
		}
		if nodes, err := agent.Nodes(); err != nil || len(nodes) != 1 || nodes[0].URL != control.URL {
			t.Fatalf("Nodes() = %+v, %v; want the other vault alone", nodes, err)
		}
	})
}

// A host named in another case, or with a trailing dot, is the same node.
func TestAddNodeRefusesAnotherSpellingOfAHost(t *testing.T) {
	agent, _ := initAgent(t)
	writeNodesFile(t, agent, "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: ssh://localhost:2222\n")
	for _, url := range []string{"ssh://LOCALHOST:2222", "ssh://localhost.:2222", "ssh://LocalHost.:2222"} {
		trust := &approvals{approve: true}
		if _, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault-again", URL: url}, trust.handler); !errors.Is(err, ErrNodeExists) {
			t.Fatalf("AddNode(%s) error = %v, want ErrNodeExists", url, err)
		}
		if len(trust.shown) != 0 {
			t.Fatalf("AddNode(%s) connected", url)
		}
	}
}

// pinOtherHostKey pins a key that is not node's for node's address.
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
	line := knownhosts.Line([]string{fmt.Sprintf("[%s]:%d", node.Host, node.Port)}, key) + "\n"
	if err := os.WriteFile(agent.path(knownHostsFile), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeNodesFile writes nodes.yaml as given, bypassing node add.
func writeNodesFile(t *testing.T, agent *Agent, content string) {
	t.Helper()
	if err := os.WriteFile(agent.path(nodesFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNodesReadsTheFileStrictly(t *testing.T) {
	agent, _ := initAgent(t)
	writeNodesFile(t, agent, "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: ssh://signer.example\n  control:\n    url: ssh://cosigner.example:2222\n")
	nodes, err := agent.Nodes()
	if err != nil {
		t.Fatalf("Nodes: %v", err)
	}
	if len(nodes) != 2 || nodes[0].Name != "control" || nodes[1].Name != "vault" || nodes[1].URL != "ssh://signer.example:1127" {
		t.Fatalf("Nodes() = %+v, want control then vault on the default port", nodes)
	}
	// A name YAML reads as another type is a string only quoted, as
	// node add writes it.
	writeNodesFile(t, agent, "schema: aplane.apagent-nodes.v1\nnodes:\n  \"true\":\n    url: ssh://a:1\n")
	if nodes, err := agent.Nodes(); err != nil || len(nodes) != 1 || nodes[0].Name != "true" {
		t.Fatalf("Nodes() = %+v, %v; want the quoted name true", nodes, err)
	}

	for name, content := range map[string]string{
		"wrong schema":       "schema: aplane.apagent-nodes.v2\nnodes: {}\n",
		"no schema":          "nodes: {}\n",
		"unknown field":      "schema: aplane.apagent-nodes.v1\nnodes: {}\nextra: 1\n",
		"unknown node field": "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: ssh://a:1\n    role: signer\n",
		"invalid name":       "schema: aplane.apagent-nodes.v1\nnodes:\n  Vault:\n    url: ssh://a:1\n",
		"invalid url":        "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: http://a:1\n",
		"duplicate url":      "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: ssh://a:1127\n  control:\n    url: ssh://a\n",
		"duplicate name":     "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: ssh://a:1\n  vault:\n    url: ssh://b:1\n",
		"two spellings":      "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: ssh://a.example:1\n  control:\n    url: ssh://A.Example.:1\n",
		"wildcard host":      "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: ssh://*.example:1\n",
		"unquoted true":      "schema: aplane.apagent-nodes.v1\nnodes:\n  true:\n    url: ssh://a:1\n",
		"yaml alias":         "schema: aplane.apagent-nodes.v1\nnodes:\n  vault: &n\n    url: ssh://a:1\n  control: *n\n",
		"number url":         "schema: aplane.apagent-nodes.v1\nnodes:\n  vault:\n    url: 12\n",
		"two documents":      "schema: aplane.apagent-nodes.v1\nnodes: {}\n---\nschema: aplane.apagent-nodes.v1\n",
		"not a mapping":      "- vault\n",
	} {
		t.Run(name, func(t *testing.T) {
			writeNodesFile(t, agent, content)
			// The file is not the caller's input: an entry ErrInvalidNode
			// would refuse is the file's fault.
			nodes, err := agent.Nodes()
			if !errors.Is(err, ErrInvalidNodesFile) || errors.Is(err, ErrInvalidNode) {
				t.Fatalf("Nodes() = %+v, %v; want ErrInvalidNodesFile alone", nodes, err)
			}
		})
	}
}

func TestNodesRefusesAnOversizedFile(t *testing.T) {
	agent, _ := initAgent(t)
	writeNodesFile(t, agent, "schema: aplane.apagent-nodes.v1\nnodes: {}\n"+strings.Repeat("#", maxNodesFileBytes))
	if _, err := agent.Nodes(); !errors.Is(err, ErrInvalidNodesFile) {
		t.Fatalf("Nodes() error = %v, want ErrInvalidNodesFile", err)
	}
}

// A nodes.yaml that cannot be read is an error, never "no nodes".
func TestNodesReportsAnUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 0000")
	}
	agent, _ := initAgent(t)
	writeNodesFile(t, agent, "schema: aplane.apagent-nodes.v1\nnodes: {}\n")
	if err := os.Chmod(agent.path(nodesFile), 0); err != nil {
		t.Fatal(err)
	}
	if nodes, err := agent.Nodes(); err == nil || errors.Is(err, ErrInvalidNodesFile) {
		t.Fatalf("Nodes() = %+v, %v; want the read error", nodes, err)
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

func TestAddNodeRecordsNothingForAnUnreachableNode(t *testing.T) {
	agent, _ := initAgent(t)
	trust := &approvals{approve: true}
	if _, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: closedPortURL(t)}, trust.handler); err == nil {
		t.Fatal("AddNode of an unreachable node succeeded")
	}
	if _, err := os.Lstat(filepath.Join(agent.dir, nodesFile)); !os.IsNotExist(err) {
		t.Fatalf("nodes.yaml exists after a failed node add: %v", err)
	}
}
