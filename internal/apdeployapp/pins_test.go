// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
)

// hostPattern is node's host as a known_hosts line names it.
func hostPattern(node *sshtest.Node) string {
	return knownhosts.Normalize(fmt.Sprintf("%s:%d", node.Host, node.Port))
}

func readPins(t *testing.T, agent *Agent) string {
	t.Helper()
	data, err := os.ReadFile(agent.path(knownHostsFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writePins(t *testing.T, agent *Agent, pins string) {
	t.Helper()
	if err := os.WriteFile(agent.path(knownHostsFile), []byte(pins), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Removing a node takes its entry and every pin of its host, and not a byte
// of anything else.
func TestRemoveNodeRemovesItsPinsAlone(t *testing.T) {
	agent, _ := initAgent(t)
	vault, control := serveNode(t, nil, false), serveNode(t, nil, false)
	addNode(t, agent, "vault", vault)
	vaultPin := readPins(t, agent)
	addNode(t, agent, "control", control)
	controlPin := strings.TrimPrefix(readPins(t, agent), vaultPin)
	hashed := strings.Replace(vaultPin, hostPattern(vault), knownhosts.HashHostname(hostPattern(vault)), 1)
	writePins(t, agent, "# mine\n"+vaultPin+"\n"+hashed+controlPin+"# the end")

	result, err := agent.RemoveNode("vault")
	if err != nil || result.Node.URL != vault.URL || result.NotDurable || !slices.Equal(result.HostKeys, []string{hostFingerprint(vault), hostFingerprint(vault)}) {
		t.Fatalf("RemoveNode = %+v, %v", result, err)
	}
	if got, want := readPins(t, agent), "# mine\n\n"+controlPin+"# the end"; got != want {
		t.Fatalf("known_hosts = %q, want %q", got, want)
	}
	if nodes, err := agent.Nodes(); err != nil || len(nodes) != 1 || nodes[0].Name != "control" {
		t.Fatalf("Nodes() = %+v, %v", nodes, err)
	}
	if _, err := agent.RemoveNode("vault"); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("a second RemoveNode error = %v", err)
	}

	// Adding it again asks, and pins the key it presents now.
	trust := &approvals{approve: true}
	if again, err := agent.AddNode(t.Context(), AddNodeRequest{Name: "vault", URL: vault.URL}, trust.handler); err != nil || !again.Pinned || len(trust.shown) != 1 {
		t.Fatalf("AddNode again = %+v, %v, shown %v", again, err, trust.shown)
	}
}

// A changed host key is pinned by removing the node and adding it again, and
// in no other way.
func TestRemoveNodeThenAddPinsAChangedHostKey(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)
	pinOtherHostKey(t, agent, node)
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}); !errors.Is(err, sshtunnel.ErrHostKeyMismatch) {
		t.Fatalf("Enroll error = %v", err)
	}
	if _, err := agent.RemoveNode("vault"); err != nil {
		t.Fatal(err)
	}
	addNode(t, agent, "vault", node)
	if pins, err := agent.pinnedFingerprints(Node{host: node.Host, port: node.Port}); err != nil || !slices.Equal(pins, []string{hostFingerprint(node)}) {
		t.Fatalf("pinned %v, %v", pins, err)
	}
}

// A run that ends once the pin is gone leaves a node no command trusts, and
// the next run finishes it.
func TestRemoveNodeInterrupted(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && filepath.Base(path) == nodesFile {
			return errors.New("injected")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	_, err := agent.RemoveNode("vault")
	fsutil.TestHook = nil
	if err == nil {
		t.Fatal("RemoveNode succeeded with nodes.yaml unwritten")
	}
	if pins := readPins(t, agent); pins != "" {
		t.Fatalf("known_hosts = %q", pins)
	}
	if _, err := agent.Enroll(t.Context(), EnrollRequest{Node: "vault"}); !errors.Is(err, sshtunnel.ErrUnknownHostKey) || !strings.Contains(err.Error(), "apdeploy node remove vault, then add it again") {
		t.Fatalf("Enroll error = %v", err)
	}
	if result, err := agent.RemoveNode("vault"); err != nil || len(result.HostKeys) != 0 {
		t.Fatalf("RemoveNode again = %+v, %v", result, err)
	}

	failFrom := func(first int) *int {
		syncs := 0
		fsutil.TestHook = func(op fsutil.HookOp, path string) error {
			if op != fsutil.OpDirSync {
				return nil
			}
			if syncs++; syncs >= first {
				return errors.New("injected")
			}
			return nil
		}
		return &syncs
	}
	// The entry is not removed when the pin's removal could not be synced.
	fsutil.TestHook = nil
	addNode(t, agent, "vault", node)
	failFrom(2)
	if _, err := agent.RemoveNode("vault"); err == nil || readPins(t, agent) != "" {
		t.Fatalf("RemoveNode with the pin's removal unsynced error = %v, pins %q", err, readPins(t, agent))
	}
	if nodes, _ := agent.Nodes(); len(nodes) != 1 {
		t.Fatalf("nodes = %+v", nodes)
	}

	// Each later run syncs what the one before it could not, though nothing
	// is left to write, before it says that the node is gone.
	failFrom(1)
	if _, err := agent.RemoveNode("vault"); err == nil || errors.Is(err, ErrUnknownNode) {
		t.Fatalf("RemoveNode with the directory unsynced error = %v", err)
	}
	failFrom(2)
	if result, err := agent.RemoveNode("vault"); err != nil || !result.NotDurable {
		t.Fatalf("RemoveNode with nodes.yaml unsynced = %+v, %v", result, err)
	}
	failFrom(1)
	if _, err := agent.RemoveNode("vault"); err == nil || errors.Is(err, ErrUnknownNode) {
		t.Fatalf("RemoveNode again with the directory unsynced error = %v", err)
	}
	syncs := failFrom(2)
	if _, err := agent.RemoveNode("vault"); !errors.Is(err, ErrUnknownNode) || *syncs != 1 {
		t.Fatalf("RemoveNode of a node that is gone error = %v, after %d syncs", err, *syncs)
	}
}

// A pin is removed from what known_hosts held when it was read, and the copy
// it is found in is not left behind or named.
func TestRemoveNodeLeavesNoCopy(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)
	pin := readPins(t, agent)
	copies := func() []string {
		found, err := filepath.Glob(agent.path(knownHostsFile) + ".*")
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	writePins(t, agent, "not a pin\n")
	if _, err := agent.RemoveNode("vault"); err == nil || !strings.Contains(err.Error(), agent.path(knownHostsFile)+":1:") || copies() != nil {
		t.Fatalf("RemoveNode with a broken known_hosts error = %v, copies %v", err, copies())
	}
	writePins(t, agent, pin)
	if _, err := agent.RemoveNode("vault"); err != nil || copies() != nil {
		t.Fatalf("RemoveNode error = %v, copies %v", err, copies())
	}
	if err := os.Remove(agent.path(knownHostsFile)); err != nil {
		t.Fatal(err)
	}
	writeNodesFile(t, agent, "schema: aplane.apdeploy-nodes.v1\nnodes:\n  vault:\n    url: "+node.URL+"\n")
	if result, err := agent.RemoveNode("vault"); err != nil || result.HostKeys != nil {
		t.Fatalf("RemoveNode without a known_hosts = %+v, %v", result, err)
	}
}

// A pin goes on a line of its own after a file whose last line does not end.
func TestAddNodePinsAfterAnUnterminatedLine(t *testing.T) {
	for _, held := range []string{"# my notes", "# my notes\n", ""} {
		agent, _ := initAgent(t)
		node := serveNode(t, nil, false)
		writePins(t, agent, held)
		addNode(t, agent, "vault", node)
		kept := held
		if held == "# my notes" {
			kept += "\n"
		}
		pins, err := agent.pinnedFingerprints(Node{host: node.Host, port: node.Port})
		if text := readPins(t, agent); err != nil || !slices.Equal(pins, []string{hostFingerprint(node)}) || !strings.HasPrefix(text, kept+hostPattern(node)+" ") {
			t.Fatalf("after %q: pinned %v, %v in %q", held, pins, err, text)
		}
	}
}

// An entry someone wrote by hand for several hosts is left for them, and
// nothing is removed; nor is anything while an apply may use the node.
func TestRemoveNodeRefusals(t *testing.T) {
	agent, _ := initAgent(t)
	node := serveNode(t, nil, false)
	addNode(t, agent, "vault", node)
	pin := readPins(t, agent)
	for _, hosts := range []string{hostPattern(node) + ",other.example", "other.example," + hostPattern(node), "@cert-authority " + hostPattern(node)} {
		shared := pin + strings.Replace(pin, hostPattern(node), hosts, 1)
		writePins(t, agent, shared)
		if _, err := agent.RemoveNode("vault"); err == nil || !strings.Contains(err.Error(), "line 2 of ") {
			t.Fatalf("RemoveNode with a pin for %s error = %v", hosts, err)
		}
		if nodes, _ := agent.Nodes(); readPins(t, agent) != shared || len(nodes) != 1 {
			t.Fatalf("a refused RemoveNode changed something: %q, %+v", readPins(t, agent), nodes)
		}
	}
	writePins(t, agent, "not a pin\n")
	if _, err := agent.RemoveNode("vault"); err == nil || !strings.Contains(err.Error(), knownHostsFile) {
		t.Fatalf("RemoveNode with a broken known_hosts error = %v", err)
	}
	writePins(t, agent, pin)
	unlock, err := agent.lockApply()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := agent.RemoveNode("vault"); !errors.Is(err, ErrApplyRunning) {
		t.Fatalf("RemoveNode during an apply error = %v", err)
	}
}
