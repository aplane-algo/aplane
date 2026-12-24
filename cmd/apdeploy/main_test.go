// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

type outcome struct {
	code           int
	stdout, stderr string
}

func runApdeploy(t *testing.T, stdin string, args ...string) outcome {
	t.Helper()
	return runApdeployReading(t, strings.NewReader(stdin), args...)
}

func runApdeployReading(t *testing.T, stdin io.Reader, args ...string) outcome {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(t.Context(), args, stdin, &stdout, &stderr)
	return outcome{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

// initDir runs apdeploy init in a fresh client data directory and returns it with init's
// outcome.
func initDir(t *testing.T) (string, outcome) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "apclient")
	got := runApdeploy(t, "", "-d", dir, "init")
	if got.code != exitOK {
		t.Fatalf("init = %+v", got)
	}
	return dir, got
}

// statusAs is a node's /status, answering with the role the connection's
// key holds, or role when it is given.
func statusAs(role string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := role
		if answer == "" {
			identity, _ := auth.ConnIdentityFromContext(r.Context())
			answer = string(identity.Role)
		}
		_ = json.NewEncoder(w).Encode(signerapi.StatusResponse{
			NodeRole: "signer", Role: answer, AgentChanges: "review", State: "unlocked",
		})
	})
}

// addedNode serves handler as a node that enrolls a key at once, and adds
// it to dir as vault, trusting its host key.
func addedNode(t *testing.T, dir string, handler http.Handler) *sshtest.Node {
	t.Helper()
	node := sshtest.ServeWithOptions(t, handler, sshtest.Options{Unenrolled: true})
	if got := runApdeploy(t, "y\n", "-d", dir, "node", "add", "vault", node.URL); got.code != exitOK {
		t.Fatalf("node add = %+v", got)
	}
	return node
}

func TestUsageErrors(t *testing.T) {
	t.Setenv("APCLIENT_DATA", "")
	dir := filepath.Join(t.TempDir(), "apclient")
	for name, args := range map[string][]string{
		"no command":           nil,
		"unknown command":      {"-d", dir, "deploy"},
		"unknown flag":         {"-x", "init"},
		"no directory":         {"init"},
		"init argument":        {"-d", dir, "init", "extra"},
		"init flag":            {"-d", dir, "init", "--label", "x"},
		"node without a verb":  {"-d", dir, "node"},
		"node add, no url":     {"-d", dir, "node", "add", "vault"},
		"node list argument":   {"-d", dir, "node", "list", "extra"},
		"enroll without node":  {"-d", dir, "enroll"},
		"enroll two nodes":     {"-d", dir, "enroll", "vault", "control"},
		"enroll unknown flag":  {"-d", dir, "enroll", "vault", "--role", "client"},
		"status two nodes":     {"-d", dir, "status", "vault", "control"},
		"deployment, no verb":  {"-d", dir, "deployment"},
		"deployment, no file":  {"-d", dir, "deployment", "plan"},
		"apply, no file":       {"-d", dir, "deployment", "apply"},
		"deployment resume":    {"-d", dir, "deployment", "resume", "x.yaml"},
		"status, no file":      {"-d", dir, "deployment", "status"},
		"plan, resolved":       {"-d", dir, "deployment", "plan", "a.yaml", "--write-resolved", "a.resolved.yaml"},
		"apply, resolved":      {"-d", dir, "deployment", "apply", "a.yaml", "--write-resolved", "a.resolved.yaml"},
		"node remove, no name": {"-d", dir, "node", "remove"},
		"change, no verb":      {"-d", dir, "change"},
		"withdraw, no id":      {"-d", dir, "change", "withdraw", "vault"},
		"invalid change id":    {"-d", dir, "change", "withdraw", "vault", "../keys"},
		"keys, no node":        {"-d", dir, "keys"},
		"keytypes two nodes":   {"-d", dir, "keytypes", "vault", "control"},
		"references flag":      {"-d", dir, "references", "vault", "--cursor", "x"},
		"change list, no node": {"-d", dir, "change", "list"},
		"withdraw --json":      {"-d", dir, "change", "withdraw", "vault", "chg-1", "--json"},
		"withdraw --cursor":    {"-d", dir, "change", "withdraw", "vault", "chg-1", "--cursor", "x"},
		"context, no node":     {"-d", dir, "policy", "context"},
		"context with a role":  {"-d", dir, "policy", "context", "vault", "--role", "signer"},
		"template node, role":  {"-d", dir, "policy", "template", "vault", "--role", "signer"},
		"template, nothing":    {"-d", dir, "policy", "template"},
		"check with a role":    {"policy", "check", "a.yaml", "b.json", "--role", "signer"},
		"mcp, no workspace":    {"-d", dir, "--mcp"},
		"workspace, no mcp":    {"-d", dir, "--workspace", dir, "status"},
		"mcp and a command":    {"-d", dir, "--mcp", "--workspace", t.TempDir(), "status"},
		"plan two files":       {"-d", dir, "deployment", "plan", "a.yaml", "b.yaml"},
		"invalid node name":    {"-d", dir, "node", "add", "Vault", "ssh://127.0.0.1:1"},
		"invalid node address": {"-d", dir, "node", "add", "vault", "http://127.0.0.1:1"},
		"wildcard node host":   {"-d", dir, "node", "add", "vault", "ssh://*.example:1"},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.HasPrefix(name, "invalid") || name == "wildcard node host" {
				if got := runApdeploy(t, "", "-d", dir, "init"); got.code != exitOK {
					t.Fatalf("init: %+v", got)
				}
			}
			if got := runApdeploy(t, "", args...); got.code != exitUsage || got.stderr == "" {
				t.Fatalf("apdeploy %v = %+v, want exit %d with a message", args, got, exitUsage)
			}
		})
	}
}

// -h prints apdeploy's usage and exits 0 wherever it is given, with no
// client data directory needed.
func TestHelp(t *testing.T) {
	t.Setenv("APCLIENT_DATA", "")
	for _, args := range [][]string{
		{"-h"}, {"--help"}, {"init", "-h"}, {"node", "-h"}, {"node", "add", "-h"},
		{"node", "add", "vault", "ssh://a:1", "-h"}, {"enroll", "-h"}, {"enroll", "vault", "--help"},
		{"status", "-h"}, {"status", "vault", "-h"}, {"policy", "-h"}, {"policy", "try", "a.yaml", "b.json", "-h"},
	} {
		if got := runApdeploy(t, "", args...); got.code != exitOK || !strings.Contains(got.stderr, "apdeploy [-d DIR] enroll NAME") {
			t.Errorf("apdeploy %v = %+v, want the usage and exit 0", args, got)
		}
	}
	if got := runApdeploy(t, "", "help"); got.code != exitOK || !strings.Contains(got.stdout, "apdeploy [-d DIR] init") {
		t.Fatalf("help = %+v", got)
	}
	if got := runApdeploy(t, "", "--version"); got.code != exitOK || !strings.HasPrefix(got.stdout, "apdeploy ") {
		t.Fatalf("--version = %+v", got)
	}
}

func TestTheClientDataDirectoryComesFromTheEnvironment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "apclient")
	t.Setenv("APCLIENT_DATA", dir)
	got := runApdeploy(t, "", "init")
	if got.code != exitOK || !strings.Contains(got.stdout, "Created the agent's SSH key in "+filepath.Join(dir, credentialDir)) {
		t.Fatalf("init = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, credentialDir, "id_ed25519")); err != nil {
		t.Fatal(err)
	}
	// -d is used over the environment.
	other := filepath.Join(t.TempDir(), "other")
	if got := runApdeploy(t, "", "-d", other, "node", "list"); got.code != exitFailed || !strings.Contains(got.stderr, other) {
		t.Fatalf("node list with -d = %+v, want %s, which does not exist, used", got, other)
	}
	t.Setenv("APCLIENT_DATA", other)
	if got := runApdeploy(t, "", "-d", dir, "node", "list"); got.code != exitOK {
		t.Fatalf("node list with -d = %+v, want %s used", got, dir)
	}
}

func TestInitPrintsTheKey(t *testing.T) {
	dir, got := initDir(t)
	lines := strings.Split(got.stdout, "\n")
	if len(lines) != 4 || lines[0] != "Created the agent's SSH key in "+filepath.Join(dir, credentialDir) ||
		!strings.HasPrefix(lines[1], "Fingerprint  SHA256:") || !strings.HasPrefix(lines[2], "Public key   ssh-ed25519 ") {
		t.Fatalf("init printed %q", got.stdout)
	}
	pub, err := os.ReadFile(filepath.Join(dir, credentialDir, "id_ed25519.pub"))
	if err != nil || string(pub) != strings.TrimPrefix(lines[2], "Public key   ")+"\n" {
		t.Fatalf("id_ed25519.pub = %q, %v; want the printed public key", pub, err)
	}
	if got.stderr != "" {
		t.Fatalf("init warned %q", got.stderr)
	}
	// A new key replaces the public key file, and init says so.
	if err := os.Remove(filepath.Join(dir, credentialDir, "id_ed25519")); err != nil {
		t.Fatal(err)
	}
	again := runApdeploy(t, "", "-d", dir, "init")
	if again.code != exitOK || !strings.Contains(again.stderr, "id_ed25519.pub held another key") {
		t.Fatalf("init after the key was removed = %+v", again)
	}
}

func TestAnOpenCredentialDirectoryIsRefused(t *testing.T) {
	dir, _ := initDir(t)
	if err := os.Chmod(filepath.Join(dir, credentialDir), 0o750); err != nil {
		t.Fatal(err)
	}
	if got := runApdeploy(t, "", "-d", dir, "node", "list"); got.code != exitFailed || !strings.Contains(got.stderr, "unsafe agent credentials") {
		t.Fatalf("node list = %+v, want the directory refused", got)
	}
	got := runApdeploy(t, "", "-d", dir, "init")
	if got.code != exitOK || !strings.Contains(got.stderr, "Narrowed "+filepath.Join(dir, credentialDir)+" from 0750 to 0700.") {
		t.Fatalf("init = %+v, want the directory narrowed", got)
	}
	// Nobody else could write to it.
	if strings.Contains(got.stderr, "Another user could have changed") {
		t.Fatalf("init warned of changes no one else could make: %q", got.stderr)
	}
	if got := runApdeploy(t, "", "-d", dir, "node", "list"); got.code != exitOK {
		t.Fatalf("node list after init = %+v", got)
	}
}

// A directory others could write to may hold their files: init names the
// files to check, and says it wrote id_ed25519.pub again.
func TestInitWarnsOfAWritableDirectory(t *testing.T) {
	dir, _ := initDir(t)
	if err := os.Chmod(filepath.Join(dir, credentialDir), 0o770); err != nil {
		t.Fatal(err)
	}
	got := runApdeploy(t, "", "-d", dir, "init")
	if got.code != exitOK || !strings.Contains(got.stderr, "check known_hosts and nodes.yaml. init wrote id_ed25519.pub again") {
		t.Fatalf("init = %+v, want the files to check named", got)
	}
}

// The narrowing is reported when init then fails, and the warning names
// id_ed25519.pub, which init did not get to write.
func TestInitReportsTheNarrowingWhenItThenFails(t *testing.T) {
	dir, _ := initDir(t)
	if err := os.Chmod(filepath.Join(dir, credentialDir), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, credentialDir, "id_ed25519"), 0o640); err != nil {
		t.Fatal(err)
	}
	got := runApdeploy(t, "", "-d", dir, "init")
	if got.code != exitFailed || !strings.Contains(got.stderr, "Narrowed "+filepath.Join(dir, credentialDir)+" from 0777 to 0700.") ||
		!strings.Contains(got.stderr, "check id_ed25519.pub, known_hosts and nodes.yaml.") ||
		!strings.Contains(got.stderr, "unsafe agent credentials") {
		t.Fatalf("init = %+v, want the narrowing and the refusal both reported", got)
	}
}

// errReader is stdin that cannot be read.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("unreadable") }

// Only y or yes trusts a host key; anything else, no answer and an
// unreadable one included, refuses it and records nothing.
func TestHostKeyPromptAnswers(t *testing.T) {
	dir, _ := initDir(t)
	node := sshtest.ServeWithOptions(t, http.NotFoundHandler(), sshtest.Options{Unenrolled: true})
	refusals := map[string]io.Reader{
		"empty": strings.NewReader("\n"), "n": strings.NewReader("n\n"), "no": strings.NewReader("no\n"),
		"maybe": strings.NewReader("maybe\n"), "yess": strings.NewReader("yess\n"), "eof": strings.NewReader(""),
		"unreadable": errReader{},
	}
	for name, stdin := range refusals {
		got := runApdeployReading(t, stdin, "-d", dir, "node", "add", "vault", node.URL)
		if got.code != exitFailed || !strings.Contains(got.stderr, "Trust this host key? [y/N]: ") {
			t.Fatalf("answer %s: %+v, want the key refused", name, got)
		}
		if _, err := os.Lstat(filepath.Join(dir, credentialDir, "known_hosts")); !os.IsNotExist(err) {
			t.Fatalf("answer %s pinned the host key: %v", name, err)
		}
	}
	if got := runApdeploy(t, " YES", "-d", dir, "node", "add", "vault", node.URL); got.code != exitOK {
		t.Fatalf("answer \" YES\" = %+v, want the key trusted", got)
	}
}

// A node's text, and an operator's, reaches the terminal escaped.
func TestHostileTextIsEscaped(t *testing.T) {
	hostile := func(text string) bool {
		return strings.ContainsAny(text, "\x1b\r\u202e") || strings.Contains(text, "\xff") || strings.Contains(text, "X\nY")
	}
	t.Run("status fields", func(t *testing.T) {
		dir, _ := initDir(t)
		addedNode(t, dir, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(signerapi.StatusResponse{
				NodeRole: "sig\x1b[2Jner\tX\nY", Role: "agent", AgentChanges: "re\u202eview\xffz", State: "un\rlocked",
			})
		}))
		if got := runApdeploy(t, "", "-d", dir, "enroll", "vault"); got.code != exitOK {
			t.Fatalf("enroll = %+v", got)
		}
		got := runApdeploy(t, "", "-d", dir, "status")
		if hostile(got.stdout) || strings.Count(got.stdout, "\n") != 2 {
			t.Fatalf("status printed %q", got.stdout)
		}
	})
	t.Run("a role the node names", func(t *testing.T) {
		dir, _ := initDir(t)
		addedNode(t, dir, statusAs("cli\x1b[2Jent"))
		if got := runApdeploy(t, "", "-d", dir, "enroll", "vault"); got.code != exitOK {
			t.Fatalf("enroll = %+v", got)
		}
		if got := runApdeploy(t, "", "-d", dir, "status"); got.code != exitFailed || hostile(got.stdout) || !strings.Contains(got.stdout, "vault: the node holds") {
			t.Fatalf("status = %+v", got)
		}
	})
	t.Run("a failed read", func(t *testing.T) {
		dir, _ := initDir(t)
		addedNode(t, dir, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "broken\x1b[2J\rX\nY", http.StatusInternalServerError)
		}))
		if got := runApdeploy(t, "", "-d", dir, "enroll", "vault"); got.code != exitOK {
			t.Fatalf("enroll = %+v", got)
		}
		got := runApdeploy(t, "", "-d", dir, "status")
		if got.code != exitFailed || hostile(got.stdout) || !strings.Contains(got.stdout, "vault: ") || !strings.Contains(got.stdout, "broken") {
			t.Fatalf("status = %+v, want the reason escaped", got)
		}
	})
	t.Run("an error", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "age\x1b[2Jnt\r")
		if got := runApdeploy(t, "", "-d", dir, "node", "list"); got.code != exitFailed || hostile(got.stderr) || !strings.Contains(got.stderr, "run apdeploy init") {
			t.Fatalf("node list = %+v, want the path escaped", got)
		}
	})
}

// A node that holds the key in another role is no node apdeploy can work
// on: status exits 1.
func TestStatusOfANodeHoldingTheKeyInAnotherRole(t *testing.T) {
	dir, _ := initDir(t)
	addedNode(t, dir, statusAs(string(auth.RoleClient)))
	if got := runApdeploy(t, "", "-d", dir, "enroll", "vault"); got.code != exitOK {
		t.Fatalf("enroll = %+v", got)
	}
	got := runApdeploy(t, "", "-d", dir, "status")
	if got.code != exitFailed || !strings.Contains(got.stdout, "not_agent") ||
		!strings.Contains(got.stdout, "vault: the node holds this agent's key in the client role, not as an agent's") {
		t.Fatalf("status = %+v, want not_agent and exit 1", got)
	}
}

func TestNoNodes(t *testing.T) {
	dir, _ := initDir(t)
	for _, command := range []string{"status", "node list"} {
		got := runApdeploy(t, "", append([]string{"-d", dir}, strings.Fields(command)...)...)
		if got.code != exitOK || got.stdout != "No nodes: add one with apdeploy node add NAME ssh://host[:port]\n" {
			t.Fatalf("%s = %+v", command, got)
		}
	}
}

// A nodes.yaml apdeploy cannot read is a failure, not a usage error: the
// command line was right.
func TestAnInvalidNodesFileIsAFailure(t *testing.T) {
	dir, _ := initDir(t)
	if err := os.WriteFile(filepath.Join(dir, credentialDir, "nodes.yaml"), []byte("schema: aplane.apdeploy-nodes.v1\nnodes:\n  Vault:\n    url: ssh://a:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"node", "list"}, {"status"}, {"enroll", "vault"}, {"node", "add", "vault", "ssh://a:2"}} {
		got := runApdeploy(t, "", append([]string{"-d", dir}, args...)...)
		if got.code != exitFailed || !strings.Contains(got.stderr, "invalid nodes file") {
			t.Fatalf("apdeploy %v = %+v, want exit 1", args, got)
		}
	}
}

// node add, retried after the host key was pinned, still shows it; and a
// nodes.yaml in place but not synced is a warning, not a failure.
func TestNodeAddReportsAPinnedHostKeyAndAnUnsyncedWrite(t *testing.T) {
	dir, _ := initDir(t)
	node := sshtest.ServeWithOptions(t, http.NotFoundHandler(), sshtest.Options{Unenrolled: true})
	pins, err := os.ReadFile(node.KnownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, credentialDir, "known_hosts"), pins, 0o600); err != nil {
		t.Fatal(err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	got := runApdeploy(t, "", "-d", dir, "node", "add", "vault", node.URL)
	fsutil.TestHook = nil
	hostKey := ssh.FingerprintSHA256(node.Server.HostPublicKey())
	if got.code != exitOK || got.stdout != "Added vault  "+node.URL+"\nIts host key "+hostKey+" was pinned already\n" ||
		!strings.Contains(got.stderr, "warning: nodes.yaml holds the node, but syncing it to disk failed") {
		t.Fatalf("node add = %+v", got)
	}
}

// The commands in the order an operator runs them: init, node add, enroll
// and status, against nodes that enroll the key at once or queue it.
func TestCommandsAgainstNodes(t *testing.T) {
	vault := sshtest.ServeWithOptions(t, statusAs(""), sshtest.Options{Unenrolled: true})
	control := sshtest.ServeWithOptions(t, statusAs(""), sshtest.Options{Unenrolled: true, Queue: true})
	dir, initialized := initDir(t)

	hostKey := ssh.FingerprintSHA256(vault.Server.HostPublicKey())
	added := runApdeploy(t, "yes\n", "-d", dir, "node", "add", "vault", vault.URL)
	if added.code != exitOK || added.stdout != "Added vault  "+vault.URL+"\nPinned its host key "+hostKey+"\n" {
		t.Fatalf("node add vault = %+v", added)
	}
	if !strings.Contains(added.stderr, "Its host key is "+hostKey+".") || !strings.Contains(added.stderr, "Trust this host key? [y/N]: ") {
		t.Fatalf("node add prompted %q", added.stderr)
	}
	if added := runApdeploy(t, "y\n", "-d", dir, "node", "add", "control", control.URL); added.code != exitOK {
		t.Fatalf("node add control = %+v", added)
	}
	listed := runApdeploy(t, "", "-d", dir, "node", "list")
	if listed.code != exitOK || listed.stdout != "control  "+control.URL+"\nvault    "+vault.URL+"\n" {
		t.Fatalf("node list = %+v", listed)
	}

	fingerprint := strings.Fields(strings.SplitN(initialized.stdout, "\n", 3)[1])[1]
	if got := runApdeploy(t, "", "-d", dir, "enroll", "vault", "--label", "builder"); got.code != exitOK || got.stdout != "enrolled "+fingerprint+"\n" {
		t.Fatalf("enroll vault = %+v", got)
	}
	pending := runApdeploy(t, "", "-d", dir, "enroll", "--label", " builder ", "control")
	if pending.code != exitOK || pending.stdout != "pending "+fingerprint+"\n"+
		"The operator of control compares this whole fingerprint with the request labelled builder in apadmin before approving it.\n" {
		t.Fatalf("enroll control = %+v", pending)
	}

	if got := runApdeploy(t, "", "-d", dir, "status", "vault"); got.code != exitOK ||
		!strings.Contains(got.stdout, "vault  ok      signer     unlocked  agent       review") {
		t.Fatalf("status vault = %+v", got)
	}
	all := runApdeploy(t, "", "-d", dir, "status")
	if all.code != exitFailed || !strings.Contains(all.stdout, "control: the node refuses this agent's key") {
		t.Fatalf("status = %+v, want control not enrolled", all)
	}
}
