// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/plugin/integrity"
)

// buildBinary builds the module's package pkg to path.
func buildBinary(t *testing.T, pkg, path string) {
	t.Helper()
	build := exec.Command("go", "build", "-o", path, pkg)
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, output)
	}
}

// installScriptedModel installs the fake model provider in a new client
// data root, enabled, with script as its model's turns, and returns the
// root.
func installScriptedModel(t *testing.T, script []map[string]any) string {
	t.Helper()
	// The plugin sandbox mounts its own /tmp over the host's, which hides a
	// plugin directory there, so the root is where a person's is: under
	// their home.
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(cache, "aplane-chat-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	dir := filepath.Join(root, "plugins.available", "fakemodel")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	buildBinary(t, "./test/integration/cmd/fakemodel", filepath.Join(dir, "fakemodel"))
	data, err := json.Marshal(script)
	if err != nil {
		t.Fatal(err)
	}
	manifest := `{"name": "fakemodel", "version": "1.0.0", "description": "a scripted model", "executable": "./fakemodel",
 "model_provider": true, "commands": [{"name": "fakemodel", "description": "none", "usage": "fakemodel"}], "timeout": 60, "manifest_format": "2.0"}`
	for name, content := range map[string][]byte{"script.json": data, "manifest.json": []byte(manifest)} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	checksums, err := integrity.GenerateChecksums(dir, []string{"manifest.json", "fakemodel", "script.json"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(checksums), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "plugins.yaml"), []byte("enabled_plugins:\n  - fakemodel\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// chatProcess is apdeploy chat --plain, typed into as a person does.
type chatProcess struct {
	t    *testing.T
	in   io.WriteCloser
	mu   sync.Mutex
	out  strings.Builder
	read int
	done chan error
}

func (c *chatProcess) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(p)
}

// prompt waits for chat to ask for the next line, and returns what it
// printed since the last.
func (c *chatProcess) prompt(ending string) string {
	c.t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		out := c.out.String()
		c.mu.Unlock()
		if len(out) > c.read && strings.HasSuffix(out, ending) {
			shown := out[c.read:]
			c.read = len(out)
			c.t.Logf("apdeploy chat:\n%s", shown)
			return shown
		}
		select {
		case err := <-c.done:
			c.mu.Lock()
			defer c.mu.Unlock()
			c.t.Fatalf("apdeploy chat ended: %v\n%s", err, c.out.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	c.t.Fatalf("apdeploy chat did not ask for a line:\n%s", c.out.String())
	return ""
}

func (c *chatProcess) typed(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
}

// approvePending approves, as each node's operator, every change of the
// agent's that the deployment waits on.
func (w *planWorld) approvePending() {
	w.t.Helper()
	plan, err := w.agent.Plan(w.t.Context(), apdeployapp.PlanRequest{File: filepath.Join(w.workspace, "deployment.yaml")})
	if err != nil {
		w.t.Fatal(err)
	}
	approved := 0
	for _, op := range plan.Ops {
		if op.Status == apdeployapp.StatusWaiting && op.Change != nil && op.Change.ID != "" {
			w.approve(op.Node, op.Change.ID)
			approved++
		}
	}
	if approved == 0 {
		w.t.Fatalf("nothing waits for review: %+v", plan.Ops)
	}
}

// A person talks a scripted model through building a deployment with
// apdeploy chat, through the real plugin manager and a model provider
// plugin, and the operators approve what it asks them to: the nodes end
// as the file declares, and the conversation is saved.
func TestApdeployChatBuildsADeployment(t *testing.T) {
	w, text := startPlanWorld(t)
	w.approveAgent("vault")
	w.approveAgent("control")
	files := w.files(text)
	w.workspace = t.TempDir()

	call := func(name string, arguments map[string]any) map[string]any {
		return map[string]any{"name": name, "arguments": arguments}
	}
	apply := call("deployment_apply", map[string]any{"file": "deployment.yaml"})
	approve := map[string]any{"say": "Please have the operators approve what is pending in apadmin, and tell me when they are done."}
	root := installScriptedModel(t, []map[string]any{
		{"calls": []any{call("nodes", nil), call("node_status", nil)}},
		{"say": "I will write the policies and the deployment file.", "calls": []any{call("write_files", map[string]any{"files": files})}},
		{"calls": []any{call("deployment_plan", map[string]any{"file": "deployment.yaml"})}},
		{"say": "This makes a treasury that pays only the hot key, cosigned by control. Shall I apply it?"},
		{"calls": []any{apply}}, approve,
		{"calls": []any{apply}}, approve,
		{"calls": []any{apply, call("deployment_status", map[string]any{"file": "deployment.yaml"})}},
		{"say": "Everything is in place."},
	})

	binary := filepath.Join(t.TempDir(), "apdeploy")
	buildBinary(t, "./cmd/apdeploy", binary)
	command := exec.CommandContext(t.Context(), binary, "-d", w.credentials, "-client-data", root, "chat", "--workspace", w.workspace, "--plain")
	in, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	chat := &chatProcess{t: t, in: in, done: make(chan error, 1)}
	command.Stdout, command.Stderr = chat, chat
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { chat.done <- command.Wait() }()

	consent := chat.prompt("[y/N] ")
	for _, want := range []string{"model provider fakemodel", "model      scripted", "payer      none named", "vault-node  signer, agent changes review",
		"control-node  cosigner"} {
		if !strings.Contains(consent, want) {
			t.Fatalf("the consent lacks %q", want)
		}
	}
	chat.typed("y")
	chat.prompt("> ")
	chat.typed("Build the deployment I described: a treasury on vault that pays only its hot key, cosigned by control.")
	planned := chat.prompt("> ")
	if !strings.Contains(planned, "  · write_files deployment.yaml") || !strings.Contains(planned, "Shall I apply it?") {
		t.Fatalf("the first turn did not write and plan")
	}
	chat.typed("Yes, apply it.")
	for range 2 {
		if applied := chat.prompt("> "); !strings.Contains(applied, "reviews") || !strings.Contains(applied, "in apadmin") {
			t.Fatalf("an apply did not ask for reviews")
		}
		w.approvePending()
		chat.typed("Done.")
	}
	if converged := chat.prompt("> "); !strings.Contains(converged, "deployment_status deployment.yaml  converged") {
		t.Fatalf("the last turn did not find the deployment in place")
	}
	chat.typed("/status")
	if status := chat.prompt("> "); !strings.Contains(strings.ToLower(status), "converged") {
		t.Fatal("/status did not read the deployment")
	}
	chat.typed("/save")
	saved := chat.prompt("> ")
	chat.typed("/exit")
	if err := <-chat.done; err != nil {
		t.Fatalf("apdeploy chat = %v", err)
	}

	w.status(apdeployapp.StateConverged, "deployment.yaml", "")
	w.requireKeys(map[string]int{"vault": 3, "control": 1})
	var name string
	if _, err := fmt.Sscanf(saved, "Saved the conversation to %s", &name); err != nil {
		t.Fatalf("/save said %q", saved)
	}
	info, err := os.Stat(filepath.Join(w.workspace, name))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the transcript %s: %v, %v", name, info, err)
	}
}
