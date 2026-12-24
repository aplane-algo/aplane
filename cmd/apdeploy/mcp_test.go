// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

//go:build unix

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/apdeployapp/fakenode"
)

// childEnv makes the test binary apdeploy itself, so a test can drive a
// process of its own over real pipes.
const childEnv = "APDEPLOY_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" {
		main()
	}
	os.Exit(m.Run())
}

// session is an apdeploy --mcp process and its client's end of the pipes.
type session struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr bytes.Buffer
	calls  int
}

func startMCP(t *testing.T, dir, workspace string) *session {
	t.Helper()
	return startMCPWith(t, nil, dir, workspace)
}

// startMCPWith starts apdeploy with stderr as its own, or kept in the session.
func startMCPWith(t *testing.T, stderr *os.File, dir, workspace string) *session {
	t.Helper()
	s := &session{t: t, cmd: exec.Command(os.Args[0], "-d", dir, "--mcp", "--workspace", workspace)}
	s.cmd.Env = append(os.Environ(), childEnv+"=1")
	if s.cmd.Stderr = &s.stderr; stderr != nil {
		s.cmd.Stderr = stderr
	}
	stdin, err := s.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := s.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.cmd.Process.Kill() })
	s.stdin, s.stdout = stdin, bufio.NewReader(stdout)
	s.send(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}`)
	if answer := s.receive(); !strings.Contains(string(answer.Result), `"name":"apdeploy"`) || !strings.Contains(string(answer.Result), "Call reference first") {
		t.Fatalf("initialize = %s", answer.Result)
	}
	s.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return s
}

func (s *session) send(line string) {
	s.t.Helper()
	if _, err := io.WriteString(s.stdin, line+"\n"); err != nil {
		s.t.Fatal(err)
	}
}

// request is a tools/call message, without its line's end.
func (s *session) request(tool string, arguments map[string]any) string {
	s.t.Helper()
	s.calls++
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": s.calls, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": arguments}})
	if err != nil {
		s.t.Fatal(err)
	}
	return string(data)
}

type message struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

// receive reads the next line of stdout, which must be a message.
func (s *session) receive() message {
	s.t.Helper()
	line, err := s.stdout.ReadBytes('\n')
	if err != nil {
		s.t.Fatalf("stdout ended: %v; stderr: %s", err, s.stderr.String())
	}
	return s.message(line)
}

func (s *session) message(line []byte) message {
	s.t.Helper()
	var m message
	if err := json.Unmarshal(line, &m); err != nil || m.Version != "2.0" {
		s.t.Fatalf("stdout carries %q, which is no message", line)
	}
	return m
}

// call calls a tool and returns its text.
func (s *session) call(tool string, arguments map[string]any) (string, bool) {
	s.t.Helper()
	s.send(s.request(tool, arguments))
	answer := s.receive()
	var result struct {
		Content []struct{ Type, Text string }
		IsError bool
	}
	if err := json.Unmarshal(answer.Result, &result); err != nil || len(result.Content) != 1 || string(answer.ID) != fmt.Sprint(s.calls) {
		s.t.Fatalf("%s answers %+v: %s %s", tool, answer.ID, answer.Result, answer.Error)
	}
	return result.Content[0].Text, result.IsError
}

// wait waits for the process to end by itself and requires its exit code, and
// that whatever was left on stdout is messages.
func (s *session) wait(want int) {
	s.t.Helper()
	rest, err := io.ReadAll(s.stdout)
	if err != nil {
		s.t.Fatal(err)
	}
	for line := range bytes.Lines(rest) {
		s.message(line)
	}
	_ = s.cmd.Wait()
	if code := s.cmd.ProcessState.ExitCode(); code != want {
		s.t.Fatalf("apdeploy exited %d, want %d; stderr: %s", code, want, s.stderr.String())
	}
}

// compact is JSON without its indentation.
func compact(t *testing.T, text string) string {
	t.Helper()
	var out bytes.Buffer
	if err := json.Compact(&out, []byte(text)); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return out.String()
}

// front is one way to run a deployment command: the command line's --json or
// the tool. Each gives the result as JSON.
type front func(command, file string) string

// The command line's --json and the tools give one result, on the way from
// empty nodes to a converged deployment: under review, and with rekeys.
func TestCommandLineAndToolsGiveOneResult(t *testing.T) {
	type world struct {
		vault, control *fakenode.Node
		urls           map[string]string
		run            front
	}
	for name, text := range map[string]string{"plan": planDeployment, "rekeys": statusDeployment} {
		t.Run(name, func(t *testing.T) {
			start := func(open func(dir, workspace string) front) world {
				dir, _ := initDir(t)
				vault, control, urls := fakeNodes(t, dir)
				workspace := filepath.Dir(planWorkspace(t, text))
				return world{vault: vault, control: control, urls: urls, run: open(dir, workspace)}
			}
			worlds := map[string]world{
				"cli": start(func(dir, workspace string) front {
					return func(command, file string) string {
						got := runApdeploy(t, "", "-d", dir, "deployment", command, filepath.Join(workspace, file), "--json")
						if got.code != exitOK || got.stderr != "" {
							t.Fatalf("deployment %s = %+v", command, got)
						}
						return compact(t, got.stdout)
					}
				}),
				"tools": start(func(dir, workspace string) front {
					s := startMCP(t, dir, workspace)
					return func(command, file string) string {
						text, failed := s.call("deployment_"+command, map[string]any{"file": file})
						if failed {
							t.Fatalf("deployment_%s = %s", command, text)
						}
						return text
					}
				}),
			}
			both := func(command string) string {
				t.Helper()
				results := map[string]string{}
				for name, w := range worlds {
					results[name] = stable(w.run(command, "deployment.yaml"), w.urls)
				}
				if results["cli"] != results["tools"] {
					t.Fatalf("%s differs:\n--- command line\n%s\n--- tool\n%s", command, results["cli"], results["tools"])
				}
				return results["cli"]
			}
			for range 4 {
				both("plan")
				both("apply")
				both("status")
				for _, w := range worlds {
					w.vault.Approve()
					w.control.Approve()
					w.vault.PassMinute()
				}
			}
			if name == "rekeys" {
				if pending := both("status"); !strings.Contains(pending, `"human_steps"`) || !strings.Contains(pending, `"rekey_pending"`) {
					t.Fatalf("status before the rekeys = %s", pending)
				}
				for _, w := range worlds {
					w.vault.PassMinute()
					guard := addressOf(t, w.vault, "guard")
					w.vault.Rekey("mainnet", addressOf(t, w.vault, "hot"), guard)
					w.vault.Rekey("mainnet", types.Address{6}.String(), guard)
				}
			}
			var status apdeployapp.DeploymentStatus
			if err := json.Unmarshal([]byte(both("status")), &status); err != nil || status.State != apdeployapp.StateConverged {
				t.Fatalf("status = %s, %v", status.State, err)
			}
		})
	}
}

// The MCP client this module has drives apdeploy: it lists the tools as the
// table gives them, and calls them.
func TestMCPClientDrivesApdeploy(t *testing.T) {
	dir, _ := initDir(t)
	fakeNodes(t, dir)
	workspace := filepath.Dir(planWorkspace(t, planDeployment))
	c, err := client.NewStdioMCPClient(os.Args[0], append(os.Environ(), childEnv+"=1"), "-d", dir, "--mcp", "--workspace", workspace)
	if err != nil {
		t.Fatal(err)
	}
	initialize := mcp.InitializeRequest{}
	initialize.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	if got, err := c.Initialize(t.Context(), initialize); err != nil || got.Instructions != apdeployapp.Instructions || got.Capabilities.Tools == nil {
		t.Fatalf("Initialize = %+v, %v", got, err)
	}
	listed, err := c.ListTools(t.Context(), mcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]mcp.Tool{}
	for _, tool := range listed.Tools {
		have[tool.Name] = tool
	}
	want := new(apdeployapp.Toolset).Tools()
	if len(have) != len(want) {
		t.Fatalf("the client sees %d tools, want %d", len(have), len(want))
	}
	for _, tool := range want {
		got := have[tool.Name]
		var schema struct {
			Properties map[string]any
			Required   []string
		}
		if err := json.Unmarshal(tool.InputSchema, &schema); err != nil {
			t.Fatal(err)
		}
		if got.Description != tool.Description || got.Annotations.ReadOnlyHint == nil || *got.Annotations.ReadOnlyHint != tool.ReadOnly ||
			len(got.InputSchema.Properties) != len(schema.Properties) || len(got.InputSchema.Required) != len(schema.Required) {
			t.Errorf("the client sees %+v for %s", got, tool.Name)
		}
	}
	call := mcp.CallToolRequest{}
	call.Params.Name = "list_keys"
	call.Params.Arguments = map[string]any{"node": "nobody"}
	answer, err := c.CallTool(t.Context(), call)
	if err != nil || !answer.IsError {
		t.Fatalf("list_keys = %+v, %v", answer, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

// A client that disconnects, SIGTERM or SIGHUP, ends the write under way and the
// process. The messages that wait are not begun.
func TestMCPEndsWithItsClient(t *testing.T) {
	for name, end := range map[string]func(*session){
		"disconnect": func(s *session) { _ = s.stdin.Close() },
		"SIGTERM":    func(s *session) { _ = s.cmd.Process.Signal(syscall.SIGTERM) },
		"SIGHUP":     func(s *session) { _ = s.cmd.Process.Signal(syscall.SIGHUP) },
	} {
		t.Run(name, func(t *testing.T) {
			if name == "SIGHUP" && signal.Ignored(syscall.SIGHUP) {
				t.Skip("SIGHUP is ignored here, as under nohup, and so in apdeploy too")
			}
			dir, _ := initDir(t)
			vault, control, _ := fakeNodes(t, dir)
			s := startMCP(t, dir, filepath.Dir(planWorkspace(t, planDeployment)))
			release, writing := make(chan struct{}), make(chan struct{}, 8)
			defer close(release)
			vault.OnWrite(func(string) { writing <- struct{}{}; <-release })
			s.send(s.request("deployment_apply", map[string]any{"file": "deployment.yaml"}))
			s.send(s.request("generate_key", map[string]any{"node": "control", "key_type": "aplane.witness-ed25519.v1", "label": "late"}))
			<-writing
			before := len(control.Writes())
			end(s)
			s.wait(exitOK)
			if len(vault.Writes()) != 1 || len(control.Writes()) != before {
				t.Fatalf("the nodes got %q and %q", vault.Writes(), control.Writes())
			}
		})
	}
}

// A client that no longer reads stderr does not end apdeploy in the middle of a
// call that logs to it, as an apply does when a node closes the connection.
func TestMCPSurvivesAClosedStderr(t *testing.T) {
	dir, _ := initDir(t)
	vault, control, served := serveFakeNodes(t, dir)
	release := make(chan struct{})
	defer close(release)
	control.OnWrite(func(string) {
		go func() { _ = served["control"].Server.Stop() }()
		<-release
	})
	closed, stderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	s := startMCPWith(t, stderr, dir, filepath.Dir(planWorkspace(t, planDeployment)))
	if text, failed := s.call("deployment_apply", map[string]any{"file": "deployment.yaml"}); failed || len(vault.Keys()) != 1 {
		t.Fatalf("deployment_apply = %s", text)
	}
	_ = s.stdin.Close()
	s.wait(exitOK)
}

// Half a message, at the end of stdin, is not acted on.
func TestMCPIgnoresHalfAMessage(t *testing.T) {
	dir, _ := initDir(t)
	workspace := t.TempDir()
	s := startMCP(t, dir, workspace)
	request := s.request("write_files", map[string]any{"files": []map[string]any{{"path": "a.json", "content": draftPolicy}}})
	if _, err := io.WriteString(s.stdin, request); err != nil {
		t.Fatal(err)
	}
	_ = s.stdin.Close()
	s.wait(exitOK)
	if entries, err := os.ReadDir(workspace); err != nil || len(entries) != 0 {
		t.Fatalf("the workspace holds %v, %v", entries, err)
	}
}

// draftPolicy is a policy file write_files takes.
const draftPolicy = `{"format": "aplane.policy.v1"}`

// The largest bundle is taken, escaped as a client may escape it, and a message
// over the bound is answered with an error, under its own ID wherever a client
// puts that, and not held in memory. The session goes on.
func TestMCPBoundsAMessage(t *testing.T) {
	dir, _ := initDir(t)
	s := startMCP(t, dir, t.TempDir())
	var files []map[string]any
	for i := range 8 {
		files = append(files, map[string]any{"path": fmt.Sprintf("%d.json", i), "content": draftPolicy + strings.Repeat("\n", 1<<20-len(draftPolicy))})
	}
	// Three bytes of a message for each one of a file's is the most: a
	// character of two bytes, escaped.
	comment := "// " + strings.Repeat("é", 1<<19-100)
	files[0]["content"] = comment + "\n" + draftPolicy
	s.send(strings.ReplaceAll(s.request("write_files", map[string]any{"files": files}), "é", `\u00e9`))
	if answer := s.receive(); !strings.Contains(string(answer.Result), `\"replaced\":false`) {
		t.Fatalf("write_files = %s %s", answer.Result, answer.Error)
	}
	if text, failed := s.call("read_files", map[string]any{}); failed || strings.Count(text, `"size":1048576`) != 7 {
		t.Fatalf("read_files = %s", text)
	}
	big := strings.Repeat("x", maxRequestBytes)
	// The two ends that are kept of this one are no JSON together.
	torn := `"params":{"a":"` + big + `","b":[` + strings.Repeat("1,", 2000) + `1]}`
	for message, id := range map[string]string{
		`{"jsonrpc":"2.0","id":"first \"1\"","method":"tools/call","params":{"name":"write_files","arguments":{"files":"` + big + `"}}}`:     `"first \"1\""`,
		`{"method":"tools/call","params":{"name":"write_files","arguments":{"files":"\"id\":3}` + big + `"},"id":4},"jsonrpc":"2.0","id":5}`: `5`,
		`{"method":"tools/call","params":{"arguments":{"files":"` + big + `"},"id":4}}`:                                                      `null`,
		`{"jsonrpc": "2.0", "id": 6, "method": "x", ` + torn + `}`:                                                                           `6`,
		`{` + torn + `, "id": "7"}`: `"7"`,
		`{` + torn + `}`:            `null`,
		big:                         `null`,
	} {
		s.send(message)
		if answer := s.receive(); string(answer.ID) != id || !strings.Contains(string(answer.Error), fmt.Sprintf("at most %d", maxRequestBytes)) {
			t.Errorf("the answer is for %s, want %s: %s", answer.ID, id, answer.Error)
		}
	}
	if text, failed := s.call("nodes", nil); failed {
		t.Fatalf("nodes = %s", text)
	}
	_ = s.stdin.Close()
	s.wait(exitOK)
}

// What is no message, no method or no tool is answered as the protocol has
// it, and the session goes on.
func TestMCPAnswersBadMessages(t *testing.T) {
	dir, _ := initDir(t)
	s := startMCP(t, dir, t.TempDir())
	for _, line := range []string{"not json", `{"jsonrpc":"2.0","id":7,"method":"no/such"}`, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"node_add","arguments":{}}}`} {
		s.send(line)
		if answer := s.receive(); answer.Error == nil {
			t.Errorf("%s = %s", line, answer.Result)
		}
	}
	// Two arguments of one name: a client's check may have read the first.
	s.send(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_keys","arguments":{"node":"a","node":"b"}}}`)
	if answer := s.receive(); string(answer.ID) != "9" || !strings.Contains(string(answer.Error), "/params/arguments/node: duplicate key") {
		t.Errorf("a duplicate argument = %s %s", answer.ID, answer.Error)
	}
	if text, failed := s.call("nodes", nil); failed || text != `{"nodes":[]}` {
		t.Fatalf("nodes = %s", text)
	}
	_ = s.stdin.Close()
	s.wait(exitOK)
}

// stdoutReader is a client that says nothing, and sees whether what is
// printed while apdeploy serves goes to stderr.
type stdoutReader struct{ isStderr bool }

func (r *stdoutReader) Read([]byte) (int, error) {
	r.isStderr = os.Stdout == os.Stderr
	return 0, io.EOF
}

// Only messages go to stdout, whatever a library prints.
func TestMCPKeepsStdoutToItself(t *testing.T) {
	dir, _ := initDir(t)
	var stdin stdoutReader
	if got := runApdeployReading(t, &stdin, "-d", dir, "--mcp", "--workspace", t.TempDir()); got.code != exitOK || got.stdout != "" {
		t.Fatalf("apdeploy --mcp = %+v", got)
	}
	if !stdin.isStderr || os.Stdout == os.Stderr {
		t.Fatalf("while serving, os.Stdout was stderr: %v; after it: %v", stdin.isStderr, os.Stdout == os.Stderr)
	}
}

// apdeploy does not serve without credentials, or over a workspace that holds
// them.
func TestMCPRefusesToStart(t *testing.T) {
	dir, _ := initDir(t)
	for name, args := range map[string][]string{
		"no credentials":        {"-d", filepath.Join(t.TempDir(), "none"), "--mcp", "--workspace", t.TempDir()},
		"no workspace there":    {"-d", dir, "--mcp", "--workspace", filepath.Join(t.TempDir(), "none")},
		"the credentials' own":  {"-d", dir, "--mcp", "--workspace", apdeployapp.CredentialDir(dir)},
		"the directory above":   {"-d", dir, "--mcp", "--workspace", dir},
		"a directory inside it": {"-d", dir, "--mcp", "--workspace", filepath.Join(apdeployapp.CredentialDir(dir), "ws")},
	} {
		if err := os.MkdirAll(filepath.Join(apdeployapp.CredentialDir(dir), "ws"), 0o700); err != nil {
			t.Fatal(err)
		}
		if got := runApdeploy(t, "", args...); got.code == exitOK || got.stdout != "" || got.stderr == "" {
			t.Errorf("%s = %+v", name, got)
		}
	}
}
