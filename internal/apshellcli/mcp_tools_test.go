// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/docassets"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// newMCPWireServer is the MCP server RunMCPMode serves, for state, without
// its stdio transport.
func newMCPWireServer(t *testing.T, state *REPLState) *server.MCPServer {
	t.Helper()
	s := server.NewMCPServer("apshell", "test", server.WithToolCapabilities(true))
	s.AddTools(lockMCPTools(mcpTools(state, mcpHost))...)
	return s
}

func newMCPToolsTestState(t *testing.T) *REPLState {
	t.Helper()
	state := testREPLForJS(t)
	state.CommandRegistry = state.initCommandRegistry()
	return state
}

// mcpWireRequest sends one JSON-RPC request to s and returns its result,
// failing the test on a JSON-RPC error.
func mcpWireRequest(t *testing.T, s *server.MCPServer, method string, params any) json.RawMessage {
	t.Helper()
	request, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := json.Marshal(s.HandleMessage(context.Background(), request))
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(reply, &response); err != nil {
		t.Fatalf("decode %s reply %s: %v", method, reply, err)
	}
	if response.Error != nil {
		t.Fatalf("%s: JSON-RPC error %d: %s", method, response.Error.Code, response.Error.Message)
	}
	return response.Result
}

// mcpWireCall calls tool over the wire and returns its text contents and
// error flag.
func mcpWireCall(t *testing.T, s *server.MCPServer, tool string, args map[string]any) ([]string, bool) {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	raw := mcpWireRequest(t, s, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode %s result %s: %v", tool, raw, err)
	}
	texts := make([]string, len(result.Content))
	for i, content := range result.Content {
		if content.Type != "text" {
			t.Fatalf("%s content %d type = %q, want text", tool, i, content.Type)
		}
		texts[i] = content.Text
	}
	return texts, result.IsError
}

type mcpWireTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema struct {
		Type       string `json:"type"`
		Properties map[string]struct {
			Type string `json:"type"`
		} `json:"properties"`
		Required []string `json:"required"`
	} `json:"inputSchema"`
}

func mcpWireTools(t *testing.T, s *server.MCPServer) map[string]mcpWireTool {
	t.Helper()
	var list struct {
		Tools []mcpWireTool `json:"tools"`
	}
	raw := mcpWireRequest(t, s, "tools/list", map[string]any{})
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("decode tools/list %s: %v", raw, err)
	}
	tools := map[string]mcpWireTool{}
	for _, tool := range list.Tools {
		tools[tool.Name] = tool
	}
	return tools
}

// The tool names, parameters and their types are the MCP tool contract in
// ARCH_SHELL.md's Tool Surface.
func TestMCPToolSurfaceMatchesTheContract(t *testing.T) {
	want := map[string]struct {
		params   map[string]string
		required []string
	}{
		"execute":       {params: map[string]string{"command": "string"}, required: []string{"command"}},
		"mcp_reference": {},
		"js":            {params: map[string]string{"code": "string"}, required: []string{"code"}},
		"js_reference":  {},
		"mcp_manual":    {},
		"doc":           {params: map[string]string{"name": "string", "section": "string", "full": "boolean"}},
		"jssave": {
			params:   map[string]string{"path": "string", "code": "string", "last": "boolean", "overwrite": "boolean"},
			required: []string{"path"},
		},
		"jslist": {},
	}

	tools := mcpWireTools(t, newMCPWireServer(t, newMCPToolsTestState(t)))
	if len(tools) != len(want) {
		names := make([]string, 0, len(tools))
		for name := range tools {
			names = append(names, name)
		}
		sort.Strings(names)
		t.Fatalf("tools = %v, want the %d contract tools", names, len(want))
	}
	for name, spec := range want {
		tool, ok := tools[name]
		if !ok {
			t.Errorf("tool %q missing", name)
			continue
		}
		if tool.Description == "" {
			t.Errorf("tool %q has no description", name)
		}
		if tool.InputSchema.Type != "object" {
			t.Errorf("tool %q input schema type = %q, want object", name, tool.InputSchema.Type)
		}
		params := map[string]string{}
		for param, schema := range tool.InputSchema.Properties {
			params[param] = schema.Type
		}
		if len(params) != len(spec.params) || (len(params) > 0 && !reflect.DeepEqual(params, spec.params)) {
			t.Errorf("tool %q parameters = %v, want %v", name, params, spec.params)
		}
		required := append([]string(nil), tool.InputSchema.Required...)
		sort.Strings(required)
		if len(required) != len(spec.required) || (len(required) > 0 && !reflect.DeepEqual(required, spec.required)) {
			t.Errorf("tool %q required = %v, want %v", name, required, spec.required)
		}
	}
	if !strings.HasPrefix(tools["execute"].Description, mcpBaseDescription) {
		t.Errorf("execute description does not start with the base description")
	}
}

func TestMCPToolsAnswerOverTheWire(t *testing.T) {
	state := newMCPToolsTestState(t)
	s := newMCPWireServer(t, state)

	call := func(tool string, args map[string]any) string {
		t.Helper()
		texts, isError := mcpWireCall(t, s, tool, args)
		if isError || len(texts) != 1 {
			t.Fatalf("%s = %q (error %v), want one text result", tool, texts, isError)
		}
		return texts[0]
	}

	if got := call("mcp_manual", nil); got != docassets.UserMCPManual {
		t.Errorf("mcp_manual did not return the embedded manual")
	}
	if got := call("js_reference", nil); got != docassets.UserJSAPI {
		t.Errorf("js_reference did not return the embedded JS API reference")
	}

	var docs []docEntry
	if err := json.Unmarshal([]byte(call("doc", nil)), &docs); err != nil || len(docs) == 0 {
		t.Errorf("doc index = %v (%v), want a non-empty list", docs, err)
	}

	var status map[string]any
	if err := json.Unmarshal([]byte(call("execute", map[string]any{"command": "status"})), &status); err != nil || status["network"] != "testnet" {
		t.Errorf("execute status = %v (%v), want network testnet", status, err)
	}

	var js mcpJSResult
	if err := json.Unmarshal([]byte(call("js", map[string]any{"code": "1 + 2"})), &js); err != nil || js.Value != float64(3) {
		t.Errorf("js 1 + 2 = %+v (%v), want value 3", js, err)
	}

	var saved map[string]string
	if err := json.Unmarshal([]byte(call("jssave", map[string]any{"path": "sum", "last": true})), &saved); err != nil {
		t.Fatalf("jssave result: %v", err)
	}
	wantPath := filepath.Join(state.DataDir, "scripts", "sum.js")
	if saved["path"] != wantPath {
		t.Errorf("jssave path = %q, want %q", saved["path"], wantPath)
	}
	if data, err := os.ReadFile(wantPath); err != nil || string(data) != "1 + 2\n" {
		t.Errorf("saved script = %q (%v), want the last executed code", data, err)
	}

	var listed []jsScriptEntry
	if err := json.Unmarshal([]byte(call("jslist", nil)), &listed); err != nil || len(listed) != 1 || listed[0].Name != "sum.js" {
		t.Errorf("jslist = %+v (%v), want sum.js", listed, err)
	}

	if got := call("mcp_reference", nil); !strings.Contains(got, "status") {
		t.Errorf("mcp_reference does not list the status command:\n%s", got)
	}
}

func TestMCPToolsRefuseBadArgumentsOverTheWire(t *testing.T) {
	s := newMCPWireServer(t, newMCPToolsTestState(t))
	for _, tc := range []struct {
		name string
		tool string
		args map[string]any
		want string
	}{
		{name: "execute without a command", tool: "execute", want: "command is required"},
		{name: "execute a blank command", tool: "execute", args: map[string]any{"command": "   "}, want: "empty command"},
		{name: "execute a blocked command", tool: "execute", args: map[string]any{"command": "quit"}, want: "not available via MCP"},
		{name: "js without code", tool: "js", args: map[string]any{"code": "  "}, want: "code is required"},
		{name: "jssave without a path", tool: "jssave", want: "path is required"},
		{name: "jssave without code", tool: "jssave", args: map[string]any{"path": "x"}, want: "code is required (or set last to true)"},
		{name: "jssave last before any js", tool: "jssave", args: map[string]any{"path": "x", "last": true}, want: "no previously executed JavaScript code"},
		{name: "doc outside the doc set", tool: "doc", args: map[string]any{"name": "../secret"}, want: `invalid doc name "../secret"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts, isError := mcpWireCall(t, s, tc.tool, tc.args)
			if !isError || len(texts) == 0 || !strings.Contains(texts[0], tc.want) {
				t.Fatalf("%s = %q (error %v), want an error result containing %q", tc.tool, texts, isError, tc.want)
			}
		})
	}
}

// A plugin's mcp.md reaches the model through the execute tool's
// description, and its commands through mcp_reference.
func TestMCPToolsCarryPluginInstructions(t *testing.T) {
	pluginDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(pluginDir, "mcp.md"), []byte("# Weather\nUse `weather now` for conditions.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	state := newMCPToolsTestState(t)
	state.App.Plugins = newMCPDocTestManager(&discovery.Plugin{
		Dir: pluginDir,
		Manifest: &manifest.Manifest{
			Name:     "weather",
			Commands: []manifest.Command{{Name: "weather", Usage: "weather now"}},
		},
	})
	s := newMCPWireServer(t, state)

	if description := mcpWireTools(t, s)["execute"].Description; !strings.Contains(description, "Use `weather now` for conditions.") {
		t.Errorf("execute description lacks the plugin's mcp.md:\n%s", description)
	}
	texts, isError := mcpWireCall(t, s, "mcp_reference", nil)
	if isError || len(texts) != 1 || !strings.Contains(texts[0], "weather now") {
		t.Errorf("mcp_reference = %q (error %v), want the plugin's command", texts, isError)
	}
}

func TestLockMCPToolsRunsHandlersOneAtATime(t *testing.T) {
	var active, most atomic.Int32
	handler := func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		n := active.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		active.Add(-1)
		return mcp.NewToolResultText(request.Params.Name), nil
	}
	tools := lockMCPTools([]server.ServerTool{
		{Tool: mcp.NewTool("a"), Handler: handler},
		{Tool: mcp.NewTool("b"), Handler: handler},
	})
	if tools[0].Tool.Name != "a" || tools[1].Tool.Name != "b" {
		t.Fatalf("locked tools = %q, %q, want a, b", tools[0].Tool.Name, tools[1].Tool.Name)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		tool := tools[i%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			var request mcp.CallToolRequest
			request.Params.Name = tool.Tool.Name
			result, err := tool.Handler(context.Background(), request)
			if err != nil || len(result.Content) != 1 || result.Content[0].(mcp.TextContent).Text != tool.Tool.Name {
				t.Errorf("%s handler = %+v, %v, want its own result", tool.Tool.Name, result, err)
			}
		}()
	}
	wg.Wait()
	if got := most.Load(); got != 1 {
		t.Fatalf("at most %d handlers ran at once, want 1", got)
	}
}
