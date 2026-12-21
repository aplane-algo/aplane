// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
)

// mcpClient is the MCP client of an apdeploy process.
type mcpClient struct {
	t *testing.T
	*client.Client
}

// assistant starts apdeploy, the built program, over the world's workspace
// and connects an MCP client to it.
func (w *planWorld) assistant() mcpClient {
	w.t.Helper()
	binary := filepath.Join(w.t.TempDir(), "apdeploy")
	build := exec.Command("go", "build", "-o", binary, "./cmd/apdeploy")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		w.t.Fatalf("build apdeploy: %v\n%s", err, output)
	}
	c, err := client.NewStdioMCPClient(binary, nil, "-d", w.credentials, "--mcp", "--workspace", w.workspace)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	initialize := mcp.InitializeRequest{}
	initialize.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	if _, err := c.Initialize(w.t.Context(), initialize); err != nil {
		w.t.Fatal(err)
	}
	return mcpClient{t: w.t, Client: c}
}

// call calls a tool and decodes its answer, a result or a ToolError.
func (c mcpClient) call(tool string, arguments map[string]any, answer any) (failed bool) {
	c.t.Helper()
	request := mcp.CallToolRequest{}
	request.Params.Name, request.Params.Arguments = tool, arguments
	result, err := c.CallTool(c.t.Context(), request)
	if err != nil || len(result.Content) != 1 {
		c.t.Fatalf("%s: %+v, %v", tool, result, err)
	}
	text := result.Content[0].(mcp.TextContent).Text
	if err := json.Unmarshal([]byte(text), answer); err != nil {
		c.t.Fatalf("%s answers %s", tool, text)
	}
	return result.IsError
}

// do is call for a tool that must succeed.
func (c mcpClient) do(tool string, arguments map[string]any, answer any) {
	c.t.Helper()
	var raw json.RawMessage
	if c.call(tool, arguments, &raw) {
		c.t.Fatalf("%s failed: %s", tool, raw)
	}
	if err := json.Unmarshal(raw, answer); err != nil {
		c.t.Fatal(err)
	}
}

// heldSelector is the selector of the key a node holds under label.
func (w *planWorld) heldSelector(node, label string) string {
	w.t.Helper()
	keys, err := w.nodes[node].client.GetKeysWithContext(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	for _, key := range keys.Keys {
		if key.Label == label {
			return key.Address
		}
	}
	w.t.Fatalf("%s holds no key %s", node, label)
	return ""
}
