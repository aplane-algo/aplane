// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// mcpClient is the MCP client of an apagent process.
type mcpClient struct {
	t *testing.T
	*client.Client
}

// assistant starts apagent, the built program, over the world's workspace
// and connects an MCP client to it.
func (w *planWorld) assistant() mcpClient {
	w.t.Helper()
	binary := filepath.Join(w.t.TempDir(), "apagent")
	build := exec.Command("go", "build", "-o", binary, "./cmd/apagent")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		w.t.Fatalf("build apagent: %v\n%s", err, output)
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

// An assistant with nothing but the built apagent's tools takes an empty
// signer and an empty cosigner from files it writes to a deployment in place,
// with the operators approving what it hands them.
func TestApagentToolsBuildADeployment(t *testing.T) {
	w, text := startPlanWorld(t)
	entries, err := os.ReadDir(w.workspace)
	if err != nil {
		t.Fatal(err)
	}
	files := []map[string]any{{"path": "deployment.yaml", "content": text}}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(w.workspace, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, map[string]any{"path": entry.Name(), "content": string(data)})
	}
	w.workspace = t.TempDir()
	assistant := w.assistant()

	var nodes apagentapp.StatusResult
	assistant.do("node_status", nil, &nodes)
	for _, node := range nodes.Nodes {
		if node.Code != apagentapp.NodeNotEnrolled {
			t.Fatalf("%s before its operator approves the agent = %+v", node.Node, node)
		}
	}
	w.approveAgent("vault")
	w.approveAgent("control")

	var written apagentapp.WriteFilesResult
	assistant.do("write_files", map[string]any{"files": files}, &written)
	if len(written.Written) != len(files) {
		t.Fatalf("written = %+v", written)
	}
	deployment := map[string]any{"file": "deployment.yaml"}
	var plan apagentapp.Plan
	assistant.do("deployment_plan", deployment, &plan)
	w.requirePlanned(plan, map[string]string{"gen:control.ops": "create unpinned", "gen:vault.hot": "create unpinned"})

	rounds := 0
	for {
		var applied apagentapp.ApplyResult
		assistant.do("deployment_apply", deployment, &applied)
		if len(applied.Next) == 0 {
			break
		}
		if rounds++; rounds > 3 {
			t.Fatalf("after %d rounds of review, next = %+v", rounds-1, applied.Next)
		}
		w.approveNext(applied)
	}
	w.requireKeys(map[string]int{"vault": 3, "control": 1})

	var status apagentapp.DeploymentStatus
	assistant.do("deployment_status", map[string]any{"file": "deployment.yaml", "write_resolved": "deployment.resolved.yaml"}, &status)
	if status.State != apagentapp.StateConverged || status.Resolved == nil {
		t.Fatalf("status = %+v", status)
	}
	// The command line agrees, of the manifest too.
	w.status(apagentapp.StateConverged, "deployment.yaml", "")
	w.status(apagentapp.StateConverged, "deployment.resolved.yaml", "")

	var policy apagentapp.PolicyResult
	assistant.do("get_policy", map[string]any{"node": "vault-node", "selector": w.heldSelector("vault", "treasury")}, &policy)
	if policy.Source != signerapi.PolicySourceOwn || !strings.Contains(policy.Document, "to-hot") {
		t.Fatalf("the treasury's policy = %+v", policy)
	}
	var refusal apagentapp.ToolError
	if !assistant.call("generate_key", map[string]any{"node": "vault-node", "key_type": "native.ed25519", "label": "hot"}, &refusal) ||
		refusal.Code != apagentapp.ToolNodeRefused || refusal.NodeCode != signerapi.ErrCodeLabelInUse {
		t.Fatalf("a label in use = %+v", refusal)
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
