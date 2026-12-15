// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/aplane-algo/aplane/internal/docassets"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// toolHost is a host of the tool table. The surface is one; where the
// hosts differ, the table branches on its host.
type toolHost int

const (
	// mcpHost serves an MCP client over stdio.
	mcpHost toolHost = iota
	// askHost serves the embedded agent of an interactive shell, where a
	// person watches each call.
	askHost
)

// mcpTools is apshell's MCP tool surface for state's shell session, served
// to host: each tool's name, description, input schema and handler. The
// handlers take no lock; a host that can call them concurrently wraps them
// with lockMCPTools. The execute tool's description includes the plugin
// mcp.md instructions discovered when the table is built.
func mcpTools(state *REPLState, host toolHost) []server.ServerTool {
	jssaveDescription, jssavePath := `Save JavaScript code for later execution via js <file.js>.

If path is a single filename with no "/", it is saved under the data
directory's scripts/ folder. Otherwise, the path must be absolute and start
with "/". Appends .js extension if not already present. Fails if the file
already exists unless overwrite is true. Set last to true to save the most
recently executed JavaScript code instead of providing code.`, "A single filename to save under the data directory's scripts/ folder, or an absolute path starting with '/'."
	if host == askHost {
		jssaveDescription, jssavePath = `Save JavaScript code for later execution via js <file.js>.

path is a single filename, saved in the data directory's scripts/ folder.
Appends .js extension if not already present. Fails if the file already
exists unless overwrite is true. Set last to true to save the code of this
ask's most recent successful js call instead of providing code.`, "A single filename to save in the data directory's scripts/ folder."
	}
	return []server.ServerTool{
		{
			Tool: mcp.NewTool("execute",
				mcp.WithDescription(mcpBuildDescription(state.app().Plugins)),
				mcp.WithString("command", mcp.Required(), mcp.Description("The apshell command to execute")),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				cmdStr, ok := request.Params.Arguments["command"].(string)
				if !ok || cmdStr == "" {
					return mcp.NewToolResultError("command is required"), nil
				}
				cmd, err := parseShellCommand(cmdStr)
				if err != nil {
					return mcp.NewToolResultError(fmt.Sprintf("invalid command: %v", err)), nil
				}
				if cmd.Name == "" {
					return mcp.NewToolResultError("empty command"), nil
				}
				return mcpExecuteCommand(state, cmd, host == askHost), nil
			},
		},
		{
			Tool: mcp.NewTool("js",
				mcp.WithDescription(`Execute JavaScript in the apshell Goja runtime and return structured JSON.

The last expression's value is JSON-serialized in "value"; any print() output
is captured in "output".

Use the js_reference tool to fetch the JavaScript API reference.`),
				mcp.WithString("code", mcp.Required(), mcp.Description("JavaScript code to execute.")),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				code, ok := request.Params.Arguments["code"].(string)
				if !ok || strings.TrimSpace(code) == "" {
					return mcp.NewToolResultError("code is required"), nil
				}
				state.applyClientCacheUpdates()
				return mcpJSExecutionResult(ctx, state, code), nil
			},
		},
		{
			Tool: mcp.NewTool("js_reference",
				mcp.WithDescription("Return the JavaScript API reference for apshell scripting. Call this when you need available JS functions, signatures, and return types."),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText(docassets.UserJSAPI), nil
			},
		},
		{
			Tool: mcp.NewTool("mcp_manual",
				mcp.WithDescription("Return the apshell MCP operating manual: the system/trust model, tool surface, key model, transaction and signing flow, policy and approval behavior, and common workflows. Read this first to understand how the pieces fit together; use mcp_reference and js_reference for exact command and API signatures."),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return mcp.NewToolResultText(docassets.UserMCPManual), nil
			},
		},
		{
			Tool: mcp.NewTool("doc",
				mcp.WithDescription("List or read the bundled APlane reference docs that mcp_manual points to. With no arguments, lists them (name, one-line summary, size in KB). "+
					"With name, returns a short doc whole and a long one as its outline: its headings with each section's size. "+
					"Then pass section to read just the part you need (e.g. name=\"USER_KEYTYPES\" section=\"Creating an account from apshell\"); full=true returns a long doc whole."),
				mcp.WithString("name", mcp.Description("Doc name, with or without the .md suffix (e.g. \"ARCH_SIGNING\"). Omit to list the docs.")),
				mcp.WithString("section", mcp.Description("A heading from the doc's outline: returns that section with its subsections. Write \"Parent > Heading\" for a heading that appears more than once.")),
				mcp.WithBoolean("full", mcp.Description("Return a long doc whole instead of its outline (default false).")),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				name, _ := request.Params.Arguments["name"].(string)
				section, _ := request.Params.Arguments["section"].(string)
				full, _ := request.Params.Arguments["full"].(bool)
				return mcpDocResult(state.DataDir, name, section, full), nil
			},
		},
		{
			Tool: mcp.NewTool("jssave",
				mcp.WithDescription(jssaveDescription),
				mcp.WithString("path", mcp.Required(), mcp.Description(jssavePath)),
				mcp.WithString("code", mcp.Description("JavaScript code to save (required unless last is true)")),
				mcp.WithBoolean("last", mcp.Description("Save the last executed JavaScript code (default false)")),
				mcp.WithBoolean("overwrite", mcp.Description("Overwrite existing file (default false)")),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				scriptPath, _ := request.Params.Arguments["path"].(string)
				code, _ := request.Params.Arguments["code"].(string)
				last, _ := request.Params.Arguments["last"].(bool)
				overwrite, _ := request.Params.Arguments["overwrite"].(bool)
				if strings.TrimSpace(scriptPath) == "" {
					return mcp.NewToolResultError("path is required"), nil
				}
				if last {
					if state.Scripts.LastCode == "" {
						return mcp.NewToolResultError("no previously executed JavaScript code"), nil
					}
					code = state.Scripts.LastCode
				}
				if code == "" {
					return mcp.NewToolResultError("code is required (or set last to true)"), nil
				}

				if host == askHost {
					dest, replaced, err := saveAskScript(state.DataDir, scriptPath, code, overwrite)
					if err != nil {
						return mcp.NewToolResultError(err.Error()), nil
					}
					// A string and a bool always marshal.
					data, _ := json.Marshal(struct {
						Path     string `json:"path"`
						Replaced bool   `json:"replaced"`
					}{dest, replaced})
					return mcp.NewToolResultText(string(data)), nil
				}
				dest, err := saveJSScript(state.DataDir, scriptPath, code, overwrite)
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}

				// A map of strings always marshals.
				data, _ := json.Marshal(map[string]string{"path": dest})
				return mcp.NewToolResultText(string(data)), nil
			},
		},
		{
			Tool: mcp.NewTool("jslist",
				mcp.WithDescription("List saved JavaScript scripts in the data directory's scripts/ folder. Returns a JSON array of {name, size, mtime} entries sorted by name."),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				entries, err := listJSScripts(state.DataDir)
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				if entries == nil {
					entries = []jsScriptEntry{}
				}
				// Entries of strings and integers always marshal.
				data, _ := json.Marshal(entries)
				return mcp.NewToolResultText(string(data)), nil
			},
		},
		{
			Tool: mcp.NewTool("mcp_reference",
				mcp.WithDescription("Return the shell command reference for the execute tool, including all available commands and plugin commands."),
			),
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				helpText := mcpReferenceText(state)
				if helpText == "" {
					return mcp.NewToolResultText("No commands available"), nil
				}
				return mcp.NewToolResultText(helpText), nil
			},
		},
	}
}

// lockMCPTools returns tools whose handlers run one at a time: MCP calls may
// overlap, and the handlers share one shell session.
func lockMCPTools(tools []server.ServerTool) []server.ServerTool {
	var mu sync.Mutex
	locked := make([]server.ServerTool, len(tools))
	for i, tool := range tools {
		handler := tool.Handler
		locked[i] = server.ServerTool{
			Tool: tool.Tool,
			Handler: func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				mu.Lock()
				defer mu.Unlock()
				return handler(ctx, request)
			},
		}
	}
	return locked
}
