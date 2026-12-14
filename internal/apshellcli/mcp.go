// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/aplane-algo/aplane/internal/appresult"
	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/clientenroll"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/jsapi"
	"github.com/aplane-algo/aplane/internal/version"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// RunMCPMode starts an MCP server over stdio, exposing apshell as the eight
// MCP tools of mcpTools: execute (shell commands), mcp_reference (shell
// command reference), js (JavaScript execution), js_reference (JavaScript API
// reference), jssave (save JS to file), jslist (list saved scripts),
// mcp_manual (condensed operating manual), and doc (bundled reference docs).
func RunMCPMode(network string, cfg config.Config, dataDir string) {
	if _, err := clientenroll.LoadEnrolledClient(dataDir, clientenroll.Options{
		Product:              "apshell --mcp",
		MissingSSHHint:       "MCP cannot perform first-time enrollment; run interactive apshell enroll first",
		MissingKnownHostHint: "MCP cannot trust a new signer host non-interactively; run interactive apshell enroll or connect first",
	}); err != nil {
		fmt.Fprintf(os.Stderr, "MCP startup refused: %v\n", err)
		os.Exit(1)
	}

	// Create REPLState with initialized runtime state and app facade.
	state, err := NewREPLState(network, &cfg, dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: failed to initialize: %v\n", err)
		os.Exit(1)
	}

	state.AutoConfirm = true   // Non-interactive: skip confirmation prompts
	state.SetOutput(os.Stderr) // stdout is MCP transport; all output goes to stderr

	// Save the real stdout for MCP transport, then redirect os.Stdout to stderr
	// as a safeguard against any third-party Go library writing directly to
	// os.Stdout and corrupting the MCP JSON-RPC transport.
	mcpStdout := os.Stdout
	os.Stdout = os.Stderr
	mcpExitCode := 0
	defer func() {
		shutdownRuntime(state)
		os.Stdout = mcpStdout
		if mcpExitCode != 0 {
			os.Exit(mcpExitCode)
		}
	}()
	state.CommandRegistry = state.initCommandRegistry()

	if err := initPluginRuntime(state); err != nil {
		fmt.Fprintf(os.Stderr, "MCP startup refused: failed to initialize plugins: %v\n", err)
		mcpExitCode = 1
		return
	}
	if err := attemptStartupConnection(state); err != nil {
		fmt.Fprintf(os.Stderr, "MCP startup refused: apshell --mcp requires an operational signer connection at startup: %v\n", err)
		mcpExitCode = 1
		return
	}

	mcpServer := server.NewMCPServer(
		"apshell",
		version.String(),
		server.WithToolCapabilities(true),
	)
	mcpServer.AddTools(lockMCPTools(mcpTools(state, mcpHost))...)

	// Serve over stdio using saved stdout (os.Stdout is now redirected to stderr)
	stdioServer := server.NewStdioServer(mcpServer)
	if err := stdioServer.Listen(context.Background(), os.Stdin, mcpStdout); err != nil {
		fmt.Fprintf(os.Stderr, "MCP server error: %v\n", err)
		mcpExitCode = 1
		return
	}
}

// mcpExecuteCommand runs cmd for an agent and returns its machine result.
// With render, it also renders the command's human presentation to
// state.Out, for a person watching the agent.
func mcpExecuteCommand(state *REPLState, cmd Command, render bool) *mcp.CallToolResult {
	registered, builtIn := state.CommandRegistry.Lookup(cmd.Name)
	if refusal := mcpAutomationRefusal(state.CommandRegistry, cmd); refusal != nil {
		return refusal
	}

	result, err := state.executeCommandResult(cmd)
	if render && result != nil {
		if renderErr := result.RenderText(state.Out); renderErr != nil {
			state.printf("Error: %v\n", renderErr)
		}
	}
	if err != nil {
		return mcpErrorResult(err.Error(), err, appresult.SubmissionsFromError(err))
	}
	if result == nil {
		name := cmd.Name
		if builtIn {
			name = registered.Name
		}
		return mcp.NewToolResultError(fmt.Sprintf("structured command %q returned no result", name))
	}
	data, err := result.MarshalMachine()
	if err != nil {
		return mcp.NewToolResultError(err.Error())
	}
	return mcpJSONTextResult(data)
}

// mcpAutomationRefusal is MCP's refusal of cmd under the automation policy
// of the built-in command it names, or nil. One-shot simulate runs the
// command its arguments name, so that command's policy applies as well.
func mcpAutomationRefusal(registry *command.Registry, cmd Command) *mcp.CallToolResult {
	registered, builtIn := registry.Lookup(cmd.Name)
	if !builtIn {
		return nil
	}
	policy := registered.Automation
	if policy.Disposition == command.AutomationBlocked {
		return mcp.NewToolResultError(fmt.Sprintf("command '%s' not available via MCP: %s", registered.Name, policy.Reason))
	}
	if policy.Guard != nil {
		if err := policy.Guard(cmd.Args); err != nil {
			return mcp.NewToolResultError(err.Error())
		}
	}
	if registered.Name == "simulate" && len(cmd.Args) > 0 {
		return mcpAutomationRefusal(registry, Command{Name: cmd.Args[0], Args: cmd.Args[1:]})
	}
	return nil
}

func mcpJSONTextResult(data []byte) *mcp.CallToolResult {
	return mcp.NewToolResultText(string(data))
}

// mcpErrorJSON is the structured content of an MCP error result: the error
// text and the outcome of each failed submission.
type mcpErrorJSON struct {
	Error       string                 `json:"error"`
	Submissions []appresult.Submission `json:"submissions"`
	// Unsubmitted says why each item that never reached algod failed, for a
	// command whose items all failed.
	Unsubmitted []string `json:"unsubmitted,omitempty"`
}

// mcpErrorResult is a failed tool call whose first text content is text.
// With submission outcomes, or items that failed before any submission, each
// outcome's sentence and each such item's reason is appended to that text,
// and a second text content holds mcpErrorJSON. Without, it is the text
// alone.
func mcpErrorResult(text string, err error, submissions []appresult.Submission) *mcp.CallToolResult {
	unsubmitted := appresult.UnsubmittedFailuresFromError(err)
	if len(submissions) == 0 && len(unsubmitted) == 0 {
		return mcp.NewToolResultError(text)
	}
	for _, submission := range submissions {
		text += "\n" + submission.Message
	}
	for _, reason := range unsubmitted {
		text += "\n" + reason
	}
	if submissions == nil {
		submissions = []appresult.Submission{}
	}
	data, marshalErr := json.Marshal(mcpErrorJSON{Error: err.Error(), Submissions: submissions, Unsubmitted: unsubmitted})
	if marshalErr != nil {
		return mcp.NewToolResultError(text)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			mcp.TextContent{Type: "text", Text: text},
			mcp.TextContent{Type: "text", Text: string(data)},
		},
		IsError: true,
	}
}

// mcpReferenceText is the command reference an agent sees: the built-ins
// and the commands of every plugin but a model provider.
func mcpReferenceText(state *REPLState) string {
	var builder strings.Builder
	command.ShowHelp(&builder, state.CommandRegistry)
	if plugins, err := discoverExternalPlugins(state); err == nil {
		writePluginCommandSummary(&builder, apshellapp.AgentPlugins(plugins))
	}
	return strings.TrimSpace(builder.String())
}

// mcpJSResult is the structured response from the js MCP tool.
type mcpJSResult struct {
	Value  interface{} `json:"value,omitempty"`
	Output string      `json:"output,omitempty"`
	// Submissions are the outcomes of the submission failures the script's
	// functions threw, including those it caught.
	Submissions []appresult.Submission `json:"submissions,omitempty"`
}

// captureJSExecution runs JS code with print() output captured into the returned
// result. The runner's output callback is restored to state.println after the call.
func captureJSExecution(ctx context.Context, state *REPLState, code string) (mcpJSResult, error) {
	state.ensureJSRunner()

	var printBuf bytes.Buffer
	state.Scripts.Runner.SetOutput(func(msg string) {
		printBuf.WriteString(msg)
	})
	defer state.Scripts.Runner.SetOutput(func(msg string) {
		state.println(msg)
	})

	result, err := state.Scripts.Runner.RunWithContext(ctx, code)
	out := printBuf.String()
	if err != nil {
		return mcpJSResult{Output: out}, err
	}

	state.Scripts.LastCode = code

	resp := mcpJSResult{Output: out}
	if !result.IsEmpty {
		resp.Value = result.Value
	}
	return resp, nil
}

// mcpJSExecutionResult wraps captureJSExecution for the MCP js tool. It
// reports every submission failure the script's functions threw
// (jsapi.RecordSubmissions), caught or not, on success and on error.
func mcpJSExecutionResult(ctx context.Context, state *REPLState, code string) *mcp.CallToolResult {
	ctx, recorded := jsapi.RecordSubmissions(ctx)
	resp, err := captureJSExecution(ctx, state, code)
	submissions := recorded()
	if err != nil {
		msg := err.Error()
		if resp.Output != "" {
			msg = resp.Output + "\nError: " + msg
		}
		return mcpErrorResult(msg, err, submissions)
	}
	resp.Submissions = submissions
	data, marshalErr := json.Marshal(resp)
	if marshalErr != nil {
		return mcp.NewToolResultText(fmt.Sprintf("value: %v\noutput: %s", resp.Value, resp.Output))
	}
	return mcp.NewToolResultText(string(data))
}

const mcpBaseDescription = `Execute an apshell command on the Algorand blockchain.

New here? Call mcp_manual first for the operating model (architecture, key model, signing flow, policy, and workflows).
Use the doc tool to list or fetch the full reference docs mcp_manual points to (e.g. doc name=ARCH_COSIGNED).
Run "help <command>" for detailed syntax on a specific command.
Use mcp_reference to see all available shell commands.
Use the js tool to execute JavaScript code.
Use js_reference to fetch the JavaScript API reference.
Use the jssave tool to save a JavaScript snippet for later, and jslist to enumerate saved scripts.

Addresses can be aliases or set references (@setname, @all, @signers).
Assets can be IDs or cached names (e.g., "usdc" instead of "10458941").
Amounts written with an asset are in human units (e.g., "5 algo" = 5 ALGO, "100 usdc" = 100 USDC).
Everything else is in the smallest unit: fee=, pay= and --pay take microAlgos (1 ALGO = 1000000), and in JavaScript every amount and fee is microAlgos or the asset's base units; use algo(5) to write 5 ALGO.`

const maxPluginMCPDocBytes int64 = 64 * 1024

// mcpBuildDescription builds the MCP tool description by combining the base
// command reference with any mcp.md files found in discovered plugin
// directories, but a model provider's: its commands are not an agent's.
// Each mcp.md must be a regular file inside a non-symlink plugin directory and
// within maxPluginMCPDocBytes so a plugin cannot smuggle arbitrary host files
// into the MCP tool description sent to the model provider.
func mcpBuildDescription(pm apshellapp.PluginRuntime) string {
	if pm == nil {
		return mcpBaseDescription
	}

	plugins, err := pm.DiscoverPluginsCached()
	if err != nil || len(plugins) == 0 {
		return mcpBaseDescription
	}

	var pluginDocs []string
	for _, p := range apshellapp.AgentPlugins(plugins) {
		content, err := readPluginMCPDoc(p.Dir, maxPluginMCPDocBytes)
		if err != nil {
			slog.With("component", "mcp").Warn("ignoring plugin mcp.md", "plugin", p.Manifest.Name, "error", err)
			continue
		}
		if content != "" {
			pluginDocs = append(pluginDocs, content)
		}
	}

	if len(pluginDocs) == 0 {
		return mcpBaseDescription
	}

	return mcpBaseDescription + "\n\n" + strings.Join(pluginDocs, "\n\n")
}

func readPluginMCPDoc(pluginDir string, maxBytes int64) (string, error) {
	// Deliberately layered with plugin discovery's symlink check: discovery
	// results are cached and the plugin directory could be swapped after
	// discovery.
	dirInfo, err := os.Lstat(pluginDir)
	if err != nil {
		return "", err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return "", fmt.Errorf("plugin directory must be a non-symlink directory")
	}

	mcpMD := filepath.Join(pluginDir, "mcp.md")
	data, _, err := fsutil.ReadRegularFileLimited(mcpMD, maxBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}
