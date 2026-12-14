// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/termsafe"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// askScriptBudget is apshellapp.AskScriptBudget, which tests shorten.
var askScriptBudget = apshellapp.AskScriptBudget

// errAskNotInteractive is an ask from anything but a line a person typed
// at an interactive prompt: a script, MCP, the agent or another command.
var errAskNotInteractive = errors.New("ask runs only from a line typed at an interactive shell prompt")

// cmdAsk asks the enabled model provider a question and lets its model
// use the shell's tools, as an MCP client would, until it answers.
func (r *REPLState) cmdAsk(_ []string, cctx *command.Context) (command.Result, error) {
	// Deliberately layered with ask's blocked automation policy, which keeps
	// it from MCP's and the agent's execute: this keeps it from scripts and
	// from every command that dispatches another.
	if !cctx.Interactive || !r.hasInteractiveLineReader() {
		return nil, errAskNotInteractive
	}
	question := strings.TrimSpace(cctx.RawArgs)
	if question == "" {
		return nil, fmt.Errorf("usage: ask <question>")
	}
	provider, err := r.app().SelectModelProvider()
	if errors.Is(err, apshellapp.ErrNoModelProvider) {
		return nil, fmt.Errorf("%w: enable a plugin whose manifest sets model_provider in plugins.yaml", err)
	}
	if err != nil {
		return nil, err
	}
	name := provider.Manifest.Name
	scope := r.app().AskScope(name)
	r.printf("[ask] %s · network %s · signer %s\n", termsafe.Line(name), scope.Network, askSignerText(scope))
	if r.askConsent == nil || !r.askConsent.Equal(scope) {
		r.print(askConsentText(scope))
		allowed, err := r.confirm("Allow asks with these settings for this session? [y/N] ")
		if err != nil {
			return nil, err
		}
		if !allowed {
			return newTerminalCommandResult(func(w io.Writer) error {
				_, err := fmt.Fprintln(w, "Nothing was sent.")
				return err
			}), nil
		}
		r.askConsent = &scope
	}

	// Every command the ask runs, and the signer requests they make, run
	// under the watch's context, which a halt cancels.
	watch, askCtx := apshellapp.NewAskWatch(r.commandContext())
	defer watch.End()
	defer r.bindCommandContext(askCtx)()
	r.askWatch = watch
	defer func() { r.askWatch = nil }()

	tools, err := newAskTools(r, scope, watch)
	if err != nil {
		return nil, err
	}
	// The ask has its own JavaScript globals and last snippet, and leaves
	// the person's untouched.
	human := r.Scripts
	r.Scripts = ScriptSession{Budget: askScriptBudget}
	defer func() { r.Scripts = human }()

	r.flushOutput()
	result, err := apshellapp.RunAsk(askCtx, r.app().ModelProviderPlugin(name), tools, question)
	if err != nil {
		return nil, err
	}
	submissions := watch.Submissions()
	return newTerminalCommandResult(func(w io.Writer) error {
		return renderAskResult(w, name, result, submissions)
	}), nil
}

func askSignerText(scope apshellapp.AskScope) string {
	signer := scope.Signer
	if signer == "" {
		signer = "none"
	}
	if scope.Connected {
		return signer + " (connected)"
	}
	return signer + " (not connected)"
}

// askConsentText is what a person agrees to before an ask's first prompt
// leaves the machine.
func askConsentText(scope apshellapp.AskScope) string {
	plugins := "none"
	if len(scope.Plugins) > 0 {
		escaped := make([]string, len(scope.Plugins))
		for i, plugin := range scope.Plugins {
			escaped[i] = termsafe.Line(plugin)
		}
		plugins = strings.Join(escaped, ", ")
	}
	return fmt.Sprintf(`
ask sends your question to the model provider %s and lets its model use apshell's tools until it answers:
  network  %s
  signer   %s
  plugins  %s
The provider receives the question, the tool descriptions with these plugins' instructions, and every tool
result the model asks for: accounts, aliases, balances, transactions, script output and documents.
The model can run any command an MCP client can. Transactions your signer's policy allows go through
without a prompt. Text the model reads, such as chain data or plugin output, can steer it.
`, termsafe.Line(scope.Provider), scope.Network, askSignerText(scope), plugins)
}

func renderAskResult(w io.Writer, provider string, result *apshellapp.AskResult, submissions []apshellapp.AskSubmission) error {
	var text string
	switch result.End {
	case apshellapp.AskAnswered:
		text = "\n" + termsafe.Line(provider) + ":\n" + indentLines(termsafe.Lines(strings.TrimSpace(result.Answer)))
	case apshellapp.AskInterrupted:
		text = "Ask cancelled."
	case apshellapp.AskProviderFailed:
		text = fmt.Sprintf("%s failed (%s): %s", termsafe.Line(provider), termsafe.Line(result.Failure.Kind), termsafe.Line(result.Failure.Message))
	case apshellapp.AskProviderError:
		text = fmt.Sprintf("%s failed: %s", termsafe.Line(provider), termsafe.Line(result.Err.Error()))
	case apshellapp.AskInvalidReply:
		text = "Ask stopped: the model's reply was invalid: " + termsafe.Line(result.Err.Error())
	default:
		text = "Ask stopped: " + termsafe.Line(result.Err.Error())
	}
	_, err := fmt.Fprintf(w, "%s\n[ask] %d model turns, %d tool calls\n%s", text, result.Rounds, result.Calls, askSubmissionsText(submissions))
	return err
}

// askSubmissionsText lists every submission the ask made, from the host's
// own record, so the IDs survive whatever the model says.
func askSubmissionsText(submissions []apshellapp.AskSubmission) string {
	if len(submissions) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[ask] transactions:\n")
	unsettled := false
	for _, s := range submissions {
		state := "confirmed"
		switch {
		case s.Failure != nil:
			state = string(s.Failure.State)
			unsettled = unsettled || s.Failure.State != signing.SubmissionNotSent
		case !s.Confirmed:
			state = "accepted, confirmation not seen"
			unsettled = true
		}
		fmt.Fprintf(&b, "  %s  %s\n", state, strings.Join(s.TxIDs, " "))
	}
	if unsettled {
		b.WriteString("Check the transactions not shown confirmed on the network before trying again.\n")
	}
	return b.String()
}

func indentLines(text string) string {
	return "    " + strings.ReplaceAll(text, "\n", "\n    ")
}

// askTools runs the shared tool table for an ask, in process, in the
// interactive session. It shows the person each call and its outcome, and
// ends the ask when the watch halts it or a call changes the ask's scope.
type askTools struct {
	state    *REPLState
	scope    apshellapp.AskScope
	watch    *apshellapp.AskWatch
	offered  []jsonrpc.ChatTool
	handlers map[string]server.ToolHandlerFunc
}

var _ apshellapp.ToolExecutor = (*askTools)(nil)

func newAskTools(state *REPLState, scope apshellapp.AskScope, watch *apshellapp.AskWatch) (*askTools, error) {
	table := mcpTools(state, askHost)
	tools := &askTools{
		state:    state,
		scope:    scope,
		watch:    watch,
		handlers: make(map[string]server.ToolHandlerFunc, len(table)),
	}
	for _, tool := range table {
		parameters, err := json.Marshal(tool.Tool.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("tool %s: %w", tool.Tool.Name, err)
		}
		tools.offered = append(tools.offered, jsonrpc.ChatTool{
			Type: "function",
			Function: jsonrpc.ChatFunction{
				Name:        tool.Tool.Name,
				Description: tool.Tool.Description,
				Parameters:  parameters,
			},
		})
		tools.handlers[tool.Tool.Name] = tool.Handler
	}
	return tools, nil
}

func (t *askTools) Tools() []jsonrpc.ChatTool {
	return t.offered
}

func (t *askTools) Call(ctx context.Context, name string, args map[string]any) (string, error) {
	t.showCall(name, args)
	t.state.flushOutput()
	var request mcp.CallToolRequest
	request.Params.Name = name
	request.Params.Arguments = args
	t.watch.BeginCall()
	result, err := t.handlers[name](ctx, request)
	if err != nil {
		result = mcp.NewToolResultError(err.Error())
	}
	halt := t.watch.EndCall(result.IsError)
	t.showOutcome(name, result)
	t.state.flushOutput()
	content, err := json.Marshal(result)
	if err != nil {
		// Text contents always marshal.
		content = []byte(`{"content":[{"type":"text","text":"the result could not be encoded"}],"isError":true}`)
	}
	if halt != nil {
		return string(content), halt
	}
	return string(content), t.scope.Changed(t.state.app().AskScope(t.scope.Provider))
}

// askReferenceTools return documents too long to show: the person sees
// their size.
var askReferenceTools = map[string]bool{
	"js_reference":  true,
	"mcp_manual":    true,
	"mcp_reference": true,
	"doc":           true,
}

func (t *askTools) showCall(name string, args map[string]any) {
	switch name {
	case "execute":
		t.state.printf("\n[ask] execute: %s\n", termsafe.Line(args["command"].(string)))
	case "js":
		t.state.printf("\n[ask] js:\n%s\n", indentLines(termsafe.Lines(args["code"].(string))))
	default:
		if len(args) == 0 {
			t.state.printf("\n[ask] %s\n", name)
			return
		}
		// Arguments decoded from JSON always marshal.
		data, _ := json.Marshal(args)
		t.state.printf("\n[ask] %s %s\n", name, termsafe.Line(string(data)))
	}
}

// showOutcome shows a call's result: an execute's output is the command's
// own, rendered as it ran; a document only its size.
func (t *askTools) showOutcome(name string, result *mcp.CallToolResult) {
	var text strings.Builder
	for _, content := range result.Content {
		if textContent, ok := content.(mcp.TextContent); ok {
			if text.Len() > 0 {
				text.WriteString("\n")
			}
			text.WriteString(textContent.Text)
		}
	}
	switch {
	case result.IsError:
		t.state.printf("error:\n%s\n", indentLines(termsafe.Lines(text.String())))
	case name == "execute":
	case askReferenceTools[name]:
		t.state.printf("    (%d bytes for the model)\n", text.Len())
	default:
		t.state.println(indentLines(termsafe.Lines(text.String())))
	}
}
