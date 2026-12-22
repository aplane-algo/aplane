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
	"unicode"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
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
	name, others, err := r.modelProvider()
	if err != nil {
		return nil, err
	}
	warning := ""
	if len(others) > 0 {
		warning = modelask.PassedOverText(name, others)
	}
	if warning != "" && warning != r.askPassedOver {
		r.print(termsafe.Line(warning) + "\n")
	}
	r.askPassedOver = warning
	model := modelask.PluginProvider{Host: r.app().Plugins, Name: name}
	status, err := model.Status(r.commandContext())
	if err != nil {
		return nil, err
	}
	scope := r.app().AskScope(name)
	if r.askConsent == nil || !r.askConsent.Covers(scope, status) {
		r.print(askConsentText(scope, status))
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
		r.askConsent = &modelask.Consent[apshellapp.AskScope]{Scope: scope, Status: *status}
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
	result, err := apshellapp.RunAsk(askCtx, model, status, tools, question)
	if err != nil {
		return nil, err
	}
	return newTerminalCommandResult(func(w io.Writer) error {
		return renderAskResult(w, name, result)
	}), nil
}

// modelProvider is the first enabled model provider plugin's name, which
// an ask or a chat uses, and the names of the others it passes over.
func (r *REPLState) modelProvider() (string, []string, error) {
	provider, others, err := r.app().SelectModelProvider()
	if errors.Is(err, modelask.ErrNoProvider) {
		return "", nil, fmt.Errorf("%w: enable a plugin whose manifest sets model_provider in plugins.yaml", err)
	}
	if err != nil {
		return "", nil, err
	}
	return provider.Manifest.Name, others, nil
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
func askConsentText(scope apshellapp.AskScope, status *jsonrpc.ProviderStatus) string {
	return "\n" + providerConsentText("ask sends your question", "an ask", scope, status)
}

// providerConsentText is what a person agrees to before anything an ask
// or a chat (sends) leaves the machine, with the payer's per-ask cap
// counted per unit.
func providerConsentText(sends, unit string, scope apshellapp.AskScope, status *jsonrpc.ProviderStatus) string {
	plugins := "none"
	if len(scope.Plugins) > 0 {
		escaped := make([]string, len(scope.Plugins))
		for i, plugin := range scope.Plugins {
			escaped[i] = termsafe.Line(plugin)
		}
		plugins = strings.Join(escaped, ", ")
	}
	var payer, paid string
	if p := status.Payer; p != nil {
		asset := termsafe.Line(p.Asset)
		payer = fmt.Sprintf("  payer    %s on %s, which the provider lets spend %s %s %s and %s %s a day\n",
			p.Address, termsafe.Line(p.Network), modelask.AmountText(p.PerAskLimit, p.Decimals), asset, unit, modelask.AmountText(p.DailyLimit, p.Decimals), asset)
		if balance, ok := modelask.BalanceText(p); ok {
			payer += "           which holds " + balance + ", as the provider last read it\n"
		} else {
			payer += "           whose balance is unknown: the provider could not read it\n"
		}
		paid = fmt.Sprintf("Each model turn is paid from the payer on %s, whatever network apshell is on. `%s` shows what it has spent,\nand `%s` recovers unfinished payments.\n",
			termsafe.Line(p.Network), termsafe.Line(p.StatusCommand), termsafe.Line(p.RecoverCommand))
	}
	return fmt.Sprintf(`%s to the model provider %s and lets its model use apshell's tools until it answers:
  model    %s
  network  %s
  signer   %s
  plugins  %s
%s  routing  relay %s, TEE attestation %s
%sThe provider receives the question, the tool descriptions with these plugins' instructions, and every tool
result the model asks for: accounts, aliases, balances, transactions, script output and documents.
The model can run any command an MCP client can. Transactions your signer's policy allows go through
without a prompt. Text the model reads, such as chain data or plugin output, can steer it.
`, sends, termsafe.Line(scope.Provider), termsafe.Line(status.Model), scope.Network, askSignerText(scope), plugins,
		payer, askRequired(status.RelayRequired), askRequired(status.TEERequired), paid)
}

func askRequired(required bool) string {
	if required {
		return "required"
	}
	return "not required"
}

// askProse prints the model's Unicode spaces, such as the narrow no-break
// spaces some models put between numbers and units, as plain spaces, so
// termsafe does not escape them; format and control characters, bidi
// overrides among them, are still escaped.
func askProse(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Zs, r) {
			return ' '
		}
		return r
	}, s)
}

// renderAskResult ends an ask with the model's answer, or one line saying
// why there is none.
func renderAskResult(w io.Writer, provider string, result *modelask.Result) error {
	text := askEndText("Ask", provider, result)
	if result.End == modelask.Answered {
		text = "\n" + termsafe.Line(provider) + ":\n" + indentLines(termsafe.Lines(askProse(strings.TrimSpace(result.Answer))))
	}
	_, err := fmt.Fprintln(w, text)
	return err
}

// askEndText is why an ask, or a chat's turn (what), ended without an
// answer, escaped, or nothing for an answer.
func askEndText(what, provider string, result *modelask.Result) string {
	switch result.End {
	case modelask.Answered:
		return ""
	case modelask.Interrupted:
		text := what + " cancelled."
		var cancelled *manager.CompleteCancelledError
		if errors.As(result.Err, &cancelled) && cancelled.Unconfirmed() {
			text += " " + termsafe.Line(provider) + " did not confirm the model turn's cancel and was stopped."
		}
		return text
	case modelask.ProviderFailed:
		return fmt.Sprintf("%s failed (%s): %s", termsafe.Line(provider), termsafe.Line(result.Failure.Kind), termsafe.Line(result.Failure.Message))
	case modelask.ProviderError:
		return fmt.Sprintf("%s failed: %s", termsafe.Line(provider), termsafe.Line(result.Err.Error()))
	case modelask.InvalidReply:
		return what + " stopped: the model's reply was invalid: " + termsafe.Line(result.Err.Error())
	}
	return what + " stopped: " + termsafe.Line(result.Err.Error())
}

func indentLines(text string) string {
	return "    " + strings.ReplaceAll(text, "\n", "\n    ")
}

// askTools runs the shared tool table for an ask, in process, in the
// interactive session. It shows the person each call and its outcome, and
// ends the ask when the watch halts it or a call changes the ask's scope.
type askTools struct {
	state *REPLState
	scope apshellapp.AskScope
	watch *apshellapp.AskWatch
	// window is a chat's: its window shows each call and its outcome, so
	// they are not printed, and what the call writes is its output.
	window   bool
	offered  []jsonrpc.ChatTool
	handlers map[string]server.ToolHandlerFunc
}

var _ modelask.ToolExecutor = (*askTools)(nil)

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
	if !t.window {
		t.showCall(name, args)
	}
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
	if !t.window {
		t.showOutcome(name, result)
	}
	// A command prints its own transactions; a script only what it chooses.
	if name == "js" {
		t.showSubmissions(t.watch.CallSubmissions())
	}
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

// Unsent replaces a document too large for the conversation with a note
// telling the model so.
func (t *askTools) Unsent(name string, size, room int) (string, bool) {
	if !askReferenceTools[name] {
		return "", false
	}
	note := mcp.NewToolResultError(fmt.Sprintf("The document is %d KiB, more than the %d KiB left in this conversation, so it was not sent. "+
		"Ask for less instead: doc with a name and no section gives a long document's outline, section= fetches one part of it, "+
		"and doc with no arguments lists the bundled documents.", size>>10, room>>10))
	// Text contents always marshal.
	content, _ := json.Marshal(note)
	return string(content), true
}

// askReferenceTools return documents. The person sees neither these calls
// nor their results: reading is the model's own work, and only the calls
// that act are shown.
var askReferenceTools = map[string]bool{
	"js_reference":  true,
	"mcp_manual":    true,
	"mcp_reference": true,
	"doc":           true,
}

func (t *askTools) showCall(name string, args map[string]any) {
	if askReferenceTools[name] {
		return
	}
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

// showSubmissions lists the submissions algod accepted for a call, with
// their state: the IDs to check before running it again.
func (t *askTools) showSubmissions(submissions []apshellapp.AskSubmission) {
	for _, s := range submissions {
		state := "confirmed"
		switch {
		case s.Failed:
			state = "accepted, confirmation failed"
		case !s.Confirmed:
			state = "accepted, confirmation not seen"
		}
		t.state.printf("    %s: %s\n", state, strings.Join(s.TxIDs, " "))
	}
}

// showOutcome shows a call's result: an execute's output is the command's
// own, rendered as it ran.
func (t *askTools) showOutcome(name string, result *mcp.CallToolResult) {
	if askReferenceTools[name] {
		return
	}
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
	default:
		t.state.println(indentLines(termsafe.Lines(text.String())))
	}
}
