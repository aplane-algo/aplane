// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"unicode"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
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
	model := r.app().ModelProviderPlugin(name)
	status, err := model.Status(r.commandContext())
	if err != nil {
		return nil, err
	}
	scope := r.app().AskScope(name)
	r.printf("[ask] %s\n", askHeader(scope, status))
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
		r.askConsent = &apshellapp.AskConsent{Scope: scope, Status: *status}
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
	submissions := watch.Submissions()
	return newTerminalCommandResult(func(w io.Writer) error {
		if err := renderAskResult(w, name, result, submissions); err != nil {
			return err
		}
		_, err := io.WriteString(w, askChargesText(name, providerCommands(provider), result, status.Payer != nil))
		return err
	}), nil
}

// askHeader opens every ask: the provider and model, the network the tools
// act on, the signer, and for a metered provider the network it pays on.
func askHeader(scope apshellapp.AskScope, status *jsonrpc.ProviderStatus) string {
	header := fmt.Sprintf("%s · model %s · network %s · signer %s",
		termsafe.Line(scope.Provider), termsafe.Line(status.Model), scope.Network, askSignerText(scope))
	if payer := status.Payer; payer != nil {
		header += " · inference paid on " + termsafe.Line(payer.Network)
	}
	return header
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
		payer = fmt.Sprintf("  payer    %s on %s, which the provider lets spend %s %s an ask and %s %s a day\n",
			p.Address, termsafe.Line(p.Network), askAmountText(p.PerAskLimit, p.Decimals), asset, askAmountText(p.DailyLimit, p.Decimals), asset)
		paid = fmt.Sprintf("Each model turn is paid from the payer on %s, whatever network apshell is on.\n", termsafe.Line(p.Network))
	}
	return fmt.Sprintf(`
ask sends your question to the model provider %s and lets its model use apshell's tools until it answers:
  model    %s
  network  %s
  signer   %s
  plugins  %s
%s  routing  relay %s, TEE attestation %s
%sThe provider receives the question, the tool descriptions with these plugins' instructions, and every tool
result the model asks for: accounts, aliases, balances, transactions, script output and documents.
The model can run any command an MCP client can. Transactions your signer's policy allows go through
without a prompt. Text the model reads, such as chain data or plugin output, can steer it.
`, termsafe.Line(scope.Provider), termsafe.Line(status.Model), scope.Network, askSignerText(scope), plugins,
		payer, askRequired(status.RelayRequired), askRequired(status.TEERequired), paid)
}

func askRequired(required bool) string {
	if required {
		return "required"
	}
	return "not required"
}

// askAmountText is a checked amount in base units in its asset's units.
func askAmountText(amount string, decimals uint64) string {
	n, _ := new(big.Int).SetString(amount, 10)
	return askUnitsText(n, decimals)
}

// askUnitsText is n base units in units with decimals places, without
// trailing zeros: 1500000 with 6 decimals is 1.5.
func askUnitsText(n *big.Int, decimals uint64) string {
	digits := n.String()
	places := int(decimals)
	if places == 0 {
		return digits
	}
	if len(digits) <= places {
		digits = strings.Repeat("0", places-len(digits)+1) + digits
	}
	whole, fraction := digits[:len(digits)-places], strings.TrimRight(digits[len(digits)-places:], "0")
	if fraction == "" {
		return whole
	}
	return whole + "." + fraction
}

// askChargesText is what the provider reported the ask cost, summed by
// asset, with what is not yet settled and the most it could still cost. A
// paid turn that ended without the provider's billing may have been
// charged: the charges known are kept, and said to be incomplete, with the
// provider's own commands, which can show and recover what it spent.
func askChargesText(provider, commands string, result *apshellapp.AskResult, metered bool) string {
	var b strings.Builder
	switch {
	case len(result.Billing) > 0:
		writeAskCharges(&b, result.Billing)
	case metered && !result.Unbilled:
		b.WriteString("[ask] the provider reported no charges\n")
	}
	if result.Unbilled {
		fmt.Fprintf(&b, "[ask] the last model turn ended without %s reporting its cost, so it may have been charged and the charges shown may be incomplete; check its account with %s\n",
			termsafe.Line(provider), termsafe.Line(commands))
	}
	return b.String()
}

// providerCommands names a provider's commands, which a person uses to see
// and manage its account.
func providerCommands(provider *discovery.Plugin) string {
	names := make([]string, len(provider.Manifest.Commands))
	for i, command := range provider.Manifest.Commands {
		names[i] = command.Name
	}
	return strings.Join(names, ", ")
}

// writeAskCharges writes billing's charges and network fees.
func writeAskCharges(b *strings.Builder, billing []jsonrpc.ProviderBilling) {
	charges, fees := apshellapp.SumAskBilling(billing)
	for _, c := range charges {
		asset := termsafe.Line(c.Asset)
		if c.Settled > 0 {
			fmt.Fprintf(b, "[ask] provider charges: %s %s debited over %s\n", askUnitsText(c.Debited, c.Decimals), asset, askCount(c.Settled, "turn"))
		}
		if c.Unsettled > 0 {
			reserved := fmt.Sprintf("up to %s %s reserved", askUnitsText(c.Reserved, c.Decimals), asset)
			if c.ReservedUnknown {
				reserved += ", not every reservation reported"
			}
			fmt.Fprintf(b, "[ask] %s not yet settled: operator charges %s %s so far, %s\n",
				askCount(c.Unsettled, "turn"), askUnitsText(c.OperatorCharges, c.Decimals), asset, reserved)
		}
	}
	if len(fees) > 0 {
		parts := make([]string, len(fees))
		for i, f := range fees {
			parts[i] = askUnitsText(f.Amount, f.Decimals) + " " + termsafe.Line(f.Asset)
		}
		fmt.Fprintf(b, "[ask] network fees: %s\n", strings.Join(parts, ", "))
	}
}

func askCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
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

func renderAskResult(w io.Writer, provider string, result *apshellapp.AskResult, submissions []apshellapp.AskSubmission) error {
	var text string
	switch result.End {
	case apshellapp.AskAnswered:
		text = "\n" + termsafe.Line(provider) + ":\n" + indentLines(termsafe.Lines(askProse(strings.TrimSpace(result.Answer))))
	case apshellapp.AskInterrupted:
		text = "Ask cancelled."
		var cancelled *manager.CompleteCancelledError
		if errors.As(result.Err, &cancelled) && cancelled.Unconfirmed() {
			text += " " + termsafe.Line(provider) + " did not confirm the model turn's cancel and was stopped."
		}
	case apshellapp.AskProviderFailed:
		text = fmt.Sprintf("%s failed (%s): %s", termsafe.Line(provider), termsafe.Line(result.Failure.Kind), termsafe.Line(result.Failure.Message))
	case apshellapp.AskProviderError:
		text = fmt.Sprintf("%s failed: %s", termsafe.Line(provider), termsafe.Line(result.Err.Error()))
	case apshellapp.AskInvalidReply:
		text = "Ask stopped: the model's reply was invalid: " + termsafe.Line(result.Err.Error())
	default:
		text = "Ask stopped: " + termsafe.Line(result.Err.Error())
	}
	_, err := fmt.Fprintf(w, "%s\n[ask] %s, %s\n%s", text, askCount(result.Rounds, "model turn"), askCount(result.Calls, "tool call"), askSubmissionsText(submissions))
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

// Unsent replaces a document too large for the conversation with a note
// telling the model so, and tells the person.
func (t *askTools) Unsent(name string, size, room int) (string, bool) {
	if !askReferenceTools[name] {
		return "", false
	}
	t.state.printf("    (not sent: %d KiB, and the conversation has %d KiB left; the model was told)\n", size>>10, room>>10)
	t.state.flushOutput()
	note := mcp.NewToolResultError(fmt.Sprintf("The document is %d KiB, more than the %d KiB left in this conversation, so it was not sent. "+
		"Ask for a smaller document instead: doc with no arguments lists the bundled documents.", size>>10, room>>10))
	// Text contents always marshal.
	content, _ := json.Marshal(note)
	return string(content), true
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
