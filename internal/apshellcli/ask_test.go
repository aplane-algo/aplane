// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/docassets"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

// askTestPlugins is an ask test's plugin runtime: the plugins it lists,
// and a model provider that answers each round with the next reply.
type askTestPlugins struct {
	*manager.Manager
	t        *testing.T
	status   jsonrpc.ProviderStatus
	replies  []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult
	requests []jsonrpc.CompleteParams
}

func (p *askTestPlugins) ProviderStatus(_ context.Context, name string) (*jsonrpc.ProviderStatus, error) {
	if name != "zs" {
		p.t.Fatalf("ProviderStatus() sent to %q, want the provider zs", name)
	}
	status := p.status
	if status.Payer != nil {
		payer := *status.Payer
		status.Payer = &payer
	}
	return &status, nil
}

func (p *askTestPlugins) Complete(_ context.Context, name string, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	if name != "zs" {
		p.t.Fatalf("Complete() sent to %q, want the provider zs", name)
	}
	p.requests = append(p.requests, params)
	if len(p.requests) > len(p.replies) {
		p.t.Fatalf("round %d was not expected", params.Round)
	}
	return p.replies[len(p.requests)-1](params), nil
}

func askAnswer(text string) func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
	return func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
		return &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{
			FinishReason: "stop",
			Message:      jsonrpc.ChatMessage{Role: "assistant", Content: &text},
		}}}}
	}
}

// askCalls replies with calls of the named tools; each call is a tool name
// and its arguments as JSON.
func askCalls(calls ...[2]string) func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
	return func(params jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
		message := jsonrpc.ChatMessage{Role: "assistant"}
		for i, call := range calls {
			message.ToolCalls = append(message.ToolCalls, jsonrpc.ChatToolCall{
				ID:       fmt.Sprintf("r%d-%d", params.Round, i),
				Type:     "function",
				Function: jsonrpc.ChatFunctionCall{Name: call[0], Arguments: call[1]},
			})
		}
		return &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{FinishReason: "tool_calls", Message: message}}}}
	}
}

func askProviderPlugin(dir string) *discovery.Plugin {
	return &discovery.Plugin{Dir: dir, Manifest: &manifest.Manifest{
		Name:          "zs",
		ModelProvider: true,
		Commands:      []manifest.Command{{Name: "zs", Usage: "zs status"}},
	}}
}

func askWeatherPlugin(dir string) *discovery.Plugin {
	return &discovery.Plugin{Dir: dir, Manifest: &manifest.Manifest{
		Name:     "weather",
		Commands: []manifest.Command{{Name: "weather", Usage: "weather now"}},
	}}
}

// askAnswers is a line reader that answers prompts in turn, and fails the
// test on a prompt it has no answer for.
func askAnswers(t *testing.T, answers ...string) func() (string, error) {
	return func() (string, error) {
		if len(answers) == 0 {
			t.Fatal("an unexpected prompt")
		}
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	}
}

// newAskTestState is an interactive shell with the provider zs and the
// ordinary plugin weather enabled, whose provider answers with replies.
func newAskTestState(t *testing.T, replies ...func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult) (*REPLState, *askTestPlugins, *bytes.Buffer) {
	t.Helper()
	state := newMCPToolsTestState(t)
	providerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(providerDir, "mcp.md"), []byte("PROVIDER_ONLY_INSTRUCTIONS"), 0o644); err != nil {
		t.Fatal(err)
	}
	plugins := &askTestPlugins{
		Manager: newMCPDocTestManager(askProviderPlugin(providerDir), askWeatherPlugin(t.TempDir())),
		t:       t,
		status:  jsonrpc.ProviderStatus{Model: "test-model", SettingsRevision: "1"},
		replies: replies,
	}
	state.App.Plugins = plugins
	out := &bytes.Buffer{}
	state.SetOutput(out)
	return state, plugins, out
}

// typed runs line as a person typing it at the prompt.
func typed(t *testing.T, state *REPLState, line string) error {
	t.Helper()
	cmd, err := parseTypedLine(line)
	if err != nil {
		t.Fatalf("parseTypedLine(%q) = %v", line, err)
	}
	return state.executeCommand(cmd)
}

// toolResultText is the first text of an encoded tool result, and its
// error flag.
func toolResultText(t *testing.T, content string) (string, bool) {
	t.Helper()
	var result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal([]byte(content), &result); err != nil || len(result.Content) == 0 {
		t.Fatalf("tool result %s: %v", content, err)
	}
	return result.Content[0].Text, result.IsError
}

// An ask drives every tool of the shared table, in process, and each
// result reaches the model as the MCP client's would.
func TestAskDrivesEveryTool(t *testing.T) {
	state, plugins, out := newAskTestState(t,
		askCalls([2]string{"mcp_manual", `{}`}, [2]string{"js_reference", `{}`}, [2]string{"mcp_reference", `{}`}, [2]string{"doc", `{}`}),
		askCalls([2]string{"execute", `{"command":"status"}`}, [2]string{"js", `{"code":"1 + 2"}`}, [2]string{"jssave", `{"path":"sum","last":true}`}, [2]string{"jslist", `{}`}),
		askAnswer("All done; it's 3."),
	)
	state.LineReader = askAnswers(t, "y")
	state.Scripts.LastCode = "human()"

	if err := typed(t, state, `ask what's 1 + 2? # sum`); err != nil {
		t.Fatalf("ask = %v", err)
	}

	first := plugins.requests[0].Request
	if got := *first.Messages[1].Content; got != "what's 1 + 2? # sum" {
		t.Errorf("question = %q, want the line after ask, whole", got)
	}
	var offered []string
	for _, tool := range first.Tools {
		offered = append(offered, tool.Function.Name)
		switch tool.Function.Name {
		case "execute":
			if strings.Contains(tool.Function.Description, "PROVIDER_ONLY_INSTRUCTIONS") {
				t.Error("execute's description carries the provider's mcp.md")
			}
		case "jssave":
			if !strings.Contains(tool.Function.Description, "path is a single filename") {
				t.Errorf("jssave's description = %q, want the ask's rule", tool.Function.Description)
			}
		}
	}
	slices.Sort(offered)
	if want := []string{"doc", "execute", "js", "js_reference", "jslist", "jssave", "mcp_manual", "mcp_reference"}; !slices.Equal(offered, want) {
		t.Fatalf("tools offered = %v, want %v", offered, want)
	}

	last := plugins.requests[2].Request.Messages
	results := map[string]string{}
	for _, message := range last {
		if message.Role == "tool" {
			text, isError := toolResultText(t, *message.Content)
			if isError {
				t.Errorf("tool call %s failed: %s", message.ToolCallID, text)
			}
			results[message.ToolCallID] = text
		}
	}
	if results["r1-0"] != docassets.UserMCPManual || results["r1-1"] != docassets.UserJSAPI {
		t.Error("mcp_manual or js_reference did not return its document")
	}
	if reference := results["r1-2"]; !strings.Contains(reference, "status") || !strings.Contains(reference, "weather now") || strings.Contains(reference, "zs status") {
		t.Errorf("mcp_reference = %q, want the built-ins and weather but not the provider's command", reference)
	}
	var docs []docEntry
	if err := json.Unmarshal([]byte(results["r1-3"]), &docs); err != nil || len(docs) == 0 {
		t.Errorf("doc = %q (%v), want the doc index", results["r1-3"], err)
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(results["r2-0"]), &status); err != nil || status["network"] != "testnet" {
		t.Errorf("execute status = %q (%v), want network testnet", results["r2-0"], err)
	}
	var js mcpJSResult
	if err := json.Unmarshal([]byte(results["r2-1"]), &js); err != nil || js.Value != float64(3) {
		t.Errorf("js = %q (%v), want value 3", results["r2-1"], err)
	}
	wantPath := filepath.Join(state.DataDir, "scripts", "sum.js")
	if results["r2-2"] != fmt.Sprintf(`{"path":%q,"replaced":false}`, wantPath) {
		t.Errorf("jssave = %q, want %s saved", results["r2-2"], wantPath)
	}
	if data, err := os.ReadFile(wantPath); err != nil || string(data) != "1 + 2\n" {
		t.Errorf("saved script = %q (%v), want the ask's last js code", data, err)
	}
	if !strings.Contains(results["r2-3"], `"sum.js"`) {
		t.Errorf("jslist = %q, want sum.js", results["r2-3"])
	}

	got := out.String()
	for _, want := range []string{
		"[ask] zs · model test-model · network testnet",
		"ask sends your question to the model provider zs",
		"[ask] execute: status",
		"[ask] js:\n    1 + 2",
		"[ask] mcp_manual\n    (",
		"zs:\n    All done; it's 3.",
		"[ask] 3 model turns, 8 tool calls",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	if state.Scripts.LastCode != "human()" || state.Scripts.Runner != nil {
		t.Errorf("the person's JavaScript session = %+v, want it untouched", state.Scripts)
	}

	// Consent holds for the session: the next ask asks nothing.
	plugins.replies = append(plugins.replies, askAnswer("Again."))
	out.Reset()
	if err := typed(t, state, "ask again"); err != nil {
		t.Fatalf("second ask = %v", err)
	}
	if strings.Contains(out.String(), "ask sends your question") || !strings.Contains(out.String(), "Again.") {
		t.Errorf("second ask output = %q, want an answer without the consent screen", out.String())
	}
}

// Declining sends nothing; a change of scope asks again.
func TestAskConsent(t *testing.T) {
	state, plugins, out := newAskTestState(t, askAnswer("Hello."))
	state.LineReader = askAnswers(t, "n", "yes")

	if err := typed(t, state, "ask hello"); err != nil {
		t.Fatalf("declined ask = %v", err)
	}
	if len(plugins.requests) != 0 || !strings.Contains(out.String(), "Nothing was sent.") {
		t.Fatalf("declined ask sent %d requests, output %q", len(plugins.requests), out.String())
	}
	if err := typed(t, state, "ask hello"); err != nil || len(plugins.requests) != 1 {
		t.Fatalf("allowed ask = %v after %d requests", err, len(plugins.requests))
	}

	// A new plugin changes what the model can reach and read.
	plugins.SetCachedPluginsForTest([]*discovery.Plugin{askProviderPlugin(t.TempDir()), askWeatherPlugin(t.TempDir()), {Dir: t.TempDir(), Manifest: &manifest.Manifest{
		Name: "lend", Commands: []manifest.Command{{Name: "lend"}},
	}}})
	plugins.replies = append(plugins.replies, askAnswer("Hello again."))
	state.LineReader = askAnswers(t, "")
	out.Reset()
	if err := typed(t, state, "ask hello"); err != nil {
		t.Fatalf("ask after a scope change = %v", err)
	}
	if !strings.Contains(out.String(), "plugins  lend, weather") || len(plugins.requests) != 1 {
		t.Fatalf("ask after a scope change: %d requests, output %q, want the consent screen again and nothing sent", len(plugins.requests), out.String())
	}
}

// A metered provider's consent shows its model, payer, limits and routing,
// and that inference is paid on the payer's network; each ask shows both
// networks and ends with the charges. Any change in the provider's settings
// asks again.
func TestAskShowsTheProviderSettingsAndCharges(t *testing.T) {
	billing := func(settlement, total string) *jsonrpc.ProviderBilling {
		return &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified, Settlement: settlement,
			Reserved: "300000", OperatorCharge: "2310", TotalDebit: total,
			NetworkFee: &jsonrpc.ProviderAmount{Asset: "ALGO", Decimals: 6, Amount: "2000"}}
	}
	turn := askCalls(executeCall("status"))
	state, plugins, out := newAskTestState(t,
		func(params jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
			result := turn(params)
			result.Billing = billing("confirmed", "2541")
			return result
		},
		func(params jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
			result := askAnswer("Done.")(params)
			result.Billing = billing("pending", "")
			return result
		},
	)
	plugins.status = jsonrpc.ProviderStatus{Model: "qwen-tools", SettingsRevision: "4", TEERequired: true,
		Payer: &jsonrpc.ProviderPayer{Network: "mainnet", Address: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
			Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover"}}
	state.LineReader = askAnswers(t, "y")
	if err := typed(t, state, "ask go"); err != nil {
		t.Fatalf("ask = %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"[ask] zs · model qwen-tools · network testnet · signer none (not connected) · inference paid on mainnet",
		"  model    qwen-tools\n",
		"  payer    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ on mainnet, which the provider lets spend 0.5 USDC an ask and 5 USDC a day\n",
		"  routing  relay not required, TEE attestation required\n",
		"Each model turn is paid from the payer on mainnet, whatever network apshell is on.",
		"[ask] provider charges: 0.002541 USDC debited over 1 turn\n",
		"[ask] 1 turn not yet settled: operator charges 0.00231 USDC so far, up to 0.3 USDC reserved\n",
		"[ask] network fees: 0.004 ALGO\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	for _, request := range plugins.requests {
		if request.SettingsRevision != "4" {
			t.Fatalf("round %d's settings revision = %q, want the consented 4", request.Round, request.SettingsRevision)
		}
	}

	// The same settings ask nothing; a new revision asks again.
	plugins.replies = append(plugins.replies, askAnswer("Again."))
	plugins.status.SettingsRevision = "5"
	state.LineReader = askAnswers(t, "")
	out.Reset()
	if err := typed(t, state, "ask again"); err != nil {
		t.Fatalf("ask after a settings change = %v", err)
	}
	if !strings.Contains(out.String(), "ask sends your question") || len(plugins.requests) != 2 {
		t.Fatalf("ask after a settings change: %d requests, output %q, want the consent screen again and nothing sent", len(plugins.requests), out.String())
	}
}

// A paid turn whose reply brings no billing the host can use is not used,
// and may have been charged: the ask keeps the charges known, says they may
// be incomplete, and names the payer's status and recovery commands, on the
// first turn and on a later one. A failure without billing was refused
// before it spent, so nothing is said to be missing.
func TestAskReportsAMeteredTurnWithoutUsableBilling(t *testing.T) {
	billed := func(reply func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult, billing *jsonrpc.ProviderBilling) func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
		return func(params jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
			r := reply(params)
			r.Billing = billing
			return r
		}
	}
	debit := &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified,
		Settlement: jsonrpc.SettlementConfirmed, TotalDebit: "250000"}
	refused := func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
		return &jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureRefused, Code: "spending_blocked", Message: "held"}}
	}
	warning := "may have been charged and the charges shown may be incomplete; see what it spent with `zs status` and recover its unfinished payments with `zs recover`"
	for _, c := range []struct {
		name          string
		replies       []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult
		debited, warn bool
	}{
		{"no billing on the first turn", []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askAnswer("Free?")}, false, true},
		{"unusable billing on the first turn", []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
			billed(askAnswer("Free?"), &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, TotalDebit: "a lot"})}, false, true},
		{"no billing on a later turn", []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
			billed(askCalls([2]string{"mcp_manual", `{}`}), debit), askAnswer("Free?")}, true, true},
		{"a malformed reply", []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
			func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult { return &jsonrpc.CompleteResult{} }}, false, true},
		{"a malformed reply with its billing", []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
			billed(askAnswer(" "), debit)}, true, false},
		{"a refusal before spending", []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{refused}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			state, plugins, out := newAskTestState(t, c.replies...)
			plugins.status.Payer = &jsonrpc.ProviderPayer{Network: "mainnet", Address: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
				Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover"}
			state.LineReader = askAnswers(t, "y")
			if err := typed(t, state, "ask go"); err != nil {
				t.Fatalf("ask = %v", err)
			}
			got := out.String()
			switch {
			case strings.Contains(got, "Free?"):
				t.Fatalf("output = %q, want the reply not used", got)
			case strings.Contains(got, "0.25 USDC debited") != c.debited || strings.Contains(got, warning) != c.warn:
				t.Fatalf("output = %q, want debited %t, warned %t", got, c.debited, c.warn)
			case strings.Contains(got, "reported no charges") != (!c.debited && !c.warn):
				t.Fatalf("output = %q, want no charges reported only for the refusal", got)
			}
		})
	}
}

// A document too large for the conversation is replaced by an error the
// model reads, and the person is told; other results are never replaced.
func TestAskToolsReplaceOnlyDocuments(t *testing.T) {
	state, _, out := newAskTestState(t)
	watch, _ := apshellapp.NewAskWatch(context.Background())
	defer watch.End()
	tools, err := newAskTools(state, state.app().AskScope("zs"), watch)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tools.Unsent("execute", 600<<10, 10<<10); ok {
		t.Fatal("an execute result was replaced")
	}
	note, ok := tools.Unsent("doc", 600<<10, 10<<10)
	text, isError := toolResultText(t, note)
	if !ok || !isError || !strings.Contains(text, "600 KiB, more than the 10 KiB left") || !strings.Contains(text, "doc with no arguments") {
		t.Fatalf("Unsent(doc) = %q, %v, want an error naming the sizes and the list", note, ok)
	}
	if !strings.Contains(out.String(), "(not sent: 600 KiB, and the conversation has 10 KiB left; the model was told)") {
		t.Fatalf("output = %q, want the person told", out.String())
	}
}

// A cancelled ask says when the provider did not confirm its turn's
// cancel; a confirmed cancel says nothing more.
func TestAskCancelledReportsAnUnconfirmedCancel(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{context.Canceled, false},
		{&manager.CompleteCancelledError{Cause: context.Canceled, Status: jsonrpc.CancelCompleteCancelled}, false},
		{&manager.CompleteCancelledError{Cause: context.Canceled, CancelErr: errors.New("no answer")}, true},
	} {
		var out strings.Builder
		result := &apshellapp.AskResult{End: apshellapp.AskInterrupted, Err: tc.err, Rounds: 1}
		if err := renderAskResult(&out, "zs", result, nil); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "did not confirm"); got != tc.want || !strings.HasPrefix(out.String(), "Ask cancelled.") {
			t.Errorf("render of %v = %q, want the unconfirmed cancel named %t", tc.err, out.String(), tc.want)
		}
	}
}

// A metered ask's charges: none reported is said only when no paid turn
// was lost. A lost paid turn, cancelled with or without confirmation or
// failed, keeps the charges known and says they may be incomplete.
func TestAskChargesSayWhenAPaidTurnWasLost(t *testing.T) {
	debit := jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified,
		Settlement: jsonrpc.SettlementConfirmed, TotalDebit: "250000"}
	for _, tc := range []struct {
		name               string
		result             apshellapp.AskResult
		metered            bool
		debited, none, may bool
	}{
		{"unmetered", apshellapp.AskResult{}, false, false, false, false},
		{"metered, every turn billed", apshellapp.AskResult{Billing: []jsonrpc.ProviderBilling{debit}}, true, true, false, false},
		{"metered, nothing reported", apshellapp.AskResult{}, true, false, true, false},
		{"lost first turn", apshellapp.AskResult{Unbilled: true}, true, false, false, true},
		{"lost later turn", apshellapp.AskResult{Billing: []jsonrpc.ProviderBilling{debit}, Unbilled: true}, true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var payer *jsonrpc.ProviderPayer
			if tc.metered {
				payer = &jsonrpc.ProviderPayer{StatusCommand: "zs status", RecoverCommand: "zs recover"}
			}
			got := askChargesText("zerosignal", payer, &tc.result)
			if strings.Contains(got, "0.25 USDC debited") != tc.debited ||
				strings.Contains(got, "reported no charges") != tc.none ||
				strings.Contains(got, "zerosignal reporting its cost, so it may have been charged and the charges shown may be incomplete; see what it spent with `zs status` and recover its unfinished payments with `zs recover`") != tc.may {
				t.Fatalf("charges = %q, want debited %t, none %t, incomplete %t", got, tc.debited, tc.none, tc.may)
			}
		})
	}
}

// A call that changes the ask's scope is its last.
func TestAskEndsWhenItsScopeChanges(t *testing.T) {
	state, plugins, out := newAskTestState(t)
	plugins.replies = append(plugins.replies, func(params jsonrpc.CompleteParams) *jsonrpc.CompleteResult {
		plugins.SetCachedPluginsForTest([]*discovery.Plugin{askProviderPlugin(t.TempDir())})
		return askCalls([2]string{"mcp_manual", `{}`}, [2]string{"jslist", `{}`})(params)
	})
	state.LineReader = askAnswers(t, "y")
	if err := typed(t, state, "ask hello"); err != nil {
		t.Fatalf("ask = %v", err)
	}
	if got := out.String(); !strings.Contains(got, "Ask stopped: the ask's scope changed (plugins [weather] to [])") ||
		!strings.Contains(got, "1 tool call\n") {
		t.Fatalf("output = %q, want the ask stopped after the first call", got)
	}
}

// Only a line a person typed at the prompt starts an ask: not a nested
// command, a script, MCP or the agent itself.
func TestAskRunsOnlyWhenTyped(t *testing.T) {
	state, plugins, _ := newAskTestState(t)
	state.LineReader = askAnswers(t)

	if _, err := state.executeCommandResult(Command{Name: "ask", RawArgs: "hello"}); !errors.Is(err, errAskNotInteractive) {
		t.Errorf("nested ask = %v, want errAskNotInteractive", err)
	}
	cmd, _ := parseShellCommand("ask hello")
	if _, err := state.executeCommandResult(cmd); !errors.Is(err, errAskNotInteractive) {
		t.Errorf("script ask = %v, want errAskNotInteractive", err)
	}
	for _, cmd := range []Command{
		{Name: "ask", Args: []string{"hello"}},
		{Name: "simulate", Args: []string{"ask", "hello"}},
	} {
		if text := mcpResultText(t, mcpExecuteCommand(state, cmd, false)); !strings.Contains(text, "not available via MCP") {
			t.Errorf("MCP %s = %q, want it refused", cmd.Name, text)
		}
	}
	noPrompt, _, _ := newAskTestState(t)
	if err := typed(t, noPrompt, "ask hello"); !errors.Is(err, errAskNotInteractive) {
		t.Errorf("ask without a prompt = %v, want errAskNotInteractive", err)
	}
	if len(plugins.requests) != 0 {
		t.Fatalf("%d requests sent, want none", len(plugins.requests))
	}
}

// The agent can reach neither ask nor the provider's commands, by execute
// or by JavaScript's plugin(), under the command's name or the plugin's.
func TestAskAgentCannotReachOperatorCommands(t *testing.T) {
	state, plugins, _ := newAskTestState(t,
		askCalls([2]string{"execute", `{"command":"ask hi"}`}, [2]string{"execute", `{"command":"zs status"}`}),
		askCalls([2]string{"js", `{"code":"plugin(\"zs\", \"status\")"}`}, [2]string{"js", `{"code":"plugin(\"zs\")"}`}),
		askAnswer("Done."),
	)
	state.LineReader = askAnswers(t, "y")
	if err := typed(t, state, "ask hello"); err != nil {
		t.Fatalf("ask = %v", err)
	}
	results := map[string]string{}
	for _, message := range plugins.requests[2].Request.Messages {
		if message.Role == "tool" {
			results[message.ToolCallID] = *message.Content
		}
	}
	if !strings.Contains(results["r1-0"], "not available via MCP") {
		t.Errorf("execute ask = %s, want it refused", results["r1-0"])
	}
	for _, id := range []string{"r1-1", "r2-0", "r2-1"} {
		if !strings.Contains(results[id], apshellapp.ErrProviderCommand.Error()) {
			t.Errorf("call %s = %s, want the provider command refused", id, results[id])
		}
	}
}

func TestSaveAskScriptStaysInTheScriptsFolder(t *testing.T) {
	dataDir := t.TempDir()
	scripts := filepath.Join(dataDir, "scripts")

	path, replaced, err := saveAskScript(dataDir, "balances", "1", false)
	if err != nil || path != filepath.Join(scripts, "balances.js") || replaced {
		t.Fatalf("saveAskScript(new) = %q, %v, %v", path, replaced, err)
	}
	if _, _, err := saveAskScript(dataDir, "balances.js", "2", false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("saveAskScript(existing) = %v, want a refusal", err)
	}
	if _, replaced, err := saveAskScript(dataDir, "balances.js", "2", true); err != nil || !replaced {
		t.Fatalf("saveAskScript(overwrite) = %v, %v, want it replaced", replaced, err)
	}
	if data, _ := os.ReadFile(filepath.Join(scripts, "balances.js")); string(data) != "2\n" {
		t.Fatalf("replaced script = %q", data)
	}

	for _, name := range []string{"", "a/b", "/tmp/x", "../x", "..", ".", ".hidden", `a\b`} {
		if _, _, err := saveAskScript(dataDir, name, "1", true); err == nil {
			t.Errorf("saveAskScript(%q) saved, want a refusal", name)
		}
	}

	// A link or a folder at the name is refused, even with overwrite, and
	// what a link points at is left alone.
	outside := filepath.Join(t.TempDir(), "outside.js")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(scripts, "link.js")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(scripts, "folder.js"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"link", "folder"} {
		if _, _, err := saveAskScript(dataDir, name, "x", true); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("saveAskScript(%s) = %v, want a refusal", name, err)
		}
	}
	if data, _ := os.ReadFile(outside); string(data) != "keep" {
		t.Fatalf("the link's target = %q, want it untouched", data)
	}
	entries, _ := os.ReadDir(scripts)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Errorf("temporary file %s left behind", entry.Name())
		}
	}

	// A scripts folder that is a link is refused.
	linkedData := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(linkedData, "scripts")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := saveAskScript(linkedData, "x", "1", false); err == nil {
		t.Fatal("saveAskScript() through a linked scripts folder saved")
	}
}

func TestTypedLines(t *testing.T) {
	for _, tc := range []struct {
		line     string
		question string
		ask      bool
	}{
		{"ask what's alice's balance? # now", "what's alice's balance? # now", true},
		{"  ask\tsomething  ", "something", true},
		{"ask", "", true},
		{"asking", "", false},
		{"balance alice", "", false},
		{"", "", false},
	} {
		question, ask := AskLine(tc.line)
		if question != tc.question || ask != tc.ask {
			t.Errorf("AskLine(%q) = %q, %v, want %q, %v", tc.line, question, ask, tc.question, tc.ask)
		}
	}
	cmd, err := parseTypedLine("balance alice algo")
	if err != nil || cmd.Name != "balance" || !cmd.Interactive {
		t.Errorf("parseTypedLine(balance) = %+v, %v, want an interactive balance", cmd, err)
	}
	if cmd, _ := parseShellCommand("balance alice algo"); cmd.Interactive {
		t.Error("parseShellCommand() marked a line interactive")
	}
}

// The model's Unicode spaces print as spaces; anything that could steer the
// terminal or the text's direction is still escaped.
func TestAskAnswerPrintsUnicodeSpacesAsSpaces(t *testing.T) {
	var out strings.Builder
	result := &apshellapp.AskResult{End: apshellapp.AskAnswered, Answer: "0.3872\u202fALGO and\u00a05\u2009USDC\u202e", Rounds: 1, Calls: 2}
	if err := renderAskResult(&out, "zs", result, nil); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "0.3872 ALGO and 5 USDC") || strings.ContainsRune(got, '\u202e') || !strings.Contains(got, "[ask] 1 model turn, 2 tool calls") {
		t.Fatalf("render = %q", got)
	}
}
