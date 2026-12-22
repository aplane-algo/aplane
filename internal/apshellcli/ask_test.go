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
	"github.com/aplane-algo/aplane/internal/modelask"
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

	// The person sees the calls that act and their results, and the answer;
	// no header, document reads or counts.
	got := out.String()
	for _, want := range []string{
		"ask sends your question to the model provider zs",
		"[ask] execute: status",
		"[ask] js:\n    1 + 2",
		"[ask] jssave",
		"[ask] jslist",
		"zs:\n    All done; it's 3.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"[ask] zs ·", "mcp_manual", "js_reference", "mcp_reference", "[ask] doc", "bytes for the model", "model turn", "tool call"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("output has %q:\n%s", unwanted, got)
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

// With several model providers enabled, ask uses the first in plugins.yaml
// and says so, once.
func TestAskWarnsOnceWhenSeveralProvidersAreEnabled(t *testing.T) {
	state, plugins, out := newAskTestState(t, askAnswer("Hello."), askAnswer("Hello again."))
	other := askProviderPlugin(t.TempDir())
	other.Manifest.Name = "other"
	plugins.SetCachedPluginsForTest([]*discovery.Plugin{askProviderPlugin(t.TempDir()), askWeatherPlugin(t.TempDir()), other})
	state.LineReader = askAnswers(t, "y")

	warning := "Several model provider plugins are enabled: using zs, the first in plugins.yaml, and not other."
	for range 2 {
		if err := typed(t, state, "ask hello"); err != nil {
			t.Fatalf("ask = %v", err)
		}
	}
	if got := strings.Count(out.String(), warning); got != 1 || len(plugins.requests) != 2 {
		t.Fatalf("two asks warned %d times and sent %d requests, output %q, want one warning and both sent", got, len(plugins.requests), out.String())
	}
}

// A metered provider's consent shows its model, payer, limits and routing,
// and that inference is paid on the payer's network; an ask prints no
// charges. Any change in the provider's settings asks again.
func TestAskShowsTheProviderSettingsAndNoCharges(t *testing.T) {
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
			Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover",
			Balance: "2500000", SpentToday: "120000"}}
	state.LineReader = askAnswers(t, "y")
	if err := typed(t, state, "ask go"); err != nil {
		t.Fatalf("ask = %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"  model    qwen-tools\n",
		"  payer    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ on mainnet, which the provider lets spend 0.5 USDC an ask and 5 USDC a day\n" +
			"           which holds 2.5 USDC, and today's asks count 0.12 USDC of its daily limit\n",
		"  routing  relay not required, TEE attestation required\n",
		"Each model turn is paid from the payer on mainnet, whatever network apshell is on. `zs status` shows what it has spent,\nand `zs recover` recovers unfinished payments.",
		"zs:\n    Done.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"USDC debited", "not yet settled", "network fees", "reported no charges", "[ask] zs ·"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("output has %q:\n%s", unwanted, got)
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

// A document too large for the conversation is replaced by an error the
// model reads, which the person does not see; other results are never
// replaced.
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
	if out.String() != "" {
		t.Fatalf("output = %q, want nothing shown", out.String())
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
		result := &modelask.Result{End: modelask.Interrupted, Err: tc.err}
		if err := renderAskResult(&out, "zs", result); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "did not confirm"); got != tc.want || !strings.HasPrefix(out.String(), "Ask cancelled.") {
			t.Errorf("render of %v = %q, want the unconfirmed cancel named %t", tc.err, out.String(), tc.want)
		}
	}
}

// A call whose arguments its tool's schema refuses runs nothing, and the
// model is told why, so it can call it again; the ask goes on.
func TestAskTellsTheModelWhyItsArgumentsWereRefused(t *testing.T) {
	state, plugins, out := newAskTestState(t, askCalls([2]string{"execute", `{"command":null}`}), askAnswer("Corrected."))
	state.LineReader = askAnswers(t, "y")
	if err := typed(t, state, "ask hello"); err != nil {
		t.Fatalf("ask = %v", err)
	}
	if got := out.String(); !strings.Contains(got, "Corrected.") || strings.Contains(got, "[ask] execute") {
		t.Fatalf("output = %q, want the answer and no call run", got)
	}
	messages := plugins.requests[1].Request.Messages
	text, isError := toolResultText(t, *messages[len(messages)-1].Content)
	if !isError || !strings.Contains(text, `argument "command" is not a string`) {
		t.Fatalf("the model was told %q (error %t), want why the arguments were refused", text, isError)
	}
}

// A provider failure whose billing cannot be counted is still reported as
// the failure, the billing's problem beside it.
func TestAskReportsAFailureWithBillingItCannotCount(t *testing.T) {
	var out strings.Builder
	result := &modelask.Result{End: modelask.ProviderFailed, Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureRecoveryRequired, Message: "the settle failed"},
		BillingErr: errors.New("the provider's billing: the turn was billed in ALGO, not the payer's USDC")}
	if err := renderAskResult(&out, "zs", result); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.HasPrefix(got, "zs failed (recovery_required): the settle failed") || !strings.Contains(got, "billed in ALGO") {
		t.Fatalf("render = %q, want the failure, then the billing's problem", got)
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
		strings.Contains(got, "[ask] jslist") {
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
	result := &modelask.Result{End: modelask.Answered, Answer: "0.3872\u202fALGO and\u00a05\u2009USDC\u202e", Calls: 2}
	if err := renderAskResult(&out, "zs", result); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "0.3872 ALGO and 5 USDC") || strings.ContainsRune(got, '\u202e') || strings.Contains(got, "model turn") {
		t.Fatalf("render = %q", got)
	}
}
