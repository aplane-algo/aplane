// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

// scriptedProvider answers each round with the next reply and records the
// requests it was sent.
type scriptedProvider struct {
	t        *testing.T
	replies  []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	requests []jsonrpc.CompleteParams
}

func (p *scriptedProvider) Complete(_ context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	p.requests = append(p.requests, params)
	if len(p.requests) > len(p.replies) {
		p.t.Fatalf("round %d was not expected", params.Round)
	}
	return p.replies[len(p.requests)-1](params)
}

func provide(t *testing.T, replies ...func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)) *scriptedProvider {
	return &scriptedProvider{t: t, replies: replies}
}

func reply(result *jsonrpc.CompleteResult) func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	return func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return result, nil }
}

func choice(finish string, message jsonrpc.ChatMessage) *jsonrpc.CompleteResult {
	return &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{{FinishReason: finish, Message: message}}}}
}

func answer(text string) *jsonrpc.CompleteResult {
	return choice("stop", jsonrpc.ChatMessage{Role: "assistant", Content: &text})
}

func callTools(calls ...jsonrpc.ChatToolCall) *jsonrpc.CompleteResult {
	return choice("tool_calls", jsonrpc.ChatMessage{Role: "assistant", ToolCalls: calls})
}

func toolCallOf(id, name, args string) jsonrpc.ChatToolCall {
	return jsonrpc.ChatToolCall{ID: id, Type: "function", Function: jsonrpc.ChatFunctionCall{Name: name, Arguments: args}}
}

// recordingTools offers execute, jssave and mcp_manual, and records the
// calls it runs.
type recordingTools struct {
	calls  []string
	result func(name string, args map[string]any) (string, error)
}

func (r *recordingTools) Tools() []jsonrpc.ChatTool {
	tool := func(name, parameters string) jsonrpc.ChatTool {
		return jsonrpc.ChatTool{Type: "function", Function: jsonrpc.ChatFunction{Name: name, Description: name, Parameters: json.RawMessage(parameters)}}
	}
	return []jsonrpc.ChatTool{
		tool("execute", `{"type":"object","properties":{"command":{"type":"string","description":"a command"}},"required":["command"]}`),
		tool("jssave", `{"type":"object","properties":{"path":{"type":"string"},"last":{"type":"boolean"}},"required":["path"]}`),
		tool("mcp_manual", `{"type":"object","properties":{}}`),
	}
}

func (r *recordingTools) Call(_ context.Context, name string, args map[string]any) (string, error) {
	data, _ := json.Marshal(args)
	r.calls = append(r.calls, name+" "+string(data))
	if r.result != nil {
		return r.result(name, args)
	}
	return "result of " + name, nil
}

func runTestAsk(t *testing.T, ctx context.Context, provider ModelProvider, tools ToolExecutor) *AskResult {
	t.Helper()
	result, err := RunAsk(ctx, provider, tools, "How much ALGO does alice have?")
	if err != nil {
		t.Fatalf("RunAsk() error = %v", err)
	}
	return result
}

func TestAskAnswersInOneRound(t *testing.T) {
	provider := provide(t, reply(answer("Alice has 5 ALGO.")))
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != AskAnswered || result.Answer != "Alice has 5 ALGO." || result.Rounds != 1 || result.Calls != 0 {
		t.Fatalf("result = %+v, want the answer after one round", result)
	}
	request := provider.requests[0]
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(request.AskID) || request.AskID != result.ID || request.Round != 1 {
		t.Fatalf("request ask_id %q round %d, want the result's 128-bit hex ID and round 1", request.AskID, request.Round)
	}
	messages := request.Request.Messages
	if len(messages) != 2 || messages[0].Role != "system" || *messages[0].Content != askSystemPrompt ||
		messages[1].Role != "user" || *messages[1].Content != "How much ALGO does alice have?" {
		t.Fatalf("messages = %+v, want the system prompt and the question", messages)
	}
	if len(request.Request.Tools) != 3 {
		t.Fatalf("tools = %d, want the executor's 3", len(request.Request.Tools))
	}
}

// Each call's result goes back to the model as a tool message with the
// call's ID, after the assistant message that made the calls.
func TestAskReturnsEachToolResultByID(t *testing.T) {
	provider := provide(t,
		reply(callTools(
			toolCallOf("call_1", "execute", `{"command":"balance alice algo"}`),
			toolCallOf("call_2", "mcp_manual", `{}`),
		)),
		reply(answer("Alice has 5 ALGO.")),
	)
	tools := &recordingTools{}
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != AskAnswered || result.Rounds != 2 || result.Calls != 2 {
		t.Fatalf("result = %+v, want an answer after two rounds and two calls", result)
	}
	if want := []string{`execute {"command":"balance alice algo"}`, `mcp_manual {}`}; strings.Join(tools.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls = %q, want %q", tools.calls, want)
	}
	second := provider.requests[1]
	if second.AskID != result.ID || second.Round != 2 {
		t.Fatalf("second request ask_id %q round %d, want the same ask and round 2", second.AskID, second.Round)
	}
	messages := second.Request.Messages
	if len(messages) != 5 || messages[2].Role != "assistant" || len(messages[2].ToolCalls) != 2 {
		t.Fatalf("messages = %+v, want the assistant's calls and two tool results", messages)
	}
	for i, id := range []string{"call_1", "call_2"} {
		message := messages[3+i]
		want := "result of " + []string{"execute", "mcp_manual"}[i]
		if message.Role != "tool" || message.ToolCallID != id || *message.Content != want {
			t.Errorf("message %d = %+v, want the tool result %q for %s", 3+i, message, want, id)
		}
	}
}

// No call of a batch runs unless every call in it is valid.
func TestAskRefusesAnInvalidBatchBeforeAnyCall(t *testing.T) {
	valid := toolCallOf("ok", "execute", `{"command":"status"}`)
	for _, tc := range []struct {
		name  string
		calls []jsonrpc.ChatToolCall
		want  string
	}{
		{"five calls", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", `{}`), toolCallOf("3", "mcp_manual", `{}`), toolCallOf("4", "mcp_manual", `{}`), toolCallOf("5", "mcp_manual", `{}`)}, "a reply may make 4"},
		{"unknown tool", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "rm", `{}`)}, `unknown tool "rm"`},
		{"duplicate ID", []jsonrpc.ChatToolCall{valid, toolCallOf("ok", "mcp_manual", `{}`)}, `"ok" is used twice`},
		{"no ID", []jsonrpc.ChatToolCall{valid, toolCallOf("", "mcp_manual", `{}`)}, "has no ID"},
		{"not a function", []jsonrpc.ChatToolCall{valid, {ID: "2", Type: "code", Function: jsonrpc.ChatFunctionCall{Name: "mcp_manual", Arguments: `{}`}}}, `type "code"`},
		{"array arguments", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", `[]`)}, "not a JSON object"},
		{"null arguments", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", `null`)}, "not a JSON object"},
		{"empty arguments", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", ``)}, "not a JSON object"},
		{"trailing data", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", `{} {}`)}, "not a JSON object"},
		{"unknown argument", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "execute", `{"command":"status","wait":false}`)}, `unknown argument "wait"`},
		{"wrong type", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "jssave", `{"path":"x","last":"true"}`)}, `"last" is not a boolean`},
		{"missing argument", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "jssave", `{"last":true}`)}, `missing argument "path"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := &recordingTools{}
			result := runTestAsk(t, context.Background(), provide(t, reply(callTools(tc.calls...))), tools)
			if result.End != AskInvalidReply || result.Err == nil || !strings.Contains(result.Err.Error(), tc.want) {
				t.Fatalf("result = %+v, want an invalid reply containing %q", result, tc.want)
			}
			if len(tools.calls) != 0 || result.Calls != 0 {
				t.Fatalf("calls = %q, want none", tools.calls)
			}
		})
	}
}

// A call ID used in an earlier round is refused like one used twice in a
// batch.
func TestAskRefusesACallIDFromAnEarlierRound(t *testing.T) {
	tools := &recordingTools{}
	result := runTestAsk(t, context.Background(), provide(t,
		reply(callTools(toolCallOf("call_1", "mcp_manual", `{}`))),
		reply(callTools(toolCallOf("call_1", "mcp_manual", `{}`))),
	), tools)
	if result.End != AskInvalidReply || result.Calls != 1 || len(tools.calls) != 1 {
		t.Fatalf("result = %+v, calls %q, want the second round refused after one call", result, tools.calls)
	}
}

func TestAskRefusesAMalformedReply(t *testing.T) {
	text := "hi"
	empty := "  "
	for _, tc := range []struct {
		name  string
		reply *jsonrpc.CompleteResult
		want  string
	}{
		{"nothing", &jsonrpc.CompleteResult{}, "neither a response nor a failure"},
		{"both", &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{}, Failure: &jsonrpc.ProviderFailure{Kind: "failed"}}, "both a response and a failure"},
		{"no choices", &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{}}, "0 choices"},
		{"two choices", &jsonrpc.CompleteResult{Response: &jsonrpc.ChatResponse{Choices: []jsonrpc.ChatChoice{answer("a").Response.Choices[0], answer("b").Response.Choices[0]}}}, "2 choices"},
		{"user role", choice("stop", jsonrpc.ChatMessage{Role: "user", Content: &text}), `role is "user"`},
		{"cut short", choice("length", jsonrpc.ChatMessage{Role: "assistant", Content: &text}), `stopped with "length"`},
		{"empty answer", choice("stop", jsonrpc.ChatMessage{Role: "assistant", Content: &empty}), "answer is empty"},
		{"no content", choice("stop", jsonrpc.ChatMessage{Role: "assistant"}), "answer is empty"},
		{"calls that stopped", choice("stop", jsonrpc.ChatMessage{Role: "assistant", ToolCalls: []jsonrpc.ChatToolCall{toolCallOf("1", "mcp_manual", `{}`)}}), `calls tools but stopped with "stop"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := &recordingTools{}
			result := runTestAsk(t, context.Background(), provide(t, reply(tc.reply)), tools)
			if result.End != AskInvalidReply || !strings.Contains(result.Err.Error(), tc.want) || len(tools.calls) != 0 {
				t.Fatalf("result = %+v, calls %q, want an invalid reply containing %q", result, tools.calls, tc.want)
			}
		})
	}
}

// The ask runs at most 32 calls; once they are spent, the next round
// offers no tools, so the model must answer.
func TestAskSpendsItsCallBudgetThenAsksForTheAnswer(t *testing.T) {
	var replies []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	for round := 0; round < askMaxCalls/askMaxCallsPerRound; round++ {
		var calls []jsonrpc.ChatToolCall
		for i := 0; i < askMaxCallsPerRound; i++ {
			calls = append(calls, toolCallOf(fmt.Sprintf("c%d-%d", round, i), "mcp_manual", `{}`))
		}
		replies = append(replies, reply(callTools(calls...)))
	}
	replies = append(replies, reply(answer("done")))
	provider := provide(t, replies...)
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != AskAnswered || result.Calls != askMaxCalls || result.Rounds != 9 {
		t.Fatalf("result = %+v, want an answer after 32 calls in 9 rounds", result)
	}
	if last := provider.requests[8]; last.Request.Tools != nil {
		t.Fatalf("round 9 offered %d tools, want none once the calls are spent", len(last.Request.Tools))
	}
	for _, request := range provider.requests[:8] {
		if len(request.Request.Tools) == 0 {
			t.Fatalf("round %d offered no tools", request.Round)
		}
	}

	// A batch larger than what is left is refused whole: seven rounds of
	// four and one of three leave one call for a batch of four.
	batch := func(round, n int) func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		var calls []jsonrpc.ChatToolCall
		for i := 0; i < n; i++ {
			calls = append(calls, toolCallOf(fmt.Sprintf("r%d-%d", round, i), "mcp_manual", `{}`))
		}
		return reply(callTools(calls...))
	}
	replies = nil
	for round := 1; round <= 7; round++ {
		replies = append(replies, batch(round, 4))
	}
	replies = append(replies, batch(8, 3), batch(9, 4))
	tools := &recordingTools{}
	result = runTestAsk(t, context.Background(), provide(t, replies...), tools)
	if result.End != AskInvalidReply || !strings.Contains(result.Err.Error(), "the ask has 1 left") || result.Calls != 31 || len(tools.calls) != 31 {
		t.Fatalf("result = %+v, want the batch of 4 refused with 1 call left", result)
	}
}

// The twentieth round offers no tools, and a model that calls one there
// gets no call.
func TestAskReservesTheLastRoundForTheAnswer(t *testing.T) {
	var replies []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	for round := 1; round <= askMaxRounds; round++ {
		replies = append(replies, reply(callTools(toolCallOf(fmt.Sprintf("c%d", round), "mcp_manual", `{}`))))
	}
	provider := provide(t, replies...)
	tools := &recordingTools{}
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != AskInvalidReply || !strings.Contains(result.Err.Error(), "reserved for its answer") {
		t.Fatalf("result = %+v, want the last round's calls refused", result)
	}
	if result.Rounds != askMaxRounds || result.Calls != askMaxRounds-1 || len(tools.calls) != askMaxRounds-1 {
		t.Fatalf("rounds %d calls %d, want 20 rounds and 19 calls", result.Rounds, result.Calls)
	}
	if provider.requests[askMaxRounds-1].Request.Tools != nil {
		t.Fatal("the last round offered tools")
	}
}

// A call whose outcome ends the ask is the last one run, even in the middle
// of a batch, and nothing more is asked.
func TestAskStopsAfterACallThatEndsIt(t *testing.T) {
	stop := errors.New("the payment's outcome is unknown")
	tools := &recordingTools{result: func(name string, _ map[string]any) (string, error) {
		return "submitted", stop
	}}
	result := runTestAsk(t, context.Background(), provide(t,
		reply(callTools(toolCallOf("1", "execute", `{"command":"send 1 algo from a to b"}`), toolCallOf("2", "mcp_manual", `{}`))),
	), tools)
	if result.End != AskStopped || !errors.Is(result.Err, stop) || result.Calls != 1 || len(tools.calls) != 1 {
		t.Fatalf("result = %+v, calls %q, want a stop after the first call", result, tools.calls)
	}
}

// A cancel during a call ends the ask before the next call or round.
func TestAskEndsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tools := &recordingTools{result: func(string, map[string]any) (string, error) {
		cancel()
		return "interrupted", nil
	}}
	result := runTestAsk(t, ctx, provide(t,
		reply(callTools(toolCallOf("1", "mcp_manual", `{}`), toolCallOf("2", "mcp_manual", `{}`))),
	), tools)
	if result.End != AskInterrupted || result.Calls != 1 || result.Rounds != 1 {
		t.Fatalf("result = %+v, want the ask cancelled after the first call", result)
	}

	// A provider error while cancelling is the cancel.
	ctx, cancel = context.WithCancel(context.Background())
	result = runTestAsk(t, ctx, provide(t, func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		cancel()
		return nil, context.Canceled
	}), &recordingTools{})
	if result.End != AskInterrupted {
		t.Fatalf("result = %+v, want the ask cancelled", result)
	}
}

func TestAskEndsOnAProviderFailure(t *testing.T) {
	failure := &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureUnfunded, Message: "the payer has no USDC"}
	result := runTestAsk(t, context.Background(), provide(t, reply(&jsonrpc.CompleteResult{Failure: failure})), &recordingTools{})
	if result.End != AskProviderFailed || result.Failure != failure {
		t.Fatalf("result = %+v, want the provider's failure", result)
	}

	broken := errors.New("plugin complete failed: plugin exited")
	result = runTestAsk(t, context.Background(), provide(t, func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		return nil, broken
	}), &recordingTools{})
	if result.End != AskProviderError || !errors.Is(result.Err, broken) {
		t.Fatalf("result = %+v, want the transport error", result)
	}
}

// A conversation that grows past the request bound is not sent.
func TestAskStopsWhenTheConversationIsTooLarge(t *testing.T) {
	tools := &recordingTools{result: func(string, map[string]any) (string, error) {
		return strings.Repeat("x", askMaxRequestBytes), nil
	}}
	provider := provide(t, reply(callTools(toolCallOf("1", "mcp_manual", `{}`))))
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != AskTooLarge || result.Rounds != 1 || len(provider.requests) != 1 {
		t.Fatalf("result = %+v after %d requests, want the second request held back", result, len(provider.requests))
	}
}

type schemaTools struct {
	recordingTools
	parameters string
}

func (s *schemaTools) Tools() []jsonrpc.ChatTool {
	return []jsonrpc.ChatTool{{Type: "function", Function: jsonrpc.ChatFunction{Name: "t", Parameters: json.RawMessage(s.parameters)}}}
}

// A tool schema the loop cannot check asks nothing.
func TestAskRefusesToolsItCannotCheck(t *testing.T) {
	for _, parameters := range []string{
		`{"type":"object","properties":{"n":{"type":"number"}}}`,
		`{"type":"array"}`,
		`{"type":"object","properties":{},"required":["x"]}`,
		`{"type":"object","properties":{},"additionalProperties":true}`,
	} {
		provider := provide(t)
		if _, err := RunAsk(context.Background(), provider, &schemaTools{parameters: parameters}, "q"); err == nil || len(provider.requests) != 0 {
			t.Errorf("RunAsk() with schema %s = %v after %d requests, want an error and none", parameters, err, len(provider.requests))
		}
	}
}

func providerPlugin(name string) *discovery.Plugin {
	return &discovery.Plugin{Manifest: &manifest.Manifest{Name: name, ModelProvider: true, Commands: []manifest.Command{{Name: name}}}}
}

func ordinaryPlugin(name string) *discovery.Plugin {
	return &discovery.Plugin{Manifest: &manifest.Manifest{Name: name, Commands: []manifest.Command{{Name: name}}}}
}

func TestSelectModelProviderNeedsExactlyOne(t *testing.T) {
	app := &App{Plugins: &fakePluginRuntime{plugins: []*discovery.Plugin{ordinaryPlugin("swap")}}}
	if _, err := app.SelectModelProvider(); !errors.Is(err, ErrNoModelProvider) {
		t.Fatalf("SelectModelProvider() with no provider = %v, want ErrNoModelProvider", err)
	}

	app.Plugins = &fakePluginRuntime{plugins: []*discovery.Plugin{ordinaryPlugin("swap"), providerPlugin("zs")}}
	if plugin, err := app.SelectModelProvider(); err != nil || plugin.Manifest.Name != "zs" {
		t.Fatalf("SelectModelProvider() = %v, %v, want zs", plugin, err)
	}

	app.Plugins = &fakePluginRuntime{plugins: []*discovery.Plugin{providerPlugin("zs"), ordinaryPlugin("swap"), providerPlugin("other")}}
	var choice *ModelProviderChoiceError
	if _, err := app.SelectModelProvider(); !errors.As(err, &choice) || strings.Join(choice.Names, ",") != "other,zs" {
		t.Fatalf("SelectModelProvider() with two providers = %v, want both named", err)
	}

	if got := AgentPlugins([]*discovery.Plugin{providerPlugin("zs"), ordinaryPlugin("swap")}); len(got) != 1 || got[0].Manifest.Name != "swap" {
		t.Fatalf("AgentPlugins() = %v, want swap alone", got)
	}
}

func TestAskScopeChangeNamesWhatChanged(t *testing.T) {
	from := AskScope{Provider: "zs", Network: "testnet", Signer: "host:22", Connected: true, Plugins: []string{"swap"}}
	if err := from.Changed(from); err != nil {
		t.Fatalf("Changed(same) = %v, want nil", err)
	}
	to := from
	to.Network = "mainnet"
	to.Plugins = []string{"lend", "swap"}
	var changed *AskScopeChangedError
	err := from.Changed(to)
	if !errors.As(err, &changed) || !strings.Contains(err.Error(), "network testnet to mainnet") || !strings.Contains(err.Error(), "plugins [swap] to [lend, swap]") {
		t.Fatalf("Changed() = %v, want the network and plugin changes", err)
	}
}
