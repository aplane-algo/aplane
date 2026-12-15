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
	"github.com/aplane-algo/aplane/internal/signerclient"
)

// scriptedProvider answers each round with the next reply and records the
// requests it was sent.
type scriptedProvider struct {
	t        *testing.T
	status   jsonrpc.ProviderStatus
	replies  []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	requests []jsonrpc.CompleteParams
}

func (p *scriptedProvider) Status(context.Context) (*jsonrpc.ProviderStatus, error) {
	status := p.status
	return &status, nil
}

func (p *scriptedProvider) Complete(_ context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	p.requests = append(p.requests, params)
	if len(p.requests) > len(p.replies) {
		p.t.Fatalf("round %d was not expected", params.Round)
	}
	return p.replies[len(p.requests)-1](params)
}

func provide(t *testing.T, replies ...func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)) *scriptedProvider {
	return &scriptedProvider{t: t, status: jsonrpc.ProviderStatus{Model: "test-model", SettingsRevision: "7"}, replies: replies}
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
// calls it runs. mcp_manual returns a document.
type recordingTools struct {
	calls  []string
	result func(name string, args map[string]any) (string, error)
	// unsent records each document replaced for not fitting.
	unsent []string
}

func (r *recordingTools) Unsent(name string, size, room int) (string, bool) {
	if name != "mcp_manual" {
		return "", false
	}
	r.unsent = append(r.unsent, fmt.Sprintf("%s %d %d", name, size, room))
	return "not sent: " + name, true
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
	status, err := provider.Status(ctx)
	if err != nil {
		t.Fatalf("Status() error = %v", err)
	}
	result, err := RunAsk(ctx, provider, status, tools, "How much ALGO does alice have?")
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

// A turn cut off by the ask's cancel keeps the provider's account of the
// cancel, which says whether the turn may have been charged.
func TestAskKeepsTheCancelledTurnsOutcome(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	outcome := fmt.Errorf("the provider did not confirm the cancel: %w", context.Canceled)
	provider := provide(t, func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		cancel()
		return nil, outcome
	})
	result := runTestAsk(t, ctx, provider, &recordingTools{})
	if result.End != AskInterrupted || result.Err != outcome {
		t.Fatalf("result = %+v, want the interrupted ask to keep the provider's outcome", result)
	}
}

// A paid turn that ends without the provider's answer, cancelled with or
// without the provider's confirmation or failed, may have been charged: the
// ask marks its billing incomplete and keeps what earlier turns reported.
// An unmetered provider's lost turn charges nothing.
func TestAskMarksALostPaidTurnUnbilled(t *testing.T) {
	for _, tc := range []struct {
		name     string
		metered  bool
		cancel   bool
		wantEnd  AskEnd
		unbilled bool
	}{
		{"confirmed cancel", true, true, AskInterrupted, true},
		{"failed exchange", true, false, AskProviderError, true},
		{"unmetered", false, true, AskInterrupted, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			first := callTools(toolCallOf("1", "execute", `{"command":"accounts"}`))
			lost := func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
				if tc.cancel {
					cancel()
				}
				return nil, errors.New("the turn was lost")
			}
			provider := provide(t, reply(first), lost)
			if tc.metered {
				provider = meteredProvider(t, reply(billed(first, verified(jsonrpc.SettlementConfirmed, "", "", "250000"))), lost)
			}
			result := runTestAsk(t, ctx, provider, &recordingTools{})
			if result.End != tc.wantEnd || result.Unbilled != tc.unbilled {
				t.Fatalf("end %v, unbilled %t, want %v, %t", result.End, result.Unbilled, tc.wantEnd, tc.unbilled)
			}
			if tc.metered && (len(result.Billing) != 1 || result.Billing[0].TotalDebit != "250000") {
				t.Fatalf("billing = %+v, want the first turn's kept", result.Billing)
			}
		})
	}
}

// A conversation that grows past the request bound with operational data
// is not sent: the ask stops, and nothing is dropped to make it fit.
func TestAskStopsWhenTheConversationIsTooLarge(t *testing.T) {
	tools := &recordingTools{result: func(string, map[string]any) (string, error) {
		return strings.Repeat("x", jsonrpc.MaxCompleteBytes), nil
	}}
	provider := provide(t, reply(callTools(toolCallOf("1", "execute", `{"command":"accounts"}`))))
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != AskTooLarge || result.Rounds != 1 || len(provider.requests) != 1 || len(tools.unsent) != 0 {
		t.Fatalf("result = %+v after %d requests, unsent %q, want the second request held back", result, len(provider.requests), tools.unsent)
	}
}

// An operational result too large for the conversation ends the ask at
// once: a later call of the same turn, which could submit, does not run.
func TestAskRunsNoCallAfterAResultTooLarge(t *testing.T) {
	tools := &recordingTools{result: func(string, map[string]any) (string, error) {
		return strings.Repeat("x", jsonrpc.MaxCompleteBytes), nil
	}}
	provider := provide(t, reply(callTools(
		toolCallOf("1", "execute", `{"command":"accounts"}`),
		toolCallOf("2", "execute", `{"command":"send 1 algo from a to b"}`),
	)))
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != AskTooLarge || result.Calls != 1 || len(tools.calls) != 1 {
		t.Fatalf("result = %+v after calls %q, want the ask ended before the second call", result, tools.calls)
	}
}

// A document too large for the conversation is replaced by the executor's
// note, and the ask goes on; one that fits is sent whole.
func TestAskTellsTheModelADocumentDidNotFit(t *testing.T) {
	big := strings.Repeat("x", jsonrpc.MaxCompleteBytes)
	tools := &recordingTools{}
	tools.result = func(string, map[string]any) (string, error) {
		if len(tools.calls) == 1 {
			return big, nil
		}
		return "a short manual", nil
	}
	provider := provide(t,
		reply(callTools(toolCallOf("1", "mcp_manual", `{}`))),
		reply(callTools(toolCallOf("2", "mcp_manual", `{}`))),
		reply(answer("done")),
	)
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != AskAnswered || len(tools.unsent) != 1 {
		t.Fatalf("result = %+v, unsent %q, want an answer after one document replaced", result, tools.unsent)
	}
	var size, room int
	if _, err := fmt.Sscanf(tools.unsent[0], "mcp_manual %d %d", &size, &room); err != nil || size <= len(big) || room <= 0 || room >= jsonrpc.MaxCompleteBytes {
		t.Fatalf("unsent = %q, want the encoded document's size and the room left", tools.unsent[0])
	}
	messages := provider.requests[1].Request.Messages
	if got := *messages[len(messages)-1].Content; got != "not sent: mcp_manual" {
		t.Fatalf("round 2's tool message = %.40q, want the note", got)
	}
	messages = provider.requests[2].Request.Messages
	if got := *messages[len(messages)-1].Content; got != "a short manual" {
		t.Fatalf("round 3's tool message = %q, want the document whole", got)
	}
}

// Every turn carries the settings revision the person agreed to.
func TestAskSendsTheSettingsRevisionEachTurn(t *testing.T) {
	provider := provide(t, reply(callTools(toolCallOf("1", "execute", `{"command":"accounts"}`))), reply(answer("done")))
	runTestAsk(t, context.Background(), provider, &recordingTools{})
	for _, request := range provider.requests {
		if request.SettingsRevision != "7" {
			t.Fatalf("round %d's settings revision = %q, want 7", request.Round, request.SettingsRevision)
		}
	}
}

func meteredProvider(t *testing.T, replies ...func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)) *scriptedProvider {
	provider := provide(t, replies...)
	provider.status.Payer = &jsonrpc.ProviderPayer{
		Network: "mainnet", Address: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
		Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover",
	}
	return provider
}

func billed(result *jsonrpc.CompleteResult, billing jsonrpc.ProviderBilling) *jsonrpc.CompleteResult {
	result.Billing = &billing
	return result
}

func verified(settlement, reserved, operator, total string) jsonrpc.ProviderBilling {
	return jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified, Settlement: settlement,
		Reserved: reserved, OperatorCharge: operator, TotalDebit: total,
		NetworkFee: &jsonrpc.ProviderAmount{Asset: "ALGO", Decimals: 6, Amount: "1000"}}
}

// A metered provider's turn is used only with a verified receipt, a
// settlement under way, and billing in the payer's asset. Whatever it
// reports is recorded, even from a turn the host does not use.
func TestAskUsesOnlyVerifiedPaidTurns(t *testing.T) {
	for _, tc := range []struct {
		name    string
		billing *jsonrpc.ProviderBilling
		want    string
	}{
		{"no billing", nil, "no billing"},
		{"unverified", &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: "mismatch", Settlement: "pending"}, "not verified"},
		{"no settlement", &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified}, "settlement"},
		{"other asset", &jsonrpc.ProviderBilling{Asset: "ALGO", Decimals: 6, Receipt: jsonrpc.ReceiptVerified, Settlement: "pending"}, "not the payer's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turn := callTools(toolCallOf("1", "execute", `{"command":"send 1 algo"}`))
			turn.Billing = tc.billing
			tools := &recordingTools{}
			result := runTestAsk(t, context.Background(), meteredProvider(t, reply(turn)), tools)
			if result.End != AskInvalidReply || !strings.Contains(result.Err.Error(), tc.want) || len(tools.calls) != 0 {
				t.Fatalf("result = %+v after calls %q, want an invalid reply (%s) and no call", result, tools.calls, tc.want)
			}
			if (tc.billing != nil) != (len(result.Billing) == 1) {
				t.Fatalf("billing recorded = %+v, want the turn's", result.Billing)
			}
		})
	}

	provider := meteredProvider(t,
		reply(billed(callTools(toolCallOf("1", "execute", `{"command":"accounts"}`)), verified("confirmed", "300000", "2310", "2541"))),
		reply(billed(answer("done"), verified("pending", "300000", "1200", ""))),
	)
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != AskAnswered || len(result.Billing) != 2 {
		t.Fatalf("result = %+v, want an answer with both turns' billing", result)
	}
}

// Billing an unmetered provider reports is optional, but checked when
// given, on a response or a failure.
func TestAskChecksBilling(t *testing.T) {
	result := runTestAsk(t, context.Background(), provide(t, reply(answer("free"))), &recordingTools{})
	if result.End != AskAnswered || len(result.Billing) != 0 {
		t.Fatalf("result = %+v, want an unbilled answer", result)
	}
	for _, billing := range []jsonrpc.ProviderBilling{
		{Decimals: 6},
		{Asset: "USDC", Decimals: 20},
		{Asset: "USDC", Decimals: 6, Reserved: "-1"},
		{Asset: "USDC", Decimals: 6, OperatorCharge: "1.5"},
		{Asset: "USDC", Decimals: 6, TotalDebit: "18446744073709551616"},
		{Asset: "USDC", Decimals: 6, NetworkFee: &jsonrpc.ProviderAmount{Asset: "ALGO", Decimals: 6}},
	} {
		result := runTestAsk(t, context.Background(), provide(t, reply(billed(answer("x"), billing))), &recordingTools{})
		if result.End != AskInvalidReply || len(result.Billing) != 0 {
			t.Errorf("billing %+v: result = %+v, want an invalid reply", billing, result)
		}
	}
	failure := &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureCancelled, Message: "cancelled", Billing: &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Reserved: "300000"}}
	result = runTestAsk(t, context.Background(), provide(t, reply(&jsonrpc.CompleteResult{Failure: failure})), &recordingTools{})
	if result.End != AskProviderFailed || len(result.Billing) != 1 {
		t.Fatalf("result = %+v, want the failure's billing recorded", result)
	}
}

func TestSumAskBilling(t *testing.T) {
	charges, fees := SumAskBilling([]jsonrpc.ProviderBilling{
		verified("confirmed", "300000", "2310", "2541"),
		verified("confirmed", "300000", "1000", "1100"),
		verified("pending", "300000", "1200", ""),
		{Asset: "USDC", Decimals: 6, OperatorCharge: "5"},
	})
	if len(charges) != 1 || len(fees) != 1 {
		t.Fatalf("charges %d, fees %d, want one asset each", len(charges), len(fees))
	}
	c := charges[0]
	if c.Settled != 2 || c.Debited.String() != "3641" || c.Unsettled != 2 || c.OperatorCharges.String() != "1205" ||
		c.Reserved.String() != "300000" || !c.ReservedUnknown {
		t.Fatalf("charges = %+v", c)
	}
	if fees[0].Asset != "ALGO" || fees[0].Amount.String() != "3000" {
		t.Fatalf("fees = %+v", fees[0])
	}
}

// Consent covers the scope and the provider's settings it was given for.
func TestAskConsentCoversItsSettingsOnly(t *testing.T) {
	scope := AskScope{Provider: "zs", Network: "testnet"}
	status := meteredProvider(t).status
	consent := AskConsent{Scope: scope, Status: status}
	same := status
	payer := *status.Payer
	same.Payer = &payer
	if !consent.Covers(scope, &same) {
		t.Fatal("consent does not cover the settings it was given for")
	}
	for name, change := range map[string]func(*AskScope, *jsonrpc.ProviderStatus){
		"network":  func(s *AskScope, _ *jsonrpc.ProviderStatus) { s.Network = "mainnet" },
		"model":    func(_ *AskScope, p *jsonrpc.ProviderStatus) { p.Model = "other" },
		"revision": func(_ *AskScope, p *jsonrpc.ProviderStatus) { p.SettingsRevision = "8" },
		"tee":      func(_ *AskScope, p *jsonrpc.ProviderStatus) { p.TEERequired = true },
		"no payer": func(_ *AskScope, p *jsonrpc.ProviderStatus) { p.Payer = nil },
		"cap": func(_ *AskScope, p *jsonrpc.ProviderStatus) {
			changed := *p.Payer
			changed.PerAskLimit = "1"
			p.Payer = &changed
		},
	} {
		s, p := scope, status
		change(&s, &p)
		if consent.Covers(s, &p) {
			t.Errorf("consent covers a changed %s", name)
		}
	}
}

// A status the host would show the person is checked first.
func TestProviderStatusIsChecked(t *testing.T) {
	valid := meteredProvider(t).status
	if err := checkProviderStatus(&valid); err != nil {
		t.Fatalf("checkProviderStatus(valid) = %v", err)
	}
	for name, change := range map[string]func(*jsonrpc.ProviderStatus){
		"model":    func(s *jsonrpc.ProviderStatus) { s.Model = "" },
		"revision": func(s *jsonrpc.ProviderStatus) { s.SettingsRevision = "" },
		"network":  func(s *jsonrpc.ProviderStatus) { s.Payer.Network = "" },
		"address":  func(s *jsonrpc.ProviderStatus) { s.Payer.Address = "alice" },
		"asset":    func(s *jsonrpc.ProviderStatus) { s.Payer.Asset = "" },
		"decimals": func(s *jsonrpc.ProviderStatus) { s.Payer.Decimals = 20 },
		"per ask":  func(s *jsonrpc.ProviderStatus) { s.Payer.PerAskLimit = "0.5" },
		"daily":    func(s *jsonrpc.ProviderStatus) { s.Payer.DailyLimit = "" },
		"status":   func(s *jsonrpc.ProviderStatus) { s.Payer.StatusCommand = "" },
		"recover":  func(s *jsonrpc.ProviderStatus) { s.Payer.RecoverCommand = strings.Repeat("x", maxCommandText+1) },
	} {
		status := valid
		payer := *valid.Payer
		status.Payer = &payer
		change(&status)
		if err := checkProviderStatus(&status); err == nil {
			t.Errorf("checkProviderStatus with a bad %s = nil", name)
		}
	}
	if err := checkProviderStatus(nil); err == nil {
		t.Error("checkProviderStatus(nil) = nil")
	}
	// A provider plugin's status is checked before anyone sees it.
	if _, err := (pluginModelProvider{plugins: &fakePluginRuntime{}, name: "zs"}).Status(context.Background()); err == nil {
		t.Error("a plugin's missing status was accepted")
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
		if _, err := RunAsk(context.Background(), provider, &provider.status, &schemaTools{parameters: parameters}, "q"); err == nil || len(provider.requests) != 0 {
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

// The scope names the signer the shell is connected to, not the one the
// configuration names, so switching signers between asks asks again.
func TestAskScopeNamesTheConnectedSigner(t *testing.T) {
	app := newEndpointTestApp(t, t.TempDir())
	app.eng.Connection.SignerClient = signerclient.NewSignerClient("http://127.0.0.1:1")
	app.eng.Connection.ConnectionTarget = "alpha (ssh:2201)"
	first := app.AskScope("zs")
	app.eng.Connection.ConnectionTarget = "beta (ssh:2202)"
	second := app.AskScope("zs")
	if first.Signer != "alpha (ssh:2201)" || second.Signer != "beta (ssh:2202)" || !first.Connected {
		t.Fatalf("scopes = %+v, %+v, want each connected target", first, second)
	}
	if first.Equal(second) {
		t.Fatal("two signers gave the same scope")
	}
	app.eng.Connection.SignerClient = nil
	app.eng.Connection.ConnectionTarget = ""
	if off := app.AskScope("zs"); off.Connected || off.Signer != "" {
		t.Fatalf("disconnected scope = %+v, want no signer", off)
	}
}
