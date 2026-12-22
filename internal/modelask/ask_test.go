// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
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

// testLimits and testSystem are a host's limits and prompt.
var testLimits = Limits{Rounds: 20, Calls: 32}

const testSystem = "You are the assistant inside a test host."

func testAsk(provider Provider, status *jsonrpc.ProviderStatus, tools ToolExecutor) Ask {
	return Ask{Provider: provider, Status: status, Tools: tools, System: testSystem, Limits: testLimits}
}

func runTestAsk(t *testing.T, ctx context.Context, provider Provider, tools ToolExecutor) *Result {
	t.Helper()
	status, err := provider.Status(ctx)
	if err != nil {
		t.Fatalf("Status() error = %v", err)
	}
	result, err := testAsk(provider, status, tools).Run(ctx, []jsonrpc.ChatMessage{TextMessage("user", "How much ALGO does alice have?")})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	return result
}

func TestAskAnswersInOneRound(t *testing.T) {
	provider := provide(t, reply(answer("Alice has 5 ALGO.")))
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != Answered || result.Answer != "Alice has 5 ALGO." || len(provider.requests) != 1 || result.Calls != 0 {
		t.Fatalf("result = %+v, want the answer after one round", result)
	}
	request := provider.requests[0]
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(request.AskID) || request.AskID != result.ID || request.Round != 1 {
		t.Fatalf("request ask_id %q round %d, want the result's 128-bit hex ID and round 1", request.AskID, request.Round)
	}
	messages := request.Request.Messages
	if len(messages) != 2 || messages[0].Role != "system" || *messages[0].Content != testSystem ||
		messages[1].Role != "user" || *messages[1].Content != "How much ALGO does alice have?" {
		t.Fatalf("messages = %+v, want the system prompt and the question", messages)
	}
	if len(request.Request.Tools) != 3 {
		t.Fatalf("tools = %d, want the executor's 3", len(request.Request.Tools))
	}
}

// An ask takes the conversation so far and returns it with what it added,
// so a host can keep a conversation across asks; the host's prompt leads
// every request and stays out of the history.
func TestAskKeepsTheConversationItIsGiven(t *testing.T) {
	provider := provide(t,
		reply(callTools(toolCallOf("call_1", "execute", `{"command":"balance alice algo"}`))),
		reply(answer("Alice has 5 ALGO.")),
		reply(answer("Bob has 3 ALGO.")),
	)
	ask := testAsk(provider, &provider.status, &recordingTools{})
	first := []jsonrpc.ChatMessage{TextMessage("user", "How much ALGO does alice have?")}
	result, err := ask.Run(context.Background(), first)
	if err != nil || result.End != Answered {
		t.Fatalf("Run() = %+v, %v, want an answer", result, err)
	}
	roles := func(messages []jsonrpc.ChatMessage) string {
		var r []string
		for _, message := range messages {
			r = append(r, message.Role)
		}
		return strings.Join(r, " ")
	}
	if got := roles(result.History); got != "user assistant tool assistant" || *result.History[3].Content != "Alice has 5 ALGO." {
		t.Fatalf("history = %s, want the question, the call, its result and the answer", got)
	}
	if len(first) != 1 || cap(first) != 1 {
		t.Fatalf("the caller's history was changed: %+v", first)
	}

	second, err := ask.Run(context.Background(), append(slices.Clip(result.History), TextMessage("user", "And bob?")))
	if err != nil || second.End != Answered || second.ID == result.ID {
		t.Fatalf("second Run() = %+v, %v, want an answer under a new ID", second, err)
	}
	sent := provider.requests[2].Request.Messages
	if got := roles(sent); got != "system user assistant tool assistant user" || *sent[0].Content != testSystem {
		t.Fatalf("second ask sent %s, want the prompt, then the kept conversation and the next question", got)
	}
	if got := roles(second.History); got != "user assistant tool assistant user assistant" {
		t.Fatalf("second history = %s, want the kept conversation, the question and the answer", got)
	}
}

// A reply the host refuses is not kept: the host's note stands in for it.
func TestAskKeepsNoRefusedReply(t *testing.T) {
	result := runTestAsk(t, context.Background(), provide(t,
		reply(callTools(toolCallOf("1", "mcp_manual", `{}`))),
		reply(callTools(toolCallOf("", "execute", `{"command":"status"}`))),
	), &recordingTools{})
	history := result.History
	if result.End != InvalidReply || len(history) != 4 || history[0].Role != "user" || len(history[1].ToolCalls) != 1 || history[2].Role != "tool" ||
		history[3].Role != "assistant" || len(history[3].ToolCalls) != 0 || !strings.Contains(*history[3].Content, "refused a reply") {
		t.Fatalf("result = %+v, want the refused reply left out of the history, and the host's note", result)
	}
}

// A turn that ends before the model added anything the host kept keeps
// nothing of it, the person's message and the host's notes included, so a
// request that was not carried out is never acted on later; the
// conversation before it is kept as it was.
func TestAskDropsTheMessageOfATurnTheModelNeverAnswered(t *testing.T) {
	earlier := []jsonrpc.ChatMessage{TextMessage("user", "Plan it."), TextMessage("assistant", "Here is the plan.")}
	failure := &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureUnavailable, Message: "busy"}
	for name, provider := range map[string]*scriptedProvider{
		"a failure":                 provide(t, reply(&jsonrpc.CompleteResult{Failure: failure})),
		"a refusal":                 provide(t, reply(callTools(toolCallOf("", "mcp_manual", `{}`)))),
		"a cancel":                  provide(t, func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, context.Canceled }),
		"a transport":               provide(t, func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, errors.New("plugin exited") }),
		"a paid refusal":            meteredProvider(t, reply(answer("unbilled"))),
		"a cut-off, then a failure": provide(t, reply(cutOffReply()), reply(&jsonrpc.CompleteResult{Failure: failure})),
		"too many calls, then a cancel": provide(t, batchOf(1, 33),
			func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) { return nil, context.Canceled }),
	} {
		ask := testAsk(provider, &provider.status, &recordingTools{})
		result, err := ask.Run(context.Background(), append(slices.Clip(earlier), TextMessage("user", "Apply it.")))
		if err != nil || result.End == Answered || !slices.EqualFunc(result.History, earlier, func(a, b jsonrpc.ChatMessage) bool {
			return a.Role == b.Role && *a.Content == *b.Content
		}) {
			t.Errorf("%s: history = %q, want the conversation before the message", name, historyText(result.History))
		}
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
	if result.End != Answered || len(provider.requests) != 2 || result.Calls != 2 {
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

// A call to a tool the ask does not offer runs nothing and is answered with
// an error naming the tools there are; the batch's other calls run, and the
// model can try again.
func TestAskAnswersAnUnknownToolWithAnError(t *testing.T) {
	provider := provide(t,
		reply(callTools(
			toolCallOf("call_1", "help", `{"topic":"generate"}`),
			toolCallOf("call_2", "execute", `{"command":"help generate"}`),
		)),
		reply(answer("Use rekey_authority=only_these.")),
	)
	tools := &recordingTools{}
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != Answered || len(provider.requests) != 2 || result.Calls != 2 {
		t.Fatalf("result = %+v, want an answer after two rounds and both calls answered", result)
	}
	if want := `execute {"command":"help generate"}`; strings.Join(tools.calls, "\n") != want {
		t.Fatalf("calls = %q, want only %q", tools.calls, want)
	}
	message := provider.requests[1].Request.Messages[3]
	want := `{"content":[{"text":"There is no tool named \"help\". The tools are: execute, jssave, mcp_manual.","type":"text"}],"isError":true}`
	if message.Role != "tool" || message.ToolCallID != "call_1" || *message.Content != want {
		t.Fatalf("message = %+v %q, want the error %s for call_1", message, *message.Content, want)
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
		{"duplicate ID", []jsonrpc.ChatToolCall{valid, toolCallOf("ok", "mcp_manual", `{}`)}, `"ok" is used twice`},
		{"unknown tool with a duplicate ID", []jsonrpc.ChatToolCall{valid, toolCallOf("ok", "rm", `{}`)}, `"ok" is used twice`},
		{"unknown tool with array arguments", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "rm", `[]`)}, "not a JSON object"},
		{"no ID", []jsonrpc.ChatToolCall{valid, toolCallOf("", "mcp_manual", `{}`)}, "has no ID"},
		{"not a function", []jsonrpc.ChatToolCall{valid, {ID: "2", Type: "code", Function: jsonrpc.ChatFunctionCall{Name: "mcp_manual", Arguments: `{}`}}}, `type "code"`},
		{"array arguments", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", `[]`)}, "not a JSON object"},
		{"null arguments", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", `null`)}, "not a JSON object"},
		{"empty arguments", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", ``)}, "not a JSON object"},
		{"trailing data", []jsonrpc.ChatToolCall{valid, toolCallOf("2", "mcp_manual", `{} {}`)}, "not a JSON object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := &recordingTools{}
			result := runTestAsk(t, context.Background(), provide(t, reply(callTools(tc.calls...))), tools)
			if result.End != InvalidReply || result.Err == nil || !strings.Contains(result.Err.Error(), tc.want) {
				t.Fatalf("result = %+v, want an invalid reply containing %q", result, tc.want)
			}
			if len(tools.calls) != 0 || result.Calls != 0 {
				t.Fatalf("calls = %q, want none", tools.calls)
			}
		})
	}
}

// A call whose arguments its tool's schema refuses runs nothing and is
// answered with an error saying why; the batch's other calls run, and the
// model can call it again.
func TestAskAnswersRefusedArgumentsWithAnError(t *testing.T) {
	for _, tc := range []struct{ name, call, want string }{
		{"unknown argument", `{"command":"status","wait":false}`, `unknown argument \"wait\"`},
		{"not a string", `{"command":true}`, `argument \"command\" is not a string`},
		{"null", `{"command":null}`, `argument \"command\" is not a string`},
		{"missing argument", `{}`, `missing argument \"command\"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := provide(t,
				reply(callTools(toolCallOf("bad", "execute", tc.call), toolCallOf("ok", "mcp_manual", `{}`))),
				reply(answer("Fixed.")),
			)
			tools := &recordingTools{}
			var refused error
			ask := testAsk(provider, &provider.status, tools)
			ask.Observe = func(event Event) {
				if started, ok := event.(CallStarted); ok && started.ID == "bad" {
					refused = started.Refused
				}
			}
			result, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "q")})
			if err != nil || result.End != Answered || result.Calls != 2 || strings.Join(tools.calls, "\n") != "mcp_manual {}" || refused == nil {
				t.Fatalf("Run() = %+v, %v, calls %q, refused %v, want the refused call answered and the other run", result, err, tools.calls, refused)
			}
			message := provider.requests[1].Request.Messages[3]
			if message.Role != "tool" || message.ToolCallID != "bad" || !strings.Contains(*message.Content, tc.want) || !strings.Contains(*message.Content, `"isError":true`) {
				t.Fatalf("message = %+v %q, want an error for bad saying %s", message, *message.Content, tc.want)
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
	if result.End != InvalidReply || result.Calls != 1 || len(tools.calls) != 1 {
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
		{"content filtered", choice("content_filter", jsonrpc.ChatMessage{Role: "assistant", Content: &text}), `stopped with "content_filter"`},
		{"empty answer", choice("stop", jsonrpc.ChatMessage{Role: "assistant", Content: &empty}), "answer is empty"},
		{"no content", choice("stop", jsonrpc.ChatMessage{Role: "assistant"}), "answer is empty"},
		{"calls that stopped", choice("stop", jsonrpc.ChatMessage{Role: "assistant", ToolCalls: []jsonrpc.ChatToolCall{toolCallOf("1", "mcp_manual", `{}`)}}), `calls tools but stopped with "stop"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := &recordingTools{}
			result := runTestAsk(t, context.Background(), provide(t, reply(tc.reply)), tools)
			if result.End != InvalidReply || !strings.Contains(result.Err.Error(), tc.want) || len(tools.calls) != 0 {
				t.Fatalf("result = %+v, calls %q, want an invalid reply containing %q", result, tools.calls, tc.want)
			}
		})
	}
}

// The ask runs at most 32 calls; once they are spent, the next round
// offers no tools, so the model must answer.
func TestAskSpendsItsCallBudgetThenAsksForTheAnswer(t *testing.T) {
	var replies []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	for round := 0; round < testLimits.Calls/4; round++ {
		var calls []jsonrpc.ChatToolCall
		for i := 0; i < 4; i++ {
			calls = append(calls, toolCallOf(fmt.Sprintf("c%d-%d", round, i), "mcp_manual", `{}`))
		}
		replies = append(replies, reply(callTools(calls...)))
	}
	replies = append(replies, reply(answer("done")))
	provider := provide(t, replies...)
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != Answered || result.Calls != testLimits.Calls || len(provider.requests) != 9 {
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

}

// batchOf is a reply of round's that makes n calls.
func batchOf(round, n int) func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	var calls []jsonrpc.ChatToolCall
	for i := 0; i < n; i++ {
		calls = append(calls, toolCallOf(fmt.Sprintf("r%d-%d", round, i), "mcp_manual", `{}`))
	}
	return reply(callTools(calls...))
}

// A reply asking for more calls than the turn has left runs none of them
// and is not kept: the host says how many were asked for and how many are
// left, and the turn goes on. Seven rounds of four and one of three leave
// one call: a batch of four is refused, and a batch of one then runs.
func TestAskRefusesAReplyAskingForMoreCallsThanAreLeft(t *testing.T) {
	var replies []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	for round := 1; round <= 7; round++ {
		replies = append(replies, batchOf(round, 4))
	}
	replies = append(replies, batchOf(8, 3), batchOf(9, 4), batchOf(10, 1), reply(answer("done")))
	tools := &recordingTools{}
	provider := provide(t, replies...)
	var refused []TooManyCalls
	ask := testAsk(provider, &provider.status, tools)
	ask.Observe = func(event Event) {
		if e, ok := event.(TooManyCalls); ok {
			refused = append(refused, e)
		}
	}
	result, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "q")})
	if err != nil || result.End != Answered || result.Calls != 32 || len(tools.calls) != 32 {
		t.Fatalf("result = %+v, %v, %d calls run, want an answer after 32", result, err, len(tools.calls))
	}
	if !slices.Equal(refused, []TooManyCalls{{Round: 9, Calls: 4, Left: 1}}) {
		t.Fatalf("refused = %+v, want round 9's four calls with one left", refused)
	}
	sent := provider.requests[9].Request.Messages
	placeholder, note := sent[len(sent)-2], sent[len(sent)-1]
	if placeholder.Role != "assistant" || *placeholder.Content != tooManyCallsPlaceholder || len(placeholder.ToolCalls) != 0 ||
		note.Role != "user" || !strings.Contains(*note.Content, "asked for 4 tool calls, but the turn has 1 left") {
		t.Fatalf("round 10 was sent %q, want the host's placeholder and note last", historyText(sent[len(sent)-2:]))
	}
	for _, message := range result.History {
		if message.ToolCallID == "r9-0" || len(message.ToolCalls) > 0 && message.ToolCalls[0].ID == "r9-0" {
			t.Fatalf("the refused reply is kept: %+v", message)
		}
	}
	requireSendable(t, result.History)
}

// A reply may make as many calls as the turn has left: one of 32 runs them
// all, where one of 33 runs none.
func TestAskRunsEveryCallOfABatchThatFits(t *testing.T) {
	tools := &recordingTools{}
	provider := provide(t, batchOf(1, 33), batchOf(2, 32), reply(answer("done")))
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != Answered || result.Calls != 32 || len(tools.calls) != 32 || len(provider.requests) != 3 {
		t.Fatalf("result = %+v, %d run, want 33 refused, then 32 run, then the answer", result, len(tools.calls))
	}
	if provider.requests[2].Request.Tools != nil {
		t.Fatal("the round after the budget was spent offered tools")
	}
}

// cutOffReply is a reply stopped at the output limit.
func cutOffReply() *jsonrpc.CompleteResult {
	partial := "Here is the first half of"
	return choice("length", jsonrpc.ChatMessage{Role: "assistant", Content: &partial})
}

// A reply cut off at the output limit, with calls or without, runs
// nothing and is not kept: the host tells the model it was cut off, and
// the turn goes on within its rounds.
func TestAskGoesOnAfterAReplyCutOff(t *testing.T) {
	partial := "Here is the first half of"
	for name, cutOff := range map[string]*jsonrpc.CompleteResult{
		"text":  choice("length", jsonrpc.ChatMessage{Role: "assistant", Content: &partial}),
		"calls": choice("length", jsonrpc.ChatMessage{Role: "assistant", ToolCalls: []jsonrpc.ChatToolCall{toolCallOf("big", "jssave", `{"name":"a.js","content":"x"}`)}}),
	} {
		t.Run(name, func(t *testing.T) {
			tools := &recordingTools{}
			provider := provide(t, reply(cutOff), reply(answer("done")))
			var events []CutOff
			ask := testAsk(provider, &provider.status, tools)
			ask.Observe = func(event Event) {
				if e, ok := event.(CutOff); ok {
					events = append(events, e)
				}
			}
			result, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "q")})
			if err != nil || result.End != Answered || result.Answer != "done" || len(tools.calls) != 0 || result.Calls != 0 {
				t.Fatalf("Run() = %+v, %v, calls %q, want the answer after the cut-off reply, nothing run", result, err, tools.calls)
			}
			wantCalls := len(cutOff.Response.Choices[0].Message.ToolCalls)
			if len(events) != 1 || events[0] != (CutOff{Round: 1, Calls: wantCalls}) {
				t.Fatalf("events = %+v", events)
			}
			second := provider.requests[1].Request.Messages
			placeholder, last := second[len(second)-2], second[len(second)-1]
			if len(second) != 4 || placeholder.Role != "assistant" || *placeholder.Content != cutOffPlaceholder || len(placeholder.ToolCalls) != 0 ||
				last.Role != "user" || !strings.Contains(*last.Content, "cut off at the model provider's output limit") {
				t.Fatalf("round 2 was sent %q, want the question, the host's placeholder and its note only", historyText(second))
			}
			if len(result.History) != 4 || !slices.Equal(result.Notes, []int{1, 2}) {
				t.Fatalf("history = %q, notes %v, want the question, the placeholder, the note and the answer", historyText(result.History), result.Notes)
			}
			requireSendable(t, result.History)
		})
	}
}

// Two replies in a row that the host does not keep, of either kind, end
// the turn; a reply it keeps between them starts the count again.
func TestAskEndsAfterTwoRefusedRepliesInARow(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replies []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
		why     string
	}{
		{"cut off twice", []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error){reply(cutOffReply()), reply(cutOffReply())},
			"the last because it was cut off at the provider's output limit"},
		{"cut off, then too many calls", []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error){reply(cutOffReply()), batchOf(2, 33)},
			"the last because it asked for 33 tool calls with 32 left"},
		{"too many calls, then cut off", []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error){batchOf(1, 40), reply(cutOffReply())},
			"cut off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := &recordingTools{}
			provider := provide(t, tc.replies...)
			result := runTestAsk(t, context.Background(), provider, tools)
			if result.End != RepliesRefused || !strings.Contains(result.Err.Error(), "2 of the model's replies in a row were not kept") ||
				!strings.Contains(result.Err.Error(), tc.why) || len(provider.requests) != 2 || len(tools.calls) != 0 {
				t.Fatalf("result = %+v after %d requests, want the turn ended after two refused replies (%s)", result, len(provider.requests), tc.why)
			}
			// Nothing but the host's notes was added, so the request goes too.
			if len(result.History) != 0 || len(result.Notes) != 0 {
				t.Fatalf("history = %q, notes %v, want nothing kept", historyText(result.History), result.Notes)
			}
		})
	}

	provider := provide(t, reply(cutOffReply()), batchOf(2, 1), reply(cutOffReply()), batchOf(4, 1), reply(answer("done")))
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != Answered || len(provider.requests) != 5 {
		t.Fatalf("result = %+v after %d requests, want a kept reply to start the count again", result, len(provider.requests))
	}
	if !slices.Equal(result.Notes, []int{1, 2, 5, 6}) {
		t.Fatalf("notes = %v in %q, want each refused reply's placeholder and note", result.Notes, historyText(result.History))
	}
	requireSendable(t, result.History)

	// A refused reply uses its round: in the last, the ask ends unanswered.
	var replies []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	for round := 1; round < testLimits.Rounds; round += 2 {
		replies = append(replies, batchOf(round, 1), reply(cutOffReply()))
	}
	result = runTestAsk(t, context.Background(), provide(t, replies...), &recordingTools{})
	if result.End != InvalidReply || !strings.Contains(result.Err.Error(), "no answer in 20 rounds") {
		t.Fatalf("result = %+v, want no answer within the rounds", result)
	}
}

// A turn whose model added something the host kept, then ended, keeps it,
// the host's notes of a refused reply among it, and the roles still
// alternate.
func TestAskKeepsARefusedReplysNotesInATurnThatEnded(t *testing.T) {
	failure := &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureUnavailable, Message: "busy"}
	provider := provide(t, batchOf(1, 1), reply(cutOffReply()), reply(&jsonrpc.CompleteResult{Failure: failure}))
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != ProviderFailed || len(result.History) != 6 || !slices.Equal(result.Notes, []int{3, 4, 5}) {
		t.Fatalf("result = %+v, history %q, want the question, the call and its result, the placeholder, the note and the closing note", result, historyText(result.History))
	}
	requireSendable(t, result.History)
}

// The twentieth round offers no tools, and a model that calls one there
// gets no call.
func TestAskReservesTheLastRoundForTheAnswer(t *testing.T) {
	var replies []func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
	for round := 1; round <= testLimits.Rounds; round++ {
		replies = append(replies, reply(callTools(toolCallOf(fmt.Sprintf("c%d", round), "mcp_manual", `{}`))))
	}
	provider := provide(t, replies...)
	tools := &recordingTools{}
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != InvalidReply || !strings.Contains(result.Err.Error(), "reserved for its answer") {
		t.Fatalf("result = %+v, want the last round's calls refused", result)
	}
	if len(provider.requests) != testLimits.Rounds || result.Calls != testLimits.Rounds-1 || len(tools.calls) != testLimits.Rounds-1 {
		t.Fatalf("rounds %d calls %d, want 20 rounds and 19 calls", len(provider.requests), result.Calls)
	}
	if provider.requests[testLimits.Rounds-1].Request.Tools != nil {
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
	if result.End != Stopped || !errors.Is(result.Err, stop) || result.Calls != 1 || len(tools.calls) != 1 {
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
	if result.End != Interrupted || result.Calls != 1 {
		t.Fatalf("result = %+v, want the ask cancelled after the first call", result)
	}

	// A provider error while cancelling is the cancel.
	ctx, cancel = context.WithCancel(context.Background())
	result = runTestAsk(t, ctx, provide(t, func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		cancel()
		return nil, context.Canceled
	}), &recordingTools{})
	if result.End != Interrupted {
		t.Fatalf("result = %+v, want the ask cancelled", result)
	}
}

// A cancel before a round sends nothing.
func TestAskSendsNothingOnceCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	provider := provide(t)
	result := runTestAsk(t, ctx, provider, &recordingTools{})
	if result.End != Interrupted || len(provider.requests) != 0 {
		t.Fatalf("result = %+v after %d requests, want the ask cancelled before any", result, len(provider.requests))
	}
}

func TestAskEndsOnAProviderFailure(t *testing.T) {
	failure := &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureUnfunded, Message: "the payer has no USDC"}
	result := runTestAsk(t, context.Background(), provide(t, reply(&jsonrpc.CompleteResult{Failure: failure})), &recordingTools{})
	if result.End != ProviderFailed || result.Failure != failure {
		t.Fatalf("result = %+v, want the provider's failure", result)
	}

	broken := errors.New("plugin complete failed: plugin exited")
	result = runTestAsk(t, context.Background(), provide(t, func(jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
		return nil, broken
	}), &recordingTools{})
	if result.End != ProviderError || !errors.Is(result.Err, broken) {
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
	if result.End != Interrupted || result.Err != outcome {
		t.Fatalf("result = %+v, want the interrupted ask to keep the provider's outcome", result)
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
	if result.End != TooLarge || len(provider.requests) != 1 || len(tools.unsent) != 0 {
		t.Fatalf("result = %+v after %d requests, unsent %q, want the second request held back", result, len(provider.requests), tools.unsent)
	}
}

// A conversation too large before its first round is not sent.
func TestAskSendsNoRequestTooLarge(t *testing.T) {
	provider := provide(t)
	status, _ := provider.Status(context.Background())
	result, err := testAsk(provider, status, &recordingTools{}).Run(context.Background(),
		[]jsonrpc.ChatMessage{TextMessage("user", strings.Repeat("x", jsonrpc.MaxCompleteBytes))})
	if err != nil || result.End != TooLarge || len(provider.requests) != 0 {
		t.Fatalf("Run() = %+v, %v after %d requests, want the request held back", result, err, len(provider.requests))
	}
}

// bigNoteTools replace a document too large with a note that does not fit
// either.
type bigNoteTools struct {
	recordingTools
}

func (b *bigNoteTools) Unsent(string, int, int) (string, bool) {
	return strings.Repeat("n", jsonrpc.MaxCompleteBytes), true
}

// A document's note that still does not fit ends the ask like any result
// too large: the turn's later calls do not run.
func TestAskStopsWhenADocumentsNoteDoesNotFit(t *testing.T) {
	tools := &bigNoteTools{}
	tools.result = func(string, map[string]any) (string, error) {
		return strings.Repeat("x", jsonrpc.MaxCompleteBytes), nil
	}
	provider := provide(t, reply(callTools(
		toolCallOf("1", "mcp_manual", `{}`),
		toolCallOf("2", "execute", `{"command":"send 1 algo from a to b"}`),
	)))
	result := runTestAsk(t, context.Background(), provider, tools)
	if result.End != TooLarge || len(provider.requests) != 1 || result.Calls != 1 || len(tools.calls) != 1 {
		t.Fatalf("result = %+v after %d requests and calls %q, want the ask ended before the second call", result, len(provider.requests), tools.calls)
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
	if result.End != TooLarge || result.Calls != 1 || len(tools.calls) != 1 {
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
	if result.End != Answered || len(tools.unsent) != 1 {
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

func verified(settlement string) jsonrpc.ProviderBilling {
	return jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Receipt: jsonrpc.ReceiptVerified, Settlement: settlement}
}

// A metered provider's turn is used only with a verified receipt, a
// settlement under way, and billing in the payer's asset.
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
			if result.End != InvalidReply || !strings.Contains(result.Err.Error(), tc.want) || len(tools.calls) != 0 {
				t.Fatalf("result = %+v after calls %q, want an invalid reply (%s) and no call", result, tools.calls, tc.want)
			}
		})
	}

	provider := meteredProvider(t,
		reply(billed(callTools(toolCallOf("1", "execute", `{"command":"accounts"}`)), verified("confirmed"))),
		reply(billed(answer("done"), verified("pending"))),
	)
	result := runTestAsk(t, context.Background(), provider, &recordingTools{})
	if result.End != Answered {
		t.Fatalf("result = %+v, want the verified turns used", result)
	}
}

// testScope is a host's scope: the network its tools act on.
type testScope struct {
	network string
}

func (s testScope) Equal(other testScope) bool {
	return s == other
}

// Consent covers the scope and the provider's settings it was given for.
func TestAskConsentCoversItsSettingsOnly(t *testing.T) {
	scope := testScope{network: "testnet"}
	status := meteredProvider(t).status
	consent := Consent[testScope]{Scope: scope, Status: status}
	same := status
	payer := *status.Payer
	same.Payer = &payer
	if !consent.Covers(scope, &same) {
		t.Fatal("consent does not cover the settings it was given for")
	}
	// What the payer holds changes with every turn, and is no new
	// provider.
	payer.Balance = "1234"
	if !consent.Covers(scope, &same) {
		t.Fatal("consent does not cover the payer after its balance changed")
	}
	for name, change := range map[string]func(*testScope, *jsonrpc.ProviderStatus){
		"network":  func(s *testScope, _ *jsonrpc.ProviderStatus) { s.network = "mainnet" },
		"model":    func(_ *testScope, p *jsonrpc.ProviderStatus) { p.Model = "other" },
		"revision": func(_ *testScope, p *jsonrpc.ProviderStatus) { p.SettingsRevision = "8" },
		"tee":      func(_ *testScope, p *jsonrpc.ProviderStatus) { p.TEERequired = true },
		"no payer": func(_ *testScope, p *jsonrpc.ProviderStatus) { p.Payer = nil },
		"cap": func(_ *testScope, p *jsonrpc.ProviderStatus) {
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
	if err := CheckProviderStatus(&valid); err != nil {
		t.Fatalf("CheckProviderStatus(valid) = %v", err)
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
		if err := CheckProviderStatus(&status); err == nil {
			t.Errorf("checkProviderStatus with a bad %s = nil", name)
		}
	}
	known := valid
	payer := *valid.Payer
	payer.Balance = "2500000"
	known.Payer = &payer
	if err := CheckProviderStatus(&known); err != nil {
		t.Errorf("CheckProviderStatus with a balance = %v", err)
	}
	if got, ok := BalanceText(&payer); !ok || got != "2.5 USDC" {
		t.Errorf("BalanceText() = %q, %v", got, ok)
	}
	// The balance is only shown: one not read, or not an amount, is
	// unknown, and the status is still good.
	for _, balance := range []string{"", "1.5", "-1", "\x1b[2J"} {
		payer.Balance = balance
		err := CheckProviderStatus(&known)
		if _, ok := BalanceText(&payer); err != nil || ok {
			t.Errorf("a balance of %q: CheckProviderStatus() = %v, BalanceText() known %v", balance, err, ok)
		}
	}
	if err := CheckProviderStatus(nil); err == nil {
		t.Error("CheckProviderStatus(nil) = nil")
	}
	// A provider plugin's status is checked before anyone sees it.
	if _, err := (PluginProvider{Host: silentHost{}, Name: "zs"}).Status(context.Background()); err == nil {
		t.Error("a plugin's missing status was accepted")
	}
}

// silentHost is a plugin host whose plugins answer nothing.
type silentHost struct{}

func (silentHost) ProviderStatus(context.Context, string) (*jsonrpc.ProviderStatus, error) {
	return nil, nil
}

func (silentHost) Complete(context.Context, string, jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	return nil, nil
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
		ask := testAsk(provider, &provider.status, &schemaTools{parameters: parameters})
		if _, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "q")}); err == nil || len(provider.requests) != 0 {
			t.Errorf("Run() with schema %s = %v after %d requests, want an error and none", parameters, err, len(provider.requests))
		}
	}
}

// Two tools of one name ask nothing: a call could not say which it means.
func TestAskRefusesAToolDefinedTwice(t *testing.T) {
	provider := provide(t)
	ask := testAsk(provider, &provider.status, &twiceTools{})
	if _, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "q")}); err == nil || !strings.Contains(err.Error(), "defined twice") {
		t.Fatalf("Run() = %v, want the duplicate refused", err)
	}
}

type twiceTools struct {
	recordingTools
}

func (*twiceTools) Tools() []jsonrpc.ChatTool {
	tool := jsonrpc.ChatTool{Type: "function", Function: jsonrpc.ChatFunction{Name: "t", Parameters: json.RawMessage(`{"type":"object","properties":{}}`)}}
	return []jsonrpc.ChatTool{tool, tool}
}

func providerPlugin(name string) *discovery.Plugin {
	return &discovery.Plugin{Manifest: &manifest.Manifest{Name: name, ModelProvider: true, Commands: []manifest.Command{{Name: name}}}}
}

func ordinaryPlugin(name string) *discovery.Plugin {
	return &discovery.Plugin{Manifest: &manifest.Manifest{Name: name, Commands: []manifest.Command{{Name: name}}}}
}

func TestSelectProviderTakesTheFirstEnabled(t *testing.T) {
	if _, _, err := SelectProvider([]*discovery.Plugin{ordinaryPlugin("swap")}); !errors.Is(err, ErrNoProvider) {
		t.Fatalf("SelectProvider() with no provider = %v, want ErrNoProvider", err)
	}

	if plugin, others, err := SelectProvider([]*discovery.Plugin{ordinaryPlugin("swap"), providerPlugin("zs")}); err != nil || plugin.Manifest.Name != "zs" || others != nil {
		t.Fatalf("SelectProvider() = %v, %v, %v, want zs alone", plugin, others, err)
	}

	plugin, others, err := SelectProvider([]*discovery.Plugin{providerPlugin("zs"), ordinaryPlugin("swap"), providerPlugin("other"), providerPlugin("b")})
	if err != nil || plugin.Manifest.Name != "zs" || strings.Join(others, ",") != "other,b" {
		t.Fatalf("SelectProvider() with three providers = %v, %v, %v, want zs, then the others in order", plugin, others, err)
	}
	if got, want := PassedOverText("zs", others), "Several model provider plugins are enabled: using zs, the first in plugins.yaml, and not other, b."; got != want {
		t.Fatalf("PassedOverText() = %q, want %q", got, want)
	}
}
