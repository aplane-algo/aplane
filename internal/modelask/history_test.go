// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// requireSendable fails unless history is one a provider takes: each call
// answered once, by ID, right after the reply that made it, the person's
// and the model's messages alternating, no message too large, and the
// model's message last.
func requireSendable(t *testing.T, history []jsonrpc.ChatMessage) {
	t.Helper()
	answered := map[string]int{}
	var open []string
	for i, message := range history {
		if len(*contentOf(message)) > 1<<10 {
			t.Fatalf("message %d (%s) is %d bytes: a result too large is kept", i, message.Role, len(*contentOf(message)))
		}
		if i > 0 && message.Role != "tool" && message.Role == history[i-1].Role {
			t.Fatalf("messages %d and %d are both %s", i-1, i, message.Role)
		}
		switch message.Role {
		case "tool":
			if !slices.Contains(open, message.ToolCallID) {
				t.Fatalf("message %d answers %q, which the reply before it did not make", i, message.ToolCallID)
			}
			answered[message.ToolCallID]++
		default:
			for _, id := range open {
				if answered[id] != 1 {
					t.Fatalf("call %q is answered %d times before message %d", id, answered[id], i)
				}
			}
			open = nil
			for _, call := range message.ToolCalls {
				open = append(open, call.ID)
			}
		}
	}
	if len(history) == 0 {
		return
	}
	last := history[len(history)-1]
	if last.Role != "assistant" || len(last.ToolCalls) != 0 {
		t.Fatalf("the history ends with %s (%d calls), not the model's message", last.Role, len(last.ToolCalls))
	}
}

func contentOf(message jsonrpc.ChatMessage) *string {
	if message.Content == nil {
		empty := ""
		return &empty
	}
	return message.Content
}

// However an ask ends, its history can be sent again with the person's
// next message, and is: the next ask's first request goes out.
func TestAskLeavesAHistoryThatCanBeSent(t *testing.T) {
	big := strings.Repeat("x", jsonrpc.MaxCompleteBytes)
	stop := errors.New("the payment's outcome is unknown")
	twoCalls := callTools(toolCallOf("1", "execute", `{"command":"accounts"}`), toolCallOf("2", "execute", `{"command":"status"}`))
	for _, tc := range []struct {
		name   string
		end    End
		result func(cancel context.CancelFunc) func(string, map[string]any) (string, error)
		reply  *jsonrpc.CompleteResult
	}{
		{"stopped mid-batch", Stopped, func(context.CancelFunc) func(string, map[string]any) (string, error) {
			return func(string, map[string]any) (string, error) { return "submitted", stop }
		}, twoCalls},
		{"cancelled mid-batch", Interrupted, func(cancel context.CancelFunc) func(string, map[string]any) (string, error) {
			return func(string, map[string]any) (string, error) { cancel(); return "done", nil }
		}, twoCalls},
		{"a result too large", TooLarge, func(context.CancelFunc) func(string, map[string]any) (string, error) {
			return func(string, map[string]any) (string, error) { return big, nil }
		}, twoCalls},
		{"a provider failure", ProviderFailed, nil, &jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: "failed", Message: "no"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tools := &recordingTools{}
			if tc.result != nil {
				tools.result = tc.result(cancel)
			}
			provider := provide(t, reply(tc.reply), reply(answer("Here is where it stands.")))
			ask := testAsk(provider, &provider.status, tools)
			result, err := ask.Run(ctx, []jsonrpc.ChatMessage{TextMessage("user", "Go on.")})
			if err != nil || result.End != tc.end {
				t.Fatalf("Run() = %+v, %v, want %v", result, err, tc.end)
			}
			requireSendable(t, result.History)
			switch {
			case tc.end == ProviderFailed:
				if len(result.History) != 0 {
					t.Fatalf("history = %q, want nothing of a turn the model never answered", historyText(result.History))
				}
			case !strings.Contains(*result.History[len(result.History)-1].Content, tc.end.note()):
				t.Fatalf("the host's note %q does not say how the turn ended", *result.History[len(result.History)-1].Content)
			}
			if tc.reply == twoCalls && !strings.Contains(strings.Join(historyText(result.History), "\n"), "This call was not run") {
				t.Fatalf("history %q answers no call as not run", historyText(result.History))
			}

			next, err := ask.Run(context.Background(), append(slices.Clip(result.History), TextMessage("user", "Where are we?")))
			if err != nil || next.End != Answered || len(provider.requests) != 2 {
				t.Fatalf("the next ask = %+v, %v after %d requests, want it sent and answered", next, err, len(provider.requests))
			}
		})
	}
}

func historyText(history []jsonrpc.ChatMessage) []string {
	var text []string
	for _, message := range history {
		text = append(text, message.Role+": "+*contentOf(message))
	}
	return text
}

// An answered ask's history ends with the answer, with no note.
func TestAskAddsNoNoteToAnAnswer(t *testing.T) {
	result := runTestAsk(t, context.Background(), provide(t, reply(answer("Alice has 5 ALGO."))), &recordingTools{})
	if len(result.History) != 2 || *result.History[1].Content != "Alice has 5 ALGO." {
		t.Fatalf("history = %q, want the question and the answer", historyText(result.History))
	}
}

// A call's ID names its result across the conversation: a later ask whose
// model gives an ID an earlier reply used is refused before any call runs.
func TestAskRefusesACallIDTheConversationUsed(t *testing.T) {
	provider := provide(t,
		reply(callTools(toolCallOf("call_1", "execute", `{"command":"accounts"}`))),
		reply(answer("Two accounts.")),
		reply(callTools(toolCallOf("call_1", "execute", `{"command":"status"}`))),
	)
	tools := &recordingTools{}
	ask := testAsk(provider, &provider.status, tools)
	first, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "Which accounts?")})
	if err != nil || first.End != Answered {
		t.Fatalf("Run() = %+v, %v", first, err)
	}
	second, err := ask.Run(context.Background(), append(slices.Clip(first.History), TextMessage("user", "And the status?")))
	if err != nil || second.End != InvalidReply || !strings.Contains(second.Err.Error(), "used twice") || len(tools.calls) != 1 {
		t.Fatalf("second Run() = %+v, %v, calls %q, want the reused ID refused before the call", second, err, tools.calls)
	}
	requireSendable(t, second.History)
}

// The size of the first request is what RequestSize projects.
func TestAskProjectsItsFirstRequest(t *testing.T) {
	provider := provide(t, reply(answer("done")))
	ask := testAsk(provider, &provider.status, &recordingTools{})
	history := []jsonrpc.ChatMessage{TextMessage("user", "q")}
	projected := ask.RequestSize(history)
	if _, err := ask.Run(context.Background(), history); err != nil {
		t.Fatal(err)
	}
	if sent := requestSize(provider.requests[0]); projected != sent {
		t.Fatalf("RequestSize() = %d, the first request was %d", projected, sent)
	}
}

// The observer is told of each round, call and text, in order.
func TestAskTellsItsObserver(t *testing.T) {
	said := "I will look."
	withText := callTools(toolCallOf("1", "execute", `{"command":"accounts"}`), toolCallOf("2", "nothing", `{}`))
	withText.Response.Choices[0].Message.Content = &said
	provider := meteredProvider(t,
		reply(billed(withText, verified("confirmed"))),
		reply(billed(answer("Two accounts."), verified("pending"))),
	)
	var events []string
	ask := testAsk(provider, &provider.status, &recordingTools{})
	ask.Observe = func(event Event) {
		switch e := event.(type) {
		case RoundStarted:
			events = append(events, fmt.Sprint("round ", e.Round))
		case Said:
			events = append(events, "said "+e.Text+answerText(e.Answer))
		case CallStarted:
			events = append(events, "start "+e.ID+" "+e.Name+unknownText(e.Unknown))
		case CallFinished:
			events = append(events, "finish "+e.ID+" "+e.Result[:min(len(e.Result), 9)])
		}
	}
	result, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "Which accounts?")})
	if err != nil || result.End != Answered {
		t.Fatalf("Run() = %+v, %v", result, err)
	}
	want := []string{
		"round 1", "said I will look.", "start 1 execute", "finish 1 result of",
		"start 2 nothing unknown", `finish 2 {"content`, "round 2", "said Two accounts. answer",
	}
	if !slices.Equal(events, want) {
		t.Fatalf("events = %q, want %q", events, want)
	}
}

func answerText(answer bool) string {
	if answer {
		return " answer"
	}
	return ""
}

func unknownText(unknown bool) string {
	if unknown {
		return " unknown"
	}
	return ""
}
