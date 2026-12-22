// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// requireSendable fails unless history is one a provider takes: each call
// answered once, by ID, right after the reply that made it, no message too
// large, and the model's message last.
func requireSendable(t *testing.T, history []jsonrpc.ChatMessage) {
	t.Helper()
	answered := map[string]int{}
	var open []string
	for i, message := range history {
		if len(*contentOf(message)) > 1<<10 {
			t.Fatalf("message %d (%s) is %d bytes: a result too large is kept", i, message.Role, len(*contentOf(message)))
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

// The observer is told of each round, call, text and charge, in order.
func TestAskTellsItsObserver(t *testing.T) {
	said := "I will look."
	withText := callTools(toolCallOf("1", "execute", `{"command":"accounts"}`), toolCallOf("2", "nothing", `{}`))
	withText.Response.Choices[0].Message.Content = &said
	provider := meteredProvider(t,
		reply(billed(withText, verifiedCharge("confirmed", "1500", "", ""))),
		reply(billed(answer("Two accounts."), verifiedCharge("pending", "", "900", "700"))),
	)
	var events []string
	ask := testAsk(provider, &provider.status, &recordingTools{})
	ask.Observe = func(event Event) {
		switch e := event.(type) {
		case RoundStarted:
			events = append(events, fmt.Sprint("round ", e.Round))
		case Charged:
			events = append(events, fmt.Sprint("charged ", e.Charge.Amount)+settledText(e.Charge.Settled))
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
		"round 1", "charged 1500 settled", "said I will look.", "start 1 execute", "finish 1 result of",
		"start 2 nothing unknown", `finish 2 {"content`, "round 2", "charged 900", "said Two accounts. answer",
	}
	if !slices.Equal(events, want) {
		t.Fatalf("events = %q, want %q", events, want)
	}
	if result.Spent != (Spend{Amount: 2400, Charged: 2200, Unsettled: true}) || result.Spent.Reserved() != 200 {
		t.Fatalf("spent %+v, want 2400, 2200 of it charged, with one unsettled", result.Spent)
	}
}

func settledText(settled bool) string {
	if settled {
		return " settled"
	}
	return ""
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

func verifiedCharge(settlement, total, reserved, charge string) jsonrpc.ProviderBilling {
	billing := verified(settlement)
	billing.TotalDebit, billing.Reserved, billing.OperatorCharge = total, reserved, charge
	return billing
}

// A turn's charge is its whole debit once settled; until then the most it
// may come to, with what its receipt charged beside it: the debit its
// settle takes, or else the operator's charge. A failed turn's counts too. A failure whose billing cannot
// be counted is still the failure, its turn counted at the per-ask limit;
// a response's ends the ask.
func TestAskCountsWhatEachTurnCost(t *testing.T) {
	for _, tc := range []struct {
		name      string
		billing   jsonrpc.ProviderBilling
		spent     uint64
		charged   uint64
		unsettled bool
	}{
		{"settled", verifiedCharge("confirmed", "1200", "5000", "1000"), 1200, 1200, false},
		{"confirmed without a debit", verifiedCharge("confirmed", "", "5000", "1000"), 5000, 1000, true},
		{"pending, reserve larger", verifiedCharge("pending", "1200", "5000", "1000"), 5000, 1200, true},
		{"pending, no debit", verifiedCharge("pending", "", "5000", "1000"), 5000, 1000, true},
		{"pending, charge larger", verifiedCharge("pending", "", "1000", "3000"), 3000, 3000, true},
		{"pending, debit larger", verifiedCharge("pending", "6000", "5000", "1000"), 6000, 6000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := runTestAsk(t, context.Background(), meteredProvider(t, reply(billed(answer("done"), tc.billing))), &recordingTools{})
			if result.End != Answered || result.Spent != (Spend{Amount: tc.spent, Charged: tc.charged, Unsettled: tc.unsettled}) {
				t.Fatalf("result = %+v, want %d spent, unsettled %v", result, tc.spent, tc.unsettled)
			}
		})
	}

	failure := &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureRecoveryRequired, Message: "settle failed",
		Billing: &jsonrpc.ProviderBilling{Asset: "USDC", Decimals: 6, Reserved: "4000"}}
	result := runTestAsk(t, context.Background(), meteredProvider(t, reply(&jsonrpc.CompleteResult{Failure: failure})), &recordingTools{})
	if result.End != ProviderFailed || result.Spent != (Spend{Amount: 4000, Unsettled: true}) || result.BillingErr != nil {
		t.Fatalf("result = %+v, want the failed turn's reserve counted", result)
	}

	for name, billing := range map[string]jsonrpc.ProviderBilling{
		"debit":    verifiedCharge("confirmed", "1.5", "", ""),
		"reserve":  verifiedCharge("pending", "", "-1", ""),
		"charge":   verifiedCharge("pending", "", "", "x"),
		"asset":    {Asset: "ALGO", Decimals: 6, Reserved: "1"},
		"decimals": {Asset: "USDC", Decimals: 2, Reserved: "1"},
	} {
		turn := &jsonrpc.CompleteResult{Failure: &jsonrpc.ProviderFailure{Kind: jsonrpc.ProviderFailureRecoveryRequired, Message: "no", Billing: &billing}}
		result := runTestAsk(t, context.Background(), meteredProvider(t, reply(turn)), &recordingTools{})
		if result.End != ProviderFailed || result.Failure.Kind != jsonrpc.ProviderFailureRecoveryRequired ||
			result.BillingErr == nil || !strings.Contains(result.BillingErr.Error(), "billing") ||
			result.Spent != (Spend{Amount: 500000, Unsettled: true, Estimated: true}) {
			t.Errorf("a failure with a bad %s: result = %+v, want the failure, the billing refused and the turn estimated", name, result)
		}
		paid := billed(answer("done"), billing)
		result = runTestAsk(t, context.Background(), meteredProvider(t, reply(paid)), &recordingTools{})
		if result.End != InvalidReply || result.Spent != (Spend{Amount: 500000, Unsettled: true, Estimated: true}) {
			t.Errorf("a response with a bad %s: result = %+v, want it refused and the turn estimated", name, result)
		}
	}

	// A provider without a payer charges nothing, whatever it says.
	result = runTestAsk(t, context.Background(), provide(t, reply(billed(answer("done"), verifiedCharge("confirmed", "x", "", "")))), &recordingTools{})
	if result.End != Answered || result.Spent != (Spend{}) {
		t.Fatalf("result = %+v, want an unmetered turn uncounted", result)
	}
}

// Once an ask's turns cost what Limits.Spend allows, the calls of the
// reply that did are still run, and no further round is asked for.
func TestAskStopsAtItsSpendLimit(t *testing.T) {
	provider := meteredProvider(t,
		reply(billed(callTools(toolCallOf("1", "execute", `{"command":"accounts"}`)), verifiedCharge("confirmed", "600", "", ""))),
		reply(billed(callTools(toolCallOf("2", "execute", `{"command":"status"}`)), verifiedCharge("confirmed", "400", "", ""))),
	)
	tools := &recordingTools{}
	ask := testAsk(provider, &provider.status, tools)
	ask.Limits.Spend = 1000
	result, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "q")})
	if err != nil || result.End != SpendReached || len(provider.requests) != 2 || len(tools.calls) != 2 || result.Spent.Amount != 1000 {
		t.Fatalf("Run() = %+v, %v after %d requests, calls %q, want the limit reached after the second turn's call", result, err, len(provider.requests), tools.calls)
	}
	requireSendable(t, result.History)

	provider = meteredProvider(t,
		reply(billed(callTools(toolCallOf("1", "execute", `{"command":"accounts"}`)), verifiedCharge("confirmed", "999", "", ""))),
		reply(billed(answer("done"), verifiedCharge("confirmed", "1", "", ""))),
	)
	ask = testAsk(provider, &provider.status, &recordingTools{})
	ask.Limits.Spend = 1000
	if result, err := ask.Run(context.Background(), []jsonrpc.ChatMessage{TextMessage("user", "q")}); err != nil || result.End != Answered {
		t.Fatalf("Run() = %+v, %v, want a turn under the limit asked for", result, err)
	}
}

// A payer's funds are said as far as the provider knows them.
func TestPayerFundsText(t *testing.T) {
	payer := jsonrpc.ProviderPayer{Asset: "USDC\x1b[2J", Decimals: 6}
	for _, tc := range []struct{ balance, spent, want string }{
		{"", "", ""},
		{"2500000", "", `holds 2.5 USDC\x1b[2J`},
		{"", "120000", `today's asks count 0.12 USDC\x1b[2J of its daily limit`},
		{"0", "0", `holds 0 USDC\x1b[2J, and today's asks count 0 USDC\x1b[2J of its daily limit`},
	} {
		payer.Balance, payer.SpentToday = tc.balance, tc.spent
		if got := PayerFundsText(&payer); got != tc.want {
			t.Errorf("PayerFundsText(%q, %q) = %q, want %q", tc.balance, tc.spent, got, tc.want)
		}
	}
}

// Spends add up, and an amount past the largest uint64 stays there.
func TestSpendAddsUp(t *testing.T) {
	sum := Spend{Amount: 2, Charged: 1, Unsettled: true}.Plus(Spend{Amount: 3, Charged: 3, Estimated: true})
	if sum != (Spend{Amount: 5, Charged: 4, Unsettled: true, Estimated: true}) || sum.Reserved() != 1 {
		t.Fatalf("Plus() = %+v", sum)
	}
	if sum := (Spend{Amount: math.MaxUint64 - 1, Charged: math.MaxUint64 - 1}).Plus(Spend{Amount: 2, Charged: 2}); sum.Amount != math.MaxUint64 || sum.Charged != math.MaxUint64 {
		t.Fatalf("Plus() past the largest amount = %+v", sum)
	}
}
