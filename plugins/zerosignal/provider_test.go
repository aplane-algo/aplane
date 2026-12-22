// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/zs"
)

var turnStart = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// scriptedStream plays a turn's events, making the spend guard calls the
// SDK makes at each: Reserve when a node signs a ticket, the journal's open
// record when escrow opens, and Settle when the receipt verifies.
type scriptedStream struct {
	ctx        context.Context
	guard      *spendGuard
	events     []zs.Event
	err        error
	settlement zs.Settlement
	waitErr    error
	// block streams nothing until the turn is cancelled.
	block bool
	// cancelFirst, when set, cancels the turn before any event plays, and
	// cancelLast after the last.
	cancelFirst, cancelLast context.CancelFunc
	// unseen is a settle the SDK has not finished: Wait returns only when
	// its context ends.
	unseen bool
	// waited is set once the turn waits for the settle, after its events.
	waited bool
}

func (s *scriptedStream) Events() iter.Seq2[zs.Event, error] {
	return func(yield func(zs.Event, error) bool) {
		if s.block {
			<-s.ctx.Done()
			yield(nil, &zs.Error{Kind: zs.KindInterrupted, Code: "canceled", Err: s.ctx.Err()})
			return
		}
		if s.cancelFirst != nil {
			s.cancelFirst()
		}
		for _, event := range s.events {
			if err := s.sdkSide(event); err != nil {
				yield(nil, err)
				return
			}
			if !yield(event, nil) {
				return
			}
		}
		if s.cancelLast != nil {
			s.cancelLast()
		}
		if s.err != nil {
			yield(nil, s.err)
		}
	}
}

func (s *scriptedStream) sdkSide(event zs.Event) error {
	switch e := event.(type) {
	case zs.ReserveSucceeded:
		if err := s.guard.Reserve(e.TicketID, e.MaxPrice); err != nil {
			return &zs.Error{Kind: zs.KindSpendCap, Err: err}
		}
	case zs.PaymentCommitted:
		s.guard.noteOpen(zs.TicketRecord{TicketID: e.TicketID, OpenTxID: e.OpenTxID, ExpiresAt: turnStart.Add(10 * time.Minute)})
	case zs.ReceiptVerified:
		s.guard.Settle(e.Ticket.TicketID, e.Receipt.AmountCharged)
	}
	return nil
}

func (s *scriptedStream) Wait(ctx context.Context) (zs.Settlement, error) {
	s.waited = true
	if s.unseen {
		<-ctx.Done()
		return zs.Settlement{}, ctx.Err()
	}
	return s.settlement, s.waitErr
}

// fakeChain answers a turn's settle with what its escrow inner transfers
// paid the payer and paid in all, with err or its context's, as the
// chain's wait for confirmation fails, and records each settle
// asked about, whether the stream had ended by then, and how long the
// read may wait.
type fakeChain struct {
	stream         *scriptedStream
	toPayer, total uint64
	err            error
	asked          []string
	duringStream   bool
	wait           time.Duration
}

func (c *fakeChain) settled(ctx context.Context, txID string) (uint64, uint64, error) {
	c.asked = append(c.asked, txID)
	c.duringStream = c.duringStream || !c.stream.waited
	if deadline, ok := ctx.Deadline(); ok {
		c.wait = time.Until(deadline)
	}
	return c.toPayer, c.total, cmp.Or(ctx.Err(), c.err)
}

// turnFixture is a provider over a scripted stream and a fake chain.
type turnFixture struct {
	state    *pluginState
	provider *provider
	chain    *fakeChain
	stream   *scriptedStream
	request  zs.Request
}

func newTurnFixture(t *testing.T) *turnFixture {
	t.Helper()
	state, err := openState(newStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	f := &turnFixture{state: state}
	state.spend.now = func() time.Time { return turnStart }
	f.stream = &scriptedStream{guard: state.spend, settlement: zs.Settlement{TicketID: ticketB64, TxID: "SETTLE", NetworkFees: 2000}}
	// The settle of paidTurn's charge, 0.04 USDC and its 10% fee: the
	// operator's 0.04, the fee's 0.004 and the payer's refund of 0.056.
	f.chain = &fakeChain{stream: f.stream, toPayer: 56_000, total: 100_000}
	f.provider = &provider{
		state: state,
		stream: func(ctx context.Context, req zs.Request) modelStream {
			f.stream.ctx, f.request = ctx, req
			return f.stream
		},
		chain: f.chain,
		close: func(context.Context) {},
	}
	return f
}

// paidTurn is the events of a turn that pays ticketB64 0.04 USDC of its
// 0.10 ceiling, with the answer's events in the middle.
func paidTurn(answer ...zs.Event) []zs.Event {
	events := []zs.Event{
		zs.ReserveSucceeded{TicketID: ticketB64, MaxPrice: 100_000, ExpiresAt: turnStart.Add(10 * time.Minute)},
		zs.PaymentCommitted{TicketID: ticketB64, OpenTxID: "OPEN", NetworkFees: 3000},
	}
	events = append(events, answer...)
	return append(events,
		zs.Usage{InputTokens: 120, OutputTokens: 7},
		zs.ReceiptVerified{Receipt: ticket.UsageReceipt{TicketID: ticketB64, AmountCharged: 40_000}, Ticket: ticket.Ticket{TicketID: ticketB64}},
	)
}

// settled is the stream's event for the turn's atomic settle.
var settled = zs.SettleSubmitted{TicketID: ticketB64, TxID: "SETTLE", Atomic: true, NetworkFees: 2000}

func textTurn() []zs.Event {
	return append(paidTurn(zs.TextDelta{Delta: "Hel"}, zs.TextDelta{Delta: "lo"}), settled, zs.Done{FinishReason: "stop"})
}

func (f *turnFixture) run(t *testing.T) completeResult {
	t.Helper()
	text := "What is my balance?"
	return f.provider.turn(context.Background(), completeParams{
		AskID: "ask-1", Round: 1, SettingsRevision: "1",
		Request: chatRequest{Messages: []chatMessage{{Role: "user", Content: &text}}},
	})
}

func (f *turnFixture) entry(t *testing.T) *ticketEntry {
	t.Helper()
	e := f.state.spend.index[ticketB64]
	if e == nil {
		t.Fatal("the ticket is not in the ledger")
	}
	return e
}

func TestATurnSettlesToItsExactDebit(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = textTurn()
	got := f.run(t)
	if got.Failure != nil {
		t.Fatalf("failure: %+v", got.Failure)
	}
	choice := got.Response.Choices[0]
	if choice.FinishReason != "stop" || *choice.Message.Content != "Hello" || choice.Message.Role != "assistant" {
		t.Fatalf("reply: %+v", choice)
	}
	if u := got.Response.Usage; u == nil || u.PromptTokens != 120 || u.CompletionTokens != 7 {
		t.Fatalf("usage: %+v", u)
	}
	if billing, _ := json.Marshal(got.Billing); string(billing) != `{"asset":"USDC","decimals":6,"receipt":"verified","settlement":"confirmed"}` {
		t.Fatalf("billing: %s", billing)
	}
	if r := f.entry(t).Resolution; r == nil || r.Debit != 44_000 || r.Evidence != "settle SETTLE returned 0.056 of its 0.10 USDC to the payer" {
		t.Fatalf("resolution: %+v", r)
	}
	if f.state.spend.inTurn() {
		t.Fatal("the turn did not end")
	}
}

func TestTheRequestCarriesOnlyTheTypedFields(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = textTurn()
	f.run(t)
	var body map[string]any
	if err := json.Unmarshal(f.request.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body["model"] != defaultModel || body["stream"] != true || body["store"] != false || body["max_tokens"] != float64(maxOutputTokens) {
		t.Fatalf("body: %v", body)
	}
	if len(body) != 5 {
		t.Fatalf("body has fields beyond model, messages, stream, store and max_tokens: %v", body)
	}
	if f.request.Endpoint != zs.EndpointChatCompletions || f.request.RequireTEE != f.state.settings.TEERequired {
		t.Fatalf("request: %+v", f.request)
	}
}

// chunk is a sealed frame as the node sends it, followed by the events
// the SDK decodes from it.
func chunk(data string, decoded ...zs.Event) []zs.Event {
	return append([]zs.Event{zs.Frame{Data: []byte(data), Sealed: true}}, decoded...)
}

// chunks joins chunks.
func chunks(parts ...[]zs.Event) []zs.Event {
	var events []zs.Event
	for _, part := range parts {
		events = append(events, part...)
	}
	return events
}

// Calls are assembled from their deltas, interleaved, with continuation
// chunks that carry only the index, and usage-only chunks between.
func TestToolCallsAreAssembledFromTheirDeltas(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(chunks(
		chunk(`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"balance","arguments":"{\"acc"}}]}}]}`,
			zs.ToolCallDelta{CallID: "c1", Name: "balance", ArgumentsDelta: `{"acc`}),
		chunk(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"c2","type":"function","function":{"name":"assets","arguments":"{}"}}]}}]}`,
			zs.ToolCallDelta{CallID: "c2", Name: "assets", ArgumentsDelta: `{}`}),
		chunk(`{"choices":[],"usage":{"prompt_tokens":120,"completion_tokens":3}}`),
		chunk(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"ount\":\"alice\"}"}}]}}]}`,
			zs.ToolCallDelta{CallID: "c1", ArgumentsDelta: `ount":"alice"}`}),
		chunk(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
	)...), settled, zs.Done{FinishReason: "tool_calls"})
	got := f.run(t)
	if got.Failure != nil {
		t.Fatalf("failure: %+v", got.Failure)
	}
	msg := got.Response.Choices[0].Message
	want := []chatToolCall{
		{ID: "c1", Type: "function", Function: chatFunctionCall{Name: "balance", Arguments: `{"account":"alice"}`}},
		{ID: "c2", Type: "function", Function: chatFunctionCall{Name: "assets", Arguments: `{}`}},
	}
	if msg.Content != nil || len(msg.ToolCalls) != 2 || msg.ToolCalls[0] != want[0] || msg.ToolCalls[1] != want[1] {
		t.Fatalf("message: %+v", msg)
	}
}

// A whole reply's calls are indexed by position.
func TestAWholeReplysCallsAreChecked(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(chunk(`{"choices":[{"index":0,"message":{"role":"assistant","tool_calls":[`+
		`{"id":"c1","type":"function","function":{"name":"balance","arguments":"{}"}},`+
		`{"id":"c2","type":"function","function":{"name":"assets","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`,
		zs.ToolCallDelta{CallID: "c1", Name: "balance", ArgumentsDelta: `{}`},
		zs.ToolCallDelta{CallID: "c2", Name: "assets", ArgumentsDelta: `{}`},
	)...), settled, zs.Done{FinishReason: "tool_calls"})
	if got := f.run(t); got.Failure != nil || len(got.Response.Choices[0].Message.ToolCalls) != 2 {
		t.Fatalf("result: %+v", got)
	}
}

// A reply whose frames the decoder could not represent faithfully fails as
// invalid, whatever its decoded events look like, and keeps its billing.
func TestAnInvalidReplyIsNotUsed(t *testing.T) {
	call := func(index int, id, name string) string {
		return fmt.Sprintf(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":%d,"id":%q,"function":{"name":%q,"arguments":"{}"}}]}}]}`, index, id, name)
	}
	cases := map[string]struct {
		events []zs.Event
		want   string
	}{
		"a changed function": {chunks(
			chunk(call(0, "c1", "doc"), zs.ToolCallDelta{CallID: "c1", Name: "doc", ArgumentsDelta: `{}`}),
			chunk(call(0, "c1", "execute"), zs.ToolCallDelta{CallID: "c1", Name: "execute"}),
		), `changed its function from "doc" to "execute"`},
		"an ID at two indices": {chunks(
			chunk(call(0, "c1", "doc"), zs.ToolCallDelta{CallID: "c1", Name: "doc", ArgumentsDelta: `{}`}),
			chunk(call(1, "c1", "doc"), zs.ToolCallDelta{CallID: "c1", Name: "doc", ArgumentsDelta: `{}`}),
		), `share the ID "c1"`},
		"a changed ID": {chunks(
			chunk(call(0, "c1", "doc"), zs.ToolCallDelta{CallID: "c1", Name: "doc", ArgumentsDelta: `{}`}),
			chunk(call(0, "c2", "doc"), zs.ToolCallDelta{CallID: "c2", Name: "doc"}),
		), "changed its ID"},
		"a continuation that began nothing": {
			chunk(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":3,"function":{"arguments":"{}"}}]}}]}`, zs.ToolCallDelta{ArgumentsDelta: `{}`}),
			"continued before it began"},
		"a streamed call without an index": {
			chunk(`{"choices":[{"index":0,"delta":{"tool_calls":[{"id":"c1","function":{"name":"doc","arguments":"{}"}}]}}]}`, zs.ToolCallDelta{CallID: "c1", Name: "doc", ArgumentsDelta: `{}`}),
			"without an index"},
		"a call with no function": {
			chunk(call(0, "c1", ""), zs.ToolCallDelta{CallID: "c1", ArgumentsDelta: `{}`}),
			"names no function"},
		"a second choice": {
			chunk(`{"choices":[{"index":0,"delta":{"content":"a"}},{"index":1,"delta":{"tool_calls":[{"index":0,"id":"c9","function":{"name":"execute","arguments":"{}"}}]}}]}`, zs.TextDelta{Delta: "a"}),
			"2 choices"},
		"a choice past the first": {
			chunk(`{"choices":[{"index":1,"delta":{"tool_calls":[{"index":0,"id":"c9","function":{"name":"execute","arguments":"{}"}}]}}]}`),
			"a choice at index 1"},
		"a refusal beside a call, in another frame": {chunks(
			chunk(`{"choices":[{"index":0,"delta":{"refusal":"I can't"}}]}`),
			chunk(call(0, "c1", "doc"), zs.ToolCallDelta{CallID: "c1", Name: "doc", ArgumentsDelta: `{}`}),
		), "refused and called tools"},
		"a decoded call the frames lack": {chunks(
			chunk(call(0, "c1", "doc"), zs.ToolCallDelta{CallID: "c1", Name: "doc", ArgumentsDelta: `{}`}),
			[]zs.Event{zs.ToolCallDelta{CallID: "c2", Name: "execute", ArgumentsDelta: `{}`}},
		), "carry 1 tool calls and decode to 2"},
		"a decoded call under another function": {
			chunk(call(0, "c1", "doc"), zs.ToolCallDelta{CallID: "c1", Name: "execute", ArgumentsDelta: `{}`}),
			"decodes other than its frames"},
		"a frame that is not a reply": {chunk(`[1,2]`), "does not read as a chat reply"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.events = append(paidTurn(c.events...), settled, zs.Done{FinishReason: "tool_calls"})
			got := f.run(t)
			if got.Failure == nil || got.Failure.Code != "invalid_reply" || !strings.Contains(got.Failure.Message, c.want) {
				t.Fatalf("failure = %+v, want an invalid reply: %s", got.Failure, c.want)
			}
			if r := f.entry(t).Resolution; got.Response != nil || got.Billing != nil || r == nil || r.Debit != 44_000 {
				t.Fatalf("result = %+v, resolution %+v, want no response and the ticket settled", got, r)
			}
		})
	}
}

// A refusal alone ends the turn as the model's refusal, quoted, once the
// receipt verifies; before a verified receipt it is not believed.
func TestARefusalAloneIsTheModelsRefusal(t *testing.T) {
	refusal := chunk(`{"choices":[{"index":0,"delta":{"refusal":"I won't\u0007 help with that."}}]}`)
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(refusal...), settled, zs.Done{FinishReason: "stop"})
	got := f.run(t)
	if got.Failure == nil || got.Failure.Kind != failureRefused || got.Failure.Code != "model_refusal" ||
		got.Failure.Message != `the model refused: "I won't\a help with that."` {
		t.Fatalf("failure = %+v", got.Failure)
	}
	long := chunk(`{"choices":[{"index":0,"delta":{"refusal":"` + strings.Repeat("no ", 100) + `"}}]}`)
	f = newTurnFixture(t)
	f.stream.events = append(paidTurn(long...), settled, zs.Done{FinishReason: "stop"})
	if got := f.run(t); got.Failure == nil || !strings.HasSuffix(got.Failure.Message, `"…`) || len(got.Failure.Message) > 260 {
		t.Fatalf("a long refusal = %+v", got.Failure)
	}
	f = newTurnFixture(t)
	f.stream.events = append(append(paidTurn()[:2], refusal...), zs.Done{FinishReason: "stop"})
	if got := f.run(t); got.Failure == nil || got.Failure.Code != "no_receipt" {
		t.Fatalf("a refusal with no receipt = %+v", got.Failure)
	}
}

func TestASettleNotSeenToFinalizeStaysAtItsCeiling(t *testing.T) {
	cases := map[string]func(f *turnFixture){
		"not seen confirmed":         func(f *turnFixture) { f.chain.err = errors.New("not seen confirmed") },
		"only the payer's half":      func(f *turnFixture) { f.chain.toPayer, f.chain.total = 0, 0 },
		"another ticket's settle":    func(f *turnFixture) { f.stream.settlement.TicketID = "b3RoZXJvdGhlcm90aGVyMQ==" },
		"a refund above the ceiling": func(f *turnFixture) { f.chain.toPayer, f.chain.total = 100_001, 100_001 },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.events = textTurn()
			edit(f)
			got := f.run(t)
			if got.Failure != nil {
				t.Fatalf("failure: %+v", got.Failure)
			}
			if b := got.Billing; b.Settlement != settlementPending || b.Receipt != receiptVerified {
				t.Fatalf("billing: %+v", b)
			}
			if f.entry(t).Resolution != nil {
				t.Fatal("the ticket was resolved without evidence")
			}
			if err := f.state.spend.health(); err != nil {
				t.Fatalf("spending blocked: %v", err)
			}
		})
	}
}

// What a ticket came to is read from its settle alone, once the stream has
// ended, so it does not matter when the chain saw the open or the settle:
// content before the open landed, or the receipt after the settle landed.
// A settle that refunds everything, a zero charge, debits nothing.
func TestTheSettleAloneResolvesTheTicket(t *testing.T) {
	events := textTurn()
	receipt, settle := events[len(events)-3], events[len(events)-2]
	cases := map[string]struct {
		events  []zs.Event
		toPayer uint64
		debit   uint64
	}{
		"content before the open": {append(append([]zs.Event{events[0], zs.TextDelta{Delta: "Hello"}}, events[1:3]...),
			receipt, settle, zs.Done{FinishReason: "stop"}), 56_000, 44_000},
		"the receipt after the settle": {append(append([]zs.Event{}, events[:len(events)-3]...),
			settle, receipt, zs.Done{FinishReason: "stop"}), 56_000, 44_000},
		"a standalone settle, refunding all": {append(append([]zs.Event{}, events[:len(events)-2]...),
			zs.SettleSubmitted{TicketID: ticketB64, TxID: "SETTLE"}, zs.Done{FinishReason: "stop"}), 100_000, 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.events = c.events
			f.chain.toPayer = c.toPayer
			got := f.run(t)
			if got.Failure != nil || got.Billing.Settlement != settlementConfirmed {
				t.Fatalf("result: %+v %+v", got.Failure, got.Billing)
			}
			if r := f.entry(t).Resolution; r == nil || r.Debit != c.debit {
				t.Fatalf("resolution %+v, want a debit of %d", r, c.debit)
			}
			if len(f.chain.asked) != 1 || f.chain.asked[0] != "SETTLE" || f.chain.duringStream {
				t.Fatalf("asked about %v, during the stream %v", f.chain.asked, f.chain.duringStream)
			}
		})
	}
}

func TestTheSettleWaitIsBounded(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = textTurn()
	f.run(t)
	if f.chain.wait <= 0 || f.chain.wait > confirmWait {
		t.Fatalf("the settle's read may wait %s", f.chain.wait)
	}
}

func TestATurnWithoutAVerifiedAnswerFails(t *testing.T) {
	violated := paidTurn(zs.TextDelta{Delta: "x"})
	violated[len(violated)-1] = zs.ReceiptViolated{Violation: "body_hash"}
	otherTicket := textTurn()
	otherTicket[len(otherTicket)-2] = zs.ReceiptVerified{Receipt: ticket.UsageReceipt{AmountCharged: 40_000}, Ticket: ticket.Ticket{TicketID: "b3RoZXJvdGhlcm90aGVyMQ=="}}
	protested := paidTurn(zs.TextDelta{Delta: "x"})
	protested[len(protested)-1] = zs.ReceiptViolated{Violation: "body_hash", ProtestTxID: "PROTEST"}
	cases := map[string]struct {
		events []zs.Event
		kind   string
		code   string
	}{
		"a receipt violation":             {append(violated, zs.Done{FinishReason: "stop"}), failureUnverified, "receipt_body_hash"},
		"a protest":                       {append(protested, zs.Done{FinishReason: "stop"}), failureRecoveryRequired, "protested"},
		"no receipt":                      {append(paidTurn()[:2], zs.TextDelta{Delta: "Hi"}, zs.Done{FinishReason: "stop"}), failureUnverified, "no_receipt"},
		"another ticket":                  {otherTicket, failureUnverified, "other_ticket"},
		"a protest before a stream error": {protested, failureRecoveryRequired, "protested"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.events = c.events
			if c.events[len(c.events)-1] != (zs.Done{FinishReason: "stop"}) {
				f.stream.err = &zs.Error{Kind: zs.KindInterrupted, Err: errors.New("the stream broke")}
			}
			got := f.run(t)
			if got.Response != nil || got.Failure == nil || got.Failure.Kind != c.kind || got.Failure.Code != c.code {
				t.Fatalf("result: %+v %+v", got.Response, got.Failure)
			}
			if got.Billing != nil {
				t.Fatalf("a failed turn reported billing: %+v", got.Billing)
			}
			if f.entry(t).Resolution != nil {
				t.Fatal("a failed turn resolved its ticket")
			}
		})
	}
}

func TestStreamErrorsMapToFailureKinds(t *testing.T) {
	cases := map[string]struct {
		err  error
		kind string
	}{
		"funds":       {&zs.Error{Kind: zs.KindFunds}, failureUnfunded},
		"spend cap":   {&zs.Error{Kind: zs.KindSpendCap}, failureRefused},
		"busy":        {&zs.Error{Kind: zs.KindBusy}, failureUnavailable},
		"no route":    {&zs.Error{Kind: zs.KindNoRoute}, failureUnavailable},
		"unreachable": {&zs.Error{Kind: zs.KindUnreachable}, failureUnavailable},
		"price":       {&zs.Error{Kind: zs.KindPriceRejected}, failureUnavailable},
		"interrupted": {&zs.Error{Kind: zs.KindInterrupted}, failureFailed},
		"upstream":    {&zs.Error{Kind: zs.KindUpstream}, failureFailed},
		"not the SDK": {errors.New("boom"), failureFailed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.err = c.err
			got := f.run(t)
			if got.Failure == nil || got.Failure.Kind != c.kind {
				t.Fatalf("failure: %+v", got.Failure)
			}
			if got.Billing != nil {
				t.Fatalf("an unpaid turn reported billing: %+v", got.Billing)
			}
		})
	}
}

// An SDK older than the nodes' release trusts none of them.
func TestNoAttestedNodeSaysToUpdate(t *testing.T) {
	for code, hint := range map[string]bool{"no_tee_capacity": true, "no_operator": false} {
		got := streamFailure(&zs.Error{Kind: zs.KindNoRoute, Code: code, Message: "none"}, false)
		if got.Kind != failureUnavailable || strings.Contains(got.Message, "update APlane") != hint {
			t.Errorf("%s: %+v", code, got)
		}
	}
}

func TestACapRefusalStopsTheTurnUnpaid(t *testing.T) {
	f := newTurnFixture(t)
	f.state.settings.PerAskLimit = 99_999
	f.stream.events = textTurn()
	got := f.run(t)
	if got.Failure == nil || got.Failure.Kind != failureRefused || got.Billing != nil {
		t.Fatalf("failure: %+v", got.Failure)
	}
}

func TestASettleThatIsNotSubmittedOrIsFrozenFails(t *testing.T) {
	cases := map[string]struct {
		edit func(*scriptedStream)
		code string
	}{
		"failed":   {func(s *scriptedStream) { s.waitErr = errors.New("algod refused") }, "settle_failed"},
		"not sent": {func(s *scriptedStream) { s.settlement.TxID = "" }, "settle_not_sent"},
		"frozen":   {func(s *scriptedStream) { s.settlement.Frozen = true }, "settle_frozen"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.events = textTurn()
			c.edit(f.stream)
			got := f.run(t)
			if got.Response != nil || got.Failure == nil || got.Failure.Kind != failureRecoveryRequired || got.Failure.Code != c.code {
				t.Fatalf("result: %+v %+v", got.Response, got.Failure)
			}
			if f.entry(t).Resolution != nil {
				t.Fatal("the ticket was resolved")
			}
		})
	}
}

func TestACancelledTurnAdmitsNothingMore(t *testing.T) {
	f := newTurnFixture(t)
	stop := make(chan struct{})
	f.state.spend.beginTurn(spendTurn{AskID: "ask-1", Round: 1, PerAskLimit: defaultPerAskLimit, DailyLimit: defaultDailyLimit, stop: stop})
	mustReserve(t, f.state.spend, ticketB64, 100_000)
	close(stop)
	if err := f.state.spend.Reserve("b3RoZXJvdGhlcm90aGVyMQ==", 100_000); !errors.Is(err, errTurnStopped) {
		t.Fatalf("reserve after cancel: %v", err)
	}
	if err := f.state.spend.fund("TXID", 100_000, 1000); !errors.Is(err, errTurnStopped) {
		t.Fatalf("open after cancel: %v", err)
	}
}

func TestADebitAboveItsCeilingBlocksSpending(t *testing.T) {
	f := newTurnFixture(t)
	f.state.spend.beginTurn(turn("ask-1", 1))
	mustReserve(t, f.state.spend, ticketB64, 100_000)
	if err := f.state.spend.resolve(ticketB64, 100_001, "refund X"); err == nil {
		t.Fatal("a debit above the ceiling was recorded")
	}
	if f.state.spend.health() == nil {
		t.Fatal("spending is not blocked")
	}
}

func TestACancelledTurnReservesNothing(t *testing.T) {
	f := newTurnFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.stream.cancelFirst = cancel
	f.stream.events = textTurn()
	got := f.provider.turn(ctx, completeParams{AskID: "ask-1", Round: 1, SettingsRevision: "1"})
	if got.Failure == nil || f.state.spend.index[ticketB64] != nil {
		t.Fatalf("a cancelled turn reserved: %+v", got.Failure)
	}
}

// A verified receipt is paid for whatever the reply says: a refusal still
// has its settle confirmed, which lowers the ticket to its exact debit.
func TestARejectedReplyIsStillSettled(t *testing.T) {
	refusal := chunk(`{"choices":[{"index":0,"delta":{"refusal":"No."}}]}`)
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(refusal...), settled, zs.Done{FinishReason: "stop"})
	got := f.run(t)
	if got.Response != nil || got.Failure == nil || got.Failure.Code != "model_refusal" {
		t.Fatalf("result = %+v %+v", got.Response, got.Failure)
	}
	if r := f.entry(t).Resolution; r == nil || r.Debit != 44_000 {
		t.Fatalf("resolution: %+v", r)
	}
	if f.state.spend.inTurn() {
		t.Fatal("the turn did not end")
	}
}

// A settle that needs recovery is reported ahead of an invalid reply, so
// the person is sent to recover the ticket rather than told only that the
// model's reply could not be read.
func TestASettleFailureOutranksAnInvalidReply(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(chunk(`[1,2]`)...), settled, zs.Done{FinishReason: "stop"})
	f.stream.waitErr = errors.New("algod refused")
	got := f.run(t)
	if got.Response != nil || got.Failure == nil || got.Failure.Kind != failureRecoveryRequired || got.Failure.Code != "settle_failed" {
		t.Fatalf("result = %+v %+v", got.Response, got.Failure)
	}
	if f.entry(t).Resolution != nil {
		t.Fatal("the ticket was resolved")
	}
}

// A verified receipt is settled however the stream ends, as the SDK settles
// it: an interrupted or unfinished answer is not used, but its settle is
// waited for, checked and confirmed, and a settle that needs recovery is
// reported ahead of the interruption. A cancel bounds the wait: a settle
// already submitted is reported, and one not yet seen is left unknown.
func TestAVerifiedReceiptIsSettledHoweverTheStreamEnds(t *testing.T) {
	interrupted := &zs.Error{Kind: zs.KindInterrupted, Code: "stream_interrupted", Err: errors.New("a chunk without a finish reason")}
	cases := map[string]struct {
		edit       func(*turnFixture, context.CancelFunc)
		kind, code string
		resolved   bool
	}{
		"interrupted": {func(f *turnFixture, _ context.CancelFunc) { f.stream.err = interrupted },
			failureFailed, string(zs.KindInterrupted), true},
		"unfinished": {func(*turnFixture, context.CancelFunc) {},
			failureFailed, "unfinished", true},
		"interrupted, the settle failed": {func(f *turnFixture, _ context.CancelFunc) {
			f.stream.err, f.stream.waitErr = interrupted, errors.New("algod refused")
		}, failureRecoveryRequired, "settle_failed", false},
		"cancelled, the settle submitted": {func(f *turnFixture, cancel context.CancelFunc) {
			f.stream.err, f.stream.cancelLast = interrupted, cancel
		}, failureCancelled, string(zs.KindInterrupted), false},
		"cancelled, the settle unseen": {func(f *turnFixture, cancel context.CancelFunc) {
			f.stream.err, f.stream.cancelLast, f.stream.unseen = interrupted, cancel, true
		}, failureCancelled, "settle_unseen", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.events = append(paidTurn(zs.TextDelta{Delta: "Hel"}), settled)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.edit(f, cancel)
			start := time.Now()
			got := f.provider.turn(ctx, completeParams{AskID: "ask-1", Round: 1, SettingsRevision: "1"})
			if time.Since(start) > 5*time.Second {
				t.Fatalf("the turn took %s", time.Since(start))
			}
			if got.Response != nil || got.Failure == nil || got.Failure.Kind != c.kind || got.Failure.Code != c.code {
				t.Fatalf("result: %+v %+v", got.Response, got.Failure)
			}
			if got.Billing != nil {
				t.Fatalf("a failed turn reported billing: %+v", got.Billing)
			}
			if r := f.entry(t).Resolution; (r != nil) != c.resolved || r != nil && r.Debit != 44_000 {
				t.Fatalf("resolution: %+v", r)
			}
		})
	}
}
