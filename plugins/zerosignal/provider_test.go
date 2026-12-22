// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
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
	if s.unseen {
		<-ctx.Done()
		return zs.Settlement{}, ctx.Err()
	}
	return s.settlement, s.waitErr
}

// fakeChain answers box reads from the live box and a script of what each
// read finds: "open", "frozen", "gone" or "err". The last entry repeats,
// and each read moves the clock on by step.
type fakeChain struct {
	mu     sync.Mutex
	clock  time.Time
	step   time.Duration
	record escrow.TicketRecord
	script []string
	readAt []time.Time
}

func (c *fakeChain) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.clock
}

func (c *fakeChain) ReadTicketBox(context.Context, []byte) (*escrow.TicketRecord, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clock = c.clock.Add(c.step)
	c.readAt = append(c.readAt, c.clock)
	state := c.script[0]
	if len(c.script) > 1 {
		c.script = c.script[1:]
	}
	record := c.record
	switch state {
	case "gone":
		return nil, nil
	case "err":
		return nil, errors.New("algod down")
	case "frozen":
		record.Status = escrow.StatusFrozen
	}
	return &record, nil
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
	f.chain = &fakeChain{
		clock: turnStart,
		step:  time.Second,
		record: escrow.TicketRecord{PayerAddr: state.settings.Payer, MaxPrice: 100_000, FeeBps: 1000,
			Status: escrow.StatusOpen, ExpiresAt: uint64(turnStart.Add(10 * time.Minute).Unix())},
		// The snapshot at the first content, then the settle's polls.
		script: []string{"open", "open", "gone"},
	}
	state.spend.now = f.chain.now
	f.stream = &scriptedStream{guard: state.spend, settlement: zs.Settlement{TicketID: ticketB64, TxID: "SETTLE", NetworkFees: 2000}}
	f.provider = &provider{
		state: state,
		stream: func(ctx context.Context, req zs.Request) modelStream {
			f.stream.ctx, f.request = ctx, req
			return f.stream
		},
		chain: f.chain,
		now:   f.chain.now,
		poll:  time.Millisecond,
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
	want := providerBilling{Asset: "USDC", Decimals: 6, Reserved: "100000", OperatorCharge: "40000", TotalDebit: "44000",
		Receipt: receiptVerified, Settlement: settlementConfirmed, NetworkFee: &providerAmount{Asset: "ALGO", Decimals: 6, Amount: "5000"}}
	gotJSON, _ := json.Marshal(got.Billing)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("billing: %s, want %s", gotJSON, wantJSON)
	}
	if r := f.entry(t).Resolution; r == nil || r.Debit != 44_000 || r.Evidence != "settle SETTLE" {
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
			if got.Response != nil || got.Failure.Billing == nil || got.Failure.Billing.OperatorCharge != "40000" {
				t.Fatalf("result = %+v, billing %+v, want no response and the billing kept", got, got.Failure.Billing)
			}
		})
	}
}

// A refusal alone ends the turn as the model's refusal, quoted, once the
// receipt verifies, with its billing; before a verified receipt it is not
// believed.
func TestARefusalAloneIsTheModelsRefusal(t *testing.T) {
	refusal := chunk(`{"choices":[{"index":0,"delta":{"refusal":"I won't\u0007 help with that."}}]}`)
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(refusal...), settled, zs.Done{FinishReason: "stop"})
	got := f.run(t)
	if got.Failure == nil || got.Failure.Kind != failureRefused || got.Failure.Code != "model_refusal" ||
		got.Failure.Message != `the model refused: "I won't\a help with that."` || got.Failure.Billing == nil {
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

func TestASettleNotSeenToLandStaysAtItsCeiling(t *testing.T) {
	cases := map[string]func(f *turnFixture){
		"the box stays": func(f *turnFixture) { f.chain.script = []string{"open"} },
		"the box goes after expiry": func(f *turnFixture) {
			f.chain.step, f.chain.script = 9*time.Minute, []string{"open", "gone"}
		},
		"no fee snapshot":               func(f *turnFixture) { f.chain.script = []string{"err", "err", "gone"} },
		"box reads fail":                func(f *turnFixture) { f.chain.script = []string{"open", "err"} },
		"the box was seen frozen":       func(f *turnFixture) { f.chain.script = []string{"open", "frozen", "gone"} },
		"frozen at the snapshot":        func(f *turnFixture) { f.chain.script = []string{"frozen", "gone"} },
		"a box for another payer":       func(f *turnFixture) { f.chain.record.PayerAddr = "SOMEONE" },
		"a box with a fee out of range": func(f *turnFixture) { f.chain.record.FeeBps = maxFeeBps + 1 },
		"a box with no usable expiry":   func(f *turnFixture) { f.chain.record.ExpiresAt = math.MaxInt64 + 1 },
		"a standalone settle": func(f *turnFixture) {
			standalone := settled
			standalone.Atomic = false
			f.stream.events = append(paidTurn(zs.TextDelta{Delta: "Hi"}), standalone, zs.Done{FinishReason: "stop"})
		},
		"no settle event": func(f *turnFixture) {
			f.stream.events = append(paidTurn(zs.TextDelta{Delta: "Hi"}), zs.Done{FinishReason: "stop"})
		},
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
			// The debit at the receipt is reported once the fee rates are known.
			wantDebit := "44000"
			if slices.Contains([]string{"no fee snapshot", "frozen at the snapshot", "a box for another payer", "a box with a fee out of range"}, name) {
				wantDebit = ""
			}
			if b := got.Billing; b.Settlement != settlementPending || b.TotalDebit != wantDebit || b.OperatorCharge != "40000" {
				t.Fatalf("billing: %+v", b)
			}
			if f.entry(t).Resolution != nil {
				t.Fatal("the ticket was resolved without evidence")
			}
		})
	}
}

func TestTheSnapshotIsReadAgainAtTheReceipt(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = textTurn()
	f.chain.script = []string{"err", "open", "open", "gone"}
	got := f.run(t)
	if got.Failure != nil || got.Billing.Settlement != settlementConfirmed || got.Billing.TotalDebit != "44000" {
		t.Fatalf("result: %+v %+v", got.Failure, got.Billing)
	}
}

func TestTheSettleWaitIsBounded(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = textTurn()
	f.chain.script = []string{"open"}
	f.run(t)
	reads := f.chain.readAt
	if last := reads[len(reads)-1]; last.Sub(turnStart) > confirmWait+3*time.Second {
		t.Fatalf("kept reading the box until %s", last.Sub(turnStart))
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
			if b := got.Failure.Billing; b == nil || b.Reserved != "100000" || b.Settlement != "" || b.TotalDebit != "" {
				t.Fatalf("billing: %+v", b)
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
			if got.Failure.Billing != nil {
				t.Fatalf("an unpaid turn reported billing: %+v", got.Failure.Billing)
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
	if got.Failure == nil || got.Failure.Kind != failureRefused || got.Failure.Billing != nil {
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
			if b := got.Failure.Billing; b == nil || b.OperatorCharge != "40000" || b.TotalDebit != "" || b.Settlement != "" {
				t.Fatalf("billing: %+v", b)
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

func TestSettledDebit(t *testing.T) {
	for _, c := range []struct{ charged, feeBps, discountBps, want uint64 }{
		{102_803, 1000, 0, 113_083},
		{40_000, 1000, 0, 44_000},
		{40_000, 1000, 5000, 42_000},
		{9, 1000, 0, 9},
		{100, 0, 0, 100},
		{100, 2000, 0, 120},
	} {
		if got, err := settledDebit(c.charged, c.feeBps, c.discountBps); err != nil || got != c.want {
			t.Errorf("settledDebit(%d, %d, %d) = %d, %v; want %d", c.charged, c.feeBps, c.discountBps, got, err, c.want)
		}
	}
	if _, err := settledDebit(100, maxFeeBps+1, 0); err == nil {
		t.Error("a fee above the contract's maximum was accepted")
	}
	if _, err := settledDebit(^uint64(0)/1000, maxFeeBps, 0); err == nil {
		t.Error("an overflowing fee was accepted")
	}
}

func TestADebitAboveItsCeilingBlocksSpending(t *testing.T) {
	f := newTurnFixture(t)
	f.state.spend.beginTurn(turn("ask-1", 1))
	mustReserve(t, f.state.spend, ticketB64, 100_000)
	f.state.spend.Settle(ticketB64, 100_000)
	if _, err := f.state.spend.resolveSettled(ticketB64, 1000, 0, "settle X"); err == nil {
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
// has its settle confirmed, reports the open's and the settle's fees and
// the exact debit, and lowers the ticket to that debit.
func TestARejectedReplyIsStillSettled(t *testing.T) {
	refusal := chunk(`{"choices":[{"index":0,"delta":{"refusal":"No."}}]}`)
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(refusal...), settled, zs.Done{FinishReason: "stop"})
	got := f.run(t)
	if got.Response != nil || got.Failure == nil || got.Failure.Code != "model_refusal" {
		t.Fatalf("result = %+v %+v", got.Response, got.Failure)
	}
	want := providerBilling{Asset: "USDC", Decimals: 6, Reserved: "100000", OperatorCharge: "40000", TotalDebit: "44000",
		Receipt: receiptVerified, Settlement: settlementConfirmed, NetworkFee: &providerAmount{Asset: "ALGO", Decimals: 6, Amount: "5000"}}
	gotJSON, _ := json.Marshal(got.Failure.Billing)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("billing: %s, want %s", gotJSON, wantJSON)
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
	if b := got.Failure.Billing; b == nil || b.OperatorCharge != "40000" || b.TotalDebit != "" {
		t.Fatalf("billing: %+v", b)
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
	full := `{"asset":"USDC","decimals":6,"reserved":"100000","operator_charge":"40000","total_debit":"44000","receipt":"verified","settlement":"confirmed","network_fee":{"asset":"ALGO","decimals":6,"amount":"5000"}}`
	cases := map[string]struct {
		edit       func(*turnFixture, context.CancelFunc)
		kind, code string
		billing    string
		resolved   bool
	}{
		"interrupted": {func(f *turnFixture, _ context.CancelFunc) { f.stream.err = interrupted },
			failureFailed, string(zs.KindInterrupted), full, true},
		"unfinished": {func(*turnFixture, context.CancelFunc) {},
			failureFailed, "unfinished", full, true},
		"interrupted, the settle failed": {func(f *turnFixture, _ context.CancelFunc) {
			f.stream.err, f.stream.waitErr = interrupted, errors.New("algod refused")
		}, failureRecoveryRequired, "settle_failed",
			`{"asset":"USDC","decimals":6,"reserved":"100000","operator_charge":"40000","receipt":"verified","network_fee":{"asset":"ALGO","decimals":6,"amount":"5000"}}`, false},
		"cancelled, the settle submitted": {func(f *turnFixture, cancel context.CancelFunc) {
			f.stream.err, f.stream.cancelLast = interrupted, cancel
		}, failureCancelled, string(zs.KindInterrupted),
			`{"asset":"USDC","decimals":6,"reserved":"100000","operator_charge":"40000","total_debit":"44000","receipt":"verified","settlement":"pending","network_fee":{"asset":"ALGO","decimals":6,"amount":"5000"}}`, false},
		"cancelled, the settle unseen": {func(f *turnFixture, cancel context.CancelFunc) {
			f.stream.err, f.stream.cancelLast, f.stream.unseen = interrupted, cancel, true
		}, failureCancelled, "settle_unseen",
			`{"asset":"USDC","decimals":6,"reserved":"100000","operator_charge":"40000","receipt":"verified","network_fee":{"asset":"ALGO","decimals":6,"amount":"3000"}}`, false},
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
			if b, _ := json.Marshal(got.Failure.Billing); string(b) != c.billing {
				t.Fatalf("billing: %s, want %s", b, c.billing)
			}
			if r := f.entry(t).Resolution; (r != nil) != c.resolved || r != nil && r.Debit != 44_000 {
				t.Fatalf("resolution: %+v", r)
			}
		})
	}
}
