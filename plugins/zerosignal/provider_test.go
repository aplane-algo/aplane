// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"math"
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
	// cancelFirst, when set, cancels the turn before any event plays.
	cancelFirst context.CancelFunc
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

func (s *scriptedStream) Wait(context.Context) (zs.Settlement, error) {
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

func TestToolCallsAreAssembledFromTheirDeltas(t *testing.T) {
	f := newTurnFixture(t)
	f.stream.events = append(paidTurn(
		zs.ToolCallDelta{CallID: "c1", Name: "balance", ArgumentsDelta: `{"acc`},
		zs.ToolCallDelta{CallID: "c2", Name: "assets", ArgumentsDelta: `{}`},
		zs.ToolCallDelta{CallID: "c1", ArgumentsDelta: `ount":"alice"}`},
	), settled, zs.Done{FinishReason: "tool_calls"})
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
			if b := got.Billing; b.Settlement != settlementPending || b.TotalDebit != "" || b.OperatorCharge != "40000" {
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
	unfinished := paidTurn(zs.TextDelta{Delta: "Hel"})
	cases := map[string]struct {
		events []zs.Event
		kind   string
		code   string
	}{
		"a receipt violation": {append(violated, zs.Done{FinishReason: "stop"}), failureUnverified, "receipt_body_hash"},
		"a protest":           {append(protested, zs.Done{FinishReason: "stop"}), failureRecoveryRequired, "protested"},
		"no receipt":          {append(paidTurn()[:2], zs.TextDelta{Delta: "Hi"}, zs.Done{FinishReason: "stop"}), failureUnverified, "no_receipt"},
		"another ticket":      {otherTicket, failureUnverified, "other_ticket"},
		"no finish":           {unfinished, failureFailed, "unfinished"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTurnFixture(t)
			f.stream.events = c.events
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
