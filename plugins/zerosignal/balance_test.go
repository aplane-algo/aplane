// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The status reports what today's asks count against the daily cap, from
// the ledger, and the payer's USDC, read from mainnet at most once a
// minute; a payer whose USDC cannot be read has no balance, and one with
// none, or frozen, has 0.
func TestProviderStatusReportsTheBalanceAndTodaysSpend(t *testing.T) {
	srv := settingsServer(t)
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	srv.state.spend.now = clock.now
	usdc := uint64(2_500_000)
	chain := &stubChain{payer: srv.state.settings.Payer, view: readyPayer()}
	chain.view.Account.USDC = &usdc
	reads := 0
	srv.openChain = func(context.Context, string) (payerChain, error) {
		reads++
		return chain, nil
	}
	srv.state.spend.beginTurn(spendTurn{AskID: "ask-1", Round: 1, PerAskLimit: defaultPerAskLimit, DailyLimit: defaultDailyLimit})
	if err := srv.state.spend.Reserve("ticket-1", 120_000); err != nil {
		t.Fatal(err)
	}
	srv.state.spend.endTurn()

	status := srv.providerStatus()
	if status.Payer.Balance != "2500000" || status.Payer.SpentToday != "120000" || reads != 1 {
		t.Fatalf("payer = %+v after %d reads, want the USDC and the ticket's ceiling", status.Payer, reads)
	}
	usdc = 1_000_000
	clock.set(at("2026-12-14T10:00:59Z"))
	if status := srv.providerStatus(); status.Payer.Balance != "2500000" || reads != 1 {
		t.Fatalf("payer = %+v after %d reads, want the read of a minute ago kept", status.Payer, reads)
	}
	clock.set(at("2026-12-14T10:01:00Z"))
	if status := srv.providerStatus(); status.Payer.Balance != "1000000" || reads != 2 {
		t.Fatalf("payer = %+v after %d reads, want it read again", status.Payer, reads)
	}

	for name, account := range map[string]func(*payerAccount){
		"no USDC": func(a *payerAccount) { a.USDC = nil },
		"frozen":  func(a *payerAccount) { a.USDCFrozen = true },
	} {
		chain.view = readyPayer()
		chain.view.Account.USDC = &usdc
		account(&chain.view.Account)
		clock.set(clock.now().Add(balanceFresh))
		if status := srv.providerStatus(); status.Payer.Balance != "0" {
			t.Errorf("%s: balance = %q, want 0", name, status.Payer.Balance)
		}
	}
	chain.view.AccountErr = errors.New("algod unreachable")
	clock.set(clock.now().Add(balanceFresh))
	if status := srv.providerStatus(); status.Payer.Balance != "" {
		t.Fatalf("balance = %q, want none when the account cannot be read", status.Payer.Balance)
	}
}

// zs status says frozen USDC cannot be spent, as the status asks are shown
// reports it as a balance of 0.
func TestZSStatusSaysFrozenUSDCCannotBeSpent(t *testing.T) {
	usdc := uint64(2_500_000)
	view := readyPayer()
	view.Account.USDC, view.Account.USDCFrozen = &usdc, true
	if text := view.text(); !strings.Contains(text, "USDC:        2.50, frozen: none of it can be spent on asks") {
		t.Fatalf("status:\n%s", text)
	}
}

// zs recover on a payer zs withdraw all closed does not ask for its pool
// to be funded.
func TestRecoverOnAClosedPayer(t *testing.T) {
	r := &recovery{view: payerView{}}
	if text := r.poolText(); !strings.Contains(text, "the payer's account is closed") || strings.Contains(text, "lacks") {
		t.Fatalf("pool: %s", text)
	}
	open := &recovery{view: readyPayer()}
	if text := open.poolText(); strings.Contains(text, "closed") {
		t.Fatalf("an open payer's pool: %s", text)
	}
}

// blockingWriter holds each write until release closes.
type blockingWriter struct {
	writing chan struct{}
	release chan struct{}
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	select {
	case w.writing <- struct{}{}:
	default:
	}
	<-w.release
	return len(p), nil
}

// A cancel that lands while a turn's answer is being written waits for
// the answer: it never answers already_finished ahead of it.
func TestACancelNeverOvertakesTheTurnsAnswer(t *testing.T) {
	srv := settingsServer(t)
	srv.openChain = noNetwork
	srv.openProvider = noClient
	out := &blockingWriter{writing: make(chan struct{}, 1), release: make(chan struct{})}
	srv.writer = bufio.NewWriter(out)
	if _, ok := srv.startComplete([]byte(`1`), completeParams{AskID: "ask-1", Round: 1, SettingsRevision: "1"}); !ok {
		t.Fatal("the turn did not start")
	}
	<-out.writing
	answered := make(chan string)
	go func() { answered <- srv.cancelRunning(&cancelCompleteParams{AskID: "ask-1", Round: 1}, time.Second) }()
	select {
	case status := <-answered:
		t.Fatalf("the cancel answered %q while the turn's answer was still being written", status)
	case <-time.After(100 * time.Millisecond):
	}
	close(out.release)
	if status := <-answered; status != cancelAlreadyFinished {
		t.Fatalf("cancel = %q, want already_finished once the answer is out", status)
	}
	srv.turns.Wait()
}

// A paid turn's end has the next status read the balance again, however
// recent the last read.
func TestAPaidTurnRefreshesTheBalance(t *testing.T) {
	srv := settingsServer(t)
	reads := 0
	srv.openChain = func(context.Context, string) (payerChain, error) {
		reads++
		return &stubChain{payer: srv.state.settings.Payer, view: readyPayer()}, nil
	}
	srv.providerStatus()
	srv.providerStatus()
	if reads != 1 {
		t.Fatalf("%d reads, want the second status to use the first", reads)
	}
	for _, unpaid := range []completeResult{{}, {Failure: &providerFailure{Kind: failureUnavailable}}} {
		if paid(unpaid) {
			t.Fatalf("paid(%+v) = true", unpaid)
		}
	}
	turn := completeResult{Failure: &providerFailure{Kind: failureCancelled, Billing: &providerBilling{Reserved: "1000"}}}
	if !paid(turn) || !paid(completeResult{Billing: &providerBilling{OperatorCharge: "10"}}) {
		t.Fatal("a turn that reserved or was charged is not paid")
	}
	srv.balanceStale.Store(true)
	srv.providerStatus()
	if reads != 2 {
		t.Fatalf("%d reads, want the balance read again after a paid turn", reads)
	}
}

// Answering a paid turn writes its answer, ends the turn, and has the next
// status read the balance again; an unpaid one leaves the balance read.
func TestAnsweringAPaidTurnMarksTheBalanceStale(t *testing.T) {
	for name, tc := range map[string]struct {
		result completeResult
		stale  bool
	}{
		"paid":   {completeResult{Billing: &providerBilling{Reserved: "1000"}}, true},
		"unpaid": {completeResult{Failure: &providerFailure{Kind: failureUnavailable}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := settingsServer(t)
			var out strings.Builder
			srv.writer = bufio.NewWriter(&out)
			turn := &runningTurn{askID: "ask-1", round: 1, done: make(chan struct{})}
			srv.running = turn
			srv.answerTurn([]byte(`7`), turn, tc.result)
			if srv.running != nil || !strings.Contains(out.String(), `"id":7`) || srv.balanceStale.Load() != tc.stale {
				t.Fatalf("running %v, wrote %q, stale %v", srv.running, out.String(), srv.balanceStale.Load())
			}
			<-turn.done
		})
	}
}
