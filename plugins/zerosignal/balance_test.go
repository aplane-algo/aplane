// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"testing"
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
