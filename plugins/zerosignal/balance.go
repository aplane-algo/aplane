// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"strconv"
	"time"
)

// balanceFresh is how long providerStatus keeps a read of the payer's
// balance, so a chat's status before each turn reads mainnet at most once
// a minute; balanceReadWait bounds a read, which holds up the status.
const (
	balanceFresh    = time.Minute
	balanceReadWait = 5 * time.Second
)

// readBalance is the payer's balance as read at a time: its amount, empty
// when it could not be read.
type readBalance struct {
	amount string
	at     time.Time
}

// providerStatus is the status the host binds an ask's consent to, with
// what the payer has spent today, the figure the daily cap is checked
// against, and its balance.
func (s *server) providerStatus() providerStatus {
	status := s.state.settings.status()
	status.Payer.SpentToday = strconv.FormatUint(s.state.spend.summary().DayUsed, 10)
	status.Payer.Balance = s.payerBalance()
	return status
}

// payerBalance is the payer's USDC, which pays for its asks, as last read
// from mainnet: read again, bounded, once the last read is balanceFresh
// old or a paid turn has ended since, and empty when it could not be read.
// Frozen USDC, or none, is 0: it cannot be spent.
func (s *server) payerBalance() string {
	now := s.state.spend.now()
	stale := s.balanceStale.Swap(false)
	if !stale && !s.balance.at.IsZero() && now.Sub(s.balance.at) < balanceFresh {
		return s.balance.amount
	}
	s.balance = readBalance{at: now}
	ctx, cancel := context.WithTimeout(context.Background(), balanceReadWait)
	defer cancel()
	chain, err := s.openChain(ctx, s.state.settings.Payer)
	if err != nil {
		return ""
	}
	account, err := chain.account(ctx)
	switch {
	case err != nil:
	case account.USDC == nil || account.USDCFrozen:
		s.balance.amount = "0"
	default:
		s.balance.amount = strconv.FormatUint(*account.USDC, 10)
	}
	return s.balance.amount
}

// paid reports a turn whose billing says it reserved or was charged
// something, which moves the payer's USDC.
func paid(result completeResult) bool {
	billing := result.Billing
	if result.Failure != nil {
		billing = result.Failure.Billing
	}
	return billing != nil && (billing.Reserved != "" || billing.OperatorCharge != "")
}
