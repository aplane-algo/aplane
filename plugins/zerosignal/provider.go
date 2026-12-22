// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/TxnLab/zerosignal/go/zs"
)

const (
	journalFile   = "journal"
	collateralDir = "collateral"
	// settleWait bounds Stream.Wait, which reports the settle's submission.
	settleWait = 60 * time.Second
	// confirmWait bounds the wait for a submitted settle to land.
	confirmWait = 20 * time.Second
)

// settleChain reads what a settle did: the payer's chain, or a test's.
type settleChain interface {
	// settled waits for the settle txID to be confirmed and returns the
	// USDC its escrow inner transfers paid the payer, and paid in all.
	settled(ctx context.Context, txID string) (toPayer, total uint64, err error)
}

// provider runs model turns through the ZeroSignal SDK, paying from the
// payer under the spend guard.
type provider struct {
	state  *pluginState
	stream func(ctx context.Context, req zs.Request) modelStream
	chain  settleChain
	// journal is the SDK's ticket journal, which the client holds open.
	journal zs.TicketJournal
	// close waits for the SDK's escrow work, bounded by ctx, and stops it.
	close func(ctx context.Context)
}

// sdkLogger is where the SDK's warnings go: the plugin's stderr, which the
// host logs.
func sdkLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// openProvider builds the SDK client for the payer. It reads the chain and
// discovers nodes, bounded by ctx.
func openProvider(ctx context.Context, state *pluginState) (*provider, error) {
	journal, err := zs.OpenFileJournal(filepath.Join(state.dir, journalFile))
	if err != nil {
		return nil, fmt.Errorf("open the ticket journal: %w", err)
	}
	// The SDK may refund at once, as its client starts: the signer reads
	// the payer's holding before each refund from the start.
	holdings, err := openChain(ctx, state.settings.Payer)
	if err != nil {
		_ = journal.Close()
		return nil, fmt.Errorf("reach mainnet: %w", err)
	}
	signer := state.payerSigner()
	signer.holdings = holdings
	spendJournal := &spendJournal{inner: journal, guard: state.spend}
	client, err := zs.New(ctx, zs.Config{
		Signer:          signer,
		Network:         mainnetNetwork,
		Privacy:         zs.PrivacyRelayRequired,
		ConcurrentSlots: 1,
		Logger:          sdkLogger(),
		SpendGuard:      state.spend,
		Stores: zs.Stores{
			Journal:       spendJournal,
			CollateralDir: filepath.Join(state.dir, collateralDir),
		},
	})
	if err != nil {
		_ = journal.Close()
		return nil, err
	}
	return &provider{
		state:   state,
		stream:  func(ctx context.Context, req zs.Request) modelStream { return client.Stream(ctx, req) },
		chain:   holdings,
		journal: spendJournal,
		close: func(ctx context.Context) {
			_ = client.WaitSettles(ctx)
			client.Close()
			_ = journal.Close()
		},
	}, nil
}

// turn runs one model turn. The spend guard admits reservations and opens
// for it until it ends or ctx is cancelled.
func (p *provider) turn(ctx context.Context, params completeParams) completeResult {
	settings := p.state.settings
	body, err := chatBody(settings.Model, params.Request)
	if err != nil {
		return completeResult{Failure: &providerFailure{Kind: failureFailed, Code: "invalid_request", Message: err.Error()}}
	}
	guard := p.state.spend
	guard.beginTurn(spendTurn{
		AskID:       params.AskID,
		Round:       params.Round,
		PerAskLimit: settings.PerAskLimit,
		DailyLimit:  settings.DailyLimit,
		stop:        ctx.Done(),
	})
	defer guard.endTurn()

	stream := p.stream(ctx, zs.Request{Endpoint: zs.EndpointChatCompletions, Body: body, RequireTEE: settings.TEERequired})
	o := &turnOutcome{callsByID: map[string]*chatToolCall{}}
	for event, err := range stream.Events() {
		if err != nil {
			o.err = err
			break
		}
		o.record(event)
	}
	cancelled := ctx.Err() != nil
	if failure := o.receiptFailure(); failure != nil {
		// A stream that failed says why no receipt verified, unless the
		// receipt's own failure needs recovery.
		if o.err != nil && failure.Kind != failureRecoveryRequired {
			failure = streamFailure(o.err, cancelled)
		}
		return completeResult{Failure: failure}
	}
	// A verified receipt is paid for whatever its content and however the
	// stream ended, as the SDK settles it: a reply that cannot be used still
	// has its settle waited for, checked and confirmed, and a settle that
	// needs recovery is reported before the reply.
	resp, rejected := o.answer()
	if o.err != nil {
		resp, rejected = nil, streamFailure(o.err, cancelled)
	}
	waitCtx, cancel := context.WithTimeout(ctx, settleWait)
	settlement, err := stream.Wait(waitCtx)
	cancel()
	if err != nil && ctx.Err() != nil {
		// Cancelled before the settle was seen: what it came to is unknown,
		// and the SDK still holds it.
		return completeResult{Failure: &providerFailure{Kind: failureCancelled, Code: "settle_unseen",
			Message: "the turn was cancelled before its settle was seen"}}
	}
	if failure := settleFailure(settlement, err); failure != nil {
		return completeResult{Failure: failure}
	}
	// The ledger keeps the ticket at its ceiling until its settle is seen
	// to land.
	billing := &providerBilling{Asset: payerAsset, Decimals: payerDecimals, Receipt: receiptVerified, Settlement: settlementPending}
	if p.confirmSettle(ctx, o.ticketID, settlement) {
		billing.Settlement = settlementConfirmed
	}
	if rejected != nil {
		return completeResult{Failure: rejected}
	}
	return completeResult{Response: resp, Billing: billing}
}

// settleFailure is the failure of a turn whose answer verified but whose
// settle the payer did not get submitted, or submitted into a freeze: the
// ticket then needs the payer's recovery, and the answer is not used.
func settleFailure(settlement zs.Settlement, err error) *providerFailure {
	switch {
	case err != nil:
		return &providerFailure{Kind: failureRecoveryRequired, Code: "settle_failed",
			Message: "the settle of the turn's ticket failed: " + err.Error()}
	case settlement.TxID == "":
		return &providerFailure{Kind: failureRecoveryRequired, Code: "settle_not_sent",
			Message: "the operator's claim on the turn's ticket disagrees with its receipt, so the payer did not settle it"}
	case settlement.Frozen:
		return &providerFailure{Kind: failureRecoveryRequired, Code: "settle_frozen",
			Message: "the operator claimed more than its receipt, so the turn's ticket is frozen for arbitration"}
	}
	return nil
}

// confirmSettle waits a while for a turn's settle to be confirmed, and if
// it finalized the ticket, lowers the ticket in the spend ledger to what the
// escrow kept of its ceiling: all of it but what the settle's inner
// transfers paid back to the payer. A settle that pays no one from the
// escrow only recorded its half of the ticket, and anything less certain
// than a confirmed settle leaves the ticket at its ceiling.
func (p *provider) confirmSettle(ctx context.Context, ticketID string, settlement zs.Settlement) bool {
	if settlement.TicketID != ticketID {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, confirmWait)
	defer cancel()
	refunded, paid, err := p.chain.settled(ctx, settlement.TxID)
	if err != nil || paid == 0 {
		return false
	}
	return p.state.spend.resolveSettled(ticketID, refunded, settlement.TxID) == nil
}
