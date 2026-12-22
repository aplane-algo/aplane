// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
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

// ticketChain reads the escrow's ticket boxes: escrow.Client, or a test's.
// A box that is gone reads as nil.
type ticketChain interface {
	ReadTicketBox(ctx context.Context, ticketIDRaw []byte) (*escrow.TicketRecord, error)
}

// provider runs model turns through the ZeroSignal SDK, paying from the
// payer under the spend guard.
type provider struct {
	state  *pluginState
	stream func(ctx context.Context, req zs.Request) modelStream
	chain  ticketChain
	// journal is the SDK's ticket journal, which the client holds open.
	journal zs.TicketJournal
	now     func() time.Time
	poll    time.Duration
	// models are the models the nodes serve now, from the SDK's node
	// discovery.
	models func(ctx context.Context) []servedModel
	// close waits for the SDK's escrow work, bounded by ctx, and stops it.
	close func(ctx context.Context)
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
		Logger:          slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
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
	ac := client.Deployment().Algod
	chain, err := algod.NewClient(ac.ResolvedEndpoint, ac.ResolvedToken)
	if err == nil {
		var ec *escrow.Client
		if ec, err = escrow.NewClient(mainnetDeployment.EscrowAppID, chain); err == nil {
			return &provider{
				state:   state,
				stream:  func(ctx context.Context, req zs.Request) modelStream { return client.Stream(ctx, req) },
				chain:   ec,
				journal: spendJournal,
				models:  func(ctx context.Context) []servedModel { return servedModels(ctx, client.Registry()) },
				now:     time.Now,
				poll:    2 * time.Second,
				close: func(ctx context.Context) {
					_ = client.WaitSettles(ctx)
					client.Close()
					_ = journal.Close()
				},
			}, nil
		}
	}
	client.Close()
	_ = journal.Close()
	return nil, err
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
		p.readSnapshot(ctx, o, event)
	}
	reserved := guard.turnReserved(params.AskID, params.Round)
	cancelled := ctx.Err() != nil
	if failure := o.receiptFailure(); failure != nil {
		// A stream that failed says why no receipt verified, unless the
		// receipt's own failure needs recovery.
		if o.err != nil && failure.Kind != failureRecoveryRequired {
			failure = streamFailure(o.err, cancelled)
		}
		failure.Billing = o.billing(reserved, 0)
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
			Message: "the turn was cancelled before its settle was seen", Billing: o.billing(reserved, 0)}}
	}
	if failure := settleFailure(settlement, err); failure != nil {
		failure.Billing = o.billing(reserved, settlement.NetworkFees)
		return completeResult{Failure: failure}
	}
	billing := o.billing(reserved, settlement.NetworkFees)
	billing.Settlement = settlementPending
	// The debit the payer's settle at the receipt takes once it lands; until
	// it does the ticket may still cost up to its ceiling, which the
	// pending settlement says.
	if o.snapshot != nil && o.receipt != nil {
		if debit, err := settledDebit(o.receipt.Receipt.AmountCharged, o.snapshot.FeeBps, o.snapshot.DiscountBps); err == nil {
			billing.TotalDebit = strconv.FormatUint(debit, 10)
		}
	}
	if debit, ok := p.confirmSettle(ctx, o, settlement.TxID); ok {
		billing.Settlement = settlementConfirmed
		billing.TotalDebit = strconv.FormatUint(debit, 10)
	}
	if rejected != nil {
		rejected.Billing = billing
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

// readSnapshot reads the paid ticket's box for the protocol fee rates fixed
// at its open and its expiry: at the first content, when the open has
// surely landed and the settle not yet, and again at the receipt if that
// read failed. The settle is submitted just before the receipt's event, so
// the box may be gone by then.
func (p *provider) readSnapshot(ctx context.Context, o *turnOutcome, event zs.Event) {
	if o.ticketID == "" || o.snapshot != nil {
		return
	}
	switch event.(type) {
	case zs.TextDelta, zs.ToolCallDelta:
		if o.snapshotTried {
			return
		}
	case zs.ReceiptVerified:
	default:
		return
	}
	o.snapshotTried = true
	raw, err := base64.StdEncoding.DecodeString(o.ticketID)
	if err != nil {
		return
	}
	record, err := p.chain.ReadTicketBox(ctx, raw)
	if err == nil && record != nil && record.PayerAddr == p.state.settings.Payer && record.Status != escrow.StatusFrozen {
		o.snapshot = record
	}
}

// confirmSettle waits a while for a settled ticket's box to go, and if it
// does before the ticket expires, lowers the ticket in the spend ledger to
// its debit. It trusts only an atomic settle: the operator's half and the
// payer's at the receipt's amount in one group, which deletes the box as it
// lands. Before expiry nothing else deletes the box but the escrow admin
// resolving a frozen ticket, so a box ever seen frozen proves nothing.
// Anything less certain leaves the ticket at its ceiling.
func (p *provider) confirmSettle(ctx context.Context, o *turnOutcome, txID string) (uint64, bool) {
	raw, err := base64.StdEncoding.DecodeString(o.ticketID)
	snapshot := o.snapshot
	if err != nil || snapshot == nil || o.settled == nil || !o.settled.Atomic || o.settled.TicketID != o.ticketID ||
		snapshot.ExpiresAt > math.MaxInt64 {
		return 0, false
	}
	// The box must be seen gone by a read that ends before the expiry its
	// box recorded, allowing for this clock's skew from the chain's.
	before := time.Unix(int64(snapshot.ExpiresAt), 0).Add(-clockSkew)
	deadline := p.now().Add(confirmWait)
	for {
		record, err := p.chain.ReadTicketBox(ctx, raw)
		switch {
		case p.now().After(before):
			return 0, false
		case err == nil && record == nil:
			debit, err := p.state.spend.resolveSettled(o.ticketID, snapshot.FeeBps, snapshot.DiscountBps, "settle "+txID)
			return debit, err == nil
		case err == nil && record.Status == escrow.StatusFrozen:
			return 0, false
		case p.now().After(deadline):
			return 0, false
		}
		select {
		case <-ctx.Done():
			return 0, false
		case <-time.After(p.poll):
		}
	}
}
