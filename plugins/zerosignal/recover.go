// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// zs recover settles the spend ledger's accounts with the chain (design v3
// section 6). It reads the box of every ticket still counted at its ceiling,
// without an indexer, whose lookups would tie the payer to the person's IP:
//
//   - a box present is classified by the escrow's rules at chain time, and
//     one past its deadline with no operator claim is refunded once the
//     person confirms it;
//   - a ticket the payer never funded debited nothing (each open moves
//     exactly its MaxPrice by a transfer the payer signs, and the signer
//     records each one it signs on a ticket of the turn at that ceiling, so
//     the funded tickets' ceilings cover every open);
//   - a funded ticket with no box, once its funding transfer can no longer
//     land, and an adopted one whose box has gone, have a final debit of at
//     most the ceiling, which they keep, counted on their own day only.
//
// Open tickets the ledger lacks, from a ledger restored from an older copy,
// are taken in at their MaxPrice; any it cannot find block spending.

const (
	// recoverWait bounds zs recover's reads and the refunds or deposit it
	// makes; the host waits 60 seconds for an answer.
	recoverWait = 50 * time.Second
	// maxRefundsPerRun bounds the refunds one confirmation makes, each
	// waited on until confirmed.
	maxRefundsPerRun = 3
	// finalRounds is how far past a funding transfer's last valid round the
	// chain must be before a missing box is taken as final, so that an algod
	// behind the one that reported the round would also show its open.
	finalRounds = 20
	// deadlineLayout shows a ticket's settlement deadline.
	deadlineLayout = "2006-01-02 15:04 UTC"
)

// ticketCheck is an unresolved ticket as zs recover found it.
type ticketCheck struct {
	entry ticketEntry
	// box is the ticket's box; nil when it has none or was not read.
	box     *escrow.TicketRecord
	verdict escrow.Verdict
	// err is a box that could not be read, or does not match the ledger.
	err error
	// resolved is the evidence recover resolved the ticket on, if it did.
	resolved string
}

// recovery is one reading of the payer's unresolved tickets and pool.
type recovery struct {
	payer   string
	round   uint64
	minFee  uint64
	view    payerView
	tickets []*ticketCheck
	notes   []string
}

// recover answers zs recover: it reads, resolves what the chain settles,
// and offers what the payer can do itself, first refunding expired tickets,
// then depositing what the pool lacks from the payer's own ALGO. Each needs
// the person's confirmation, and its follow-up does it if the terms shown
// still hold; otherwise it offers again.
func (s *server) recover(params executeParams) executeResult {
	if err := s.transferCheck(params); err != nil {
		return executeResult{Message: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), recoverWait)
	defer cancel()
	chain, err := s.openChain(ctx, s.state.settings.Payer)
	if err != nil {
		return executeResult{Message: "could not reach mainnet: " + err.Error()}
	}
	r, err := s.readRecovery(ctx, chain)
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	op := s.confirmedTransfer(params)
	want, transfer, ok := r.proposal()
	switch {
	case !ok:
		return executeResult{Success: true, Message: r.text()}
	case !op.matches(want.kind, transfer, want.tickets):
		return s.proposeTransfer(params, want, transfer, &presentation{Title: "ZeroSignal recovery", Summary: r.text()})
	case op.kind == transferRefund:
		return s.refund(ctx, chain, r.refundable(), 2*op.fee)
	}
	return s.depositUpTo(ctx, chain, r.view, op.amount, 2*op.fee)
}

func (s *server) readRecovery(ctx context.Context, chain payerChain) (*recovery, error) {
	sp, err := chain.params(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read the network's parameters: %w", err)
	}
	r := &recovery{payer: s.state.settings.Payer, round: uint64(sp.FirstRoundValid), minFee: minFee(sp), view: readPayer(ctx, chain)}
	guard := s.state.spend
	for _, e := range guard.unresolved() {
		r.tickets = append(r.tickets, r.check(ctx, chain, guard, e))
	}
	r.adoptOrphans(ctx, chain, guard)
	return r, nil
}

// check reads a ticket's box and classifies it, or resolves the ticket if
// it has none and its outcome is final.
func (r *recovery) check(ctx context.Context, chain payerChain, guard *spendGuard, e ticketEntry) *ticketCheck {
	c := &ticketCheck{entry: e}
	box, err := chain.ticket(ctx, e.TicketID)
	switch {
	case err != nil:
		c.err = err
	case box == nil:
		c.resolveGone(guard, r.round)
	case box.PayerAddr != r.payer || box.MaxPrice > e.Ceiling:
		c.err = fmt.Errorf("its box is for %s at up to %s USDC, not this payer at up to %s", box.PayerAddr, formatUSDC(box.MaxPrice), formatUSDC(e.Ceiling))
		guard.latch(fmt.Errorf("ticket %s: %w", e.TicketID, c.err))
	default:
		c.box, c.verdict = box, classify(box)
	}
	return c
}

// classify is the escrow's verdict on a box at the chain's time, which the
// local clock may run ahead of by up to clockSkew.
func classify(box *escrow.TicketRecord) escrow.Verdict {
	return escrow.Classify(box, time.Now().Add(-clockSkew))
}

// resolveGone resolves a ticket with no box once nothing can change its
// debit: nothing for one the payer never funded, and its ceiling, on its
// own day only, for one whose box was seen open or whose funding transfer
// can no longer land.
func (c *ticketCheck) resolveGone(guard *spendGuard, round uint64) {
	e := c.entry
	var debit uint64
	switch {
	case !e.Adopted && e.FundingTxID == "":
		c.resolved = "never funded: the payer signed no USDC transfer for it, so it debited nothing"
	case e.Adopted:
		debit, c.resolved = e.Ceiling, "its box, seen open, is gone; its debit is unknown without an indexer, so it counts at its ceiling of "+formatUSDC(e.Ceiling)+" USDC"
	case round >= saturatingAdd(e.FundingLastValid, finalRounds):
		debit, c.resolved = e.Ceiling, fmt.Sprintf("it has no box, and its USDC transfer %s expired at round %d; its debit is unknown without an indexer, so it counts at its ceiling of %s USDC", e.FundingTxID, e.FundingLastValid, formatUSDC(e.Ceiling))
	default:
		return
	}
	if err := guard.resolve(e.TicketID, debit, c.resolved); err != nil {
		c.err, c.resolved = err, ""
	}
}

// adoptOrphans takes into the ledger the payer's open tickets it lacks,
// when its pool counts more than the ledger's boxes show. Tickets it cannot
// find then block spending.
func (r *recovery) adoptOrphans(ctx context.Context, chain payerChain, guard *spendGuard) {
	var live uint64
	for _, c := range r.tickets {
		if c.err != nil {
			r.notes = append(r.notes, "Open tickets the ledger lacks were not looked for, as a box could not be read.")
			return
		}
		if c.box != nil {
			live++
		}
	}
	if r.view.PoolErr != nil {
		r.notes = append(r.notes, "Open tickets the ledger lacks were not looked for, as the pool could not be read.")
		return
	}
	if r.view.Pool.OpenTickets <= live {
		return
	}
	boxes, unreadable, err := chain.liveTickets(ctx)
	if err != nil {
		r.notes = append(r.notes, fmt.Sprintf("The pool counts %d open tickets, more than the ledger's %d, and the escrow's tickets could not be listed: %v", r.view.Pool.OpenTickets, live, err))
		return
	}
	for _, box := range boxes {
		entry, adopted, err := guard.adopt(box)
		switch {
		case err != nil:
			r.notes = append(r.notes, "Could not take in an open ticket the ledger lacks: "+err.Error())
		case adopted:
			r.tickets = append(r.tickets, &ticketCheck{entry: entry, box: &box.Record, verdict: classify(&box.Record)})
			r.notes = append(r.notes, fmt.Sprintf("Took in ticket %s, open on chain but missing from the ledger, at its %s USDC.", entry.TicketID, formatUSDC(entry.Ceiling)))
		}
	}
	// Read again: a ticket that closed since the first read is not missing.
	pool, err := chain.pool(ctx)
	if err == nil && uint64(len(boxes)) < pool.OpenTickets {
		err = fmt.Errorf("the pool counts %d open tickets and %d were found, with %d of the escrow's boxes unreadable", pool.OpenTickets, len(boxes), unreadable)
	}
	if err != nil {
		guard.latch(fmt.Errorf("open tickets the ledger lacks: %w", err))
		r.notes = append(r.notes, "Spending is blocked: open tickets the ledger lacks: "+err.Error())
	}
}

// refundable are the tickets past their deadline with no operator claim,
// as many as one run refunds.
func (r *recovery) refundable() []*ticketCheck {
	var out []*ticketCheck
	for _, c := range r.tickets {
		if c.box != nil && c.verdict == escrow.VerdictRefund && len(out) < maxRefundsPerRun {
			out = append(out, c)
		}
	}
	return out
}

func ticketIDs(tickets []*ticketCheck) []string {
	ids := make([]string, len(tickets))
	for i, c := range tickets {
		ids[i] = c.entry.TicketID
	}
	return ids
}

// receivesUSDC says a refund would reach the payer: the escrow sends it to
// its treasury when the payer cannot take it.
func (r *recovery) receivesUSDC() bool {
	return r.view.AccountErr == nil && r.view.Account.USDC != nil && !r.view.Account.USDCFrozen
}

// depositable is what the pool lacks, when the payer's own ALGO covers it
// and its fee reserve.
func (r *recovery) depositable() (uint64, bool) {
	need, err := r.view.poolNeed()
	if err != nil || need == 0 {
		return 0, false
	}
	short, err := r.view.algoShortfall()
	return need, err == nil && short == 0
}

// proposal is what recover offers the payer to do, first refunds, then a
// deposit, and the transfer it shows; ok is false when it has nothing to
// offer.
func (r *recovery) proposal() (op transferOperation, transfer payerTransfer, ok bool) {
	if refunds := r.refundable(); len(refunds) > 0 && r.receivesUSDC() {
		var usdc uint64
		for _, c := range refunds {
			usdc = saturatingAdd(usdc, c.box.MaxPrice)
		}
		// Each refundInactive pays for its inner transfer.
		fees := uint64(len(refunds)) * 2 * r.minFee
		return transferOperation{kind: transferRefund, fee: r.minFee, tickets: ticketIDs(refunds)},
			payerTransfer{Kind: transferRefund, Asset: baseUnitsText(usdc), Fees: baseUnitsText(fees), Tickets: len(refunds)}, true
	}
	if need, ok := r.depositable(); ok {
		return transferOperation{kind: transferDeposit, fee: r.minFee, amount: need},
			payerTransfer{Kind: transferDeposit, Algo: baseUnitsText(need), Fees: baseUnitsText(2 * r.minFee)}, true
	}
	return transferOperation{}, payerTransfer{}, false
}

// refund refunds tickets past their deadline, each through a signer for
// that ticket alone at a fee of at most maxFee, and resolves each on its
// confirmed call: its debit is what it locked less what came back to the
// payer.
func (s *server) refund(ctx context.Context, chain payerChain, tickets []*ticketCheck, maxFee uint64) executeResult {
	payer, err := types.DecodeAddress(s.state.settings.Payer)
	if err != nil {
		return executeResult{Message: err.Error()}
	}
	result := executeResult{Success: true}
	var lines []string
	for _, c := range tickets {
		line, err := s.refundOne(ctx, chain, payer, c, maxFee)
		if err != nil {
			result.Success, line = false, fmt.Sprintf("Ticket %s: %v", c.entry.TicketID, err)
		}
		lines = append(lines, line)
	}
	result.Message = strings.Join(append(lines, "Run zs recover again to see what remains."), "\n")
	return result
}

func (s *server) refundOne(ctx context.Context, chain payerChain, payer types.Address, c *ticketCheck, maxFee uint64) (string, error) {
	idRaw, err := base64.StdEncoding.DecodeString(c.entry.TicketID)
	if err != nil {
		return "", err
	}
	txid, paid, err := chain.refund(ctx, idRaw, *c.box, refundSigner(payer, idRaw, maxFee, func() error {
		return payerReceivesRefund(ctx, chain, payer.String())
	}, s.state.payerSigner().sign))
	if err != nil {
		return "", fmt.Errorf("the refund failed: %w", err)
	}
	held := c.box.MaxPrice
	if paid > held {
		return "", fmt.Errorf("the refund %s paid the payer %s USDC, more than the ticket's %s; the ledger keeps its ceiling", txid, formatUSDC(paid), formatUSDC(held))
	}
	evidence := fmt.Sprintf("refundInactive %s returned %s of its %s USDC to the payer", txid, formatUSDC(paid), formatUSDC(held))
	if err := s.state.spend.resolve(c.entry.TicketID, held-paid, evidence); err != nil {
		return "", fmt.Errorf("refunded by %s, but the ledger was not updated: %w", txid, err)
	}
	if paid < held {
		return fmt.Sprintf("Ticket %s: refunded by %s, but only %s of its %s USDC came back to the payer; the rest counts as spent.", c.entry.TicketID, txid, formatUSDC(paid), formatUSDC(held)), nil
	}
	return fmt.Sprintf("Ticket %s: refunded, %s USDC back to the payer (%s).", c.entry.TicketID, formatUSDC(paid), txid), nil
}

// text is what recover found, ticket by ticket, and the pool.
func (r *recovery) text() string {
	lines := []string{"Payer " + r.payer}
	if len(r.tickets) == 0 {
		lines = append(lines, "No ticket is waiting to be settled or recovered.")
	}
	for _, c := range r.tickets {
		lines = append(lines, "Ticket "+c.entry.TicketID+": "+c.text(r.receivesUSDC()))
	}
	lines = append(lines, r.notes...)
	return strings.Join(append(lines, r.poolText()), "\n")
}

func (c *ticketCheck) text(receives bool) string {
	ceiling := "it counts at its ceiling of " + formatUSDC(c.entry.Ceiling) + " USDC"
	switch {
	case c.err != nil:
		return "unknown, " + ceiling + ": " + c.err.Error()
	case c.resolved != "":
		return "resolved: " + c.resolved
	case c.box == nil:
		return fmt.Sprintf("no box: it settled, or its open has not landed and may until round %d, so %s", c.entry.FundingLastValid, ceiling)
	}
	held := formatUSDC(c.box.MaxPrice) + " USDC"
	switch c.verdict {
	case escrow.VerdictWait:
		return fmt.Sprintf("settling, with a settlement deadline of %s; until it settles, %s", c.box.SettlementDeadline().UTC().Format(deadlineLayout), ceiling)
	case escrow.VerdictRefund:
		if receives {
			return "past its deadline with no operator claim: refundable, " + held + " back to the payer"
		}
		return "past its deadline with no operator claim, but the payer cannot receive USDC (not opted in, or frozen), so a refund would go to ZeroSignal's treasury; none is offered"
	case escrow.VerdictLapse:
		return fmt.Sprintf("past its deadline with the operator's claim of %s USDC pending, which the operator may take with settleLapsed; until then, %s", formatUSDC(c.box.PendingAmount), ceiling)
	case escrow.VerdictArbitrate:
		return "frozen for arbitration: it holds " + held + " and a ticket pool slot until the escrow's admin resolves it, and the pool cannot close until then"
	default:
		return "in a state the escrow's rules do not recognize, so " + ceiling
	}
}

func (r *recovery) poolText() string {
	need, err := r.view.poolNeed()
	switch {
	case err != nil:
		return "Ticket pool: unknown: " + err.Error()
	case need == 0:
		return "Ticket pool: it lacks nothing."
	}
	if _, ok := r.depositable(); ok {
		return fmt.Sprintf("Ticket pool: it lacks %s ALGO, which the payer's ALGO covers; zs recover offers the deposit once no refund is waiting.", formatMicro(need, 1))
	}
	return fmt.Sprintf("Ticket pool: it lacks %s ALGO, more than the payer can spare; zs fund adds it.", formatMicro(need, 1))
}
