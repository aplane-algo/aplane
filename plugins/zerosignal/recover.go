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
// Tickets the ledger lacks, from a ledger restored from an older copy or
// one whose write failed, are taken in at their MaxPrice from the SDK's
// journal and from the escrow's open boxes; pool slots it still cannot
// explain hold spending.
//
// Each ticket has one owner. The SDK's reconciler refunds the tickets its
// journal holds, and recover starts its client for that. Recover refunds
// the rest itself, but only once no client is live: a client's refund
// watchdog may watch a ticket whose journal row failed to write.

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
	// journaled is a ticket the SDK's journal holds, which its reconciler
	// refunds. deferred is one a running turn's client may still watch.
	journaled, deferred bool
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

// readRecovery reads the payer's tickets and settles who refunds each. A
// refund recover would make waits for a live client to hand its tickets
// over, and the tickets are read again after; the SDK's refunds need its
// client running.
// recoverRestored answers zs recover restored, run after restoring the
// plugin's state from a copy: what was spent today after the copy is
// unknown, so spending is held until the UTC day ends, written before
// anything is read. Recovery then runs as zs recover does.
func (s *server) recoverRestored(params executeParams) executeResult {
	if params.Context.Confirmed == nil {
		if _, err := s.state.spend.holdUntilMidnight(holdRestored); err != nil {
			return executeResult{Message: "could not hold spending: " + err.Error()}
		}
	}
	result := s.recover(params)
	if hold := s.state.spend.refusal(); result.Confirm == nil && !result.Success && hold != nil {
		result.Message = hold.Error() + ".\n" + result.Message
	}
	return result
}

func (s *server) readRecovery(ctx context.Context, chain payerChain) (*recovery, error) {
	r, err := s.readTickets(ctx, chain)
	if err != nil {
		return nil, err
	}
	if len(r.refundable()) > 0 && r.receivesUSDC() {
		closed, err := s.closeClient(ctx)
		switch {
		case err != nil:
			r.deferRefunds()
		case closed:
			if r, err = s.readTickets(ctx, chain); err != nil {
				return nil, err
			}
		}
	}
	if r.sdkRefunds() {
		if _, err := s.startClient(ctx, nil); err != nil {
			r.notes = append(r.notes, "Could not start the ZeroSignal client, whose reconciler refunds the tickets its journal holds: "+err.Error())
		}
	}
	for _, hold := range s.state.spend.summary().Holds {
		r.notes = append(r.notes, hold.Error()+".")
	}
	return r, nil
}

func (s *server) readTickets(ctx context.Context, chain payerChain) (*recovery, error) {
	sp, err := chain.params(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read the network's parameters: %w", err)
	}
	rows, err := s.journalRows(ctx)
	if err != nil {
		return nil, err
	}
	guard := s.state.spend
	taken, err := guard.takeInJournaled(rows)
	if err != nil {
		return nil, fmt.Errorf("could not take in the journal's tickets: %w", err)
	}
	// The view's read of the pool is an observation like the slot counts':
	// read after the journal's tickets are in the ledger, so they explain
	// their slots.
	r := &recovery{payer: s.state.settings.Payer, round: uint64(sp.FirstRoundValid), minFee: minFee(sp), view: readPayer(ctx, chain)}
	if r.view.PoolErr == nil {
		if err := guard.notePool(r.view.Pool.OpenTickets); err != nil {
			return nil, fmt.Errorf("could not record the ticket pool's slots: %w", err)
		}
	}
	for _, e := range taken {
		r.notes = append(r.notes, fmt.Sprintf("Took in ticket %s, in the SDK's journal but missing from the ledger, at its %s USDC.", e.TicketID, formatUSDC(e.Ceiling)))
	}
	for _, e := range guard.unresolved() {
		r.tickets = append(r.tickets, r.check(ctx, chain, guard, e))
	}
	r.adoptOrphans(ctx, chain, guard)
	journaled := make(map[string]bool, len(rows))
	for _, rec := range rows {
		journaled[rec.TicketID] = true
	}
	for _, c := range r.tickets {
		c.journaled = journaled[c.entry.TicketID]
	}
	return r, nil
}

// check reads a ticket's box and classifies it, or resolves the ticket if
// it has none and its outcome is final.
func (r *recovery) check(ctx context.Context, chain payerChain, guard *spendGuard, e ticketEntry) *ticketCheck {
	c := &ticketCheck{entry: e}
	box, err := verifiedBox(ctx, chain, guard, r.payer, e)
	switch {
	case err != nil:
		c.err = err
	case box == nil:
		c.resolveGone(guard, r.round)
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
		debit, c.resolved = e.Ceiling, "taken in from the chain or the SDK's journal, it has no box; its debit is unknown without an indexer, so it counts at its ceiling of "+formatUSDC(e.Ceiling)+" USDC"
	case round >= saturatingAdd(e.FundingLastValid, finalRounds):
		debit, c.resolved = e.Ceiling, fmt.Sprintf("it has no box, and its USDC transfer %s expired at round %d; its debit is unknown without an indexer, so it counts at its ceiling of %s USDC", e.FundingTxID, e.FundingLastValid, formatUSDC(e.Ceiling))
	default:
		return
	}
	if err := guard.resolve(e.TicketID, debit, c.resolved); err != nil {
		c.err, c.resolved = err, ""
	}
}

// adoptOrphans counts the pool's slots against the ledger's verified boxes
// and, when it counts more, takes in the payer's open tickets the ledger
// lacks. Slots it cannot explain hold spending, a hold written before the
// escrow is listed.
func (r *recovery) adoptOrphans(ctx context.Context, chain payerChain, guard *spendGuard) {
	for _, c := range r.tickets {
		if c.err != nil {
			r.notes = append(r.notes, "Open tickets the ledger lacks were not looked for, as a box could not be read.")
			return
		}
	}
	slots, err := recordSlots(ctx, chain, guard, r.payer)
	if err != nil {
		r.notes = append(r.notes, "Open tickets the ledger lacks were not looked for: "+err.Error())
		return
	}
	if slots.unexplained() == 0 {
		return
	}
	boxes, unreadable, err := chain.liveTickets(ctx)
	if err != nil {
		r.notes = append(r.notes, fmt.Sprintf("The pool counts %d open tickets, more than the ledger's %d, and the escrow's tickets could not be listed: %v", slots.open, slots.live, err))
		return
	}
	for _, box := range boxes {
		entry, adopted, err := guard.adopt(box)
		switch {
		case err != nil:
			r.notes = append(r.notes, "Could not take in an open ticket the ledger lacks: "+err.Error())
		case adopted:
			// The listing only finds the ticket: what recover does with it
			// rests on its own box, read by ID.
			r.tickets = append(r.tickets, r.check(ctx, chain, guard, entry))
			r.notes = append(r.notes, fmt.Sprintf("Took in ticket %s, open on chain but missing from the ledger, at its %s USDC.", entry.TicketID, formatUSDC(entry.Ceiling)))
		}
	}
	// Count again, the tickets taken in now among the ledger's.
	slots, err = recordSlots(ctx, chain, guard, r.payer)
	switch {
	case err != nil:
		r.notes = append(r.notes, "Could not count the pool's slots again: "+err.Error())
	case slots.unexplained() > 0:
		r.notes = append(r.notes, fmt.Sprintf("The pool counts %d open tickets and the ledger's verified boxes %d, with %d of the escrow's boxes unreadable.", slots.open, slots.live, unreadable))
	}
}

// deferRefunds leaves the refunds recover would make to a later run: a
// turn's client may still watch the tickets.
func (r *recovery) deferRefunds() {
	for _, c := range r.refundable() {
		c.deferred = true
	}
}

// sdkRefunds reports a ticket past its deadline that the SDK's reconciler
// refunds.
func (r *recovery) sdkRefunds() bool {
	for _, c := range r.tickets {
		if c.box != nil && c.verdict == escrow.VerdictRefund && c.journaled {
			return true
		}
	}
	return false
}

// refundable are the tickets past their deadline with no operator claim
// that recover refunds itself, as many as one run refunds.
func (r *recovery) refundable() []*ticketCheck {
	var out []*ticketCheck
	for _, c := range r.tickets {
		if c.box != nil && c.verdict == escrow.VerdictRefund && !c.journaled && !c.deferred && len(out) < maxRefundsPerRun {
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
		return fmt.Sprintf("no box: either its open has not landed, which it may until round %d, or the ticket has already closed, at a debit only an indexer could show; until that round passes, %s", c.entry.FundingLastValid, ceiling)
	}
	held := formatUSDC(c.box.MaxPrice) + " USDC"
	switch c.verdict {
	case escrow.VerdictWait:
		return fmt.Sprintf("settling, with a settlement deadline of %s; until it settles, %s", c.box.SettlementDeadline().UTC().Format(deadlineLayout), ceiling)
	case escrow.VerdictRefund:
		switch {
		case !receives:
			return "past its deadline with no operator claim, but the payer cannot receive USDC (not opted in, or frozen), so a refund would go to ZeroSignal's treasury; none is offered"
		case c.journaled:
			return "past its deadline with no operator claim: the SDK's journal holds it, so the SDK's reconciler refunds it, " + held + " back to the payer; run zs recover again to see it done"
		case c.deferred:
			return "past its deadline with no operator claim: refundable once the model turn running ends, as its client may still watch it"
		}
		return "past its deadline with no operator claim: refundable, " + held + " back to the payer"
	case escrow.VerdictLapse:
		return fmt.Sprintf("past its deadline with the operator's claim of %s USDC pending, which the operator may take with settleLapsed; until then, %s", formatUSDC(c.box.PendingAmount), ceiling)
	case escrow.VerdictArbitrate:
		return "frozen for arbitration: it holds " + held + " and a ticket pool slot until the escrow's admin resolves it, and the pool cannot close until then"
	default:
		return "in a state the escrow's rules do not recognize, so " + ceiling
	}
}

func (r *recovery) poolText() string {
	if r.view.closed() {
		return "Ticket pool: none, as the payer's account is closed; zs fund sets the payer up again if you mean to use it."
	}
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
