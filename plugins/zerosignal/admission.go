// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/zs"
)

// mainnetNetwork is the SDK's mainnet deployment, which the client pays on
// and whose rows the journal lists.
var mainnetNetwork = zs.Network{Algod: algod.Config{Network: string(algod.NetworkMainnet)}, EscrowAppID: mainnetDeployment.EscrowAppID}

// checkAdmission runs before each turn. A hold or a blocked ledger refuses
// the turn without a read. Before the process's first paid admission, the
// ledger is compared with the chain (design v3 section 6): a failed read
// refuses the turn, and a slot no verified ticket explains holds spending
// until zs recover accounts for it.
func (s *server) checkAdmission(ctx context.Context) *providerFailure {
	guard := s.state.spend
	if err := guard.refusal(); err != nil {
		return &providerFailure{Kind: failureRefused, Code: "spending_blocked", Message: err.Error()}
	}
	s.mu.Lock()
	checked := s.slotsChecked
	s.mu.Unlock()
	if checked {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, recoverWait)
	defer cancel()
	err := s.checkSlots(ctx)
	if refusal := guard.refusal(); refusal != nil {
		return &providerFailure{Kind: failureRefused, Code: "spending_blocked", Message: refusal.Error()}
	}
	if err != nil {
		return &providerFailure{Kind: failureUnavailable, Code: "unchecked",
			Message: "could not check the payer's tickets before spending: " + err.Error()}
	}
	s.mu.Lock()
	s.slotsChecked = true
	s.mu.Unlock()
	return nil
}

// checkSlots takes in the journal's tickets the ledger lacks, then counts
// the pool's slots against the ledger's verified boxes and records what it
// finds as a hold, or the end of one.
func (s *server) checkSlots(ctx context.Context) error {
	chain, err := s.openChain(ctx, s.state.settings.Payer)
	if err != nil {
		return fmt.Errorf("could not reach mainnet: %w", err)
	}
	rows, err := s.journalRows(ctx)
	if err != nil {
		return err
	}
	guard := s.state.spend
	if _, err := guard.takeInJournaled(rows); err != nil {
		return err
	}
	_, err = recordSlots(ctx, chain, guard, s.state.settings.Payer)
	return err
}

// journalRows are the SDK journal's rows for the payer: the open client's,
// or the file's when no client holds it.
func (s *server) journalRows(ctx context.Context) ([]zs.TicketRecord, error) {
	dep, _, err := zs.ResolveNetwork(mainnetNetwork)
	if err != nil {
		return nil, err
	}
	payer := s.state.settings.Payer
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider != nil {
		rows, err := s.provider.journal.List(ctx, payer, dep)
		if err != nil {
			return nil, fmt.Errorf("the ticket journal: %w", err)
		}
		return rows, nil
	}
	journal, err := zs.OpenFileJournal(filepath.Join(s.state.dir, journalFile))
	if err != nil {
		return nil, fmt.Errorf("the ticket journal: %w", err)
	}
	defer func() { _ = journal.Close() }()
	return journal.List(ctx, payer, dep)
}

// slotCount is the pool's occupied slots and how many of them the ledger's
// verified boxes explain.
type slotCount struct {
	open, live uint64
}

func (c slotCount) unexplained() uint64 {
	return c.open - min(c.open, c.live)
}

// recordSlots counts the pool's slots against the ledger's verified boxes
// and records each count in the guard before it returns. A short count is
// recorded at once, as a hold, and read again. A known ticket whose box the
// second read finds, its open having landed between the reads, accounts
// for its slot. A slot that closed instead was no ticket the ledger knows,
// and spent an unknown amount: the hold ends only at midnight. A second
// read that fails leaves the hold as the first count set it.
//
// Each read takes the unresolved tickets' boxes by ID, then the pool, so
// that a box closing between them lowers both counts.
func recordSlots(ctx context.Context, chain payerChain, guard *spendGuard, payer string) (slotCount, error) {
	first, err := readSlots(ctx, chain, guard, payer)
	if err == nil {
		err = guard.noteSlots(first)
	}
	if err != nil || first.unexplained() == 0 {
		return first, err
	}
	second, err := readSlots(ctx, chain, guard, payer)
	if err != nil {
		return slotCount{}, err
	}
	// Boxes known tickets gained between the reads. A known ticket that
	// closed meanwhile hides one, which leaves a hold: a cautious error.
	if gained := second.live - min(second.live, first.live); gained > 0 {
		if err := guard.noteFound(min(gained, first.unexplained())); err != nil {
			return slotCount{}, err
		}
	}
	return second, guard.noteSlots(second)
}

func readSlots(ctx context.Context, chain payerChain, guard *spendGuard, payer string) (slotCount, error) {
	var c slotCount
	for _, e := range guard.unresolved() {
		box, err := verifiedBox(ctx, chain, guard, payer, e)
		if err != nil {
			return slotCount{}, fmt.Errorf("ticket %s: %w", e.TicketID, err)
		}
		if box != nil {
			c.live++
		}
	}
	pool, err := chain.pool(ctx)
	if err != nil {
		return slotCount{}, fmt.Errorf("the ticket pool: %w", err)
	}
	c.open = pool.OpenTickets
	return c, nil
}

// verifiedBox is a ticket's box, nil when it has none. A box for another
// payer, or above the ticket's ceiling, is not the ledger's ticket: it
// blocks spending.
func verifiedBox(ctx context.Context, chain payerChain, guard *spendGuard, payer string, e ticketEntry) (*escrow.TicketRecord, error) {
	box, err := chain.ticket(ctx, e.TicketID)
	if err != nil || box == nil {
		return nil, err
	}
	if box.PayerAddr != payer || box.MaxPrice > e.Ceiling {
		err := fmt.Errorf("its box is for %s at up to %s USDC, not this payer at up to %s", box.PayerAddr, formatUSDC(box.MaxPrice), formatUSDC(e.Ceiling))
		guard.latch(fmt.Errorf("ticket %s: %w", e.TicketID, err))
		return nil, err
	}
	return box, nil
}

// errTurnRunning is a client a running turn keeps.
var errTurnRunning = errors.New("a model turn is running")

// closeClient hands a live client's tickets over before a manual refund:
// Close stops its refund watchdog, which may watch a ticket whose journal
// row failed to write, waiting out a refund it already sent. It reports
// whether it closed one.
func (s *server) closeClient(ctx context.Context) (bool, error) {
	s.mu.Lock()
	if s.running != nil {
		s.mu.Unlock()
		return false, errTurnRunning
	}
	p := s.provider
	s.provider = nil
	s.mu.Unlock()
	if p == nil {
		return false, nil
	}
	p.close(ctx)
	return true, nil
}

// startClient returns the live client, or opens it: the only place one
// opens. It opens for turn, the running turn, or with turn nil for a
// command while no turn runs; while another turn runs it returns nil, as
// that turn opens its own. So one caller opens at a time, since only the
// serving goroutine runs commands and starts turns. A client's reconciler
// sweeps the journal at once and refunds what the SDK journaled.
func (s *server) startClient(ctx context.Context, turn *runningTurn) (*provider, error) {
	s.mu.Lock()
	p, running := s.provider, s.running
	s.mu.Unlock()
	if p != nil || running != turn {
		return p, nil
	}
	p, err := s.openProvider(ctx, s.state)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.provider = p
	s.mu.Unlock()
	return p, nil
}
