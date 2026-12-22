// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/zs"
)

// stubClient opens clients over the SDK's journal file, as a turn would,
// and records when each closes against the refunds made by then.
type stubClient struct {
	opens, closes  int
	refundsAtClose []int
	// onClose, when set, runs as a client closes.
	onClose func()
}

func (c *stubClient) open(chain *stubChain) func(context.Context, *pluginState) (*provider, error) {
	return func(_ context.Context, state *pluginState) (*provider, error) {
		journal, err := zs.OpenFileJournal(filepath.Join(state.dir, journalFile))
		if err != nil {
			return nil, err
		}
		c.opens++
		return &provider{state: state, journal: &spendJournal{inner: journal, guard: state.spend},
			close: func(context.Context) {
				c.closes++
				c.refundsAtClose = append(c.refundsAtClose, len(chain.refunds))
				if c.onClose != nil {
					c.onClose()
				}
				_ = journal.Close()
			}}, nil
	}
}

// expiredTicket puts a funded ticket in the ledger whose box is past its
// deadline with no operator claim, in the pool's one slot.
func expiredTicket(t *testing.T, srv *server, chain *stubChain, n byte) string {
	t.Helper()
	_, id := ticketID(n)
	addTicket(t, srv, fundedTicket(id, 300_000))
	chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
	chain.view.Pool.OpenTickets++
	return id
}

// The SDK's reconciler refunds what its journal holds: recover refunds
// none of it by hand, and starts the client, whose reconciler sweeps at
// once, unless one is live.
func TestRecoverLeavesJournaledTicketsToTheSDK(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	id := expiredTicket(t, srv, chain, 1)
	putJournalRow(t, srv, id, 300_000)
	client := &stubClient{}
	srv.openProvider = client.open(chain)

	for run := 1; run <= 2; run++ {
		result := srv.execute(mainnetCmd("recover"))
		switch {
		case result.Confirm != nil || !strings.Contains(result.Message, "Ticket "+id+": past its deadline with no operator claim: the SDK's journal holds it, so the SDK's reconciler refunds it") ||
			strings.Contains(result.Message, "Could not start"):
			t.Fatalf("run %d: recover = %+v", run, result)
		case client.opens != 1 || srv.provider == nil:
			t.Fatalf("run %d: %d clients opened, live %v", run, client.opens, srv.provider != nil)
		case len(chain.refunds) != 0:
			t.Fatalf("run %d: refunded a journaled ticket by hand", run)
		case strings.Contains(result.Message, "Took in"):
			t.Fatalf("run %d: took in a ticket the ledger holds:\n%s", run, result.Message)
		}
	}
	if _, err := openSpendGuard(srv.state.dir, srv.state.settings.Payer, time.Now); err != nil {
		t.Fatalf("the ledger after recover: %v", err)
	}
}

// A ticket whose journal row failed to write may still be watched by the
// live client's refund watchdog. Recover refunds it by hand only after
// that client has closed, which waits out any refund the watchdog sent,
// and never while a turn keeps the client.
func TestRecoverRefundsByHandOnlyOnceNoClientWatches(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	id := expiredTicket(t, srv, chain, 1)
	srv.state.spend.latch(errors.New("the ticket journal could not record ticket " + id))
	client := &stubClient{}
	srv.openProvider = client.open(chain)
	if _, err := srv.startClient(context.Background(), nil); err != nil {
		t.Fatal(err)
	}

	// A turn starts after recover's own check: its client stays, and so
	// does the refund.
	srv.running = &runningTurn{askID: "a", round: 1, done: make(chan struct{})}
	r, err := srv.readRecovery(context.Background(), chain)
	switch {
	case err != nil:
		t.Fatal(err)
	case len(r.refundable()) != 0 || !strings.Contains(r.text(), "Ticket "+id+": past its deadline with no operator claim: refundable once the model turn running ends"):
		t.Fatalf("with a turn running:\n%s", r.text())
	case client.closes != 0 || srv.provider == nil:
		t.Fatal("closed the running turn's client")
	}
	srv.running = nil

	first := srv.execute(mainnetCmd("recover"))
	switch {
	case first.Confirm == nil || first.Confirm.Transfer.Tickets != 1:
		t.Fatalf("recover = %+v", first)
	case client.closes != 1 || srv.provider != nil || client.refundsAtClose[0] != 0:
		t.Fatalf("closes %d, refunds before the close %v, live %v", client.closes, client.refundsAtClose, srv.provider != nil)
	}
	second := srv.execute(confirmed(t, first, "recover"))
	if !second.Success || len(chain.refunds) != 1 || client.closes != 1 || client.opens != 1 {
		t.Fatalf("confirmed = %+v, %d refunds, %d opens, %d closes", second, len(chain.refunds), client.opens, client.closes)
	}
}

// The watchdog's refund, sent before its client closed, lands as it
// closes: recover reads the box again after the handoff and offers
// nothing.
func TestRecoverReadsAgainAfterTheHandOff(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	id := expiredTicket(t, srv, chain, 1)
	client := &stubClient{onClose: func() {
		delete(chain.boxes, id)
		chain.view.Pool.OpenTickets--
	}}
	srv.openProvider = client.open(chain)
	if _, err := srv.startClient(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	result := srv.execute(mainnetCmd("recover"))
	if result.Confirm != nil || client.closes != 1 || len(chain.refunds) != 0 || strings.Contains(result.Message, "refundable") {
		t.Fatalf("recover = %+v, %d closes", result, client.closes)
	}
}

// With tickets of both owners, recover hands the live client's tickets
// over, refunds the unjournaled ticket itself, and leaves the journaled one
// to a client it starts again.
func TestRecoverSplitsTicketsByOwner(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	journaled := expiredTicket(t, srv, chain, 1)
	manual := expiredTicket(t, srv, chain, 2)
	putJournalRow(t, srv, journaled, 300_000)
	client := &stubClient{}
	srv.openProvider = client.open(chain)
	if _, err := srv.startClient(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	first := srv.execute(mainnetCmd("recover"))
	if first.Confirm == nil || first.Confirm.Transfer.Tickets != 1 || !strings.Contains(first.Presentation.Summary, "Ticket "+journaled+": past its deadline with no operator claim: the SDK's journal holds it") {
		t.Fatalf("recover = %+v", first)
	}
	second := srv.execute(confirmed(t, first, "recover"))
	if !second.Success || len(chain.refunds) != 1 || !strings.Contains(second.Message, "Ticket "+manual+": refunded") {
		t.Fatalf("confirmed = %+v, %d refunds", second, len(chain.refunds))
	}
	if client.closes < 1 || srv.provider == nil {
		t.Fatalf("closes %d, live %v: the journaled ticket has no client", client.closes, srv.provider != nil)
	}
}

// A ticket in the journal that the ledger lacks is taken in by recover too.
func TestRecoverTakesInTheJournalsTickets(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	_, id := ticketID(3)
	putJournalRow(t, srv, id, 250_000)
	chain.boxes[id] = ticketBox(srv, 250_000, escrow.StatusOpen, pending)
	chain.view.Pool.OpenTickets = 1
	result := srv.execute(mainnetCmd("recover"))
	if !strings.Contains(result.Message, "Took in ticket "+id+", in the SDK's journal but missing from the ledger, at its 0.25 USDC.") {
		t.Fatalf("recover = %+v", result)
	}
	if e := ledgerEntry(t, srv, id); !e.Adopted || e.Ceiling != 250_000 {
		t.Fatalf("taken in as %+v", e)
	}
	if err := srv.state.spend.refusal(); err != nil {
		t.Fatalf("its slot is explained, but %v", err)
	}
}

// startClient opens the one client: for the running turn, or for a command
// while no turn runs. A command while a turn runs opens nothing, since
// that turn opens its own, and once one is open every caller gets it.
func TestStartClientOpensForTheRunningTurnOrNone(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	client := &stubClient{}
	srv.openProvider = client.open(chain)
	turn := &runningTurn{askID: "a", round: 1, done: make(chan struct{})}
	srv.running = turn
	if p, err := srv.startClient(context.Background(), nil); p != nil || err != nil || client.opens != 0 {
		t.Fatalf("a command during a turn = %v, %v, %d opens", p, err, client.opens)
	}
	opened, err := srv.startClient(context.Background(), turn)
	if opened == nil || err != nil || client.opens != 1 || srv.provider != opened {
		t.Fatalf("the running turn = %v, %v, %d opens", opened, err, client.opens)
	}
	srv.running = nil
	if p, err := srv.startClient(context.Background(), nil); p != opened || err != nil || client.opens != 1 {
		t.Fatalf("a command after = %v, %v, %d opens", p, err, client.opens)
	}
}
