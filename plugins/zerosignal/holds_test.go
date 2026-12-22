// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/zs"
)

// wantHold checks that g refuses spending under a hold of cause whose
// message says want.
func wantHold(t *testing.T, g *spendGuard, cause, want string) {
	t.Helper()
	var held *holdError
	err := g.Admit(1)
	if !errors.As(err, &held) || held.hold.Cause != cause || !errors.Is(err, errSpendBlocked) || !strings.Contains(err.Error(), want) {
		t.Fatalf("Admit = %v, want a %s hold saying %q", err, cause, want)
	}
}

func openBox(id byte) escrow.TicketBox {
	raw, _ := ticketID(id)
	return escrow.TicketBox{IDRaw: raw, Record: escrow.TicketRecord{PayerAddr: testPayer, MaxPrice: 100, Status: escrow.StatusOpen}}
}

// Unexplained slots hold spending through a restart. Taking in a ticket
// for some and seeing the rest close leaves a hold until midnight, as what
// they spent is unknown; only then does spending resume.
func TestAVanishedSlotHoldsSpendingUntilMidnight(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(turn("a", 1))
	if err := g.noteSlots(slotCount{open: 2}); err != nil {
		t.Fatal(err)
	}
	wantHold(t, g, holdUnexplained, "the ticket pool has 2 tickets the ledger cannot account for; run zs recover")

	g = reopenGuard(t, dir, clock)
	g.beginTurn(turn("a", 1))
	wantHold(t, g, holdUnexplained, "2 tickets")
	if _, adopted, err := g.adopt(openBox(1)); !adopted || err != nil {
		t.Fatalf("adopt: %v, %v", adopted, err)
	}
	wantHold(t, g, holdUnexplained, "1 ticket the ledger")
	// Days pass: an unexplained hold does not end with time.
	clock.set(at("2026-12-17T10:00:00Z"))
	wantHold(t, g, holdUnexplained, "1 ticket the ledger")

	// The other slot closed before it was found.
	if err := g.noteSlots(slotCount{open: 1, live: 1}); err != nil {
		t.Fatal(err)
	}
	wantHold(t, g, holdVanished, "held until 2026-12-18 00:00 UTC")
	clock.set(at("2026-12-17T23:59:59Z"))
	wantHold(t, g, holdVanished, "2026-12-18 00:00 UTC")
	clock.set(at("2026-12-18T00:00:00Z"))
	if err := g.Admit(1); err != nil {
		t.Fatalf("after midnight: %v", err)
	}
}

// A ticket taken in for every unexplained slot ends the hold at once, and
// leaves a restore hold in force until its own end.
func TestAccountingForEverySlotEndsOnlyItsHold(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(turn("a", 1))
	if until, err := g.holdUntilMidnight(holdRestored); err != nil || !until.Equal(at("2026-12-15T00:00:00Z")) {
		t.Fatalf("hold until %v, %v", until, err)
	}
	if err := g.noteSlots(slotCount{open: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.adopt(openBox(1)); err != nil {
		t.Fatal(err)
	}
	if err := g.noteSlots(slotCount{open: 1, live: 1}); err != nil {
		t.Fatal(err)
	}
	wantHold(t, g, holdRestored, "held until 2026-12-15 00:00 UTC: the state was restored from a copy")
	if holds := g.summary().Holds; len(holds) != 1 {
		t.Fatalf("holds %v, want the restore hold alone", holds)
	}

	// Without a restore hold, the same steps leave none.
	g2, _ := newGuard(t, clock)
	g2.beginTurn(turn("a", 1))
	if err := g2.noteSlots(slotCount{open: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g2.adopt(openBox(1)); err != nil {
		t.Fatal(err)
	}
	if err := g2.noteSlots(slotCount{open: 1, live: 1}); err != nil {
		t.Fatal(err)
	}
	if err := g2.Admit(1); err != nil {
		t.Fatalf("every slot accounted for: %v", err)
	}

	// Midnight ends the restore hold, and the next write drops it.
	clock.set(at("2026-12-15T00:00:00Z"))
	if err := g.Admit(1); err != nil {
		t.Fatalf("after midnight: %v", err)
	}
	mustReserve(t, g, "t1", 100)
	if holds := reopenGuard(t, dir, clock).ledger.Holds; len(holds) != 0 {
		t.Fatalf("holds kept after their end: %+v", holds)
	}
}

// A later count with more unexplained slots raises the hold's count, so
// that taking in fewer tickets than went missing still ends in a hold
// until midnight.
func TestAHoldCountsTheMostSlotsMissing(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, _ := newGuard(t, clock)
	g.beginTurn(turn("a", 1))
	for _, c := range []slotCount{{open: 1}, {open: 3}, {open: 2}} {
		if err := g.noteSlots(c); err != nil {
			t.Fatal(err)
		}
	}
	wantHold(t, g, holdUnexplained, "3 tickets")
	for id := byte(1); id <= 2; id++ {
		if _, _, err := g.adopt(openBox(id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.noteSlots(slotCount{open: 2, live: 2}); err != nil {
		t.Fatal(err)
	}
	wantHold(t, g, holdVanished, "held until 2026-12-15 00:00 UTC")
}

// admissionServer is a recover server whose turns would open a provider
// that counts its opens.
func admissionServer(t *testing.T, view payerView) (*server, *stubChain, *int) {
	t.Helper()
	srv, chain := recoverServer(t, view)
	opens := new(int)
	srv.openProvider = func(context.Context, *pluginState) (*provider, error) {
		*opens++
		return nil, errors.New("no client in tests")
	}
	return srv, chain, opens
}

func runTestTurn(srv *server) *providerFailure {
	return srv.runTurn(context.Background(), nil, completeParams{AskID: "a", Round: 1, SettingsRevision: "1"}).Failure
}

// The first turn of a process compares the ledger with the chain before
// any client opens. A read that fails refuses the turn and is tried again
// on the next; a slot no verified ticket explains holds spending; a check
// that passes is not run again.
func TestTheFirstTurnChecksThePoolsSlots(t *testing.T) {
	_, id := ticketID(1)
	cases := map[string]struct {
		setup    func(srv *server, chain *stubChain)
		wantCode string
		wantHold string
	}{
		"nothing open": {setup: func(*server, *stubChain) {}},
		"a ledger ticket open": {setup: func(srv *server, chain *stubChain) {
			addTicket(t, srv, fundedTicket(id, 300_000))
			chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, pending)
			chain.view.Pool.OpenTickets = 1
		}},
		"an open landing between the reads": {setup: func(srv *server, chain *stubChain) {
			addTicket(t, srv, fundedTicket(id, 300_000))
			chain.view.Pool.OpenTickets = 1
			chain.afterPool = func(c *stubChain) { c.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, pending) }
		}},
		"an unreadable box": {wantCode: "unchecked", setup: func(srv *server, chain *stubChain) {
			addTicket(t, srv, fundedTicket(id, 300_000))
			chain.boxErrs[id] = errors.New("algod down")
		}},
		"an unreadable pool": {wantCode: "unchecked", setup: func(_ *server, chain *stubChain) {
			chain.view.PoolErr = errors.New("algod down")
		}},
		"a box that is not the ledger's": {wantCode: "spending_blocked", setup: func(srv *server, chain *stubChain) {
			addTicket(t, srv, fundedTicket(id, 300_000))
			chain.boxes[id] = ticketBox(srv, 300_001, escrow.StatusOpen, pending)
		}},
		"a slot the ledger lacks": {wantCode: "spending_blocked", wantHold: holdUnexplained, setup: func(_ *server, chain *stubChain) {
			chain.view.Pool.OpenTickets = 1
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv, chain, opens := admissionServer(t, readyPayer())
			c.setup(srv, chain)
			failure := runTestTurn(srv)
			if c.wantCode == "" {
				if failure == nil || failure.Code != "no_client" || *opens != 1 || !srv.slotsChecked {
					t.Fatalf("turn = %+v, opens %d, checked %v", failure, *opens, srv.slotsChecked)
				}
				reads := chain.poolReads
				runTestTurn(srv)
				if chain.poolReads != reads {
					t.Fatal("a passed check ran again")
				}
				return
			}
			if failure == nil || failure.Code != c.wantCode || *opens != 0 || srv.slotsChecked {
				t.Fatalf("turn = %+v, opens %d, checked %v", failure, *opens, srv.slotsChecked)
			}
			var held *holdError
			if got := errors.As(srv.state.spend.refusal(), &held); got != (c.wantHold != "") || got && held.hold.Cause != c.wantHold {
				t.Fatalf("refusal %v, want a %q hold", srv.state.spend.refusal(), c.wantHold)
			}
			if c.wantCode == "unchecked" {
				chain.boxErrs, chain.view.PoolErr = map[string]error{}, nil
				if failure := runTestTurn(srv); failure == nil || failure.Code != "no_client" || !srv.slotsChecked {
					t.Fatalf("the next turn = %+v, checked %v", failure, srv.slotsChecked)
				}
			}
		})
	}
}

// A ticket in the SDK's journal that the ledger lacks, from a ledger write
// that failed, is taken in at its MaxPrice before the slots are counted.
func TestTheCheckTakesInTheJournalsTickets(t *testing.T) {
	srv, chain, _ := admissionServer(t, readyPayer())
	_, id := ticketID(1)
	putJournalRow(t, srv, id, 250_000)
	chain.boxes[id] = ticketBox(srv, 250_000, escrow.StatusOpen, pending)
	chain.view.Pool.OpenTickets = 1
	if failure := runTestTurn(srv); failure == nil || failure.Code != "no_client" {
		t.Fatalf("turn = %+v", failure)
	}
	if e := ledgerEntry(t, srv, id); !e.Adopted || e.Ceiling != 250_000 || e.Resolution != nil {
		t.Fatalf("taken in as %+v", e)
	}
}

// putJournalRow writes an open row for ticket id to the SDK's journal file,
// as a client that has since stopped did.
func putJournalRow(t *testing.T, srv *server, id string, maxPrice uint64) {
	t.Helper()
	journal, err := zs.OpenFileJournal(srv.state.dir + "/" + journalFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = journal.Close() }()
	dep, _, err := zs.ResolveNetwork(mainnetNetwork)
	if err != nil {
		t.Fatal(err)
	}
	rec := zs.TicketRecord{
		TicketID: id, OpenTxID: "OPENTX", EscrowAppID: mainnetDeployment.EscrowAppID, Deployment: dep.Key(),
		Payer: srv.state.settings.Payer, MaxPrice: maxPrice, ExpiresAt: time.Now().Add(-time.Hour),
		Status: zs.TicketOpen, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if err := journal.Put(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
}

// zs recover restored holds spending until the UTC day ends, written
// before anything is read: a recovery that cannot reach the chain still
// holds, a restart keeps the hold, and a clean scan does not end it. Only
// midnight does.
func TestRecoverRestoredHoldsSpendingUntilMidnight(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	srv.state.spend.now = clock.now
	srv.openProvider = noClient
	srv.openChain = noNetwork
	const held = "ZeroSignal spending is held until 2026-12-15 00:00 UTC: the state was restored from a copy"

	first := srv.execute(mainnetCmd("recover", "restored"))
	if first.Success || !strings.Contains(first.Message, held) || !strings.Contains(first.Message, "could not reach mainnet") {
		t.Fatalf("recover restored = %+v", first)
	}
	// A restart reads the hold from spend.json.
	g, err := openSpendGuard(srv.state.dir, srv.state.settings.Payer, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	srv.state.spend = g
	reads := 0
	srv.openChain = func(context.Context, string) (payerChain, error) {
		reads++
		return nil, errors.New("no network in tests")
	}
	if failure := runTestTurn(srv); failure == nil || failure.Code != "spending_blocked" || !strings.Contains(failure.Message, held) || reads != 0 {
		t.Fatalf("turn = %+v, %d chain reads", failure, reads)
	}
	if text := srv.state.ledgerText(false); !strings.Contains(text, "Hold:        "+held) {
		t.Fatalf("status:\n%s", text)
	}

	// A clean scan, restored or not, leaves the hold as it was.
	srv.openChain = func(context.Context, string) (payerChain, error) { return chain, nil }
	for _, args := range [][]string{{"recover"}, {"recover", "restored"}} {
		clock.set(at("2026-12-14T23:00:00Z"))
		result := srv.execute(mainnetCmd(args...))
		if !result.Success || !strings.Contains(result.Message, held) {
			t.Fatalf("zs %v = %+v", args, result)
		}
	}
	wantHold(t, srv.state.spend, holdRestored, "2026-12-15 00:00 UTC")

	clock.set(at("2026-12-15T00:00:00Z"))
	if failure := runTestTurn(srv); failure == nil || failure.Code != "no_client" {
		t.Fatalf("turn after midnight = %+v", failure)
	}
	// A confirmation's follow-up never holds again.
	followUp := confirmedZS("op", "recover", "restored")
	followUp.Context.Network = "mainnet"
	srv.execute(followUp)
	if err := srv.state.spend.refusal(); err != nil {
		t.Fatalf("a follow-up held again: %v", err)
	}
}

// A slot the first read finds unexplained and the second finds gone was
// no ticket the ledger knows: what it spent is unknown, so spending is held
// until midnight and no client opens.
func TestASlotGoneOnTheSecondReadHoldsSpending(t *testing.T) {
	srv, chain, opens := admissionServer(t, readyPayer())
	chain.view.Pool.OpenTickets = 1
	chain.afterPool = func(c *stubChain) { c.view.Pool.OpenTickets = 0 }
	if failure := runTestTurn(srv); failure == nil || failure.Code != "spending_blocked" || *opens != 0 {
		t.Fatalf("turn = %+v, %d clients opened", failure, *opens)
	}
	wantHold(t, srv.state.spend, holdVanished, "held until")
}

// A second read that fails keeps the hold the first read set, through a
// restart; the next check, finding the slot gone, holds until midnight.
func TestAFailedSecondReadKeepsTheHold(t *testing.T) {
	srv, chain, _ := admissionServer(t, readyPayer())
	chain.view.Pool.OpenTickets = 1
	chain.afterPool = func(c *stubChain) {
		c.view.PoolErr = errors.New("algod down")
		c.afterPool = nil
	}
	if failure := runTestTurn(srv); failure == nil || failure.Code != "spending_blocked" {
		t.Fatalf("turn = %+v", failure)
	}
	g, err := openSpendGuard(srv.state.dir, srv.state.settings.Payer, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	g.beginTurn(turn("a", 1))
	wantHold(t, g, holdUnexplained, "1 ticket the ledger cannot account for")

	// The restarted plugin's check finds the slot gone.
	srv.state.spend = g
	srv.slotsChecked = false
	chain.view.PoolErr, chain.view.Pool.OpenTickets = nil, 0
	if err := srv.checkSlots(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantHold(t, g, holdVanished, "held until")
}

// A ticket the escrow's listing finds is offered only on its own box, read
// by ID: one whose box cannot be read is shown as unknown, nothing is
// offered, and spending stays held until the slots are counted again.
func TestRecoverOffersAFoundTicketOnlyOnItsOwnBox(t *testing.T) {
	view := readyPayer()
	view.Pool.OpenTickets = 1
	srv, chain := recoverServer(t, view)
	raw, id := ticketID(5)
	chain.live = []escrow.TicketBox{{IDRaw: raw, Record: *ticketBox(srv, 250_000, escrow.StatusOpen, expired)}}
	chain.boxErrs[id] = errors.New("algod down")
	result := srv.execute(mainnetCmd("recover"))
	switch {
	case result.Confirm != nil || len(chain.refunds) != 0:
		t.Fatalf("offered %+v for a ticket whose box was not read", result.Confirm)
	case !strings.Contains(result.Message, "Ticket "+id+": unknown"):
		t.Fatalf("recover:\n%s", result.Message)
	case !strings.Contains(result.Message, "held until the ticket pool's slots are counted again") || strings.Contains(result.Message, "0 tickets"):
		t.Fatalf("hold text:\n%s", result.Message)
	}
	wantHold(t, srv.state.spend, holdUnexplained, "counted again")
}

// Between the reads a known ticket's open lands and another slot closes:
// the known ticket accounts for one slot, not both, so spending is still
// held until midnight for the one that closed.
func TestALateOpenExplainsOnlyItsOwnSlot(t *testing.T) {
	srv, chain, _ := admissionServer(t, readyPayer())
	_, id := ticketID(1)
	addTicket(t, srv, fundedTicket(id, 300_000))
	chain.view.Pool.OpenTickets = 2
	chain.afterPool = func(c *stubChain) {
		c.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, pending)
		c.view.Pool.OpenTickets = 1
		c.afterPool = nil
	}
	if failure := runTestTurn(srv); failure == nil || failure.Code != "spending_blocked" {
		t.Fatalf("turn = %+v", failure)
	}
	wantHold(t, srv.state.spend, holdVanished, "held until")
}
