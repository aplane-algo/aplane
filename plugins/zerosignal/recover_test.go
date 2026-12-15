// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// recoverServer is an initialized server over a stub chain showing view.
func recoverServer(t *testing.T, view payerView) (*server, *stubChain) {
	t.Helper()
	srv, chain := fundServer(t, view)
	chain.boxes = map[string]*escrow.TicketRecord{}
	chain.boxErrs = map[string]error{}
	chain.holders = map[string]bool{}
	return srv, chain
}

func mainnetCmd(args ...string) executeParams {
	params := zsCmd(args...)
	params.Context.Network = "mainnet"
	return params
}

// confirmed is the host's follow-up of a confirm result.
func confirmed(t *testing.T, result executeResult, args ...string) executeParams {
	t.Helper()
	if result.Confirm == nil {
		t.Fatalf("no confirm in %+v", result)
	}
	params := confirmedZS(result.Confirm.OperationID, args...)
	params.Context.Network = "mainnet"
	return params
}

// ticketID is a raw ticket ID and its ledger spelling.
func ticketID(n byte) ([]byte, string) {
	raw := bytes.Repeat([]byte{n}, 16)
	return raw, base64.StdEncoding.EncodeToString(raw)
}

// addTicket puts e in the server's ledger, as a turn would have.
func addTicket(t *testing.T, srv *server, e ticketEntry) {
	t.Helper()
	g := srv.state.spend
	g.mu.Lock()
	defer g.mu.Unlock()
	if e.Day == "" {
		e.Day = g.now().UTC().Format(dayLayout)
	}
	g.ledger.Tickets = append(g.ledger.Tickets, &e)
	g.index[e.TicketID] = &e
	if err := g.saveLocked(); err != nil {
		t.Fatal(err)
	}
}

// fundedTicket is a ticket the payer funded by a transfer that can still
// land at round 1000, mainnetParams' round.
func fundedTicket(id string, ceiling uint64) ticketEntry {
	return ticketEntry{TicketID: id, Ceiling: ceiling, FundingTxID: "FUNDTX", FundingLastValid: 1500}
}

// ticketBox is a box of the payer's whose settlement deadline is deadline.
func ticketBox(srv *server, maxPrice, status uint64, deadline time.Time) *escrow.TicketRecord {
	return &escrow.TicketRecord{
		PayerAddr: srv.state.settings.Payer, OperatorID: 7, NodeID: 9, MaxPrice: maxPrice,
		ExpiresAt: uint64(deadline.Unix()) - 60, SettlementGraceSeconds: 60, Status: status,
	}
}

var (
	expired = time.Now().Add(-10 * time.Minute)
	pending = time.Now().Add(time.Hour)
)

func ledgerEntry(t *testing.T, srv *server, id string) ticketEntry {
	t.Helper()
	g := srv.state.spend
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[id]
	if e == nil {
		t.Fatalf("ticket %s is not in the ledger", id)
	}
	return *e
}

// wantSignedByPayer decodes a signed transaction and checks the payer's
// signature on it.
func wantSignedByPayer(t *testing.T, srv *server, signed []byte) types.Transaction {
	t.Helper()
	var stx types.SignedTxn
	if err := msgpack.Decode(signed, &stx); err != nil {
		t.Fatal(err)
	}
	payer := mustAddress(srv.state.settings.Payer)
	if !ed25519.Verify(payer[:], append([]byte("TX"), msgpack.Encode(stx.Txn)...), stx.Sig[:]) {
		t.Fatal("the signature does not verify under the payer")
	}
	return stx.Txn
}

func TestRecoverRefundsAnExpiredTicketOnConfirmation(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	raw, id := ticketID(1)
	addTicket(t, srv, fundedTicket(id, 300_000))
	chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)

	first := srv.execute(mainnetCmd("recover"))
	want := payerTransfer{Kind: transferRefund, Asset: "300000", Fees: "2000", Tickets: 1}
	if !first.Success || first.Confirm == nil || *first.Confirm.Transfer != want {
		t.Fatalf("recover = %+v, want a refund to confirm", first)
	}
	if first.Presentation == nil || !strings.Contains(first.Presentation.Summary, "Ticket "+id+": past its deadline with no operator claim: refundable, 0.30 USDC back to the payer") {
		t.Fatalf("presentation = %+v", first.Presentation)
	}
	if len(chain.refunds) != 0 {
		t.Fatal("refunded before the confirmation")
	}

	second := srv.execute(confirmed(t, first, "recover"))
	if !second.Success || !strings.Contains(second.Message, "Ticket "+id+": refunded, 0.30 USDC back to the payer") {
		t.Fatalf("confirmed recover = %+v", second)
	}
	if len(chain.refunds) != 1 {
		t.Fatalf("%d refunds, want 1", len(chain.refunds))
	}
	txn := wantSignedByPayer(t, srv, chain.refunds[0].signed)
	method, _ := escrow.MethodByName("refundInactive")
	if txn.ApplicationArgs[0][0] != method.GetSelector()[0] || !bytes.Equal(txn.ApplicationArgs[1], append([]byte{0, 16}, raw...)) {
		t.Fatalf("refunded %x", txn.ApplicationArgs)
	}
	e := ledgerEntry(t, srv, id)
	if e.Resolution == nil || e.Resolution.Debit != 0 || !strings.Contains(e.Resolution.Evidence, crypto.GetTxID(txn)) {
		t.Fatalf("ledger = %+v", e.Resolution)
	}

	again := srv.execute(confirmed(t, first, "recover"))
	if again.Confirm != nil || len(chain.refunds) != 1 {
		t.Fatalf("the operation used again = %+v", again)
	}
}

func TestARefundCountsWhatDidNotComeBackAsSpent(t *testing.T) {
	cases := map[string]struct {
		paid      uint64
		wantDebit uint64
		wantOK    bool
	}{
		"in part":     {paid: 100_000, wantDebit: 200_000, wantOK: true},
		"to treasury": {paid: 0, wantDebit: 300_000, wantOK: true},
		"more":        {paid: 300_001},
	}
	for name, c := range cases {
		srv, chain := recoverServer(t, readyPayer())
		_, id := ticketID(1)
		addTicket(t, srv, fundedTicket(id, 300_000))
		chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
		chain.refundPaid = &c.paid
		result := srv.execute(confirmed(t, srv.execute(mainnetCmd("recover")), "recover"))
		e := ledgerEntry(t, srv, id)
		switch {
		case result.Success != c.wantOK:
			t.Errorf("%s: %+v", name, result)
		case c.wantOK && (e.Resolution == nil || e.Resolution.Debit != c.wantDebit):
			t.Errorf("%s: resolution %+v, want debit %d", name, e.Resolution, c.wantDebit)
		case !c.wantOK && e.Resolution != nil:
			t.Errorf("%s: resolved %+v", name, e.Resolution)
		case srv.state.spend.health() != nil:
			t.Errorf("%s: blocked spending: %v", name, srv.state.spend.health())
		}
	}
}

func TestAFailedRefundLeavesTheTicket(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	_, id := ticketID(1)
	addTicket(t, srv, fundedTicket(id, 300_000))
	chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
	chain.refundErr = errors.New("algod down")
	result := srv.execute(confirmed(t, srv.execute(mainnetCmd("recover")), "recover"))
	if result.Success || !strings.Contains(result.Message, "the refund failed: algod down") || ledgerEntry(t, srv, id).Resolution != nil {
		t.Fatalf("recover = %+v", result)
	}
}

func TestRecoverOffersNoRefundThePayerCannotReceive(t *testing.T) {
	for name, edit := range map[string]func(*payerView){
		"not opted in": func(v *payerView) { v.Account.USDC = nil },
		"frozen":       func(v *payerView) { v.Account.USDCFrozen = true },
		"unread":       func(v *payerView) { v.AccountErr = errors.New("algod down") },
	} {
		view := readyPayer()
		edit(&view)
		srv, chain := recoverServer(t, view)
		_, id := ticketID(1)
		addTicket(t, srv, fundedTicket(id, 300_000))
		chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
		result := srv.execute(mainnetCmd("recover"))
		if result.Confirm != nil || !strings.Contains(result.Message, "the payer cannot receive USDC") {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// A confirmation covers the tickets it showed: others in their place are
// offered again, and nothing is refunded.
func TestAConfirmedRefundOfOtherTicketsIsOfferedAgain(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	_, a := ticketID(1)
	_, b := ticketID(2)
	addTicket(t, srv, fundedTicket(a, 300_000))
	chain.boxes[a] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
	first := srv.execute(mainnetCmd("recover"))
	addTicket(t, srv, fundedTicket(b, 200_000))
	chain.boxes[b] = ticketBox(srv, 200_000, escrow.StatusOpen, expired)
	again := srv.execute(confirmed(t, first, "recover"))
	if again.Confirm == nil || again.Confirm.Transfer.Tickets != 2 || len(chain.refunds) != 0 {
		t.Fatalf("recover = %+v, %d refunds; want both offered and none made", again, len(chain.refunds))
	}
	if other := srv.execute(confirmed(t, first, "status")); other.Confirm != nil || len(chain.refunds) != 0 {
		t.Fatalf("an operation for another command = %+v", other)
	}
}

func TestRecoverRefundsAtMostThreeTicketsARun(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	for n := byte(1); n <= 4; n++ {
		_, id := ticketID(n)
		addTicket(t, srv, fundedTicket(id, 100_000))
		chain.boxes[id] = ticketBox(srv, 100_000, escrow.StatusOpen, expired)
	}
	result := srv.execute(mainnetCmd("recover"))
	if result.Confirm == nil || *result.Confirm.Transfer != (payerTransfer{Kind: transferRefund, Asset: "300000", Fees: "6000", Tickets: 3}) {
		t.Fatalf("recover = %+v", result.Confirm)
	}
	if done := srv.execute(confirmed(t, result, "recover")); !done.Success || len(chain.refunds) != 3 {
		t.Fatalf("confirmed = %+v, %d refunds", done, len(chain.refunds))
	}
}

func TestRecoverResolvesATicketWithoutABoxOnceItIsFinal(t *testing.T) {
	cases := map[string]struct {
		entry     ticketEntry
		wantDebit *uint64
		wantText  string
	}{
		"never funded": {
			entry:     ticketEntry{Ceiling: 300_000},
			wantDebit: new(uint64),
			wantText:  "resolved: never funded",
		},
		"its funding can still land": {
			entry:    ticketEntry{Ceiling: 300_000, FundingTxID: "FUNDTX", FundingLastValid: 981},
			wantText: "no box: it settled, or its open has not landed and may until round 981",
		},
		"its funding expired": {
			entry:     ticketEntry{Ceiling: 300_000, FundingTxID: "FUNDTX", FundingLastValid: 980},
			wantDebit: ptr(uint64(300_000)),
			wantText:  "resolved: it has no box, and its USDC transfer FUNDTX expired at round 980",
		},
		"adopted and gone": {
			entry:     ticketEntry{Ceiling: 300_000, Adopted: true},
			wantDebit: ptr(uint64(300_000)),
			wantText:  "resolved: taken in from the chain or the SDK's journal, it has no box",
		},
	}
	for name, c := range cases {
		srv, _ := recoverServer(t, readyPayer())
		_, id := ticketID(1)
		c.entry.TicketID = id
		addTicket(t, srv, c.entry)
		result := srv.execute(mainnetCmd("recover"))
		e := ledgerEntry(t, srv, id)
		switch {
		case !result.Success || !strings.Contains(result.Message, "Ticket "+id+": "+c.wantText):
			t.Errorf("%s: %+v", name, result)
		case c.wantDebit == nil && e.Resolution != nil:
			t.Errorf("%s: resolved %+v", name, e.Resolution)
		case c.wantDebit != nil && (e.Resolution == nil || e.Resolution.Debit != *c.wantDebit):
			t.Errorf("%s: resolution %+v, want debit %d", name, e.Resolution, *c.wantDebit)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestRecoverReportsWhatOnlyTimeOrOthersCanChange(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	frozen := ticketBox(srv, 300_000, escrow.StatusFrozen, pending)
	lapsed := ticketBox(srv, 300_000, escrow.StatusPendingSettle, expired)
	lapsed.PendingBy, lapsed.PendingAmount = escrow.PendingByOperator, 120_000
	cases := []struct {
		box  *escrow.TicketRecord
		want string
	}{
		{ticketBox(srv, 300_000, escrow.StatusOpen, pending), "settling, with a settlement deadline of " + pending.UTC().Format(deadlineLayout)},
		{lapsed, "past its deadline with the operator's claim of 0.12 USDC pending"},
		{frozen, "frozen for arbitration: it holds 0.30 USDC and a ticket pool slot"},
		{ticketBox(srv, 300_000, 99, expired), "in a state the escrow's rules do not recognize"},
	}
	for i, c := range cases {
		_, id := ticketID(byte(i + 1))
		addTicket(t, srv, fundedTicket(id, 300_000))
		chain.boxes[id] = c.box
	}
	readyPool := chain.view.Pool
	readyPool.OpenTickets = uint64(len(cases))
	chain.view.Pool = readyPool
	result := srv.execute(mainnetCmd("recover"))
	if !result.Success || result.Confirm != nil {
		t.Fatalf("recover = %+v", result)
	}
	for i, c := range cases {
		_, id := ticketID(byte(i + 1))
		if !strings.Contains(result.Message, "Ticket "+id+": "+c.want) {
			t.Errorf("lacks %q:\n%s", c.want, result.Message)
		}
		if ledgerEntry(t, srv, id).Resolution != nil {
			t.Errorf("ticket %d was resolved", i+1)
		}
	}
	if srv.state.spend.health() != nil || !strings.Contains(result.Message, "Ticket pool: it lacks nothing.") {
		t.Fatalf("health %v, message:\n%s", srv.state.spend.health(), result.Message)
	}
}

func TestRecoverBlocksSpendingOnABoxThatDoesNotMatchTheLedger(t *testing.T) {
	for name, edit := range map[string]func(*escrow.TicketRecord){
		"another payer":     func(b *escrow.TicketRecord) { b.PayerAddr = funder.String() },
		"above the ceiling": func(b *escrow.TicketRecord) { b.MaxPrice = 300_001 },
	} {
		srv, chain := recoverServer(t, readyPayer())
		_, id := ticketID(1)
		addTicket(t, srv, fundedTicket(id, 300_000))
		box := ticketBox(srv, 300_000, escrow.StatusOpen, expired)
		edit(box)
		chain.boxes[id] = box
		result := srv.execute(mainnetCmd("recover"))
		if result.Confirm != nil || srv.state.spend.health() == nil || !strings.Contains(result.Message, "Ticket "+id+": unknown") {
			t.Errorf("%s: %+v, health %v", name, result, srv.state.spend.health())
		}
	}
}

func TestRecoverKeepsATicketWhoseBoxCannotBeRead(t *testing.T) {
	view := readyPayer()
	view.Pool.OpenTickets = 3
	srv, chain := recoverServer(t, view)
	_, id := ticketID(1)
	addTicket(t, srv, ticketEntry{TicketID: id, Ceiling: 300_000})
	chain.boxErrs[id] = errors.New("algod down")
	result := srv.execute(mainnetCmd("recover"))
	switch {
	case !strings.Contains(result.Message, "Ticket "+id+": unknown, it counts at its ceiling of 0.30 USDC: algod down"):
		t.Fatalf("recover = %+v", result)
	case ledgerEntry(t, srv, id).Resolution != nil:
		t.Fatal("an unread ticket was resolved")
	case !strings.Contains(result.Message, "were not looked for, as a box could not be read"):
		t.Fatalf("no note on the skipped orphan check:\n%s", result.Message)
	case srv.state.spend.health() != nil:
		t.Fatal("an unread box blocked spending")
	}
}

func TestRecoverTakesInOpenTicketsTheLedgerLacks(t *testing.T) {
	view := readyPayer()
	view.Pool.OpenTickets = 1
	srv, chain := recoverServer(t, view)
	raw, id := ticketID(5)
	chain.boxes[id] = ticketBox(srv, 250_000, escrow.StatusOpen, expired)
	chain.live = []escrow.TicketBox{{IDRaw: raw, Record: *chain.boxes[id]}}
	result := srv.execute(mainnetCmd("recover"))
	if result.Confirm == nil || result.Confirm.Transfer.Tickets != 1 || !strings.Contains(result.Presentation.Summary, "Took in ticket "+id) {
		t.Fatalf("recover = %+v", result)
	}
	if e := ledgerEntry(t, srv, id); !e.Adopted || e.Ceiling != 250_000 || srv.state.spend.health() != nil {
		t.Fatalf("adopted %+v, health %v", e, srv.state.spend.health())
	}
	// A ticket the ledger holds is not taken in again.
	again := srv.execute(mainnetCmd("recover"))
	if strings.Contains(again.Presentation.Summary, "Took in") {
		t.Fatalf("took in again:\n%s", again.Presentation.Summary)
	}
}

// Pool slots recover cannot account for hold spending, durably: a failed
// listing keeps the hold through a restart. A slot that closed before it
// was found holds spending until midnight, its spend unknown.
func TestRecoverHoldsSpendingOnOpenTicketsItCannotFind(t *testing.T) {
	cases := map[string]struct {
		poolAfter uint64
		liveErr   error
		wantHold  string
		wantNote  string
	}{
		"missing": {poolAfter: 2, wantHold: holdUnexplained,
			wantNote: "The pool counts 2 open tickets and the ledger's verified boxes 1, with 1 of the escrow's boxes unreadable."},
		"closed meanwhile": {poolAfter: 1, wantHold: holdVanished, wantNote: "held until"},
		"not listed": {poolAfter: 2, liveErr: errors.New("algod down"), wantHold: holdUnexplained,
			wantNote: "the escrow's tickets could not be listed: algod down"},
	}
	for name, c := range cases {
		view := readyPayer()
		view.Pool.OpenTickets = 2
		srv, chain := recoverServer(t, view)
		raw, id := ticketID(5)
		box := ticketBox(srv, 250_000, escrow.StatusOpen, pending)
		chain.boxes[id] = box
		chain.live = []escrow.TicketBox{{IDRaw: raw, Record: *box}}
		chain.unreadable, chain.liveErr = 1, c.liveErr
		chain.poolAfter = &escrow.PayerDeposit{AlgoBalance: 115_300, OpenTickets: c.poolAfter}
		result := srv.execute(mainnetCmd("recover"))
		var held *holdError
		if !errors.As(srv.state.spend.refusal(), &held) || held.hold.Cause != c.wantHold || !strings.Contains(result.Message, c.wantNote) {
			t.Errorf("%s: refusal %v, message:\n%s", name, srv.state.spend.refusal(), result.Message)
			continue
		}
		// The hold is in spend.json: a restarted plugin keeps it.
		again, err := openSpendGuard(srv.state.dir, srv.state.settings.Payer, time.Now)
		if err != nil || !errors.As(again.refusal(), &held) || held.hold.Cause != c.wantHold {
			t.Errorf("%s: after a restart, refusal %v (%v)", name, again.refusal(), err)
		}
	}
}

func TestRecoverFinishesADepositOnConfirmation(t *testing.T) {
	srv, chain := recoverServer(t, funded())
	first := srv.execute(mainnetCmd("recover"))
	want := payerTransfer{Kind: transferDeposit, Algo: "115300", Fees: "2000"}
	if first.Confirm == nil || *first.Confirm.Transfer != want {
		t.Fatalf("recover = %+v", first)
	}
	if len(chain.deposits) != 0 {
		t.Fatal("deposited before the confirmation")
	}
	done := srv.execute(confirmed(t, first, "recover"))
	if !done.Success || len(chain.deposits) != 1 || chain.deposits[0].amount != 115_300 || !chain.deposits[0].optIn {
		t.Fatalf("confirmed = %+v, deposits %+v", done, chain.deposits)
	}
}

// A deposit whose amount changed by the confirmation is shown again, and
// nothing is deposited until the new amount is confirmed.
func TestRecoverOffersAChangedDepositAgain(t *testing.T) {
	srv, chain := recoverServer(t, funded())
	first := srv.execute(mainnetCmd("recover"))
	chain.view.Terms.QuotaDue = 22_500
	chain.view.Account.MicroAlgos += 22_500
	again := srv.execute(confirmed(t, first, "recover"))
	want := payerTransfer{Kind: transferDeposit, Algo: "137800", Fees: "2000"}
	if again.Confirm == nil || *again.Confirm.Transfer != want || len(chain.deposits) != 0 {
		t.Fatalf("confirmed after a change = %+v, deposits %+v, want %+v offered", again, chain.deposits, want)
	}
	if done := srv.execute(confirmed(t, again, "recover")); !done.Success || len(chain.deposits) != 1 || chain.deposits[0].amount != 137_800 {
		t.Fatalf("confirmed = %+v, deposits %+v", done, chain.deposits)
	}
}

// The local clock may run ahead of the chain's: a ticket just past its
// deadline is not refunded yet.
func TestRecoverWaitsOutTheClocksSkew(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	_, id := ticketID(1)
	addTicket(t, srv, fundedTicket(id, 300_000))
	chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, time.Now().Add(-time.Minute))
	chain.view.Pool.OpenTickets = 1
	result := srv.execute(mainnetCmd("recover"))
	if result.Confirm != nil || !strings.Contains(result.Message, "Ticket "+id+": settling") {
		t.Fatalf("recover = %+v", result)
	}
}

func TestRecoverKeepsATicketItCouldNotResolve(t *testing.T) {
	srv, _ := recoverServer(t, readyPayer())
	_, id := ticketID(1)
	addTicket(t, srv, ticketEntry{TicketID: id, Ceiling: 300_000})
	// The journal's lock file exists, as once a client has run.
	if _, err := srv.journalRows(context.Background()); err != nil {
		t.Fatal(err)
	}
	mustChmod(t, srv.state.dir, 0o500)
	t.Cleanup(func() { mustChmod(t, srv.state.dir, 0o700) })
	result := srv.execute(mainnetCmd("recover"))
	if !strings.Contains(result.Message, "Ticket "+id+": unknown") || strings.Contains(result.Message, "resolved:") {
		t.Fatalf("recover = %+v", result)
	}
	if srv.state.spend.health() == nil {
		t.Fatal("a failed ledger write did not block spending")
	}
}

func TestRecoverOffersNoDepositThePayerCannotCover(t *testing.T) {
	view := funded()
	view.Account.MicroAlgos--
	srv, _ := recoverServer(t, view)
	result := srv.execute(mainnetCmd("recover"))
	if result.Confirm != nil || !strings.Contains(result.Message, "Ticket pool: it lacks 0.1153 ALGO, more than the payer can spare; zs fund adds it.") {
		t.Fatalf("recover = %+v", result)
	}
}

func TestRecoverRefundsBeforeOfferingADeposit(t *testing.T) {
	srv, chain := recoverServer(t, funded())
	_, id := ticketID(1)
	addTicket(t, srv, fundedTicket(id, 300_000))
	chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
	result := srv.execute(mainnetCmd("recover"))
	if result.Confirm == nil || result.Confirm.Transfer.Kind != transferRefund ||
		!strings.Contains(result.Presentation.Summary, "zs recover offers the deposit once no refund is waiting") {
		t.Fatalf("recover = %+v", result)
	}
}

func TestRecoverWithNothingToDo(t *testing.T) {
	srv, _ := recoverServer(t, readyPayer())
	result := srv.execute(mainnetCmd("recover"))
	want := "Payer " + srv.state.settings.Payer + "\nNo ticket is waiting to be settled or recovered.\nTicket pool: it lacks nothing."
	if !result.Success || result.Confirm != nil || result.Message != want {
		t.Fatalf("recover = %+v", result)
	}
}

func TestRecoverRefusals(t *testing.T) {
	srv, _ := recoverServer(t, readyPayer())
	if result := srv.execute(zsCmd("recover")); result.Success || !strings.Contains(result.Message, "switch the shell to mainnet") {
		t.Fatalf("off mainnet = %+v", result)
	}
	srv.running = &runningTurn{}
	if result := srv.execute(mainnetCmd("recover")); result.Success || !strings.Contains(result.Message, "a model turn is running") {
		t.Fatalf("in a turn = %+v", result)
	}
}

// A refund whose fee changed by the confirmation is shown again, and a
// refund call the SDK composed above the fee confirmed is not signed.
func TestARefundIsMadeAtTheFeeConfirmed(t *testing.T) {
	srv, chain := recoverServer(t, readyPayer())
	_, id := ticketID(1)
	addTicket(t, srv, fundedTicket(id, 300_000))
	chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
	first := srv.execute(mainnetCmd("recover"))
	chain.minFee = 2000
	again := srv.execute(confirmed(t, first, "recover"))
	if again.Confirm == nil || again.Confirm.Transfer.Fees != "4000" || len(chain.refunds) != 0 {
		t.Fatalf("confirmed after the fee rose = %+v, %d refunds", again.Confirm, len(chain.refunds))
	}
	chain.callFee = 4001
	result := srv.execute(confirmed(t, again, "recover"))
	if result.Success || len(chain.refunds) != 0 || !strings.Contains(result.Message, "above the 4000 confirmed") {
		t.Fatalf("a refund above the confirmed fee = %+v", result)
	}
	if e := ledgerEntry(t, srv, id); e.Resolution != nil {
		t.Fatalf("the ticket was resolved: %+v", e.Resolution)
	}
}

// A deposit call the SDK composed above the fee confirmed is not signed.
func TestARecoveryDepositIsMadeAtTheFeeConfirmed(t *testing.T) {
	srv, chain := recoverServer(t, funded())
	first := srv.execute(mainnetCmd("recover"))
	chain.callFee = 2001
	if done := srv.execute(confirmed(t, first, "recover")); done.Success || len(chain.deposits) != 0 || !strings.Contains(done.Message, "above 2000") {
		t.Fatalf("a deposit above the confirmed fee = %+v, deposits %+v", done, chain.deposits)
	}
}

// A refund is signed only while the payer can receive it, read just before
// each one: in a batch, a holding frozen after the first refund leaves the
// rest unsigned, and a holding frozen, or an account that cannot be read,
// by the confirmation refunds nothing.
func TestRecoverRefundsOnlyWhileThePayerCanReceive(t *testing.T) {
	twoExpired := func(t *testing.T) (*server, *stubChain, []string) {
		srv, chain := recoverServer(t, readyPayer())
		var ids []string
		for n := byte(1); n <= 2; n++ {
			_, id := ticketID(n)
			addTicket(t, srv, fundedTicket(id, 300_000))
			chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, expired)
			ids = append(ids, id)
		}
		return srv, chain, ids
	}

	srv, chain, ids := twoExpired(t)
	first := srv.execute(mainnetCmd("recover"))
	chain.afterRefund = func(v *payerView) { v.Account.USDCFrozen = true }
	result := srv.execute(confirmed(t, first, "recover"))
	if result.Success || len(chain.refunds) != 1 || !strings.Contains(result.Message, "treasury") {
		t.Fatalf("a holding frozen mid-batch = %+v, %d refunds", result, len(chain.refunds))
	}
	resolved := 0
	for _, id := range ids {
		if ledgerEntry(t, srv, id).Resolution != nil {
			resolved++
		}
	}
	if resolved != 1 {
		t.Fatalf("%d tickets resolved, want the refunded one", resolved)
	}

	for name, edit := range map[string]func(*stubChain){
		"frozen by the confirmation":     func(c *stubChain) { c.view.Account.USDCFrozen = true },
		"unreadable by the confirmation": func(c *stubChain) { c.view.AccountErr = errors.New("algod down") },
		"unreadable at signing":          func(c *stubChain) { c.holdErr = errors.New("algod down") },
	} {
		srv, chain, _ := twoExpired(t)
		first := srv.execute(mainnetCmd("recover"))
		edit(chain)
		srv.execute(confirmed(t, first, "recover"))
		if len(chain.refunds) != 0 {
			t.Errorf("%s: %d refunds, want none", name, len(chain.refunds))
		}
	}
}

// Recovery's own read of the pool reaches the guard: a slot the ledger and
// journal cannot account for, seen there and gone by the slot count, holds
// spending until midnight, through a restart. A ticket the ledger or the
// journal holds explains its slot, so neither leaves a hold.
func TestRecoverRecordsItsFirstReadOfThePool(t *testing.T) {
	gone := func(c *stubChain) {
		c.afterPool = func(c *stubChain) {
			c.view.Pool.OpenTickets = 0
			c.afterPool = nil
		}
	}
	view := readyPayer()
	view.Pool.OpenTickets = 1
	srv, chain := recoverServer(t, view)
	// A ticket the ledger has resolved explains no slot.
	settled := fundedTicket("c2V0dGxlZHNldHRsZWRzZXR0bGVkMQ==", 300_000)
	settled.Resolution = &resolution{Debit: 44_000, Evidence: "settle SETTLE"}
	addTicket(t, srv, settled)
	gone(chain)
	srv.execute(mainnetCmd("recover"))
	wantHold(t, srv.state.spend, holdVanished, "held until")
	again, err := openSpendGuard(srv.state.dir, srv.state.settings.Payer, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	wantHold(t, again, holdVanished, "held until")
	again.mu.Lock()
	until := again.ledger.Holds[0].Until
	again.mu.Unlock()
	if until == nil || !until.Equal(nextUTCDay(time.Now())) {
		t.Fatalf("the hold ends at %v, want the next UTC midnight", until)
	}

	known := map[string]func(*server, string){
		"the ledger's":  func(srv *server, id string) { addTicket(t, srv, fundedTicket(id, 300_000)) },
		"the journal's": func(srv *server, id string) { putJournalRow(t, srv, id, 300_000) },
	}
	for name, add := range known {
		srv, chain := recoverServer(t, view)
		_, id := ticketID(1)
		add(srv, id)
		chain.boxes[id] = ticketBox(srv, 300_000, escrow.StatusOpen, pending)
		gone(chain)
		srv.execute(mainnetCmd("recover"))
		if err := srv.state.spend.refusal(); err != nil {
			t.Errorf("%s ticket: refusal %v, want none", name, err)
		}
	}
}
