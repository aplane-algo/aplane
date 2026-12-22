// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/zs"
)

const testPayer = "B4EBLWSNRJTXK6BMTASIIMLALGTFZTNVBE7KEDZRDQJZMKQMFZN2J2TBJI"

// testClock is a settable clock.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// newGuard is a guard over a fresh ledger in its own 0700 directory.
func newGuard(t *testing.T, clock *testClock) (*spendGuard, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "zerosignal")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := newSpendLedger(dir, testPayer); err != nil {
		t.Fatal(err)
	}
	return reopenGuard(t, dir, clock), dir
}

func reopenGuard(t *testing.T, dir string, clock *testClock) *spendGuard {
	t.Helper()
	g, err := openSpendGuard(dir, testPayer, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// turn is a model turn with the default caps.
func turn(ask string, round int) spendTurn {
	return spendTurn{AskID: ask, Round: round, PerAskLimit: defaultPerAskLimit, DailyLimit: defaultDailyLimit}
}

// resolve sets a ticket's debit as evidence would.
func resolve(t *testing.T, g *spendGuard, ticketID string, debit uint64) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.index[ticketID].Resolution = &resolution{Debit: debit, Evidence: "test"}
}

func mustReserve(t *testing.T, g *spendGuard, ticketID string, maxPrice uint64) {
	t.Helper()
	if err := g.Reserve(ticketID, maxPrice); err != nil {
		t.Fatalf("reserve %s for %d: %v", ticketID, maxPrice, err)
	}
}

func wantCap(t *testing.T, err error, which string) {
	t.Helper()
	var capErr *capError
	if !errors.As(err, &capErr) || capErr.Cap != which {
		t.Fatalf("got %v, want the %s cap", err, which)
	}
}

func TestReserveHoldsEachCapToTheMicroUSDC(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, _ := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "t1", 300_000)
	wantCap(t, g.Reserve("t2", 200_001), "per-ask")
	mustReserve(t, g, "t2", 200_000)
	wantCap(t, g.Reserve("t3", 1), "per-ask")

	// Other asks fill the day up to its cap, and not a microUSDC past it.
	for i := range 9 {
		g.beginTurn(turn(fmt.Sprintf("ask-%d", i+2), 1))
		mustReserve(t, g, fmt.Sprintf("day-%d", i), 500_000)
	}
	g.beginTurn(turn("ask-last", 1))
	wantCap(t, g.Reserve("over", 1), "daily")
	wantCap(t, g.Admit(1), "daily")
}

func TestAdmitIsAdvisoryAndReserveStillChecks(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, _ := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	if err := g.Admit(100_000); err != nil {
		t.Fatalf("admit: %v", err)
	}
	// A node can sign a ceiling above the estimate it was admitted on.
	wantCap(t, g.Reserve("t1", 600_000), "per-ask")
	wantCap(t, g.Admit(600_000), "per-ask")
}

func TestTheGuardRefusesOutsideATurn(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, _ := newGuard(t, clock)
	if err := g.Admit(1); !errors.Is(err, errNoTurn) {
		t.Fatalf("admit outside a turn: %v", err)
	}
	g.beginTurn(turn("ask-1", 1))
	g.endTurn()
	if err := g.Reserve("t1", 1); !errors.Is(err, errNoTurn) {
		t.Fatalf("reserve after the turn: %v", err)
	}
}

func TestARepeatedTicketIDIsTheNodesFault(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "t1", 100_000)
	if err := g.Reserve("t1", 100_000); !errors.Is(err, zs.ErrDuplicateTicket) {
		t.Fatalf("second reserve of t1: %v, want ErrDuplicateTicket", err)
	}
	// After a restart too.
	g = reopenGuard(t, dir, clock)
	g.beginTurn(turn("ask-2", 1))
	if err := g.Reserve("t1", 100_000); !errors.Is(err, zs.ErrDuplicateTicket) {
		t.Fatalf("reserve of t1 after a restart: %v, want ErrDuplicateTicket", err)
	}
}

func TestSettleAndReleaseFreeNothing(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, _ := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "t1", 300_000)
	g.Settle("t1", 40_000)
	g.Settle("t1", 1) // a later report does not replace the first
	g.Release("t1")
	g.Settle("unknown", 5)
	g.Release("unknown")

	wantCap(t, g.Reserve("t2", 200_001), "per-ask")
	e := g.index["t1"]
	if e.Charged == nil || *e.Charged != 40_000 || !e.Released || e.Resolution != nil {
		t.Fatalf("t1 recorded as %+v", e)
	}
	if len(g.ledger.Tickets) != 1 {
		t.Fatalf("unknown tickets were recorded: %d tickets", len(g.ledger.Tickets))
	}
}

func TestUnresolvedCeilingsCarryAcrossMidnight(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T23:59:00Z")}
	g, _ := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "open", 400_000)
	mustReserve(t, g, "done", 100_000)
	resolve(t, g, "done", 55_000)

	clock.set(at("2026-12-15T00:01:00Z"))
	// The ask keeps its cap across midnight: 0.40 + 0.055 of 0.50 used.
	wantCap(t, g.Reserve("t3", 45_001), "per-ask")
	// A new ask's day counts yesterday's unresolved ticket, not the
	// resolved one.
	g.beginTurn(spendTurn{AskID: "ask-2", Round: 1, PerAskLimit: 1_000_000, DailyLimit: 900_000})
	wantCap(t, g.Reserve("t4", 500_001), "daily")
	mustReserve(t, g, "t4", 500_000)
	if sum := g.summary(); sum.DayUsed != 900_000 || sum.Unresolved != 2 {
		t.Fatalf("summary %+v", sum)
	}
}

func TestAClockSetBackStopsReservations(t *testing.T) {
	clock := &testClock{t: at("2026-12-15T00:30:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "t1", 100_000)
	resolve(t, g, "t1", 1)

	clock.set(at("2026-12-15T00:29:00Z")) // within the skew
	mustReserve(t, g, "t2", 1)

	// Back to yesterday, where the day's tickets would not count.
	clock.set(at("2026-12-14T23:00:00Z"))
	if err := g.Reserve("t3", 1); !errors.Is(err, errClockBehind) {
		t.Fatalf("reserve with the clock set back: %v", err)
	}
	if err := g.Admit(1); !errors.Is(err, errSpendBlocked) {
		t.Fatalf("admit after the clock was set back: %v", err)
	}
	// A restart does not forget the latest reservation.
	g = reopenGuard(t, dir, clock)
	g.beginTurn(turn("ask-2", 1))
	if err := g.Reserve("t3", 1); !errors.Is(err, errClockBehind) {
		t.Fatalf("reserve after a restart with the clock set back: %v", err)
	}
}

func TestTheLedgerSurvivesARestart(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "t1", 300_000)
	g.Settle("t1", 40_000)
	g.Release("t1")

	g = reopenGuard(t, dir, clock)
	g.beginTurn(turn("ask-1", 2))
	wantCap(t, g.Reserve("t2", 200_001), "per-ask")
	e := g.index["t1"]
	if e.Charged == nil || *e.Charged != 40_000 || !e.Released || e.Day != "2026-12-14" || e.Round != 1 {
		t.Fatalf("t1 after a restart: %+v", e)
	}
}

func TestAFailedWriteBlocksSpending(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustChmod(t, dir, 0o500)
	t.Cleanup(func() { mustChmod(t, dir, 0o700) })

	if err := g.Reserve("t1", 100_000); !errors.Is(err, errSpendBlocked) {
		t.Fatalf("reserve with the ledger unwritable: %v", err)
	}
	// The reservation still counts: the write may have landed.
	if sum := g.summary(); sum.DayUsed != 100_000 || !errors.Is(sum.Blocked, errSpendBlocked) {
		t.Fatalf("summary %+v", sum)
	}
	mustChmod(t, dir, 0o700)
	if err := g.Admit(1); !errors.Is(err, errSpendBlocked) {
		t.Fatalf("admit once writes work again: %v", err)
	}
}

func TestConcurrentCallbacksNeverPassTheCap(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(spendTurn{AskID: "ask-1", Round: 1, PerAskLimit: 1_000_000, DailyLimit: 1_000_000})

	var wg sync.WaitGroup
	var mu sync.Mutex
	reserved := 0
	for i := range 40 {
		wg.Go(func() {
			id := fmt.Sprintf("t%d", i)
			if g.Reserve(id, 100_000) == nil {
				mu.Lock()
				reserved++
				mu.Unlock()
			}
			// The watchdog and reconciler report on their own goroutines.
			g.Settle(id, 10_000)
			g.Release(id)
			g.Release(fmt.Sprintf("t%d", (i+1)%40))
		})
	}
	wg.Wait()
	if reserved != 10 {
		t.Fatalf("%d reservations of 0.10 fit a 1.00 cap", reserved)
	}
	g = reopenGuard(t, dir, clock)
	if sum := g.summary(); sum.DayUsed != 1_000_000 || sum.Unresolved != 10 {
		t.Fatalf("after a restart: %+v", sum)
	}
}

func TestResolvedTicketsAgeOut(t *testing.T) {
	clock := &testClock{t: at("2026-12-10T10:00:00Z")}
	g, _ := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "resolved", 100)
	mustReserve(t, g, "unresolved", 100)
	resolve(t, g, "resolved", 0)
	clock.set(at("2026-12-13T10:00:00Z"))
	g.beginTurn(turn("ask-2", 1))
	mustReserve(t, g, "new", 100)
	if g.index["resolved"] != nil || g.index["unresolved"] == nil || len(g.ledger.Tickets) != 2 {
		t.Fatalf("tickets after three days: %d", len(g.ledger.Tickets))
	}
}

func TestOpenRefusesALedgerItCannotTrust(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"another payer":      func(m map[string]any) { m["payer"] = "X" },
		"another deployment": func(m map[string]any) { m["deployment"] = "localnet" },
		"another schema":     func(m map[string]any) { m["schema_version"] = 2 },
		"no ticket list":     func(m map[string]any) { delete(m, "tickets") },
		"a repeated ticket": func(m map[string]any) {
			ts := m["tickets"].([]any)
			m["tickets"] = append(ts, ts[0])
		},
		"a bad day": func(m map[string]any) {
			m["tickets"].([]any)[0].(map[string]any)["day"] = "14/12/2026"
		},
		"a debit above its ceiling": func(m map[string]any) {
			m["tickets"].([]any)[0].(map[string]any)["resolution"] = map[string]any{"debit": 101, "evidence": "x"}
		},
		"an unknown field": func(m map[string]any) { m["reset"] = true },
		"an unexplained hold with no missing slot": func(m map[string]any) {
			m["holds"] = []any{map[string]any{"cause": holdUnexplained, "since": "2026-12-14T10:00:00Z"}}
		},
		"an unexplained hold with an end": func(m map[string]any) {
			m["holds"] = []any{map[string]any{"cause": holdUnexplained, "since": "2026-12-14T10:00:00Z", "missing": 1, "until": "2026-12-15T00:00:00Z"}}
		},
		"a restore hold with no end": func(m map[string]any) {
			m["holds"] = []any{map[string]any{"cause": holdRestored, "since": "2026-12-14T10:00:00Z"}}
		},
		"a hold for another cause": func(m map[string]any) {
			m["holds"] = []any{map[string]any{"cause": "paused", "since": "2026-12-14T10:00:00Z", "until": "2026-12-15T00:00:00Z"}}
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			clock := &testClock{t: at("2026-12-14T10:00:00Z")}
			g, dir := newGuard(t, clock)
			g.beginTurn(turn("ask-1", 1))
			mustReserve(t, g, "t1", 100)
			editJSONFile(t, filepath.Join(dir, spendFile), edit)
			if _, err := openSpendGuard(dir, testPayer, clock.now); !errors.Is(err, errInsecureState) {
				t.Fatalf("open: %v, want errInsecureState", err)
			}
		})
	}
}

func TestStateNeverReplacesAMissingLedger(t *testing.T) {
	dir := newStateDir(t)
	if _, err := openState(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, spendFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := openState(dir); err == nil || !strings.Contains(err.Error(), "restore it from your backup") {
		t.Fatalf("open without spend.json: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, spendFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a new ledger was made: %v", err)
	}
}

func TestAPartialFirstStartKeepsTheLedger(t *testing.T) {
	dir := newStateDir(t)
	state, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	state.spend.beginTurn(turn("ask-1", 1))
	mustReserve(t, state.spend, "t1", 100)
	if err := os.Remove(filepath.Join(dir, settingsFile)); err != nil {
		t.Fatal(err)
	}
	state, err = openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if state.spend.index["t1"] == nil {
		t.Fatal("recreating the settings replaced the ledger")
	}
}

// fakeJournal is a journal whose writes can fail.
type fakeJournal struct {
	fail error
	puts []zs.TicketRecord
}

func (j *fakeJournal) Put(_ context.Context, rec zs.TicketRecord) error {
	if j.fail != nil {
		return j.fail
	}
	j.puts = append(j.puts, rec)
	return nil
}

func (j *fakeJournal) Delete(context.Context, string) error { return j.fail }

func (j *fakeJournal) List(context.Context, string, zs.Deployment) ([]zs.TicketRecord, error) {
	return nil, j.fail
}

func TestTheJournalRecordsOpensInTheLedger(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, _ := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "t1", 100)
	journal := &spendJournal{inner: &fakeJournal{}, guard: g}
	expires := at("2026-12-14T10:05:00Z")
	if err := journal.Put(context.Background(), zs.TicketRecord{TicketID: "t1", OpenTxID: "OPEN", ExpiresAt: expires, Status: zs.TicketOpen}); err != nil {
		t.Fatal(err)
	}
	if err := journal.Delete(context.Background(), "t1"); err != nil {
		t.Fatal(err)
	}
	e := g.index["t1"]
	if e.OpenTxID != "OPEN" || e.ExpiresAt == nil || !e.ExpiresAt.Equal(expires) || !e.JournalDeleted || e.Resolution != nil {
		t.Fatalf("t1 recorded as %+v", e)
	}
	if g.health() != nil {
		t.Fatalf("blocked: %v", g.health())
	}
}

func TestAnUnreservedOpenBlocksSpending(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, _ := newGuard(t, clock)
	journal := &spendJournal{inner: &fakeJournal{}, guard: g}
	if err := journal.Put(context.Background(), zs.TicketRecord{TicketID: "stranger", Status: zs.TicketOpen}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(g.health(), errSpendBlocked) {
		t.Fatalf("health %v", g.health())
	}
}

func TestAJournalFailureBlocksSpending(t *testing.T) {
	for name, call := range map[string]func(*spendJournal) error{
		"put":    func(j *spendJournal) error { return j.Put(context.Background(), zs.TicketRecord{TicketID: "t1"}) },
		"delete": func(j *spendJournal) error { return j.Delete(context.Background(), "t1") },
		"list": func(j *spendJournal) error {
			_, err := j.List(context.Background(), testPayer, zs.Deployment{})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			clock := &testClock{t: at("2026-12-14T10:00:00Z")}
			g, _ := newGuard(t, clock)
			g.beginTurn(turn("ask-1", 1))
			diskFull := errors.New("no space left on device")
			if err := call(&spendJournal{inner: &fakeJournal{fail: diskFull}, guard: g}); !errors.Is(err, diskFull) {
				t.Fatalf("%s: %v", name, err)
			}
			if err := g.Reserve("t2", 1); !errors.Is(err, errSpendBlocked) {
				t.Fatalf("reserve after a journal failure: %v", err)
			}
		})
	}
}

func TestResolveRecordsChainEvidence(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	g.beginTurn(turn("ask-1", 1))
	mustReserve(t, g, "A", 300_000)
	mustReserve(t, g, "B", 200_000)
	g.endTurn()
	if err := g.resolve("C", 0, "x"); err == nil {
		t.Fatal("resolved a ticket the ledger lacks")
	}
	if err := g.resolve("A", 100_000, "refunded in part"); err != nil {
		t.Fatal(err)
	}
	if err := g.resolve("A", 0, "again"); err == nil {
		t.Fatal("resolved a ticket twice")
	}
	if got := g.unresolved(); len(got) != 1 || got[0].TicketID != "B" {
		t.Fatalf("unresolved = %+v, want B", got)
	}
	if err := g.resolve("B", 200_001, "too much"); err == nil || g.health() == nil {
		t.Fatalf("a debit above the ceiling = %v, health %v; want refused and latched", err, g.health())
	}
	reopened := reopenGuard(t, dir, clock)
	if e := reopened.index["A"]; e.Resolution == nil || e.Resolution.Debit != 100_000 || e.Resolution.Evidence != "refunded in part" {
		t.Fatalf("A in the ledger file: %+v", e.Resolution)
	}
	// A resolved ticket counts only on its own day; B, unresolved, on every day.
	clock.set(at("2026-12-15T10:00:00Z"))
	if got := reopened.summary(); got.DayUsed != 200_000 || got.Unresolved != 1 {
		t.Fatalf("the next day = %+v, want B's ceiling only", got)
	}
}

func TestAdoptTakesInAnOpenTicketOnce(t *testing.T) {
	clock := &testClock{t: at("2026-12-14T10:00:00Z")}
	g, dir := newGuard(t, clock)
	box := escrow.TicketBox{IDRaw: []byte("0123456789abcdef"), Record: escrow.TicketRecord{MaxPrice: 250_000}}
	entry, adopted, err := g.adopt(box)
	if err != nil || !adopted {
		t.Fatalf("adopt = %v, %v", adopted, err)
	}
	if !entry.ReservedAt.Equal(clock.now()) {
		t.Fatalf("reserved at %v, want now", entry.ReservedAt)
	}
	entry.ReservedAt = time.Time{}
	want := ticketEntry{TicketID: "MDEyMzQ1Njc4OWFiY2RlZg==", Day: "2026-12-14", Ceiling: 250_000, Adopted: true}
	if !reflect.DeepEqual(entry, want) {
		t.Fatalf("adopted %+v, want %+v", entry, want)
	}
	if _, adopted, err := g.adopt(box); adopted || err != nil {
		t.Fatalf("adopting it again = %v, %v; want skipped", adopted, err)
	}
	reopened := reopenGuard(t, dir, clock)
	if e := reopened.index[want.TicketID]; e == nil || !e.Adopted || e.Ceiling != 250_000 {
		t.Fatalf("in the ledger file: %+v", e)
	}
	if got := reopened.summary(); got.DayUsed != 250_000 {
		t.Fatalf("an adopted ticket counts %d today, want its MaxPrice", got.DayUsed)
	}
}

func TestTheLedgerRefusesAFundedTicketWithoutItsLastValidRound(t *testing.T) {
	ledger := spendLedger{SchemaVersion: spendSchemaVersion, Deployment: deploymentMainnet, Payer: testPayer, Tickets: []*ticketEntry{
		{TicketID: "A", Day: "2026-12-14", Ceiling: 1, FundingTxID: "TX"},
	}}
	if _, err := ledger.check(testPayer); err == nil {
		t.Fatal("accepted a funded ticket with no last valid round")
	}
	ledger.Tickets[0].FundingLastValid = 1000
	if _, err := ledger.check(testPayer); err != nil {
		t.Fatal(err)
	}
}

// health is why the guard admits nothing, or nil.
func (g *spendGuard) health() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.blocked
}
