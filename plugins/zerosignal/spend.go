// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/zs"
)

// The spend ledger, spend.json, is what keeps the payer under its caps. It
// holds every ticket the SDK reserved, with the most it can debit, and
// lowers that only on evidence of what it did debit. The rules, and the SDK
// behaviour they rest on, are in temp/zerosignal-stage4-plan.md ("ZS2
// ledger rules").

const (
	spendFile          = "spend.json"
	spendSchemaVersion = 1
	dayLayout          = "2006-01-02"
	// clockSkew is how far the clock may stand behind the latest recorded
	// reservation before the guard takes it for a clock set back, which
	// could reopen a day's cap, and refuses to reserve.
	clockSkew = 2 * time.Minute
	// keepResolvedDays is how many days a resolved ticket is kept after its
	// reservation day; by then it counts toward no cap.
	keepResolvedDays = 2
)

var (
	// errSpendBlocked is a guard that stopped admitting turns: its ledger
	// or the SDK's journal failed to write, or its state is inconsistent.
	errSpendBlocked = errors.New("ZeroSignal spending is blocked")
	// errNoTurn is an SDK call outside a model turn.
	errNoTurn = errors.New("no model turn is running")
	// errTurnStopped is an SDK call for a turn the host cancelled.
	errTurnStopped = errors.New("the model turn was cancelled")
	// errClockBehind is a clock behind the ledger's latest reservation.
	errClockBehind = errors.New("the clock is behind the latest reservation")
)

// capError is a reservation that would take the payer over a cap.
type capError struct {
	Cap    string // "per-ask" or "daily"
	Used   uint64 // microUSDC already counted against the cap
	Amount uint64 // microUSDC the reservation needs
	Limit  uint64
}

func (e *capError) Error() string {
	return fmt.Sprintf("the %s cap of %s USDC has %s USDC counted against it, and this turn needs up to %s more",
		e.Cap, formatUSDC(e.Limit), formatUSDC(e.Used), formatUSDC(e.Amount))
}

// spendLedger is spend.json.
type spendLedger struct {
	SchemaVersion int    `json:"schema_version"`
	Deployment    string `json:"deployment"`
	Payer         string `json:"payer"`
	// LatestReserve is when the latest reservation was recorded.
	LatestReserve time.Time      `json:"latest_reserve"`
	Tickets       []*ticketEntry `json:"tickets"`
	// Holds stop new spending until each ends.
	Holds []spendHold `json:"holds,omitempty"`
}

// Hold causes.
const (
	// holdRestored is a state restored from a copy: what was spent today
	// after the copy was taken is unknown, so nothing more is until the UTC
	// day ends. Only time clears it.
	holdRestored = "restored"
	// holdUnexplained is a ticket pool with more occupied slots than the
	// ledger's verified tickets: tickets the ledger lacks, whose ceilings it
	// does not count. zs recover clears it by taking in a verified box for
	// every missing slot.
	holdUnexplained = "unexplained"
	// holdVanished is a slot that closed before recovery accounted for it:
	// its ticket debited an unknown amount today, so nothing more is spent
	// until the UTC day ends.
	holdVanished = "vanished"
)

// spendHold stops new spending, durably: through a restart, and whatever a
// scan finds, until it ends. Recovery stays open under every hold.
type spendHold struct {
	Cause string    `json:"cause"`
	Since time.Time `json:"since"`
	// Until is when a restored or vanished hold ends: the next UTC midnight
	// after it began. An unexplained hold has none.
	Until *time.Time `json:"until,omitempty"`
	// Missing is how many slots an unexplained hold has found unexplained,
	// and Found how many of them a ticket has since accounted for: one
	// recovery took in, or a known ticket whose box a second read found.
	Missing uint64 `json:"missing,omitempty"`
	Found   uint64 `json:"found,omitempty"`
}

// holdError is a reservation refused under a hold.
type holdError struct{ hold spendHold }

func (e *holdError) Error() string {
	until := ""
	if e.hold.Until != nil {
		until = e.hold.Until.UTC().Format("2006-01-02 15:04 MST")
	}
	switch e.hold.Cause {
	case holdRestored:
		return "ZeroSignal spending is held until " + until + ": the state was restored from a copy, so what was spent today after the copy is unknown"
	case holdVanished:
		return "ZeroSignal spending is held until " + until + ": ticket pool slots closed before recovery could account for them, so what they spent today is unknown"
	}
	if e.hold.Found >= e.hold.Missing {
		return "ZeroSignal spending is held until the ticket pool's slots are counted again; run zs recover"
	}
	return fmt.Sprintf("ZeroSignal spending is held: the ticket pool has %s the ledger cannot account for; run zs recover", ticketsText(e.hold.Missing-e.hold.Found))
}

func (e *holdError) Unwrap() error { return errSpendBlocked }

// nextUTCDay is the UTC midnight after t.
func nextUTCDay(t time.Time) time.Time {
	d := t.UTC()
	return time.Date(d.Year(), d.Month(), d.Day()+1, 0, 0, 0, 0, time.UTC)
}

// ticketEntry is one reserved ticket. The SDK's callbacks and journal
// writes are recorded as they arrive; none of them alone says what the
// ticket debited.
type ticketEntry struct {
	TicketID   string    `json:"ticket_id"`
	AskID      string    `json:"ask_id"`
	Round      int       `json:"round"`
	Day        string    `json:"day"` // the reservation's UTC date
	ReservedAt time.Time `json:"reserved_at"`
	// Ceiling is the ticket's MaxPrice: the USDC its open locks, from which
	// the operator's charge and the protocol fee are paid, so the most it
	// can debit.
	Ceiling uint64 `json:"ceiling"`
	// FundingTxID is the USDC transfer the payer signed against this
	// ticket's ceiling. The node signs the open in its group, which may name
	// another of the turn's tickets: what the field counts is that one
	// transfer was signed per ticket.
	FundingTxID string `json:"funding_txid,omitempty"`
	// FundingLastValid is the transfer's last valid round: after it, the
	// transfer, and so the open it was signed for, can no longer land.
	FundingLastValid uint64 `json:"funding_last_valid,omitempty"`
	// Adopted is a ticket the ledger did not hold, found open on chain or
	// in the SDK's journal (a ledger restored from an older copy, or one
	// whose write failed): its funding is unknown, its ceiling is its
	// MaxPrice, and its open may have landed.
	Adopted bool `json:"adopted,omitempty"`
	// From the journal's open row.
	OpenTxID  string     `json:"open_txid,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Charged is the first charge Settle reported.
	Charged        *uint64 `json:"charged,omitempty"`
	Released       bool    `json:"released,omitempty"`
	JournalDeleted bool    `json:"journal_deleted,omitempty"`
	// Resolution is set only on evidence of the ticket's whole debit.
	Resolution *resolution `json:"resolution,omitempty"`
}

type resolution struct {
	// Debit is the whole USDC debit, the protocol fee included.
	Debit    uint64 `json:"debit"`
	Evidence string `json:"evidence"`
}

// exposure is what a ticket counts against the caps: its debit once that
// is known, its ceiling until then. A pending ticket never looks free.
func (e *ticketEntry) exposure() uint64 {
	if e.Resolution != nil {
		return e.Resolution.Debit
	}
	return e.Ceiling
}

// countsOn reports whether a ticket counts against a day's cap: one reserved
// that day (or later, on a clock since set back), or an older one still
// unresolved, whose ceiling carries across midnight.
func (e *ticketEntry) countsOn(day string) bool {
	return e.Day >= day || e.Resolution == nil
}

// spendTurn binds the SDK's Admit and Reserve to the model turn running,
// with the caps the person allowed for it. Turns run one at a time.
type spendTurn struct {
	AskID       string
	Round       int
	PerAskLimit uint64
	DailyLimit  uint64
	// stop closes when the host cancels the turn: from then on nothing more
	// is reserved or opened for it.
	stop <-chan struct{}
}

// spendGuard is the payer's zs.SpendGuard over the ledger. The SDK calls it
// from the request and from its refund watchdog and reconciler goroutines.
type spendGuard struct {
	mu     sync.Mutex
	path   string
	now    func() time.Time
	ledger spendLedger
	index  map[string]*ticketEntry
	turn   *spendTurn
	// blocked latches the first write failure or inconsistency.
	blocked error
}

var _ zs.SpendGuard = (*spendGuard)(nil)

// newSpendLedger creates spend.json for a new payer.
func newSpendLedger(dir, payer string) error {
	ledger := spendLedger{SchemaVersion: spendSchemaVersion, Deployment: deploymentMainnet, Payer: payer, Tickets: []*ticketEntry{}}
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, spendFile), append(data, '\n'))
}

// openSpendGuard reads spend.json, which must exist: a payer's ledger is
// created with it, and a missing one is never silently replaced.
func openSpendGuard(dir, payer string, now func() time.Time) (*spendGuard, error) {
	path := filepath.Join(dir, spendFile)
	var ledger spendLedger
	if err := readStateJSON(path, &ledger); err != nil {
		return nil, fmt.Errorf("the spend ledger: %w", err)
	}
	index, err := ledger.check(payer)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errInsecureState, path, err)
	}
	return &spendGuard{path: path, now: now, ledger: ledger, index: index}, nil
}

var dayPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func (l *spendLedger) check(payer string) (map[string]*ticketEntry, error) {
	switch {
	case l.SchemaVersion != spendSchemaVersion:
		return nil, fmt.Errorf("schema version %d, not %d", l.SchemaVersion, spendSchemaVersion)
	case l.Deployment != deploymentMainnet:
		return nil, fmt.Errorf("deployment %q, not %q", l.Deployment, deploymentMainnet)
	case l.Payer != payer:
		return nil, fmt.Errorf("it is payer %s's, not %s's", l.Payer, payer)
	case l.Tickets == nil:
		return nil, errors.New("it has no ticket list")
	}
	index := make(map[string]*ticketEntry, len(l.Tickets))
	for _, e := range l.Tickets {
		switch {
		case e == nil || e.TicketID == "":
			return nil, errors.New("a ticket without an ID")
		case index[e.TicketID] != nil:
			return nil, fmt.Errorf("ticket %s twice", e.TicketID)
		case !dayPattern.MatchString(e.Day):
			return nil, fmt.Errorf("ticket %s has day %q", e.TicketID, e.Day)
		case e.Resolution != nil && e.Resolution.Debit > e.Ceiling:
			return nil, fmt.Errorf("ticket %s debited more than its ceiling", e.TicketID)
		case e.FundingTxID != "" && e.FundingLastValid == 0:
			return nil, fmt.Errorf("ticket %s is funded with no last valid round", e.TicketID)
		}
		index[e.TicketID] = e
	}
	for _, h := range l.Holds {
		switch {
		case h.Cause == holdUnexplained && (h.Until != nil || h.Missing == 0):
			return nil, errors.New("an unexplained hold with an end or no missing slot")
		case (h.Cause == holdRestored || h.Cause == holdVanished) && h.Until == nil:
			return nil, fmt.Errorf("a %s hold with no end", h.Cause)
		case h.Cause != holdUnexplained && h.Cause != holdRestored && h.Cause != holdVanished:
			return nil, fmt.Errorf("a hold for %q", h.Cause)
		}
	}
	return index, nil
}

// spendSummary is what zs status shows of the ledger.
type spendSummary struct {
	// DayUsed is what counts against today's cap.
	DayUsed uint64
	// Unresolved is how many tickets still count at their ceiling.
	Unresolved int
	// Blocked is why spending is blocked, or nil.
	Blocked error
	// Holds are the holds in force.
	Holds []error
}

func (g *spendGuard) summary() spendSummary {
	g.mu.Lock()
	defer g.mu.Unlock()
	today := g.now().UTC().Format(dayLayout)
	s := spendSummary{Blocked: g.blocked}
	for _, h := range g.activeHoldsLocked() {
		s.Holds = append(s.Holds, &holdError{hold: h})
	}
	for _, e := range g.ledger.Tickets {
		if e.countsOn(today) {
			s.DayUsed = saturatingAdd(s.DayUsed, e.exposure())
		}
		if e.Resolution == nil {
			s.Unresolved++
		}
	}
	return s
}

// beginTurn binds the SDK's calls to a model turn and its caps; endTurn
// ends it.
func (g *spendGuard) beginTurn(turn spendTurn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.turn = &turn
}

func (g *spendGuard) endTurn() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.turn = nil
}

// inTurn reports whether a model turn is running.
func (g *spendGuard) inTurn() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.turn != nil
}

// fund allows the USDC transfer txid of an open group: one already funded
// again, or else the latest ticket reserved in the running turn at exactly
// amount and not yet funded, which it records as funded, with the
// transfer's last valid round, before the signature exists. Each transfer
// thus uses up its own reserved ceiling.
func (g *spendGuard) fund(txid string, amount, lastValid uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.admissibleLocked(); err != nil {
		return err
	}
	var free *ticketEntry
	for _, e := range g.ledger.Tickets {
		if e.FundingTxID == txid {
			return nil
		}
		if e.AskID == g.turn.AskID && e.Round == g.turn.Round && e.FundingTxID == "" && e.Ceiling == amount {
			free = e
		}
	}
	if free == nil {
		return fmt.Errorf("a USDC transfer of %d to the escrow, which no unfunded ticket of this turn reserved", amount)
	}
	free.FundingTxID, free.FundingLastValid = txid, lastValid
	return g.saveLocked()
}

// settleable allows the payer's settle of ticketID at the verified charge
// the SDK reported for it, so the debit a landed settle makes is the one
// resolveSettled computes; before a charge, only at zero, which debits
// nothing or freezes the ticket (the SDK accepts an operator's zero claim,
// or freezes an over-claim against a receipt that failed its checks).
func (g *spendGuard) settleable(ticketID string, amount uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[ticketID]
	switch {
	case e == nil:
		return fmt.Errorf("a settle of ticket %s, which the ledger never reserved", ticketID)
	case e.Charged == nil && amount != 0:
		return fmt.Errorf("a settle of ticket %s at %d, which has no verified charge", ticketID, amount)
	case e.Charged == nil:
		return nil
	case *e.Charged != amount:
		return fmt.Errorf("a settle of ticket %s at %d, not its verified charge of %d", ticketID, amount, *e.Charged)
	}
	return nil
}

// recorded allows settlement, refund and protest work on a ticket the ledger
// holds, whether or not spending is blocked or a turn runs.
func (g *spendGuard) recorded(ticketID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.index[ticketID] == nil {
		return fmt.Errorf("escrow work on ticket %s, which the ledger never reserved", ticketID)
	}
	return nil
}

// turnReserved is the sum of the ceilings reserved in a turn.
func (g *spendGuard) turnReserved(askID string, round int) uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	var sum uint64
	for _, e := range g.ledger.Tickets {
		if e.AskID == askID && e.Round == round {
			sum = saturatingAdd(sum, e.Ceiling)
		}
	}
	return sum
}

// resolveSettled lowers a ticket to its debit once its settle is seen to
// land: the charge the payer's settle carried, which settleable bound to the
// verified charge, plus the protocol fee at the ticket's open-time rates.
func (g *spendGuard) resolveSettled(ticketID string, feeBps, discountBps uint64, evidence string) (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[ticketID]
	if e == nil || e.Charged == nil {
		return 0, fmt.Errorf("ticket %s has no verified charge", ticketID)
	}
	debit, err := settledDebit(*e.Charged, feeBps, discountBps)
	if err != nil {
		return 0, fmt.Errorf("ticket %s: %w", ticketID, err)
	}
	return debit, g.resolveLocked(e, debit, evidence)
}

// resolve lowers a ticket to the debit chain evidence other than its settle
// shows: a refund seen confirmed, or a ticket whose outcome is final.
func (g *spendGuard) resolve(ticketID string, debit uint64, evidence string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[ticketID]
	if e == nil {
		return fmt.Errorf("ticket %s is not in the ledger", ticketID)
	}
	return g.resolveLocked(e, debit, evidence)
}

func (g *spendGuard) resolveLocked(e *ticketEntry, debit uint64, evidence string) error {
	if e.Resolution != nil {
		return fmt.Errorf("ticket %s is already resolved", e.TicketID)
	}
	if debit > e.Ceiling {
		err := fmt.Errorf("ticket %s debited %d, above its ceiling of %d", e.TicketID, debit, e.Ceiling)
		g.latchLocked(err)
		return err
	}
	e.Resolution = &resolution{Debit: debit, Evidence: evidence}
	return g.saveLocked()
}

// unresolved is a copy of every ticket still counted at its ceiling.
func (g *spendGuard) unresolved() []ticketEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	var entries []ticketEntry
	for _, e := range g.ledger.Tickets {
		if e.Resolution == nil {
			entries = append(entries, *e)
		}
	}
	return entries
}

// adopt records a ticket open on chain at its box's MaxPrice from today, as
// Reserve would have, unless the ledger holds it already; it reports
// whether it did.
func (g *spendGuard) adopt(box escrow.TicketBox) (ticketEntry, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	id := base64.StdEncoding.EncodeToString(box.IDRaw)
	if g.index[id] != nil {
		return ticketEntry{}, false, nil
	}
	now := g.now().UTC()
	entry := &ticketEntry{
		TicketID:   id,
		Day:        now.Format(dayLayout),
		ReservedAt: now,
		Ceiling:    box.Record.MaxPrice,
		Adopted:    true,
	}
	g.ledger.Tickets = append(g.ledger.Tickets, entry)
	g.index[id] = entry
	if h := g.holdLocked(holdUnexplained); h != nil {
		h.Found++
	}
	return *entry, true, g.saveLocked()
}

// holdLocked is the hold of cause in force, or nil.
func (g *spendGuard) holdLocked(cause string) *spendHold {
	now := g.now()
	for i := range g.ledger.Holds {
		h := &g.ledger.Holds[i]
		if h.Cause == cause && (h.Until == nil || now.Before(*h.Until)) {
			return h
		}
	}
	return nil
}

// activeHoldsLocked are the holds in force.
func (g *spendGuard) activeHoldsLocked() []spendHold {
	var active []spendHold
	for _, cause := range []string{holdRestored, holdVanished, holdUnexplained} {
		if h := g.holdLocked(cause); h != nil {
			active = append(active, *h)
		}
	}
	return active
}

// holdUntilMidnight holds spending until the next UTC midnight, for cause,
// and writes the hold before it returns.
func (g *spendGuard) holdUntilMidnight(cause string) (time.Time, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.holdUntilMidnightLocked(cause)
}

func (g *spendGuard) holdUntilMidnightLocked(cause string) (time.Time, error) {
	now := g.now().UTC()
	until := nextUTCDay(now)
	if h := g.holdLocked(cause); h != nil && !h.Until.Before(until) {
		return *h.Until, nil
	}
	g.dropHoldLocked(cause)
	g.ledger.Holds = append(g.ledger.Holds, spendHold{Cause: cause, Since: now, Until: &until})
	return until, g.saveLocked()
}

func (g *spendGuard) dropHoldLocked(cause string) {
	g.ledger.Holds = slices.DeleteFunc(g.ledger.Holds, func(h spendHold) bool { return h.Cause == cause })
}

// noteSlots records a count of the pool's slots, durably before it
// returns. Slots the ledger cannot account for hold spending, or raise the
// hold's count. A count with none ends the hold once recovery has taken in
// a ticket for each slot it found missing; slots that closed first leave a
// hold until midnight in its place, as what they spent is unknown.
func (g *spendGuard) noteSlots(c slotCount) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if missing := c.unexplained(); missing > 0 {
		return g.raiseUnexplainedLocked(missing)
	}
	h := g.holdLocked(holdUnexplained)
	if h == nil {
		return nil
	}
	vanished := h.Found < h.Missing
	g.dropHoldLocked(holdUnexplained)
	if vanished {
		_, err := g.holdUntilMidnightLocked(holdVanished)
		return err
	}
	return g.saveLocked()
}

// notePool records a read of the pool made without reading boxes before
// it, so it cannot say which slots the ledger's tickets hold: only that
// slots beyond every ticket the ledger has unresolved are unexplained.
// Those raise the unexplained hold; the read never lowers one.
func (g *spendGuard) notePool(open uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var unresolved uint64
	for _, e := range g.ledger.Tickets {
		if e.Resolution == nil {
			unresolved++
		}
	}
	if open <= unresolved {
		return nil
	}
	return g.raiseUnexplainedLocked(open - unresolved)
}

// raiseUnexplainedLocked records missing slots found unexplained at once,
// setting the unexplained hold or raising its count.
func (g *spendGuard) raiseUnexplainedLocked(missing uint64) error {
	h := g.holdLocked(holdUnexplained)
	switch {
	case h == nil:
		g.ledger.Holds = append(g.ledger.Holds, spendHold{Cause: holdUnexplained, Since: g.now().UTC(), Missing: missing})
	case h.Missing < h.Found+missing:
		h.Missing = h.Found + missing
	default:
		return nil
	}
	return g.saveLocked()
}

// noteFound records known tickets whose boxes a second read found, each
// accounting for a slot an unexplained hold found missing.
func (g *spendGuard) noteFound(n uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	h := g.holdLocked(holdUnexplained)
	if h == nil || n == 0 {
		return nil
	}
	h.Found += n
	return g.saveLocked()
}

// takeInJournaled records the journal's tickets the ledger lacks at their
// MaxPrice, from today: a ledger whose write failed, or one restored from
// an older copy than the journal, never counted them.
func (g *spendGuard) takeInJournaled(rows []zs.TicketRecord) ([]ticketEntry, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().UTC()
	var taken []ticketEntry
	for _, rec := range rows {
		if rec.TicketID == "" || g.index[rec.TicketID] != nil {
			continue
		}
		entry := &ticketEntry{
			TicketID:   rec.TicketID,
			Day:        now.Format(dayLayout),
			ReservedAt: now,
			Ceiling:    rec.MaxPrice,
			Adopted:    true,
			OpenTxID:   rec.OpenTxID,
		}
		if !rec.ExpiresAt.IsZero() {
			expires := rec.ExpiresAt.UTC()
			entry.ExpiresAt = &expires
		}
		g.ledger.Tickets = append(g.ledger.Tickets, entry)
		g.index[entry.TicketID] = entry
		taken = append(taken, *entry)
	}
	if len(taken) == 0 {
		return nil, nil
	}
	return taken, g.saveLocked()
}

// maxFeeBps is the most protocol fee the contract allows.
const maxFeeBps = 2000

// settledDebit is a charge plus its protocol fee, as the contract computes
// it.
func settledDebit(charged, feeBps, discountBps uint64) (uint64, error) {
	if feeBps > maxFeeBps {
		return 0, fmt.Errorf("a protocol fee of %d basis points", feeBps)
	}
	if hi, _ := bits.Mul64(charged, feeBps); hi != 0 {
		return 0, fmt.Errorf("a charge of %d overflows its fee", charged)
	}
	debit, carry := bits.Add64(charged, settle.NetFee(charged, feeBps, discountBps), 0)
	if carry != 0 {
		return 0, fmt.Errorf("a charge of %d overflows its debit", charged)
	}
	return debit, nil
}

// health is why the guard admits nothing, or nil.
func (g *spendGuard) health() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.blocked
}

// refusal is why the guard refuses any turn now: a block, or a hold.
func (g *spendGuard) refusal() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refusalLocked()
}

func (g *spendGuard) refusalLocked() error {
	if g.blocked != nil {
		return g.blocked
	}
	if holds := g.activeHoldsLocked(); len(holds) > 0 {
		return &holdError{hold: holds[0]}
	}
	return nil
}

// latch blocks admissions for good, keeping the first reason.
func (g *spendGuard) latch(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.latchLocked(err)
}

func (g *spendGuard) latchLocked(err error) {
	if g.blocked == nil {
		g.blocked = fmt.Errorf("%w: %w", errSpendBlocked, err)
	}
}

// Admit checks the SDK's estimate against both caps. It is advisory: the
// estimate can be low, so Reserve checks again with the signed ceiling.
func (g *spendGuard) Admit(estimate uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.admissibleLocked(); err != nil {
		return err
	}
	return g.fitsLocked(estimate, g.now().UTC())
}

// Reserve records a signed ticket's ceiling against the turn's ask and the
// day, durably, before the SDK may open its escrow. Any doubt refuses it.
func (g *spendGuard) Reserve(ticketID string, maxPrice uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.admissibleLocked(); err != nil {
		return err
	}
	if g.index[ticketID] != nil {
		return fmt.Errorf("%w: %s", zs.ErrDuplicateTicket, ticketID)
	}
	now := g.now().UTC()
	if now.Before(g.ledger.LatestReserve.Add(-clockSkew)) {
		g.latchLocked(fmt.Errorf("%w: it reads %s, after a reservation at %s", errClockBehind, now.Format(time.RFC3339), g.ledger.LatestReserve.Format(time.RFC3339)))
		return g.blocked
	}
	if err := g.fitsLocked(maxPrice, now); err != nil {
		return err
	}
	entry := &ticketEntry{
		TicketID:   ticketID,
		AskID:      g.turn.AskID,
		Round:      g.turn.Round,
		Day:        now.Format(dayLayout),
		ReservedAt: now,
		Ceiling:    maxPrice,
	}
	g.ledger.Tickets = append(g.ledger.Tickets, entry)
	g.index[ticketID] = entry
	if now.After(g.ledger.LatestReserve) {
		g.ledger.LatestReserve = now
	}
	// A failed write keeps the entry: the file may hold it, and counting a
	// reservation that never opened only overstates the spend.
	return g.saveLocked()
}

// Settle records the first charge reported for a ticket. The ceiling still
// counts: the settle may not land, and a frozen ticket goes to arbitration.
func (g *spendGuard) Settle(ticketID string, charged uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[ticketID]
	if e == nil || e.Charged != nil {
		return
	}
	e.Charged = &charged
	_ = g.saveLocked()
}

// Release records the SDK's release. It frees nothing: the SDK also
// releases after an open whose broadcast may still land, and after a
// receipt that failed its checks.
func (g *spendGuard) Release(ticketID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[ticketID]
	if e == nil || e.Released {
		return
	}
	e.Released = true
	_ = g.saveLocked()
}

// noteOpen records the journal's open row for a ticket. A ticket the ledger
// never reserved means the ledger lost it, which blocks spending.
func (g *spendGuard) noteOpen(rec zs.TicketRecord) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[rec.TicketID]
	if e == nil {
		g.latchLocked(fmt.Errorf("the SDK journaled ticket %s, which the spend ledger never reserved", rec.TicketID))
		return
	}
	if e.OpenTxID == rec.OpenTxID && e.ExpiresAt != nil {
		return
	}
	expires := rec.ExpiresAt.UTC()
	e.OpenTxID, e.ExpiresAt = rec.OpenTxID, &expires
	_ = g.saveLocked()
}

// noteJournalDeleted records the SDK's forgetting a ticket. It proves no
// outcome: the reconciler forgets frozen tickets too.
func (g *spendGuard) noteJournalDeleted(ticketID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.index[ticketID]
	if e == nil || e.JournalDeleted {
		return
	}
	e.JournalDeleted = true
	_ = g.saveLocked()
}

func (g *spendGuard) admissibleLocked() error {
	if err := g.refusalLocked(); err != nil {
		return err
	}
	if g.turn == nil {
		return errNoTurn
	}
	select {
	case <-g.turn.stop:
		return errTurnStopped
	default:
		return nil
	}
}

// fitsLocked checks amount against the turn's caps: the per-ask cap counts
// the ask's tickets whatever their day, and the daily cap the day's tickets
// with every older one still unresolved.
func (g *spendGuard) fitsLocked(amount uint64, now time.Time) error {
	today := now.Format(dayLayout)
	var askUsed, dayUsed uint64
	for _, e := range g.ledger.Tickets {
		x := e.exposure()
		if e.AskID == g.turn.AskID {
			askUsed = saturatingAdd(askUsed, x)
		}
		if e.countsOn(today) {
			dayUsed = saturatingAdd(dayUsed, x)
		}
	}
	if saturatingAdd(askUsed, amount) > g.turn.PerAskLimit {
		return &capError{Cap: "per-ask", Used: askUsed, Amount: amount, Limit: g.turn.PerAskLimit}
	}
	if saturatingAdd(dayUsed, amount) > g.turn.DailyLimit {
		return &capError{Cap: "daily", Used: dayUsed, Amount: amount, Limit: g.turn.DailyLimit}
	}
	return nil
}

// saturatingAdd counts toward a cap: an overflow is as good as over it.
func saturatingAdd(a, b uint64) uint64 {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return ^uint64(0)
	}
	return sum
}

// saveLocked drops resolved tickets no cap counts any more and writes the
// ledger. A failed write latches the guard.
func (g *spendGuard) saveLocked() error {
	cutoff := g.now().UTC().AddDate(0, 0, -keepResolvedDays).Format(dayLayout)
	kept := g.ledger.Tickets[:0]
	for _, e := range g.ledger.Tickets {
		if e.Resolution != nil && e.Day < cutoff {
			delete(g.index, e.TicketID)
			continue
		}
		kept = append(kept, e)
	}
	g.ledger.Tickets = kept
	now := g.now()
	g.ledger.Holds = slices.DeleteFunc(g.ledger.Holds, func(h spendHold) bool { return h.Until != nil && !now.Before(*h.Until) })
	data, err := json.MarshalIndent(g.ledger, "", "  ")
	if err == nil {
		err = writeFileAtomic(g.path, append(data, '\n'))
	}
	if err != nil {
		g.latchLocked(fmt.Errorf("writing the spend ledger: %w", err))
		return g.blocked
	}
	return nil
}
