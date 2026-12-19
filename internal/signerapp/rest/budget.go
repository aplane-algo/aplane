// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"fmt"
	"sync"
	"time"
)

// Requests each principal may make of a kind in its period. Starting
// values: each chain read reads the node's algod, each change write holds
// the store mutation lock while it judges a proposal and rewrites the
// change queue, and an agent can be induced to make any request its
// credential allows. A direct change that mints a generation copies the
// node's store into it, so those are bounded over an hour as well, beside
// the change writes that file them: a resource limit, not one on the
// agent's authority.
const (
	budgetPeriod           = time.Minute
	chainReadsPerWindow    = 20
	changeWritesPerWindow  = 30
	directChangePeriod     = time.Hour
	directChangesPerWindow = 60
)

// AgentBudgets bounds each principal's costly requests, each kind to its
// count in its period, counted from the principal's first request of that
// kind in it. The zero value is ready to use.
type AgentBudgets struct {
	mu            sync.Mutex
	chainReads    map[string]budgetWindow
	changeWrites  map[string]budgetWindow
	directChanges map[string]budgetWindow
	now           func() time.Time // nil is time.Now; tests set it
}

type budgetWindow struct {
	start time.Time
	count int
}

// AllowChainReads counts n reads of the node's algod by principal, an asset
// lookup one and an authorizer read one for each account, and reports
// whether all n are within the budget. Reads past it count nothing.
func (b *AgentBudgets) AllowChainReads(principal string, n int) bool {
	return b.allow(&b.chainReads, principal, chainReadsPerWindow, budgetPeriod, n)
}

// AllowChangeWrite counts one filing or withdrawal by principal and
// reports whether it is within the budget.
func (b *AgentBudgets) AllowChangeWrite(principal string) bool {
	return b.allow(&b.changeWrites, principal, changeWritesPerWindow, budgetPeriod, 1)
}

// errDirectChangeLimit refuses a direct change over its agent's budget.
// The budget bounds a resource, not the agent's authority: each change
// that mints a generation copies the node's store.
var errDirectChangeLimit = fmt.Errorf("too many direct changes: each one copies the node's store into a new generation, so an agent applies at most %d an hour; try again later", directChangesPerWindow)

// ChargeDirectChange counts one direct change by principal that mints a
// generation, refusing it over the budget (errDirectChangeLimit). refund
// takes the count back, for a change its filing then did not file. The
// budget is held in memory, so a restart resets it.
func (b *AgentBudgets) ChargeDirectChange(principal string) (refund func(), err error) {
	start, ok := b.charge(&b.directChanges, principal, directChangesPerWindow, directChangePeriod, 1)
	if !ok {
		return nil, errDirectChangeLimit
	}
	return func() { b.refund(&b.directChanges, principal, start) }, nil
}

// allow counts n requests in used and reports whether all n are within the
// budget.
func (b *AgentBudgets) allow(used *map[string]budgetWindow, principal string, limit int, period time.Duration, n int) bool {
	_, ok := b.charge(used, principal, limit, period, n)
	return ok
}

// charge counts n requests in used, in the principal's fixed window that
// started at start; requests past the limit count nothing. Windows that
// have ended are dropped, so the map holds only the principals active in
// the last window.
func (b *AgentBudgets) charge(used *map[string]budgetWindow, principal string, limit int, period time.Duration, n int) (start time.Time, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.now != nil {
		now = b.now()
	}
	for id, w := range *used {
		if now.Sub(w.start) >= period {
			delete(*used, id)
		}
	}
	w, ok := (*used)[principal]
	if !ok {
		w = budgetWindow{start: now}
	}
	if w.count+n > limit {
		return time.Time{}, false
	}
	if *used == nil {
		*used = make(map[string]budgetWindow)
	}
	w.count += n
	(*used)[principal] = w
	return w.start, true
}

// refund takes back one request the principal's window that started at
// start counted; a window that has ended since counts nothing to take
// back.
func (b *AgentBudgets) refund(used *map[string]budgetWindow, principal string, start time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if w, ok := (*used)[principal]; ok && w.start.Equal(start) && w.count > 0 {
		w.count--
		(*used)[principal] = w
	}
}
