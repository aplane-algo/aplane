// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"sync"
	"time"
)

// Requests each principal may make of a kind in its period. Starting
// values: each chain read reads the node's algod, each change write holds
// the store mutation lock while it judges a proposal and rewrites the
// change queue, and a client a model drives can be induced to make any
// request its credential allows.
const (
	budgetPeriod          = time.Minute
	chainReadsPerWindow   = 20
	changeWritesPerWindow = 30
)

// ClientBudgets bounds each principal's costly requests, each kind to its
// count in its period, counted from the principal's first request of that
// kind in it. The zero value is ready to use.
type ClientBudgets struct {
	mu           sync.Mutex
	chainReads   map[string]budgetWindow
	changeWrites map[string]budgetWindow
	now          func() time.Time // nil is time.Now; tests set it
}

type budgetWindow struct {
	start time.Time
	count int
}

// AllowChainReads counts n reads of the node's algod by principal, an asset
// lookup one and an authorizer read one for each account, and reports
// whether all n are within the budget. Reads past it count nothing.
func (b *ClientBudgets) AllowChainReads(principal string, n int) bool {
	return b.allow(&b.chainReads, principal, chainReadsPerWindow, n)
}

// AllowChangeWrite counts one filing or withdrawal by principal and
// reports whether it is within the budget.
func (b *ClientBudgets) AllowChangeWrite(principal string) bool {
	return b.allow(&b.changeWrites, principal, changeWritesPerWindow, 1)
}

// allow counts n requests in used, in the principal's fixed window, and
// reports whether all n are within the budget; requests past the limit
// count nothing. Windows that have ended are dropped, so the map holds only
// the principals active in the last window.
func (b *ClientBudgets) allow(used *map[string]budgetWindow, principal string, limit, n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.now != nil {
		now = b.now()
	}
	for id, w := range *used {
		if now.Sub(w.start) >= budgetPeriod {
			delete(*used, id)
		}
	}
	w, ok := (*used)[principal]
	if !ok {
		w = budgetWindow{start: now}
	}
	if w.count+n > limit {
		return false
	}
	if *used == nil {
		*used = make(map[string]budgetWindow)
	}
	w.count += n
	(*used)[principal] = w
	return true
}
