// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"sync"
	"time"
)

// Requests each principal may make of a kind in a budgetPeriod. Starting
// values: each asset lookup reads the node's algod, each change write holds
// the store mutation lock while it judges a proposal and rewrites the
// change queue, and an agent can be induced to make any request its
// credential allows.
const (
	budgetPeriod          = time.Minute
	assetLookupsPerWindow = 20
	changeWritesPerWindow = 30
)

// AgentBudgets bounds each principal's costly requests, each kind to its
// count in each budgetPeriod, counted from the principal's first request of
// that kind in it. The zero value is ready to use.
type AgentBudgets struct {
	mu           sync.Mutex
	assetLookups map[string]budgetWindow
	changeWrites map[string]budgetWindow
	now          func() time.Time // nil is time.Now; tests set it
}

type budgetWindow struct {
	start time.Time
	count int
}

// AllowAssetLookup counts one asset lookup by principal and reports whether
// it is within the budget.
func (b *AgentBudgets) AllowAssetLookup(principal string) bool {
	return b.allow(&b.assetLookups, principal, assetLookupsPerWindow)
}

// AllowChangeWrite counts one filing or withdrawal by principal and
// reports whether it is within the budget.
func (b *AgentBudgets) AllowChangeWrite(principal string) bool {
	return b.allow(&b.changeWrites, principal, changeWritesPerWindow)
}

// allow counts one request in used. Windows that have ended are dropped, so
// the map holds only the principals active in the last window.
func (b *AgentBudgets) allow(used *map[string]budgetWindow, principal string, limit int) bool {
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
	if w.count >= limit {
		return false
	}
	if *used == nil {
		*used = make(map[string]budgetWindow)
	}
	w.count++
	(*used)[principal] = w
	return true
}
