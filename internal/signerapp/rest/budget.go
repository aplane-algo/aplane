// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"sync"
	"time"
)

// Asset lookups each principal may make in a minute. A starting value: each
// lookup reads the node's algod, and an agent can be induced to make any
// request its credential allows.
const (
	assetLookupsPerWindow = 20
	assetLookupWindow     = time.Minute
)

// AssetLookupBudget bounds each principal's asset lookups to
// assetLookupsPerWindow in each assetLookupWindow, counted from the
// principal's first lookup in it. The zero value is ready to use.
type AssetLookupBudget struct {
	mu   sync.Mutex
	used map[string]budgetWindow
	now  func() time.Time // nil is time.Now; tests set it
}

type budgetWindow struct {
	start time.Time
	count int
}

// Allow counts one lookup by principal and reports whether it is within the
// budget. Windows that have ended are dropped, so the map holds only the
// principals active in the last window.
func (b *AssetLookupBudget) Allow(principal string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.now != nil {
		now = b.now()
	}
	for id, w := range b.used {
		if now.Sub(w.start) >= assetLookupWindow {
			delete(b.used, id)
		}
	}
	w, ok := b.used[principal]
	if !ok {
		w = budgetWindow{start: now}
	}
	if w.count >= assetLookupsPerWindow {
		return false
	}
	if b.used == nil {
		b.used = make(map[string]budgetWindow)
	}
	w.count++
	b.used[principal] = w
	return true
}
