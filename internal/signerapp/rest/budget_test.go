// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// Each principal has its own budget, and a window that has ended starts
// again from nothing.
func TestAssetLookupBudgetIsPerPrincipalAndWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var budget AssetLookupBudget
	budget.now = func() time.Time { return now }

	for i := 0; i < assetLookupsPerWindow; i++ {
		if !budget.Allow("agent:a") {
			t.Fatalf("lookup %d refused within the budget", i+1)
		}
	}
	if budget.Allow("agent:a") {
		t.Fatal("a lookup past the budget allowed")
	}
	if !budget.Allow("agent:b") {
		t.Fatal("another principal refused for the first one's lookups")
	}

	now = now.Add(assetLookupWindow - time.Second)
	if budget.Allow("agent:a") {
		t.Fatal("a lookup allowed before the window ended")
	}
	now = now.Add(time.Second)
	if !budget.Allow("agent:a") {
		t.Fatal("a lookup refused after the window ended")
	}
	if len(budget.used) != 1 {
		t.Fatalf("budget holds %d principals, want only the one active in this window", len(budget.used))
	}
}

// A policy read or lookup that reaches the service without an identity is
// refused as an internal fault, never served or charged to someone.
func TestPolicyReadsWithoutAnIdentityFailClosed(t *testing.T) {
	ir := setupProductRuntime(t, true)
	var s Service
	if _, err := s.KeyPolicy(context.Background(), ir, "AAAA", ""); err == nil || err.Kind != svcerr.KindInternal {
		t.Fatalf("KeyPolicy() without an identity = %v, want an internal error", err)
	}
	if _, err := s.AssetLookup(context.Background(), ir, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 1}); err == nil || err.Kind != svcerr.KindInternal {
		t.Fatalf("AssetLookup() without an identity = %v, want an internal error", err)
	}
}
