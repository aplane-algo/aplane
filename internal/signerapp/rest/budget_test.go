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

// Each principal has its own budget of each kind, and a window that has
// ended starts again from nothing.
func TestAgentBudgetsArePerPrincipalKindAndWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var budgets AgentBudgets
	budgets.now = func() time.Time { return now }

	for i := 0; i < assetLookupsPerWindow; i++ {
		if !budgets.AllowAssetLookup("agent:a") {
			t.Fatalf("lookup %d refused within the budget", i+1)
		}
	}
	if budgets.AllowAssetLookup("agent:a") {
		t.Fatal("a lookup past the budget allowed")
	}
	if !budgets.AllowAssetLookup("agent:b") {
		t.Fatal("another principal refused for the first one's lookups")
	}
	for i := 0; i < changeWritesPerWindow; i++ {
		if !budgets.AllowChangeWrite("agent:a") {
			t.Fatalf("change write %d refused within its budget, charged for lookups", i+1)
		}
	}
	if budgets.AllowChangeWrite("agent:a") {
		t.Fatal("a change write past the budget allowed")
	}

	now = now.Add(budgetPeriod - time.Second)
	if budgets.AllowAssetLookup("agent:a") || budgets.AllowChangeWrite("agent:a") {
		t.Fatal("a request allowed before the window ended")
	}
	now = now.Add(time.Second)
	if !budgets.AllowAssetLookup("agent:a") || !budgets.AllowChangeWrite("agent:a") {
		t.Fatal("a request refused after the window ended")
	}
	if len(budgets.assetLookups) != 1 || len(budgets.changeWrites) != 1 {
		t.Fatalf("budgets hold %d and %d principals, want only the one active in this window",
			len(budgets.assetLookups), len(budgets.changeWrites))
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
