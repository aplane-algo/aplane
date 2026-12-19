// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"
	"testing"
	"time"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Each principal has its own budget of each kind, and a window that has
// ended starts again from nothing.
func TestAgentBudgetsArePerPrincipalKindAndWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var budgets AgentBudgets
	budgets.now = func() time.Time { return now }

	for i := 0; i < chainReadsPerWindow; i++ {
		if !budgets.AllowChainReads("agent:a", 1) {
			t.Fatalf("chain read %d refused within the budget", i+1)
		}
	}
	if budgets.AllowChainReads("agent:a", 1) {
		t.Fatal("a chain read past the budget allowed")
	}
	if !budgets.AllowChainReads("agent:b", 1) {
		t.Fatal("another principal refused for the first one's chain reads")
	}
	for i := 0; i < changeWritesPerWindow; i++ {
		if !budgets.AllowChangeWrite("agent:a") {
			t.Fatalf("change write %d refused within its budget, charged for chain reads", i+1)
		}
	}
	if budgets.AllowChangeWrite("agent:a") {
		t.Fatal("a change write past the budget allowed")
	}

	now = now.Add(budgetPeriod - time.Second)
	if budgets.AllowChainReads("agent:a", 1) || budgets.AllowChangeWrite("agent:a") {
		t.Fatal("a request allowed before the window ended")
	}
	now = now.Add(time.Second)
	if !budgets.AllowChainReads("agent:a", 1) || !budgets.AllowChangeWrite("agent:a") {
		t.Fatal("a request refused after the window ended")
	}
	if len(budgets.chainReads) != 1 || len(budgets.changeWrites) != 1 {
		t.Fatalf("budgets hold %d and %d principals, want only the one active in this window",
			len(budgets.chainReads), len(budgets.changeWrites))
	}
}

// Several chain reads in one request count together: all of them fit the
// budget, or none is counted.
func TestAgentBudgetsCountSeveralChainReadsTogether(t *testing.T) {
	var budgets AgentBudgets
	if !budgets.AllowChainReads("agent:a", 16) {
		t.Fatal("16 reads refused within the budget")
	}
	if budgets.AllowChainReads("agent:a", 5) {
		t.Fatal("5 reads allowed past the budget")
	}
	if !budgets.AllowChainReads("agent:a", 4) {
		t.Fatal("4 reads refused within the budget after a refusal counted")
	}
	if budgets.AllowChainReads("agent:a", 1) {
		t.Fatal("a read allowed past the budget")
	}
}

// A policy read or chain read that reaches the service without an identity
// is refused as an internal fault, never served or charged to someone.
func TestPolicyReadsWithoutAnIdentityFailClosed(t *testing.T) {
	ir := setupProductRuntime(t, true)
	s := Service{Deps: Dependencies{Chain: networksChain{apconfig.DefaultGenesisHashNetworkResolver()}}}
	if _, err := s.KeyPolicy(context.Background(), ir, "AAAA", ""); err == nil || err.Kind != svcerr.KindInternal {
		t.Fatalf("KeyPolicy() without an identity = %v, want an internal error", err)
	}
	if _, err := s.AssetLookup(context.Background(), ir, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 1}); err == nil || err.Kind != svcerr.KindInternal {
		t.Fatalf("AssetLookup() without an identity = %v, want an internal error", err)
	}
	read := signerapi.AccountAuthorizersRequest{Network: "testnet", Key: "AAAA", Accounts: []string{types.Address{1}.String()}}
	if _, err := s.AccountAuthorizers(context.Background(), ir, read); err == nil || err.Kind != svcerr.KindInternal {
		t.Fatalf("AccountAuthorizers() without an identity = %v, want an internal error", err)
	}
}

// Direct changes that mint a generation have their own budget, sixty over
// an hour: a minute that starts the change writes again does not start it,
// and the change writes are charged apart from it. A refund takes one
// charge back within its window, and nothing once the window has ended.
func TestDirectChangesHaveAnHourlyBudget(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var budgets AgentBudgets
	budgets.now = func() time.Time { return now }
	charge := func(principal string) (func(), bool) {
		refund, err := budgets.ChargeDirectChange(principal)
		return refund, err == nil
	}

	var first func()
	for i := 0; i < 60; i++ {
		refund, ok := charge("agent:a")
		if !ok {
			t.Fatalf("direct change %d refused within the budget", i+1)
		}
		if i == 0 {
			first = refund
		}
	}
	if _, err := budgets.ChargeDirectChange("agent:a"); err == nil ||
		err.Error() != "too many direct changes: each one copies the node's store into a new generation, so an agent applies at most 60 an hour; try again later" {
		t.Fatalf("a direct change past the budget = %v", err)
	}
	if _, ok := charge("agent:b"); !ok || !budgets.AllowChangeWrite("agent:a") {
		t.Fatal("another principal's direct change, or the same principal's change write, refused for the first one's direct changes")
	}
	first()
	if _, ok := charge("agent:a"); !ok {
		t.Fatal("a refunded charge was not taken back")
	}
	if _, ok := charge("agent:a"); ok {
		t.Fatal("a refund took back more than one charge")
	}
	now = now.Add(budgetPeriod)
	if _, ok := charge("agent:a"); ok {
		t.Fatal("a direct change allowed once a minute passed")
	}
	now = now.Add(directChangePeriod - budgetPeriod)
	late, ok := charge("agent:a")
	if !ok {
		t.Fatal("a direct change refused after the hour ended")
	}
	first()
	for i := 1; i < 60; i++ {
		if _, ok := charge("agent:a"); !ok {
			t.Fatalf("direct change %d of the new hour refused", i+1)
		}
	}
	if _, ok := charge("agent:a"); ok {
		t.Fatal("a refund from the ended hour took back a charge of the new one")
	}
	late()
	if _, ok := charge("agent:a"); !ok {
		t.Fatal("the new hour's refund was not taken back")
	}
}
