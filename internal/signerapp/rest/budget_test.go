// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"maps"
	"slices"
	"testing"
	"time"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Each principal has its own budget of each kind, and a window that has
// ended starts again from nothing.
func TestClientBudgetsArePerPrincipalKindAndWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var budgets ClientBudgets
	budgets.now = func() time.Time { return now }

	for i := 0; i < chainReadsPerWindow; i++ {
		if !budgets.AllowChainReads("client:a", 1) {
			t.Fatalf("chain read %d refused within the budget", i+1)
		}
	}
	if budgets.AllowChainReads("client:a", 1) {
		t.Fatal("a chain read past the budget allowed")
	}
	if !budgets.AllowChainReads("client:b", 1) {
		t.Fatal("another principal refused for the first one's chain reads")
	}
	for i := 0; i < changeWritesPerWindow; i++ {
		if !budgets.AllowChangeWrite("client:a") {
			t.Fatalf("change write %d refused within its budget, charged for chain reads", i+1)
		}
	}
	if budgets.AllowChangeWrite("client:a") {
		t.Fatal("a change write past the budget allowed")
	}

	now = now.Add(budgetPeriod - time.Second)
	if budgets.AllowChainReads("client:a", 1) || budgets.AllowChangeWrite("client:a") {
		t.Fatal("a request allowed before the window ended")
	}
	now = now.Add(time.Second)
	if !budgets.AllowChainReads("client:a", 1) || !budgets.AllowChangeWrite("client:a") {
		t.Fatal("a request refused after the window ended")
	}
	if len(budgets.chainReads) != 1 || len(budgets.changeWrites) != 1 {
		t.Fatalf("budgets hold %d and %d principals, want only the one active in this window",
			len(budgets.chainReads), len(budgets.changeWrites))
	}
}

// Several chain reads in one request count together: all of them fit the
// budget, or none is counted.
func TestClientBudgetsCountSeveralChainReadsTogether(t *testing.T) {
	var budgets ClientBudgets
	if !budgets.AllowChainReads("client:a", 16) {
		t.Fatal("16 reads refused within the budget")
	}
	if budgets.AllowChainReads("client:a", 5) {
		t.Fatal("5 reads allowed past the budget")
	}
	if !budgets.AllowChainReads("client:a", 4) {
		t.Fatal("4 reads refused within the budget after a refusal counted")
	}
	if budgets.AllowChainReads("client:a", 1) {
		t.Fatal("a read allowed past the budget")
	}
}

// A chain read that reaches the service without an identity
// is refused as an internal fault, never served or charged to someone.
func TestChainReadsWithoutAnIdentityFailClosed(t *testing.T) {
	ir := setupProductRuntime(t, true)
	s := Service{Deps: Dependencies{Chain: networksChain{apconfig.DefaultGenesisHashNetworkResolver()}}}
	if _, err := s.AssetLookup(context.Background(), ir, signerapi.AssetLookupRequest{Network: "testnet", AssetID: 1}); err == nil || err.Kind != svcerr.KindInternal {
		t.Fatalf("AssetLookup() without an identity = %v, want an internal error", err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	saveAndReload(t, ir, keys.NewEd25519Payload(public, private))
	held := slices.Collect(maps.Keys(ir.KeyIndexSnapshot().KeyMetadata))[0]
	read := signerapi.AccountAuthorizersRequest{Network: "testnet", Key: held, Accounts: []string{types.Address{1}.String()}}
	if _, err := s.AccountAuthorizers(context.Background(), ir, read); err == nil || err.Kind != svcerr.KindInternal {
		t.Fatalf("AccountAuthorizers() without an identity = %v, want an internal error", err)
	}
}
