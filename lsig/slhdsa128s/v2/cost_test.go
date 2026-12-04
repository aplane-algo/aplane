// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
	v1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
)

// One signature's argument bytes set the group at eight transactions, and
// the leader's opcode ceiling at the step cap still fits them, beside seven
// dummies or seven of the account's followers. Sixteen of the account's
// transactions take one signature, where v1 fits two.
func TestCeilingsPlanOneSignaturePerGroup(t *testing.T) {
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	leader := lsigresource.Usage{ProgramBytes: 1_200, ArgumentBytes: family.SignatureSize, MaxOpcodeCost: MaxOpcodeCost}
	follower := lsigresource.Usage{ProgramBytes: 1_200, MaxOpcodeCost: FollowerOpcodeCost}
	plan := func(followers int) lsigresource.Plan {
		t.Helper()
		logicSigs := []lsigresource.Usage{leader}
		for range followers {
			logicSigs = append(logicSigs, follower)
		}
		result, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: uint64(len(logicSigs)),
			LogicSigs:        logicSigs,
			Dummy:            lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if got := plan(0); got.GroupSize != 8 || got.DummyCount != 7 {
		t.Fatalf("a lone spend plans into %d transactions with %d dummies, want 8 and 7", got.GroupSize, got.DummyCount)
	}
	if got := plan(7); got.GroupSize != 8 || got.DummyCount != 0 {
		t.Fatalf("eight of the account's transactions plan into %d with %d dummies, want 8 and none", got.GroupSize, got.DummyCount)
	}
	if got := plan(15); got.GroupSize != 16 {
		t.Fatalf("sixteen of the account's transactions plan into %d, want 16", got.GroupSize)
	}
}

// The step cap is the most a bounded or overlay leader can take and still fit
// the eight transactions a lone spend plans into beside seven dummies. It sits
// below v1's by what the group authorization costs over "txn TxID".
func TestStepCapFillsALoneSpendsEightTransactions(t *testing.T) {
	pool := eightTransactionPool
	if HostOpcodeCeiling > pool || HostOpcodeCeiling+v1.StepOpcodeCost <= pool {
		t.Fatalf("host ceiling %d at %d steps, pool %d: the cap is not the largest that fits", HostOpcodeCeiling, MaxSignedSteps, pool)
	}
	if MaxSignedSteps >= v1.MaxSignedSteps {
		t.Fatalf("v2 cap %d, v1 cap %d: the group authorization costs more than txn TxID", MaxSignedSteps, v1.MaxSignedSteps)
	}
}
