// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
)

// Arguments, not opcodes, set the groups: the plain program and every overlay
// program plan into the eight transactions a signature's 7,740 argument bytes
// need, and two plain spends fit one sixteen-transaction group.
func TestCeilingsTakeEightTransactions(t *testing.T) {
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	plan := func(spends int, cost uint64) uint64 {
		t.Helper()
		usage := lsigresource.Usage{ProgramBytes: 1_000, ArgumentBytes: leansphincs.SignatureSize, MaxOpcodeCost: cost}
		logicSigs := make([]lsigresource.Usage, spends)
		for i := range logicSigs {
			logicSigs[i] = usage
		}
		result, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: uint64(spends),
			LogicSigs:        logicSigs,
			Dummy:            lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
		})
		if err != nil {
			t.Fatal(err)
		}
		return result.GroupSize
	}
	for _, cost := range []uint64{MaxOpcodeCost, HostOpcodeCeiling} {
		if got := plan(1, cost); got != 8 {
			t.Fatalf("a spend declaring %d plans into %d transactions, want 8", cost, got)
		}
	}
	if got := plan(2, MaxOpcodeCost); got != 16 {
		t.Fatalf("two spends plan into %d transactions, want 16", got)
	}
}
