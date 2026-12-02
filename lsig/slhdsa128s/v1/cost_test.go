// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
)

// A layer's chain steps are c + 45 - digitSum16(c) for the checksum c of its
// 32 message nibbles, 0..480; the worst case is 510.
func TestMaxStepsPerLayerFollowsFromTheParameters(t *testing.T) {
	worst := 0
	for c := 0; c <= slhdsa.Len1*(slhdsa.W-1); c++ {
		digits := (c>>8)&15 + (c>>4)&15 + c&15
		worst = max(worst, c+slhdsa.Len2*(slhdsa.W-1)-digits)
	}
	if worst != MaxStepsPerLayer || Layers != int(slhdsa.SHA2128s.D) {
		t.Fatalf("worst layer %d steps over %d layers; constants say %d over %d", worst, slhdsa.SHA2128s.D, MaxStepsPerLayer, Layers)
	}
}

// The plain program and every overlay program take ten transactions: one
// spend and nine dummies, whose own runs come out of the same pool.
func TestCeilingsTakeTenTransactions(t *testing.T) {
	if VerifierMaxOpcodeCost != 183_172 || OpcodeCost(MaxAcceptedSteps, false) != VerifierMaxOpcodeCost ||
		MaxOpcodeCost != 183_173 || OpcodeCost(MaxAcceptedSteps, true) != MaxOpcodeCost || HostOpcodeCeiling != 187_172 {
		t.Fatalf("MaxOpcodeCost = %d, HostOpcodeCeiling = %d", MaxOpcodeCost, HostOpcodeCeiling)
	}
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	for name, ceiling := range map[string]uint64{"plain": MaxOpcodeCost, "overlay": HostOpcodeCeiling} {
		plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: 1,
			LogicSigs:        []lsigresource.Usage{{ProgramBytes: 2_000, ArgumentBytes: 9_000, MaxOpcodeCost: ceiling}},
			Dummy:            lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
		})
		if err != nil {
			t.Fatal(err)
		}
		if plan.GroupSize != 10 {
			t.Fatalf("%s ceiling %d takes %d transactions", name, ceiling, plan.GroupSize)
		}
	}
	if got := NewProvider().LogicSigOpcodeProfile(); got != lsigresource.DefaultOpcodeProfile(MaxOpcodeCost) {
		t.Fatalf("plain program profile = %+v", got)
	}
}
