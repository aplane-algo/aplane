// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
)

// The verifier's worst case over every valid signature: what an account's
// program accepts, and what the signer's cap stays below.
const (
	maxStepsPerLayer      = 510
	layers                = 7
	maxAcceptedSteps      = layers * maxStepsPerLayer
	verifierMaxOpcodeCost = BaseOpcodeCost + StepOpcodeCost*maxAcceptedSteps
)

// A layer's chain steps are c + 45 - digitSum16(c) for the checksum c of its
// 32 message nibbles, 0..480; the worst case is 510.
func TestMaxStepsPerLayerFollowsFromTheParameters(t *testing.T) {
	worst := 0
	for c := 0; c <= slhdsa.Len1*(slhdsa.W-1); c++ {
		digits := (c>>8)&15 + (c>>4)&15 + c&15
		worst = max(worst, c+slhdsa.Len2*(slhdsa.W-1)-digits)
	}
	if worst != maxStepsPerLayer || layers != int(slhdsa.SHA2128s.D) {
		t.Fatalf("worst layer %d steps over %d layers; constants say %d over %d", worst, slhdsa.SHA2128s.D, maxStepsPerLayer, layers)
	}
}

// The signer's cap lets the plain program and every overlay program plan into
// eight transactions, the fewest a signature's 7,856 argument bytes allow: one
// spend and seven dummies, whose own runs come out of the same pool. One more
// chain step at the cap would not fit an overlay program.
func TestCeilingsTakeEightTransactions(t *testing.T) {
	if verifierMaxOpcodeCost != 183_172 || MaxSignedSteps != 2_906 ||
		MaxOpcodeCost != 155_949 || OpcodeCost(MaxSignedSteps, true) != MaxOpcodeCost || HostOpcodeCeiling != 159_948 {
		t.Fatalf("cap %d steps; MaxOpcodeCost = %d, HostOpcodeCeiling = %d", MaxSignedSteps, MaxOpcodeCost, HostOpcodeCeiling)
	}
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	plan := func(ceiling uint64) uint64 {
		t.Helper()
		plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
			TransactionCount: 1,
			LogicSigs:        []lsigresource.Usage{{ProgramBytes: 2_000, ArgumentBytes: 7_856, MaxOpcodeCost: ceiling}},
			Dummy:            lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan.GroupSize
	}
	for name, ceiling := range map[string]uint64{"plain": MaxOpcodeCost, "overlay": HostOpcodeCeiling} {
		if got := plan(ceiling); got != 8 {
			t.Fatalf("%s ceiling %d takes %d transactions", name, ceiling, got)
		}
	}
	if got := plan(HostOpcodeCeiling + StepOpcodeCost); got != 9 {
		t.Fatalf("a cap one step higher still takes %d transactions", got)
	}
	if got := plan(verifierMaxOpcodeCost); got != 10 {
		t.Fatalf("the uncapped worst case takes %d transactions", got)
	}
	if got := NewProvider().LogicSigOpcodeProfile(); got != lsigresource.DefaultOpcodeProfile(MaxOpcodeCost) {
		t.Fatalf("plain program profile = %+v", got)
	}
}
