// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

// The verifier's accepting cost is affine in its WOTS+ chain steps. Each layer
// performs c + 45 - digitSum16(c) steps, where c is the checksum of 32 nibbles
// (0..480), at most 510. A step is six unit-cost opcodes and a sha256 (35).
// Everything else, the 14 FORS leaves and 168 FORS path hashes, the FORS and
// WOTS+ compressions, nine path hashes per layer, H_msg and the length checks,
// has input-independent cost. The constants are pinned to node traces by the
// LocalNet test.
const (
	MaxStepsPerLayer = 510
	Layers           = 7
	MaxAcceptedSteps = Layers * MaxStepsPerLayer

	// BaseOpcodeCost is the plain program's fixed cost, "txn TxID" included,
	// and the verifier's in every other program.
	BaseOpcodeCost = 36802
	StepOpcodeCost = 41
	// VerifierMaxOpcodeCost is the verifier's worst case, 183,172.
	VerifierMaxOpcodeCost = BaseOpcodeCost + StepOpcodeCost*MaxAcceptedSteps

	// SaltOpcodeCost is what a salt costs the plain program. Algod appends
	// "intcblock 1 <salt>" to a program whose address would be a curve point,
	// and the plain program, which ends without return, runs into it. Every
	// other program ends in return, so its salt never runs.
	SaltOpcodeCost = 1
	// MaxOpcodeCost is the plain program's declared ceiling, salted or not:
	// 183,173, ten pooled units.
	MaxOpcodeCost = VerifierMaxOpcodeCost + SaltOpcodeCost
)

// OverlayAllowance is what an overlay or bounded program may spend beside the
// verifier. The costliest path measured on a node is a spend with a Merkle
// recipient list and an Ed25519 cosigner, 2,831; a listed rekey is 286.
const OverlayAllowance = 4_000

// HostOpcodeCeiling is every overlay and bounded program's ceiling on every
// path, the verifier's worst case and the allowance: 187,172. It and the nine
// dummies' own cost (3 each) fit the 200,000 ten transactions pool, so every
// path takes ten, as the plain program does.
const HostOpcodeCeiling = VerifierMaxOpcodeCost + OverlayAllowance

// DefaultMaxFee is a bounded account's fee ceiling when its request names
// none: five times the 10,000 microAlgos a ten-transaction group's minimum fee
// comes to, the ratio the Falcon and Ed25519 hosts' 10,000 has to their two.
// A ceiling of 10,000 would leave a spend that pays for its group nothing for
// the signer's charge or a congested network.
const DefaultMaxFee = 50_000

// OpcodeCost is the plain program's exact cost for an accepted signature with
// the given chain steps, salted or not.
func OpcodeCost(steps int, salted bool) uint64 {
	cost := uint64(BaseOpcodeCost + StepOpcodeCost*steps)
	if salted {
		cost += SaltOpcodeCost
	}
	return cost
}
