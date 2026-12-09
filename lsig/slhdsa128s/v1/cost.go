// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
)

// The verifier's accepting cost is affine in its WOTS+ chain steps. Each layer
// performs c + 45 - digitSum16(c) steps, where c is the checksum of 32 nibbles
// (0..480), at most 510, so a valid signature takes at most 3,570 over the
// seven layers and costs at most 183,172: what an account's program accepts. A
// step is six unit-cost opcodes and a sha256 (35). Everything else, the 14 FORS
// leaves and 168 FORS path hashes, the FORS and WOTS+ compressions, nine path
// hashes per layer, H_msg and the length checks, has input-independent cost.
// The constants are pinned to node traces by the LocalNet test.
const (
	// BaseOpcodeCost is the plain program's fixed cost, "txn TxID" included,
	// and the verifier's in every other program.
	BaseOpcodeCost = 36802
	StepOpcodeCost = 41

	// SaltOpcodeCost is what a salt costs the plain program. Algod appends
	// "intcblock 1 <salt>" to a program whose address would be a curve point,
	// and the plain program, which ends without return, runs into it. Every
	// other program ends in return, so its salt never runs.
	SaltOpcodeCost = 1
)

// OverlayAllowance is what an overlay or bounded program may spend beside the
// verifier. The costliest path measured on a node is a spend with a Merkle
// recipient list and an Ed25519 cosigner, 2,831, before the cosigner check
// scanned the group or bound its follower mask. The scan adds 4 and 9 for each
// earlier transaction; the mask adds 21, its group-size check included, and 15
// for each later one, 20 when it is the account's. So at most 3,156, as the
// first of sixteen of the account's transactions. A listed rekey is 286.
const OverlayAllowance = 4_000

// The signer releases only signatures it can plan into eight transactions, the
// fewest a spend's 7,856 argument bytes allow: their pool, less the seven
// dummies' own runs, is 159,979. A valid signature can cost up to 183,172, so
// signing draws fresh randomness until the chain steps are at most
// MaxSignedSteps, which fits an overlay program and its allowance in that pool.
// Signatures take about 1,890 steps, with a spread of about 70, so a signature
// over the cap does not occur in practice. The cap is on what this signer
// produces; a program still accepts every valid signature.
const (
	eightTransactionPool = 8*lsigresource.SingleTransactionOpcodeCeiling - 7*signing.DummyOpcodeCost
	MaxSignedSteps       = int((eightTransactionPool - BaseOpcodeCost - OverlayAllowance) / StepOpcodeCost)

	// MaxOpcodeCost is the plain program's declared ceiling, salted or not,
	// for a signature at the cap: 155,949.
	MaxOpcodeCost = uint64(BaseOpcodeCost + SaltOpcodeCost + StepOpcodeCost*MaxSignedSteps)
	// HostOpcodeCeiling is every overlay and bounded program's ceiling on
	// every path: the verifier at the cap and the allowance, 159,948.
	HostOpcodeCeiling = uint64(BaseOpcodeCost + StepOpcodeCost*MaxSignedSteps + OverlayAllowance)
)

// DefaultMaxFee is a bounded account's fee ceiling when its request names
// none: five times the 10,000 microAlgos its costliest path's ten-transaction
// group comes to at the minimum fee, the ratio the Falcon and Ed25519 hosts'
// 10,000 has to their two. A ceiling of 10,000 would leave such a spend nothing
// for the signer's charge or a congested network.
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
