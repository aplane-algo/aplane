// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

// The verifier costs the same for every signature it accepts. Its loops have
// fixed bounds, and WOTS+C fixes each layer's chain steps at 64: the digits sum
// to 128 of the 192 a layer's chains hold. So a verification is 491 Keccak-256
// calls, at 130 each (63,830), and the same work around them every time. The
// LocalNet test pins the constant to node traces, salted and unsalted, and the
// golden program pins the TEAL, so the constant can move only with a deliberate
// change to the program.
const (
	// VerifierOpcodeCost is the plain program's cost, "txn TxID" included, and
	// the verifier's in every other program.
	VerifierOpcodeCost = 91_437

	// SaltOpcodeCost is what a salt costs the plain program. Algod appends
	// "intcblock 1 <salt>" to a program whose address would be a curve point,
	// and the plain program, which ends without return, runs into it. Every
	// other program ends in return, so its salt never runs.
	SaltOpcodeCost = 1

	// MaxOpcodeCost is the plain program's declared ceiling, salted or not.
	MaxOpcodeCost = uint64(VerifierOpcodeCost + SaltOpcodeCost)

	// OverlayAllowance is what an overlay or bounded program may spend beside
	// the verifier, as on the SLH-DSA-SHA2-128s host: the costliest overlay path,
	// a Merkle recipient list with an Ed25519 cosigner, is at most 3,156 (2,831
	// measured on a node, and the cosigner check's scan, group-size check and
	// follower mask over the 15 other transactions of a full group).
	OverlayAllowance = 4_000
	// HostOpcodeCeiling is every overlay and bounded program's ceiling on every
	// path.
	HostOpcodeCeiling = uint64(VerifierOpcodeCost + OverlayAllowance)
)

// DefaultMaxFee is a bounded account's fee ceiling when its request names
// none: five times the 10,000 microAlgos its costliest path's ten-transaction
// group comes to at the minimum fee, as on the SLH-DSA-SHA2-128s host. Its
// argument bytes, not its opcodes, set its groups: eight transactions for the
// signature alone, with an Ed25519 cosigner or with a rekey list's proof, nine
// with a Merkle recipient proof, ten with a Falcon cosigner.
const DefaultMaxFee = 50_000
