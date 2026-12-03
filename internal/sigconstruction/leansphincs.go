// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sigconstruction

import _ "embed"

// leanSPHINCS sizes (leanVM daa95928: Keccak-256, n 16, h 26 in layers of 8, 8
// and 10, FORS k 24 a 10, WOTS+C with 64 base-4 chains). They are restated
// here, not imported, as SLH-DSA's are; a test pins them to
// internal/crypto/leansphincs.
const (
	// LeanSPHINCSPublicKeySize is PK.seed || PK.root.
	LeanSPHINCSPublicKeySize = 2 * hashN
	// LeanSPHINCSSignatureSize is R || FORS || the three layers.
	LeanSPHINCSSignatureSize = 7740
)

// leanSPHINCSSlots split the signature into LogicSig arguments under the AVM's
// 4,096-byte value limit: R with FORS trees 0-11 (16 + 12 x 176), FORS trees
// 12-23, then the three hypertree layers (1,156 + 1,156 + 1,188).
var leanSPHINCSSlots = []argSlot{{maxSize: 2128}, {maxSize: 2112}, {maxSize: 3500}}

// leanSPHINCSTEAL is the verifier core, frozen as SLH-DSA's is: a change is a
// new primitive and key type version.
//
//go:embed leansphincs_keccak_beta1.teal
var leanSPHINCSTEAL string
