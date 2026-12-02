// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sigconstruction

import (
	_ "embed"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// SLH-DSA-SHA2-128s sizes (FIPS 205: n 16, h 63, d 7, h' 9, a 12, k 14,
// lg w 4). They are restated here, not imported, because this package is linked
// into clients and must not link a verifier; a test pins them to
// internal/crypto/slhdsa.
const (
	slhdsaN = 16
	// SLHDSASHA2128sPublicKeySize is PK.seed || PK.root.
	SLHDSASHA2128sPublicKeySize = 2 * slhdsaN
	// SLHDSASHA2128sSignatureSize is R || FORS signature || hypertree signature.
	SLHDSASHA2128sSignatureSize = 7856
)

// slhdsaSHA2128sSlots split the signature into LogicSig arguments under the
// AVM's 4,096-byte value limit: R with the FORS signature (16 + 14 x 13 x 16),
// then hypertree layers 0-3 and layers 4-6 (704 bytes each).
var slhdsaSHA2128sSlots = []argSlot{{maxSize: 2928}, {maxSize: 2816}, {maxSize: 2112}}

// slhdsaSHA2128sTEAL is the verifier core. It is frozen once released: an
// account's address is the hash of its program, so an edit would only change the
// address of new keys, and a change is a new primitive and key-type version.
//
//go:embed slhdsa_sha2_128s.teal
var slhdsaSHA2128sTEAL string

func renderSLHDSASHA2128s(publicKey []byte, firstArg int) string {
	return strings.NewReplacer(
		"@SEED@", hex.EncodeToString(publicKey[:slhdsaN]),
		"@ROOT@", hex.EncodeToString(publicKey[slhdsaN:]),
		"@ARG0@", strconv.Itoa(firstArg),
		"@ARG1@", strconv.Itoa(firstArg+1),
		"@ARG2@", strconv.Itoa(firstArg+2),
	).Replace(slhdsaSHA2128sTEAL)
}

// packSLHDSASHA2128s splits a signature into its three slots. Only the exact
// FIPS 205 length is accepted.
func packSLHDSASHA2128s(signature []byte) ([][]byte, error) {
	if len(signature) != SLHDSASHA2128sSignatureSize {
		return nil, fmt.Errorf("invalid SLH-DSA-SHA2-128s signature size: expected %d, got %d", SLHDSASHA2128sSignatureSize, len(signature))
	}
	args := make([][]byte, 0, len(slhdsaSHA2128sSlots))
	for _, slot := range slhdsaSHA2128sSlots {
		args = append(args, signature[:slot.maxSize])
		signature = signature[slot.maxSize:]
	}
	return args, nil
}
