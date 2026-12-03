// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sigconstruction

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// hashN is n of the hash-based primitives, SLH-DSA-SHA2-128s and leanSPHINCS:
// each public key is PK.seed || PK.root, n bytes each.
const hashN = 16

// renderHashCore fills a hash-based verifier core with the public key's
// PK.seed and PK.root and its three argument slots, from firstArg.
func renderHashCore(core string, publicKey []byte, firstArg int) string {
	return strings.NewReplacer(
		"@SEED@", hex.EncodeToString(publicKey[:hashN]),
		"@ROOT@", hex.EncodeToString(publicKey[hashN:]),
		"@ARG0@", strconv.Itoa(firstArg),
		"@ARG1@", strconv.Itoa(firstArg+1),
		"@ARG2@", strconv.Itoa(firstArg+2),
	).Replace(core)
}

// packExact splits a signature into slots. Only the slots' total length is
// accepted, as the verifier core requires each slot's exact size.
func packExact(name string, slots []argSlot) func(signature []byte) ([][]byte, error) {
	size := 0
	for _, slot := range slots {
		size += slot.maxSize
	}
	return func(signature []byte) ([][]byte, error) {
		if len(signature) != size {
			return nil, fmt.Errorf("invalid %s signature size: expected %d, got %d", name, size, len(signature))
		}
		args := make([][]byte, 0, len(slots))
		for _, slot := range slots {
			args = append(args, signature[:slot.maxSize])
			signature = signature[slot.maxSize:]
		}
		return args, nil
	}
}
