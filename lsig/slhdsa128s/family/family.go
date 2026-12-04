// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package family holds the SLH-DSA-SHA2-128s LogicSig family constants.
package family

import "github.com/aplane-algo/aplane/internal/sigconstruction"

const (
	// Name is the qualified registry family ("publisher.family").
	Name = "aplane.slhdsa128s"
	// KeyTypeV1 is the SLH-DSA-SHA2-128s plain host key type.
	KeyTypeV1 = "aplane.slhdsa128s.v1"
	// KeyTypeV2 is v1's signature with one signature per group per account
	// (internal/groupauth) where v1 signs every transaction ID.
	KeyTypeV2 = "aplane.slhdsa128s.v2"

	// PublicKeySize is PK.seed || PK.root; PrivateKeySize is the FIPS 205
	// private key SK.seed || SK.prf || PK.seed || PK.root.
	PublicKeySize  = sigconstruction.SLHDSASHA2128sPublicKeySize
	PrivateKeySize = 2 * PublicKeySize
	// SignatureSize is the fixed FIPS 205 signature size.
	SignatureSize = sigconstruction.SLHDSASHA2128sSignatureSize
	// SeedSize is SK.seed || SK.prf || PK.seed, drawn from crypto/rand.
	SeedSize = 3 * PublicKeySize / 2

	// The key has no mnemonic: its backup is the encrypted credential.
	MnemonicScheme    = ""
	MnemonicWordCount = 0

	DisplayColor = "32" // ANSI green
	TEALVersion  = 13
)
