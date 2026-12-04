// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package family holds the leanSPHINCS (beta) LogicSig family constants.
package family

import "github.com/aplane-algo/aplane/internal/sigconstruction"

const (
	// Name is the qualified registry family ("publisher.family"). The beta is
	// in the family: a definitive parameter set would be a family of its own.
	Name = "aplane.leansphincs-beta"
	// KeyTypeV1 is the leanSPHINCS plain host key type, on the parameters of
	// leanVM commit daa95928.
	KeyTypeV1 = "aplane.leansphincs-beta.v1"
	// KeyTypeV2 is v1's parameters with one signature per group per account
	// (internal/groupauth) where v1 signs every transaction ID.
	KeyTypeV2 = "aplane.leansphincs-beta.v2"

	// PublicKeySize is PK.seed || PK.root.
	PublicKeySize = sigconstruction.LeanSPHINCSPublicKeySize
	// PrivateKeySize is SK.seed, the whole secret key; SeedSize is the same 32
	// bytes, drawn from crypto/rand.
	PrivateKeySize = 32
	SeedSize       = PrivateKeySize
	// SignatureSize is the fixed leanSPHINCS signature size.
	SignatureSize = sigconstruction.LeanSPHINCSSignatureSize

	// The key has no mnemonic: its backup is the encrypted credential.
	MnemonicScheme    = ""
	MnemonicWordCount = 0

	DisplayColor = "34" // ANSI blue
	TEALVersion  = 13
)
