// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package signerops holds the leanSPHINCS (beta) key generation and signing.
// Only signer binaries link it.
package signerops

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
)

// ErrSelfCheck reports a signature that did not verify under the signing key's
// own public key, as a fault during signing can leave; it is never released.
// The check catches a fault that leaves the signature inconsistent. A fault
// that corrupts a tree before its path and root are read from it gives a
// consistent signature, which the check cannot tell from a good one.
var ErrSelfCheck = errors.New("leanSPHINCS signature failed its verification before release")

type Ops struct {
	// sign is leansphincs.Sign; a test replaces it to model a fault.
	sign func(sk *leansphincs.SigningKey, msg []byte, optRand *[leansphincs.N]byte) ([]byte, error)
}

func New() *Ops {
	return &Ops{sign: leansphincs.Sign}
}

// GenerateKeypair derives the key of a 32-byte SK.seed, which the generator
// draws from crypto/rand. The private key is that seed, the whole secret key;
// the returned copy is the only one this function makes, and the caller zeroes
// it and the seed.
func (o *Ops) GenerateKeypair(seed []byte) (publicKey, privateKey []byte, err error) {
	if len(seed) != family.SeedSize {
		return nil, nil, fmt.Errorf("invalid leanSPHINCS seed length %d, expected %d", len(seed), family.SeedSize)
	}
	sk, err := leansphincs.NewSigningKey(seed)
	if err != nil {
		return nil, nil, err
	}
	defer sk.Zero()
	return sk.Public.Bytes(), bytes.Clone(seed), nil
}

// Sign is hedged leanSPHINCS signing of a 32-byte transaction ID: a fresh
// 16-byte opt_rand from crypto/rand for every signature, which only the
// randomizer depends on. Each signature is verified under the key's public key
// before it is returned.
func (o *Ops) Sign(privateKey []byte, message []byte) ([]byte, error) {
	if len(privateKey) != family.PrivateKeySize {
		return nil, fmt.Errorf("invalid leanSPHINCS private key size: expected %d, got %d", family.PrivateKeySize, len(privateKey))
	}
	sk, err := leansphincs.NewSigningKey(privateKey)
	if err != nil {
		return nil, err
	}
	defer sk.Zero()
	var optRand [leansphincs.N]byte
	defer crypto.ZeroBytes(optRand[:])
	if _, err := rand.Read(optRand[:]); err != nil {
		return nil, fmt.Errorf("read leanSPHINCS randomness: %w", err)
	}
	signature, err := o.sign(sk, message, &optRand)
	if err != nil {
		return nil, err
	}
	if err := leansphincs.Verify(&sk.Public, message, signature); err != nil {
		crypto.ZeroBytes(signature)
		return nil, ErrSelfCheck
	}
	return signature, nil
}
