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

// ErrSelfCheck reports a signature withheld by the checks before release, as a
// fault during signing can leave: one that does not verify under the signing
// key's own public key, or one that a second signing run with the same
// randomness does not reproduce. It is never released.
var ErrSelfCheck = errors.New("leanSPHINCS signature failed its check before release")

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
// and reproduced by a second signing run before it is returned.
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
	if err := o.reproduce(sk, message, &optRand, signature); err != nil {
		crypto.ZeroBytes(signature)
		return nil, err
	}
	return signature, nil
}

// reproduce signs message again with the same randomness and requires the same
// bytes. A fault that corrupts a FORS or lower-layer tree before its path and
// root are read from it leaves a signature that verifies, in which the
// one-time key above that tree has signed a wrong root; a second signature
// through that key would let anyone holding both forge. A fault in a counter
// search can likewise end on a later admissible counter, a valid signature that
// reveals a second codeword under one key. Signing is deterministic given
// optRand, and a transient fault does not repeat identically, so the two runs
// differ. Both runs read the top tree sk holds; a fault there gives a root no
// program embeds, and no one-time key signs it.
func (o *Ops) reproduce(sk *leansphincs.SigningKey, message []byte, optRand *[leansphincs.N]byte, signature []byte) error {
	again, err := o.sign(sk, message, optRand)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(again)
	if !bytes.Equal(again, signature) {
		return fmt.Errorf("%w: a second signing run gave different bytes", ErrSelfCheck)
	}
	return nil
}
