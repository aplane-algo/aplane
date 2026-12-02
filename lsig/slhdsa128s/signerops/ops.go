// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package signerops holds the SLH-DSA-SHA2-128s key generation and signing.
// Only signer binaries link it.
package signerops

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
)

// ErrSelfCheck reports a signature that did not verify under the signing key's
// own public key. It is never released: a fault during signing can make a
// one-time key sign a second value, and the faulted signature is what an
// attacker would need.
var ErrSelfCheck = errors.New("SLH-DSA signature failed its verification before release")

type Ops struct {
	// sign is slh_sign; a test replaces it to model a fault.
	sign func(sk *slhdsa.SigningKey, msg, ctx []byte, optRand *[slhdsa.N]byte) ([]byte, error)
}

func New() *Ops {
	return &Ops{sign: slhdsa.SHA2128s.Sign}
}

// GenerateKeypair is slh_keygen_internal (FIPS 205 algorithm 18) over a 48-byte
// seed, SK.seed || SK.prf || PK.seed, which the generator draws from
// crypto/rand (an approved DRBG when Go runs in FIPS 140 mode). The returned
// private key is the FIPS 205 encoding and the only copy this function makes;
// the caller zeroes it and the seed.
func (o *Ops) GenerateKeypair(seed []byte) (publicKey, privateKey []byte, err error) {
	if len(seed) != family.SeedSize {
		return nil, nil, fmt.Errorf("invalid SLH-DSA-SHA2-128s seed length %d, expected %d", len(seed), family.SeedSize)
	}
	var skSeed, skPrf, pkSeed [slhdsa.N]byte
	copy(skSeed[:], seed[:slhdsa.N])
	copy(skPrf[:], seed[slhdsa.N:2*slhdsa.N])
	copy(pkSeed[:], seed[2*slhdsa.N:])
	defer crypto.ZeroBytes(skSeed[:])
	defer crypto.ZeroBytes(skPrf[:])
	sk := slhdsa.SHA2128s.KeyGenFromSeeds(&skSeed, &skPrf, &pkSeed)
	defer sk.Zero()
	return sk.Public.Bytes(), sk.Bytes(), nil
}

// Sign is the hedged slh_sign (FIPS 205 algorithm 22), pure interface, empty
// context: a fresh 16-byte opt_rand from crypto/rand for every signature. The
// signature is verified under the key's public key before it is returned.
func (o *Ops) Sign(privateKey []byte, message []byte) ([]byte, error) {
	if len(privateKey) != family.PrivateKeySize {
		return nil, fmt.Errorf("invalid SLH-DSA-SHA2-128s private key size: expected %d, got %d", family.PrivateKeySize, len(privateKey))
	}
	sk, err := slhdsa.ParseSigningKey(privateKey)
	if err != nil {
		return nil, err
	}
	defer sk.Zero()
	var optRand [slhdsa.N]byte
	defer crypto.ZeroBytes(optRand[:])
	if _, err := rand.Read(optRand[:]); err != nil {
		return nil, fmt.Errorf("read SLH-DSA randomness: %w", err)
	}
	signature, err := o.sign(sk, message, nil, &optRand)
	if err != nil {
		return nil, err
	}
	if err := slhdsa.SHA2128s.Verify(&sk.Public, message, signature, nil); err != nil {
		crypto.ZeroBytes(signature)
		return nil, fmt.Errorf("%w: %v", ErrSelfCheck, err)
	}
	return signature, nil
}
