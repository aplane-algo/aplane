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
	v1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
)

// ErrSelfCheck reports a signature that did not verify under the signing key's
// own public key, as a fault during signing can leave; it is never released.
// The check catches a fault that leaves the signature inconsistent. A fault
// that corrupts a tree before its path and root are read from it gives a
// consistent signature, which the check cannot tell from a good one.
var ErrSelfCheck = errors.New("SLH-DSA signature failed its verification before release")

// ErrCostCap reports that no signature came within the cost cap in
// maxSignAttempts tries. A signature over the cap does not occur in practice;
// this keeps the loop bounded.
var ErrCostCap = errors.New("SLH-DSA signing found no signature within the cost cap")

// maxSignAttempts bounds the re-signing for the cost cap.
const maxSignAttempts = 16

type Ops struct {
	// sign is slh_sign; a test replaces it to model a fault.
	sign func(sk *slhdsa.SigningKey, msg, ctx []byte, optRand *[slhdsa.N]byte) ([]byte, error)
	// maxSteps is the most WOTS+ chain steps a released signature may take,
	// v1.MaxSignedSteps, which the account's declared opcode ceilings assume.
	maxSteps int
}

func New() *Ops {
	return &Ops{sign: slhdsa.SHA2128s.Sign, maxSteps: v1.MaxSignedSteps}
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
// context: a fresh 16-byte opt_rand from crypto/rand for every signature. Each
// signature is verified under the key's public key before it is returned, and
// one that would cost the verifier more than the cap is withheld and the
// message signed again with fresh randomness, so the account's declared
// ceilings hold for every signature it releases.
func (o *Ops) Sign(privateKey []byte, message []byte) ([]byte, error) {
	if len(privateKey) != family.PrivateKeySize {
		return nil, fmt.Errorf("invalid SLH-DSA-SHA2-128s private key size: expected %d, got %d", family.PrivateKeySize, len(privateKey))
	}
	sk, err := slhdsa.ParseSigningKey(privateKey)
	if err != nil {
		return nil, err
	}
	defer sk.Zero()
	for range maxSignAttempts {
		signature, withinCap, err := o.signOnce(sk, message)
		if err != nil || withinCap {
			return signature, err
		}
	}
	return nil, ErrCostCap
}

// signOnce makes one signature and checks it before release. A signature over
// the cost cap is zeroed and reported as not within it.
func (o *Ops) signOnce(sk *slhdsa.SigningKey, message []byte) ([]byte, bool, error) {
	var optRand [slhdsa.N]byte
	defer crypto.ZeroBytes(optRand[:])
	if _, err := rand.Read(optRand[:]); err != nil {
		return nil, false, fmt.Errorf("read SLH-DSA randomness: %w", err)
	}
	signature, err := o.sign(sk, message, nil, &optRand)
	if err != nil {
		return nil, false, err
	}
	// VerifyStats is slh_verify_internal over M' = 0x00 || 0x00 || M, the pure
	// interface's empty-context message, as Verify would build it.
	stats, err := slhdsa.SHA2128s.VerifyStats(&sk.Public, append([]byte{0, 0}, message...), signature)
	if err != nil {
		crypto.ZeroBytes(signature)
		return nil, false, fmt.Errorf("%w: %v", ErrSelfCheck, err)
	}
	if stats.Chain > o.maxSteps {
		crypto.ZeroBytes(signature)
		return nil, false, nil
	}
	return signature, true, nil
}
