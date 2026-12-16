// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package verify checks signature constructions against public inputs. It links
// the upstream Falcon implementation (CGo), so only signer-side code may import
// it; clients pass signatures through opaquely and rely on signer assembly plus
// on-chain LogicSig enforcement. It holds no private material and no signing.
package verify

import (
	"crypto/ed25519"
	"fmt"

	"github.com/algorand/falcon"
	"github.com/algorandfoundation/falcon-signatures/falcongo"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/falcon1024params"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// Verify checks every component of a construction against its own key and proof
// slots. The message is whatever the caller's role signs: construction verification
// picks no role and derives no transcript.
//
// A one-component proof is the raw signature, so a witness or receipt passes it as
// one slot. No multi-component signature encoding exists, so a caller holding such
// a proof must pass its slots.
func Verify(construction sigconstruction.Construction, publicKey, message []byte, proof ...[]byte) error {
	keys, err := construction.SplitPublicKey(publicKey)
	if err != nil {
		return err
	}
	layout := construction.Layout()
	if len(proof) != layout.Count() {
		return fmt.Errorf("construction %q takes %d proof slots, got %d", construction.ID(), layout.Count(), len(proof))
	}
	components := layout.Components()
	for i, component := range components {
		slots := proof[component.Start : component.Start+component.Count()]
		if err := verifyPrimitive(component.Primitive, keys[i], message, slots); err != nil {
			if len(components) == 1 {
				return err
			}
			return fmt.Errorf("component %q: %w", component.Name, err)
		}
	}
	return nil
}

func verifyPrimitive(primitive sigconstruction.PrimitiveID, publicKey, message []byte, slots [][]byte) error {
	switch primitive {
	case sigconstruction.PrimitiveFalcon1024:
		return verifyFalcon1024(publicKey, message, slots[0])
	case sigconstruction.PrimitiveEd25519:
		return verifyEd25519(publicKey, message, slots[0])
	case sigconstruction.PrimitiveSLHDSASHA2128s:
		return verifySLHDSASHA2128s(publicKey, message, slots)
	case sigconstruction.PrimitiveLeanSPHINCSKeccakBeta1:
		return verifyLeanSPHINCS(publicKey, message, slots)
	default:
		return fmt.Errorf("primitive %q has no verifier", primitive)
	}
}

func verifyFalcon1024(publicKey, message, signature []byte) error {
	if len(signature) == 0 || len(signature) > falcon1024params.CompressedSignatureMaxSize {
		return fmt.Errorf("falcon1024 signature length %d invalid (expected 1..%d bytes)", len(signature), falcon1024params.CompressedSignatureMaxSize)
	}
	var pub falcongo.PublicKey
	copy(pub[:], publicKey)
	if err := falcongo.Verify(message, falcon.CompressedSignature(signature), pub); err != nil {
		return fmt.Errorf("falcon1024 signature verification failed: %w", err)
	}
	return nil
}

func verifyEd25519(publicKey, message, signature []byte) error {
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		return fmt.Errorf("ed25519 signature verification failed")
	}
	return nil
}

// verifySLHDSASHA2128s is slh_verify, FIPS 205 algorithm 24, with an empty
// context, over the signature its slots carry. Each slot must have its exact
// size, as the TEAL verifier requires, so a signature split differently is
// refused here too.
func verifySLHDSASHA2128s(publicKey, message []byte, slots [][]byte) error {
	signature, err := joinExactSlots(sigconstruction.SLHDSASHA2128s(), slots)
	if err != nil {
		return err
	}
	pk, err := slhdsa.ParsePublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("slhdsa-sha2-128s public key: %w", err)
	}
	if err := slhdsa.SHA2128s.Verify(pk, message, signature, nil); err != nil {
		return fmt.Errorf("slhdsa-sha2-128s signature verification failed: %w", err)
	}
	return nil
}

// verifyLeanSPHINCS is leanSPHINCS verification of a 32-byte message over the
// signature its slots carry, each slot at its exact size, as for SLH-DSA.
func verifyLeanSPHINCS(publicKey, message []byte, slots [][]byte) error {
	signature, err := joinExactSlots(sigconstruction.LeanSPHINCSKeccakBeta1(), slots)
	if err != nil {
		return err
	}
	pk, err := leansphincs.ParsePublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("leansphincs public key: %w", err)
	}
	if err := leansphincs.Verify(pk, message, signature); err != nil {
		return fmt.Errorf("leansphincs signature verification failed: %w", err)
	}
	return nil
}

// joinExactSlots joins a multi-slot signature, each slot at its exact size, as
// the TEAL verifier requires, so a signature split differently is refused here
// too.
func joinExactSlots(construction sigconstruction.Construction, slots [][]byte) ([]byte, error) {
	sizes := construction.Layout().MaxSizes()
	var signature []byte
	for i, slot := range slots {
		if len(slot) != sizes[i] {
			return nil, fmt.Errorf("%s signature slot %d is %d bytes, expected %d", construction.ID(), i, len(slot), sizes[i])
		}
		signature = append(signature, slot...)
	}
	return signature, nil
}
