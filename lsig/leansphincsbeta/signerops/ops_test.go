// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerops

import (
	"bytes"
	"errors"
	"testing"

	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
)

// The family restates the primitive's sizes, as client-linked code; they must
// agree.
func TestFamilySizesMatchThePrimitive(t *testing.T) {
	if family.SeedSize != leansphincs.SeedSize || family.PrivateKeySize != leansphincs.SeedSize ||
		family.PublicKeySize != leansphincs.PublicKeySize || family.SignatureSize != leansphincs.SignatureSize {
		t.Fatalf("family sizes %d/%d/%d/%d", family.SeedSize, family.PrivateKeySize, family.PublicKeySize, family.SignatureSize)
	}
}

func testKey(t *testing.T) (public, private []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x3c}, family.SeedSize)
	public, private, err := New().GenerateKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

// The private key is SK.seed itself, and the public key is the primitive's for
// that seed.
func TestGenerateKeypairKeepsTheSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{0x3c}, family.SeedSize)
	public, private := testKey(t)
	if !bytes.Equal(private, seed) {
		t.Fatal("the private key is not SK.seed")
	}
	sk, err := leansphincs.NewSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(public, sk.Public.Bytes()) {
		t.Fatal("the public key is not the seed's")
	}
	for _, n := range []int{0, family.SeedSize - 1, family.SeedSize + 1} {
		if _, _, err := New().GenerateKeypair(make([]byte, n)); err == nil {
			t.Fatalf("a %d-byte seed made a key", n)
		}
	}
}

// Sign is hedged: each signature verifies, R differs between two signatures of
// one message, and the randomness is neither PK.seed, which would be the
// deterministic variant, nor zero; each buffer is zeroed after signing.
func TestSignIsHedged(t *testing.T) {
	public, private := testKey(t)
	pk, err := leansphincs.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	var seen [][leansphincs.N]byte
	var buffers []*[leansphincs.N]byte
	ops := &Ops{sign: func(sk *leansphincs.SigningKey, msg []byte, optRand *[leansphincs.N]byte) ([]byte, error) {
		if optRand == nil {
			t.Fatal("signing used the deterministic variant: no randomness")
		}
		seen, buffers = append(seen, *optRand), append(buffers, optRand)
		return leansphincs.Sign(sk, msg, optRand)
	}}
	msg := bytes.Repeat([]byte{0x11}, leansphincs.MessageSize)
	first, err := ops.Sign(private, msg)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ops.Sign(private, msg)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range [][]byte{first, second} {
		if err := leansphincs.Verify(pk, msg, sig); err != nil {
			t.Fatalf("signature does not verify: %v", err)
		}
	}
	if bytes.Equal(first[:leansphincs.N], second[:leansphincs.N]) {
		t.Fatal("two signatures of one message share R")
	}
	var zero [leansphincs.N]byte
	for i, optRand := range seen {
		if optRand == pk.Seed || optRand == zero {
			t.Fatal("signing used the deterministic variant")
		}
		if *buffers[i] != zero {
			t.Fatal("the randomness was not zeroed after signing")
		}
	}
	if len(seen) != 2 || seen[0] == seen[1] {
		t.Fatal("two signatures used the same randomness")
	}
}

// A signature that does not verify under the key's own public key, as a fault
// during signing would leave, is zeroed and never returned.
func TestSignWithholdsASignatureThatFailsItsCheck(t *testing.T) {
	_, private := testKey(t)
	var given []byte
	ops := &Ops{sign: func(sk *leansphincs.SigningKey, msg []byte, optRand *[leansphincs.N]byte) ([]byte, error) {
		sig, err := leansphincs.Sign(sk, msg, optRand)
		if err != nil {
			return nil, err
		}
		sig[len(sig)-1] ^= 1
		given = sig
		return sig, nil
	}}
	sig, err := ops.Sign(private, bytes.Repeat([]byte{0x22}, leansphincs.MessageSize))
	if !errors.Is(err, ErrSelfCheck) || sig != nil {
		t.Fatalf("Sign() = %d bytes, %v; want ErrSelfCheck and nothing", len(sig), err)
	}
	if !bytes.Equal(given, make([]byte, len(given))) {
		t.Fatal("the withheld signature was not zeroed")
	}
}

func TestSignRefusesAnotherKeySize(t *testing.T) {
	for _, n := range []int{0, family.PrivateKeySize - 1, family.PrivateKeySize + 1, 64} {
		if _, err := New().Sign(make([]byte, n), bytes.Repeat([]byte{1}, leansphincs.MessageSize)); err == nil {
			t.Fatalf("a %d-byte private key signed", n)
		}
	}
}
