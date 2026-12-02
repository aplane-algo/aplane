// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerops

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The ACVP keyGen cases through GenerateKeypair pin the seed's order,
// SK.seed || SK.prf || PK.seed, and both encodings.
func TestGenerateKeypairMatchesACVP(t *testing.T) {
	data, err := os.ReadFile("../../../internal/crypto/slhdsa/testdata/acvp_sha2_128s.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		KeyGen []struct {
			TcID   int    `json:"tcId"`
			SKSeed string `json:"skSeed"`
			SKPrf  string `json:"skPrf"`
			PKSeed string `json:"pkSeed"`
			SK     string `json:"sk"`
			PK     string `json:"pk"`
		} `json:"keyGen"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.KeyGen) != 10 {
		t.Fatalf("%d keyGen cases", len(vectors.KeyGen))
	}
	for _, tc := range vectors.KeyGen {
		seed := append(append(unhex(t, tc.SKSeed), unhex(t, tc.SKPrf)...), unhex(t, tc.PKSeed)...)
		pk, sk, err := New().GenerateKeypair(seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pk, unhex(t, tc.PK)) || !bytes.Equal(sk, unhex(t, tc.SK)) {
			t.Errorf("tc %d: key pair differs from the vector", tc.TcID)
		}
	}
}

func TestGenerateKeypairRefusesOtherSeedLengths(t *testing.T) {
	for _, n := range []int{0, family.SeedSize - 1, family.SeedSize + 1, 64} {
		if _, _, err := New().GenerateKeypair(make([]byte, n)); err == nil {
			t.Fatalf("a %d-byte seed was accepted", n)
		}
	}
}

func testKey(t *testing.T) (public, private []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x5c}, family.SeedSize)
	public, private, err := New().GenerateKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

// Sign is the hedged pure interface with an empty context: each signature
// verifies, R differs between two signatures of one message, and the
// randomness is neither absent nor PK.seed, which would be the deterministic
// variant.
func TestSignIsHedged(t *testing.T) {
	public, private := testKey(t)
	pk, err := slhdsa.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	var seen []*[slhdsa.N]byte
	ops := &Ops{sign: func(sk *slhdsa.SigningKey, msg, ctx []byte, optRand *[slhdsa.N]byte) ([]byte, error) {
		if ctx != nil {
			t.Fatalf("context = %x, want none", ctx)
		}
		seen = append(seen, optRand)
		return slhdsa.SHA2128s.Sign(sk, msg, ctx, optRand)
	}}
	msg := []byte("transaction id")
	first, err := ops.Sign(private, msg)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ops.Sign(private, msg)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range [][]byte{first, second} {
		if err := slhdsa.SHA2128s.Verify(pk, msg, sig, nil); err != nil {
			t.Fatalf("signature does not verify: %v", err)
		}
	}
	if bytes.Equal(first[:slhdsa.N], second[:slhdsa.N]) {
		t.Fatal("two signatures of one message share R")
	}
	if len(seen) != 2 {
		t.Fatalf("signed %d times", len(seen))
	}
	for _, optRand := range seen {
		if optRand == nil || bytes.Equal(optRand[:], pk.Seed[:]) {
			t.Fatal("signing used the deterministic variant")
		}
	}
}

// A signature that does not verify under the key's own public key, as a fault
// during signing would leave, is never returned.
func TestSignWithholdsASignatureThatFailsItsCheck(t *testing.T) {
	_, private := testKey(t)
	var faulted []byte
	ops := &Ops{sign: func(sk *slhdsa.SigningKey, msg, ctx []byte, optRand *[slhdsa.N]byte) ([]byte, error) {
		sig, err := slhdsa.SHA2128s.Sign(sk, msg, ctx, optRand)
		sig[len(sig)/2] ^= 1
		faulted = sig
		return sig, err
	}}
	sig, err := ops.Sign(private, []byte("transaction id"))
	if !errors.Is(err, ErrSelfCheck) || sig != nil {
		t.Fatalf("Sign() = %d bytes, %v; want nothing and ErrSelfCheck", len(sig), err)
	}
	if !bytes.Equal(faulted, make([]byte, len(faulted))) {
		t.Fatal("the faulted signature was not zeroed")
	}
}

func TestSignRefusesAnotherKeySize(t *testing.T) {
	_, private := testKey(t)
	for _, key := range [][]byte{nil, private[:len(private)-1], append(bytes.Clone(private), 0)} {
		if _, err := New().Sign(key, []byte("m")); err == nil {
			t.Fatalf("a %d-byte private key was accepted", len(key))
		}
	}
}
