// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerops

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
	v1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
	v2 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v2"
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
// variant. Each signature is made twice with the same randomness.
func TestSignIsHedged(t *testing.T) {
	public, private := testKey(t)
	pk, err := slhdsa.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	// The randomness each signature used, copied when it is used: Sign zeroes
	// its buffer afterwards, so the buffers themselves are kept only to check
	// that.
	var seen [][slhdsa.N]byte
	var buffers []*[slhdsa.N]byte
	var runs [][]byte
	ops := &Ops{maxSteps: v1.MaxSignedSteps, sign: func(sk *slhdsa.SigningKey, msg, ctx []byte, optRand *[slhdsa.N]byte) ([]byte, error) {
		if ctx != nil {
			t.Fatalf("context = %x, want none", ctx)
		}
		if optRand == nil {
			t.Fatal("signing used the deterministic variant: no randomness")
		}
		seen, buffers = append(seen, *optRand), append(buffers, optRand)
		sig, err := slhdsa.SHA2128s.Sign(sk, msg, ctx, optRand)
		runs = append(runs, sig)
		return sig, err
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
	if len(seen) != 4 || seen[0] != seen[1] || seen[2] != seen[3] {
		t.Fatalf("signed %d times; want each signature's two runs to share their randomness", len(seen))
	}
	var zero [slhdsa.N]byte
	for i, optRand := range seen {
		if optRand == pk.Seed || optRand == zero {
			t.Fatal("signing used the deterministic variant")
		}
		if *buffers[i] != zero {
			t.Fatal("the randomness was not zeroed after signing")
		}
	}
	if seen[0] == seen[2] {
		t.Fatal("two signatures used the same randomness")
	}
	// The first run is released and the second, its copy, zeroed.
	for i, released := range [][]byte{first, second} {
		if &runs[2*i][0] != &released[0] || !bytes.Equal(runs[2*i+1], make([]byte, len(runs[2*i+1]))) {
			t.Fatalf("signature %d: not the first run released and the second zeroed", i)
		}
	}
}

// A signature the second run does not reproduce is never returned, and every
// run is zeroed: a first run that verifies but differs from the second, as a
// fault that corrupts a tree before its path and root are read from it would
// leave; a second run that differs only deep in the signature, where such a
// fault would show; and a second run that fails.
func TestSignWithholdsASignatureASecondRunDoesNotReproduce(t *testing.T) {
	public, private := testKey(t)
	pk, err := slhdsa.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transaction id")
	errRun := errors.New("second run failed")
	for _, tc := range []struct {
		name                 string
		otherRandomnessFirst bool // the first run signs with other randomness
		flipSecondLastByte   bool
		failSecond           bool
		want                 error
	}{
		{name: "first run verifies but differs", otherRandomnessFirst: true, want: ErrSelfCheck},
		{name: "second run differs in its last byte", flipSecondLastByte: true, want: ErrSelfCheck},
		{name: "second run fails", failSecond: true, want: errRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var given [][]byte
			ops := &Ops{maxSteps: v1.MaxSignedSteps, sign: func(sk *slhdsa.SigningKey, msg, ctx []byte, optRand *[slhdsa.N]byte) ([]byte, error) {
				run, r := len(given), *optRand
				if run == 0 && tc.otherRandomnessFirst {
					r[0] ^= 1
				}
				sig, err := slhdsa.SHA2128s.Sign(sk, msg, ctx, &r)
				if err != nil {
					t.Fatal(err)
				}
				given = append(given, sig)
				if run == 0 && slhdsa.SHA2128s.Verify(pk, msg, sig, ctx) != nil {
					t.Fatal("the first run does not verify")
				}
				if run == 1 && tc.flipSecondLastByte {
					sig[len(sig)-1] ^= 1
				}
				if run == 1 && tc.failSecond {
					return nil, errRun
				}
				return sig, nil
			}}
			sig, err := ops.Sign(private, msg)
			if !errors.Is(err, tc.want) || sig != nil {
				t.Fatalf("Sign() = %d bytes, %v; want %v and nothing", len(sig), err, tc.want)
			}
			if len(given) != 2 {
				t.Fatalf("signed %d times, want 2", len(given))
			}
			if !bytes.Equal(given[0], make([]byte, len(given[0]))) {
				t.Fatal("the withheld first run was not zeroed")
			}
			if !errors.Is(err, errRun) && !bytes.Equal(given[1], make([]byte, len(given[1]))) {
				t.Fatal("the second run was not zeroed")
			}
		})
	}
}

// A signature that does not verify under the key's own public key, as a fault
// during signing would leave, is never returned.
func TestSignWithholdsASignatureThatFailsItsCheck(t *testing.T) {
	_, private := testKey(t)
	var faulted []byte
	ops := &Ops{maxSteps: v1.MaxSignedSteps, sign: func(sk *slhdsa.SigningKey, msg, ctx []byte, optRand *[slhdsa.N]byte) ([]byte, error) {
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

// chainSteps is a signature's WOTS+ chain steps, which its verification cost
// follows.
func chainSteps(t *testing.T, public, message, signature []byte) int {
	t.Helper()
	pk, err := slhdsa.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := slhdsa.SHA2128s.VerifyStats(pk, append([]byte{0, 0}, message...), signature)
	if err != nil {
		t.Fatal(err)
	}
	return stats.Chain
}

// A signature over the cost cap is withheld, zeroed, and the message signed
// again; the one released is within the cap, and only it is run twice.
func TestSignResignsOverTheCostCap(t *testing.T) {
	public, private := testKey(t)
	sk, err := slhdsa.ParseSigningKey(private)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transaction id")
	// Two signatures of the message with different randomness and costs.
	var signatures [][]byte
	var steps []int
	for i := byte(0); len(signatures) < 2; i++ {
		var optRand [slhdsa.N]byte
		optRand[0] = i
		sig, err := slhdsa.SHA2128s.Sign(sk, msg, nil, &optRand)
		if err != nil {
			t.Fatal(err)
		}
		if s := chainSteps(t, public, msg, sig); len(steps) == 0 || s < steps[0] {
			signatures, steps = append(signatures, sig), append(steps, s)
		}
	}
	// Each new randomness gets the next signature, and a second run with the
	// same randomness the same one again.
	var given [][]byte
	var randomness [][slhdsa.N]byte
	ops := &Ops{maxSteps: steps[1], sign: func(_ *slhdsa.SigningKey, _, _ []byte, optRand *[slhdsa.N]byte) ([]byte, error) {
		attempt := slices.Index(randomness, *optRand)
		if attempt < 0 {
			attempt, randomness = len(randomness), append(randomness, *optRand)
		}
		sig := bytes.Clone(signatures[attempt])
		given = append(given, sig)
		return sig, nil
	}}
	got, err := ops.Sign(private, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(randomness) != 2 || len(given) != 3 || !bytes.Equal(got, signatures[1]) {
		t.Fatalf("%d attempts in %d runs; released the signature of %d steps? %v; want 2 attempts, the second run twice",
			len(randomness), len(given), steps[1], bytes.Equal(got, signatures[1]))
	}
	for _, i := range []int{0, 2} {
		if !bytes.Equal(given[i], make([]byte, len(given[i]))) {
			t.Fatalf("run %d, withheld, was not zeroed", i)
		}
	}
}

// Signing gives up after a bounded number of tries, releasing nothing; no
// attempt over the cap is run twice.
func TestSignGivesUpAtTheAttemptLimit(t *testing.T) {
	_, private := testKey(t)
	sk, err := slhdsa.ParseSigningKey(private)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("transaction id")
	signature, err := slhdsa.SHA2128s.Sign(sk, msg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var given [][]byte
	ops := &Ops{maxSteps: 0, sign: func(*slhdsa.SigningKey, []byte, []byte, *[slhdsa.N]byte) ([]byte, error) {
		sig := bytes.Clone(signature)
		given = append(given, sig)
		return sig, nil
	}}
	got, err := ops.Sign(private, msg)
	if !errors.Is(err, ErrCostCap) || got != nil || len(given) != maxSignAttempts {
		t.Fatalf("Sign() = %d bytes, %v after %d tries; want nothing and ErrCostCap after %d", len(got), err, len(given), maxSignAttempts)
	}
	for _, sig := range given {
		if !bytes.Equal(sig, make([]byte, len(sig))) {
			t.Fatal("a withheld signature was not zeroed")
		}
	}
}

// Signing releases only what the account's declared ceilings assume.
func TestNewCapsAtTheDeclaredSteps(t *testing.T) {
	if New().maxSteps != v1.MaxSignedSteps {
		t.Fatalf("cap = %d, want %d", New().maxSteps, v1.MaxSignedSteps)
	}
	public, private := testKey(t)
	msg := []byte("transaction id")
	sig, err := New().Sign(private, msg)
	if err != nil {
		t.Fatal(err)
	}
	if steps := chainSteps(t, public, msg, sig); steps > v1.MaxSignedSteps {
		t.Fatalf("released a signature of %d steps", steps)
	}
}

// v2 holds signatures to its own step cap, below v1's: its leader pays for the
// group authorization out of the same eight transactions.
func TestV2HoldsSignaturesToItsOwnStepCap(t *testing.T) {
	if New().maxSteps != v1.MaxSignedSteps || NewV2().maxSteps != v2.MaxSignedSteps {
		t.Fatalf("caps %d and %d, want %d and %d", New().maxSteps, NewV2().maxSteps, v1.MaxSignedSteps, v2.MaxSignedSteps)
	}
}
