// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sigconstruction

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
)

// A hash-based core reads each argument at its exact size. A valid signature
// with a slot boundary moved, or with a byte added to or taken from any slot,
// keeps its concatenation intact, so only the length checks stand between it
// and acceptance; every such split is refused, as the signer's own verifier
// refuses it.
func TestHashCoresRefuseMisplacedSlotBoundaries(t *testing.T) {
	message := sha256.Sum256([]byte("hash core slots"))
	slhKey := func() ([]byte, []byte) {
		var skSeed, skPrf, pkSeed [slhdsa.N]byte
		skSeed[0], skPrf[0], pkSeed[0] = 1, 2, 3
		sk := slhdsa.SHA2128s.KeyGenFromSeeds(&skSeed, &skPrf, &pkSeed)
		defer sk.Zero()
		signature, err := slhdsa.SHA2128s.Sign(sk, message[:], nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return sk.Public.Bytes(), signature
	}
	leanKey := func() ([]byte, []byte) {
		sk, err := leansphincs.NewSigningKey(bytes.Repeat([]byte{4}, leansphincs.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		defer sk.Zero()
		signature, err := leansphincs.Sign(sk, message[:], &sk.Public.Seed)
		if err != nil {
			t.Fatal(err)
		}
		return sk.Public.Bytes(), signature
	}
	for name, test := range map[string]struct {
		construction Construction
		key          func() ([]byte, []byte)
	}{
		"slhdsa-sha2-128s":         {SLHDSASHA2128s(), slhKey},
		"leansphincs-keccak-beta1": {LeanSPHINCSKeccakBeta1(), leanKey},
	} {
		t.Run(name, func(t *testing.T) {
			publicKey, signature := test.key()
			teal, err := test.construction.VerifyTEAL(publicKey, "txn TxID", 0)
			if err != nil {
				t.Fatal(err)
			}
			program, err := avmsim.Assemble(teal)
			if err != nil {
				t.Fatal(err)
			}
			run := func(args [][]byte) bool {
				t.Helper()
				ok, err := program.Run(avmsim.Txn{"TxID": avmsim.B(message[:])}, args, avmsim.Hooks{})
				var unsupported *avmsim.UnsupportedError
				if errors.As(err, &unsupported) {
					t.Fatalf("the core reached something the interpreter cannot run: %v", err)
				}
				return ok
			}
			slots, err := test.construction.PackSignature(signature)
			if err != nil {
				t.Fatal(err)
			}
			if !run(slots) {
				t.Fatal("the exact split was refused")
			}
			cat := func(parts ...[]byte) []byte { return slices.Concat(parts...) }
			s0, s1, s2 := slots[0], slots[1], slots[2]
			junk := []byte{0}
			for variant, args := range map[string][][]byte{
				"a byte added to slot 0":   {cat(s0, junk), s1, s2},
				"a byte added to slot 1":   {s0, cat(s1, junk), s2},
				"a byte added to slot 2":   {s0, s1, cat(s2, junk)},
				"a byte cut from slot 2":   {s0, s1, s2[:len(s2)-1]},
				"boundary 0 moved right":   {cat(s0, s1[:1]), s1[1:], s2},
				"boundary 0 moved left":    {s0[:len(s0)-1], cat(s0[len(s0)-1:], s1), s2},
				"boundary 1 moved right":   {s0, cat(s1, s2[:1]), s2[1:]},
				"boundary 1 moved left":    {s0, s1[:len(s1)-1], cat(s1[len(s1)-1:], s2)},
				"slots 1 and 2 as one":     {s0, cat(s1, s2)},
				"the signature in one arg": {signature},
			} {
				if run(args) {
					t.Errorf("%s was accepted", variant)
				}
			}
		})
	}
}
