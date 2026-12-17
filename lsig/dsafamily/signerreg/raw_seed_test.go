// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerreg

import (
	"bytes"
	"context"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/mnemonic/bip39impl"
	"github.com/aplane-algo/aplane/internal/signing"
)

const rawSeedFamily = "test.raw-seed"

// rawSeedSpy records the seeds a raw-seed generator hands its ops and keeps
// the slice it was given, to see it zeroed afterwards.
type rawSeedSpy struct {
	testFalcon1024V1
	seen  [][]byte
	given [][]byte
}

func (s *rawSeedSpy) GenerateKeypair(seed []byte) ([]byte, []byte, error) {
	s.seen = append(s.seen, bytes.Clone(seed))
	s.given = append(s.given, seed)
	return s.testFalcon1024V1.GenerateKeypair(seed)
}

// A family with no mnemonic hands its ops the configured number of fresh
// random bytes, which the generator zeroes once the key exists, and it has no
// mnemonic path at all.
func TestRawSeedGeneratorDrawsAndZeroesItsSeed(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()
	spy := &rawSeedSpy{}
	generator := NewRawSeedLogicSigGenerator(rawSeedFamily, map[string]LogicSigKeygenOps{"aplane.falcon1024.v1": spy}, 48)
	keyring := cryptotest.Keyring(t, testMasterKey)
	for range 2 {
		if _, err := generator.GenerateRandom(context.Background(), paths, keyring, "aplane.falcon1024.v1", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err != nil {
			t.Fatalf("GenerateRandom() error = %v", err)
		}
	}
	if len(spy.seen) != 2 || len(spy.seen[0]) != 48 || len(spy.seen[1]) != 48 || bytes.Equal(spy.seen[0], spy.seen[1]) {
		t.Fatalf("seeds = %d, want two distinct 48-byte seeds", len(spy.seen))
	}
	for _, seed := range spy.given {
		if !bytes.Equal(seed, make([]byte, len(seed))) {
			t.Fatal("the seed was not zeroed after generation")
		}
	}
	if _, err := generator.GenerateFromMnemonic(context.Background(), paths, "any words", keyring, "aplane.falcon1024.v1", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err == nil {
		t.Fatal("a family with no mnemonic generated from words")
	}
}

// A generator spec names exactly one seed source.
func TestRegisterSignerNeedsExactlyOneSeedSource(t *testing.T) {
	spy := &rawSeedSpy{}
	for name, spec := range map[string]GeneratorSpec{
		"neither": {Family: rawSeedFamily + ".neither", Ops: map[string]LogicSigKeygenOps{rawSeedFamily: spy}},
		"both": {Family: rawSeedFamily + ".both", Ops: map[string]LogicSigKeygenOps{rawSeedFamily: spy},
			Mnemonic: bip39impl.NewHandler(rawSeedFamily + ".both"), RawSeedSize: 48},
		"negative size": {Family: rawSeedFamily + ".negative", Ops: map[string]LogicSigKeygenOps{rawSeedFamily: spy}, RawSeedSize: -1},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("RegisterSigner() accepted the spec")
				}
			}()
			RegisterSigner(SignerRegistration{
				RegisterClient:  func() {},
				SigningProvider: signing.NewLogicSigProvider(spec.Family, map[string]signing.LogicSigSignerOps{spec.Family: spy}),
				Generators:      []GeneratorSpec{spec},
			})
		})
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a raw-seed generator took a zero seed size")
		}
	}()
	NewRawSeedLogicSigGenerator(rawSeedFamily, map[string]LogicSigKeygenOps{rawSeedFamily: spy}, 0)
}
