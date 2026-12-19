// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keygen

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	securecrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	internalkeygen "github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/keystore/keystoretest"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
)

func TestCosignerFalcon1024GenerateRandomScansAndLoads(t *testing.T) {
	RegisterWitnessKeygen()
	paths := storepaths.NewPaths(t.TempDir())
	passphrase := []byte("component-generator-test-passphrase")
	kr, active := genstoretest.MintFirstAtomic(t, paths, passphrase)
	defer kr.Zero()
	paths = genstoretest.BindActive(t, paths, active)

	g := &WitnessFalcon1024Generator{}
	result, err := g.GenerateRandom(context.Background(), paths, kr, witness.Falcon1024V1, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateRandom() error = %v", err)
	}
	if len(result.PublicKeyHex) != falcon1024family.PublicKeySize*2 {
		t.Fatalf("PublicKeyHex length = %d, want %d", len(result.PublicKeyHex), falcon1024family.PublicKeySize*2)
	}
	if !witness.IsID(result.Address) {
		t.Fatalf("Address = %q, want Witness Key ID", result.Address)
	}
	if result.Address == result.PublicKeyHex {
		t.Fatalf("Address unexpectedly equals full Falcon public key hex")
	}
	if result.KeyFiles == nil || result.KeyFiles.PrivateFile == "" {
		t.Fatalf("KeyFiles = %#v, want private file", result.KeyFiles)
	}

	scan := keystest.ScanKeys(t, paths, kr)
	info, ok := scan[result.Address]
	if !ok {
		t.Fatalf("scan missing cosigner key %q", result.Address)
	}
	if info.Category != keys.CategoryWitness {
		t.Fatalf("scan category = %q, want %q", info.Category, keys.CategoryWitness)
	}
	if info.KeyType != witness.Falcon1024V1 {
		t.Fatalf("scan key type = %q, want %q", info.KeyType, witness.Falcon1024V1)
	}
	if info.PublicKeyHex != result.PublicKeyHex {
		t.Fatalf("scan public key = %q, want %q", info.PublicKeyHex, result.PublicKeyHex)
	}

	store := keystore.NewFileKeyStore()
	if err := keystoretest.Unlock(store, paths, passphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}
	if _, err := keystoretest.Rescan(store, paths); err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	km, err := store.Get(context.Background(), result.Address)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	assertComponentMaterial(t, km, result.Address)
}

func TestWitnessFalcon1024GeneratorRejectsWrongKeyType(t *testing.T) {
	g := &WitnessFalcon1024Generator{}
	_, err := g.GenerateRandom(context.Background(), storepaths.NewPaths(t.TempDir()), nil, "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err == nil {
		t.Fatal("GenerateRandom() error = nil, want wrong key type rejection")
	}
}

func assertComponentMaterial(t *testing.T, km *signing.KeyMaterial, wantSelector string) {
	t.Helper()
	if km == nil {
		t.Fatal("key material is nil")
		return
	}
	material, ok := km.Value.(*signing.WitnessKeyMaterial)
	if !ok {
		t.Fatalf("key material value = %T, want *signing.WitnessKeyMaterial", km.Value)
	}
	if material.WitnessKeyID != wantSelector {
		t.Fatalf("WitnessKeyID = %q, want %q", material.WitnessKeyID, wantSelector)
	}
	securecrypto.ZeroBytes(material.PrivateKey)
	securecrypto.ZeroBytes(material.PublicKey)
	material.PrivateKey = nil
	material.PublicKey = nil
	km.Value = nil
}

func TestValidateWitnessPairRefusesMismatchedKeys(t *testing.T) {
	ops := signerops.New()
	newPair := func(fill byte) (publicKey, privateKey []byte) {
		publicKey, privateKey, err := ops.GenerateKeypair(bytes.Repeat([]byte{fill}, 64))
		if err != nil {
			t.Fatal(err)
		}
		return publicKey, privateKey
	}
	publicKey, privateKey := newPair(1)
	_, otherPrivateKey := newPair(2)
	if err := validateWitnessPair(publicKey, privateKey); err != nil {
		t.Fatalf("validateWitnessPair() error = %v", err)
	}
	if err := validateWitnessPair(publicKey, otherPrivateKey); err == nil {
		t.Fatal("validateWitnessPair() accepted a mismatched private key")
	}
}

// A witness key takes no creation parameters: each way of generating one
// refuses one as invalid parameters before it makes a key.
func TestWitnessFalcon1024GeneratorRefusesCreationParameters(t *testing.T) {
	g := &WitnessFalcon1024Generator{}
	paths := storepaths.NewPaths(t.TempDir())
	stray := map[string]string{"network": "testnet"}
	provenance := keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}
	if _, err := g.GenerateRandom(context.Background(), paths, nil, witness.Falcon1024V1, stray, provenance); !errors.Is(err, internalkeygen.ErrInvalidParams) {
		t.Fatalf("GenerateRandom(stray parameter) error = %v, want invalid parameters", err)
	}
	seed := bytes.Repeat([]byte{9}, witnessFalcon1024SeedSize)
	if _, err := g.GenerateFromSeed(context.Background(), paths, seed, nil, witness.Falcon1024V1, stray, provenance); !errors.Is(err, internalkeygen.ErrInvalidParams) {
		t.Fatalf("GenerateFromSeed(stray parameter) error = %v, want invalid parameters", err)
	}
}
