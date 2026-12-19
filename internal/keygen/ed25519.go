// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keygen

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"sync"

	"github.com/aplane-algo/aplane/internal/algorithm"
	securecrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/storepaths"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
)

// Ed25519Generator implements Generator for Ed25519 keys, which take no
// creation parameters.
type Ed25519Generator struct{ NoParams }

// RoutingFamily returns the algorithm family this generator supports
func (g *Ed25519Generator) RoutingFamily() string {
	return algorithm.Ed25519KeyType
}

// GenerateFromSeed generates an Ed25519 key from a deterministic seed.
// keyType must be algorithm.Ed25519KeyType.
func (g *Ed25519Generator) GenerateFromSeed(ctx context.Context, paths storepaths.Paths, seed []byte, kr *securecrypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*GenerationResult, error) {
	_ = ctx
	if keyType != algorithm.Ed25519KeyType {
		return nil, fmt.Errorf("ed25519 generator only supports key type %q, got %q", algorithm.Ed25519KeyType, keyType)
	}
	if err := g.CheckParams(keyType, params); err != nil {
		return nil, err
	}
	return generateEd25519FromSeed(paths, seed, kr, provenance)
}

// generateEd25519FromSeed saves the key of a seed, for a request whose key
// type and parameters the caller has checked.
func generateEd25519FromSeed(paths storepaths.Paths, seed []byte, kr *securecrypto.Keyring, provenance keys.Provenance) (*GenerationResult, error) {
	// For Ed25519, the seed is the private key (32 bytes)
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid seed size for ed25519: expected %d bytes, got %d", ed25519.SeedSize, len(seed))
	}

	// Generate key pair from seed
	privateKey := ed25519.NewKeyFromSeed(seed)
	defer securecrypto.ZeroBytes(privateKey)
	publicKey := privateKey.Public().(ed25519.PublicKey)

	// Save key files
	keyFiles, err := saveEd25519Keys(paths, publicKey, privateKey, provenance, kr)
	if err != nil {
		return nil, fmt.Errorf("failed to save keys: %w", err)
	}

	return &GenerationResult{
		Address:      keyFiles.Address,
		KeyType:      algorithm.Ed25519KeyType,
		PublicKeyHex: fmt.Sprintf("%x", publicKey),
		KeyFiles:     keyFiles,
	}, nil
}

// GenerateFromMnemonic generates an Ed25519 key from Algorand mnemonic words.
// keyType must be algorithm.Ed25519KeyType. Parameters are refused before the
// phrase is decoded.
func (g *Ed25519Generator) GenerateFromMnemonic(_ context.Context, paths storepaths.Paths, mnemonicStr string, kr *securecrypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*GenerationResult, error) {
	if keyType != algorithm.Ed25519KeyType {
		return nil, fmt.Errorf("ed25519 generator only supports key type %q, got %q", algorithm.Ed25519KeyType, keyType)
	}
	if err := g.CheckParams(keyType, params); err != nil {
		return nil, err
	}

	// Derive private key from mnemonic (Algorand format, 25 words)
	privateKey, err := mnemonic.ToPrivateKey(mnemonicStr)
	if err != nil {
		return nil, fmt.Errorf("failed to derive private key from mnemonic: %w", err)
	}
	defer securecrypto.ZeroBytes(privateKey)

	// In Algorand SDK, the private key is the seed
	seed := append([]byte(nil), privateKey[:32]...)
	defer securecrypto.ZeroBytes(seed)

	return generateEd25519FromSeed(paths, seed, kr, provenance)
}

// GenerateRandom generates a new random Ed25519 key. The key file keeps the
// private key; the recovery phrase is derived from it only when exported.
// keyType must be algorithm.Ed25519KeyType.
func (g *Ed25519Generator) GenerateRandom(ctx context.Context, paths storepaths.Paths, kr *securecrypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*GenerationResult, error) {
	_ = ctx
	if keyType != algorithm.Ed25519KeyType {
		return nil, fmt.Errorf("ed25519 generator only supports key type %q, got %q", algorithm.Ed25519KeyType, keyType)
	}
	if err := g.CheckParams(keyType, params); err != nil {
		return nil, err
	}

	// Generate Ed25519 account using Algorand SDK
	account := algocrypto.GenerateAccount()
	defer securecrypto.ZeroBytes(account.PrivateKey)

	// Save key files
	keyFiles, err := saveEd25519Keys(paths, account.PublicKey, account.PrivateKey, provenance, kr)
	if err != nil {
		return nil, fmt.Errorf("failed to save keys: %w", err)
	}

	return &GenerationResult{
		Address:      keyFiles.Address,
		KeyType:      algorithm.Ed25519KeyType,
		PublicKeyHex: fmt.Sprintf("%x", account.PublicKey),
		KeyFiles:     keyFiles,
	}, nil
}

// saveEd25519Keys saves an Ed25519 key under its payload-derived address.
func saveEd25519Keys(paths storepaths.Paths, publicKey []byte, privateKey []byte, provenance keys.Provenance, kr *securecrypto.Keyring) (*keys.ImportKeyResult, error) {
	payload := keys.NewEd25519Payload(publicKey, privateKey)
	defer payload.ZeroSecrets()
	return SaveNewKey(paths, payload, provenance, kr)
}

var registerEd25519GeneratorOnce sync.Once

// RegisterEd25519Generator registers the Ed25519 key generator with the keygen registry.
// This is idempotent and safe to call multiple times.
func RegisterEd25519Generator() {
	registerEd25519GeneratorOnce.Do(func() {
		Register(&Ed25519Generator{})
	})
}
