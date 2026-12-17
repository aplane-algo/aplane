// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keygen

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	algomnemonic "github.com/algorand/go-algorand-sdk/v2/mnemonic"
	securecrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	nativefalcon1024signerops "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerops"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// NativeFalcon1024Generator creates protocol-native Falcon-1024 account keys.
type NativeFalcon1024Generator struct{}

func (*NativeFalcon1024Generator) RoutingFamily() string { return nativefalcon1024.KeyType }

func (g *NativeFalcon1024Generator) GenerateFromSeed(ctx context.Context, paths storepaths.Paths, entropy []byte, kr *securecrypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*GenerationResult, error) {
	_ = ctx
	if keyType != nativefalcon1024.KeyType {
		return nil, fmt.Errorf("native Falcon-1024 generator only supports keyType %q, got %q", nativefalcon1024.KeyType, keyType)
	}
	if len(params) != 0 {
		return nil, fmt.Errorf("%w: native Falcon-1024 accepts no creation parameters", ErrInvalidParams)
	}
	if len(entropy) != nativefalcon1024.RecoveryEntropySize {
		return nil, fmt.Errorf("native Falcon-1024 recovery entropy length %d, want %d", len(entropy), nativefalcon1024.RecoveryEntropySize)
	}
	return g.generate(paths, entropy, provenance, kr)
}

func (g *NativeFalcon1024Generator) GenerateFromMnemonic(ctx context.Context, paths storepaths.Paths, words string, kr *securecrypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*GenerationResult, error) {
	if len(strings.Fields(words)) != nativefalcon1024.MnemonicWordCount {
		return nil, fmt.Errorf("native Falcon-1024 requires exactly %d mnemonic words", nativefalcon1024.MnemonicWordCount)
	}
	entropy, err := algomnemonic.ToKey(words)
	if err != nil {
		return nil, fmt.Errorf("decode native Falcon-1024 mnemonic: %w", err)
	}
	defer securecrypto.ZeroBytes(entropy)
	return g.GenerateFromSeed(ctx, paths, entropy, kr, keyType, params, provenance)
}

// GenerateRandom creates a key from fresh recovery entropy. The key file keeps
// the entropy; the recovery phrase is derived from it only when exported.
func (g *NativeFalcon1024Generator) GenerateRandom(ctx context.Context, paths storepaths.Paths, kr *securecrypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*GenerationResult, error) {
	entropy := make([]byte, nativefalcon1024.RecoveryEntropySize)
	if _, err := rand.Read(entropy); err != nil {
		return nil, fmt.Errorf("generate native Falcon-1024 recovery entropy: %w", err)
	}
	defer securecrypto.ZeroBytes(entropy)
	return g.GenerateFromSeed(ctx, paths, entropy, kr, keyType, params, provenance)
}

func (g *NativeFalcon1024Generator) generate(paths storepaths.Paths, entropy []byte, provenance keys.Provenance, kr *securecrypto.Keyring) (*GenerationResult, error) {
	publicKey, privateKey, err := nativefalcon1024signerops.DeriveKeyPair(entropy)
	if err != nil {
		return nil, fmt.Errorf("generate native Falcon-1024 key pair: %w", err)
	}
	defer securecrypto.ZeroBytes(privateKey[:])
	_, address, err := keys.NativePQAddress(nativefalcon1024.KeyType, publicKey[:])
	if err != nil {
		return nil, err
	}
	payload := keys.NewNativeFalcon1024Payload(publicKey[:], privateKey[:], entropy)
	defer payload.ZeroSecrets()
	keyFiles, err := SaveNewKey(paths, payload, provenance, kr)
	if err != nil {
		return nil, fmt.Errorf("save native Falcon-1024 key: %w", err)
	}
	return &GenerationResult{
		Address:      address.String(),
		KeyType:      nativefalcon1024.KeyType,
		PublicKeyHex: hex.EncodeToString(publicKey[:]),
		KeyFiles:     keyFiles,
	}, nil
}

var registerNativeFalcon1024GeneratorOnce sync.Once

func RegisterNativeFalcon1024Generator() {
	registerNativeFalcon1024GeneratorOnce.Do(func() { Register(&NativeFalcon1024Generator{}) })
}
