// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package mnemonic

import (
	"crypto/rand"
	"fmt"
	"strings"
	"sync"

	algomnemonic "github.com/algorand/go-algorand-sdk/v2/mnemonic"
	securecrypto "github.com/aplane-algo/aplane/internal/crypto"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
)

// NativeFalcon1024Handler encodes the 32-byte recovery entropy used by the
// protocol-native Falcon-1024 scheme as a standard 25-word Algorand mnemonic.
type NativeFalcon1024Handler struct{}

func (*NativeFalcon1024Handler) RoutingFamily() string { return nativefalcon1024.KeyType }

func (*NativeFalcon1024Handler) GenerateMnemonic() (string, []byte, []byte, error) {
	entropy := make([]byte, nativefalcon1024.RecoveryEntropySize)
	if _, err := rand.Read(entropy); err != nil {
		return "", nil, nil, fmt.Errorf("generate native Falcon-1024 recovery entropy: %w", err)
	}
	words, err := algomnemonic.FromKey(entropy)
	if err != nil {
		securecrypto.ZeroBytes(entropy)
		return "", nil, nil, fmt.Errorf("encode native Falcon-1024 mnemonic: %w", err)
	}
	return words, append([]byte(nil), entropy...), entropy, nil
}

func (*NativeFalcon1024Handler) SeedFromMnemonic(words []string, passphrase string) ([]byte, error) {
	if passphrase != "" {
		return nil, fmt.Errorf("native Falcon-1024 Algorand mnemonics do not support passphrases")
	}
	if len(words) != nativefalcon1024.MnemonicWordCount {
		return nil, fmt.Errorf("native Falcon-1024 requires exactly %d words, got %d", nativefalcon1024.MnemonicWordCount, len(words))
	}
	entropy, err := algomnemonic.ToKey(strings.Join(words, " "))
	if err != nil {
		return nil, fmt.Errorf("decode native Falcon-1024 mnemonic: %w", err)
	}
	return entropy, nil
}

func (*NativeFalcon1024Handler) EntropyToMnemonic(entropy []byte) (string, error) {
	if len(entropy) != nativefalcon1024.RecoveryEntropySize {
		return "", fmt.Errorf("native Falcon-1024 recovery entropy length %d, want %d", len(entropy), nativefalcon1024.RecoveryEntropySize)
	}
	return algomnemonic.FromKey(entropy)
}

func (*NativeFalcon1024Handler) WordCount() int { return nativefalcon1024.MnemonicWordCount }

var registerNativeFalcon1024HandlerOnce sync.Once

func RegisterNativeFalcon1024Handler() {
	registerNativeFalcon1024HandlerOnce.Do(func() { Register(&NativeFalcon1024Handler{}) })
}
