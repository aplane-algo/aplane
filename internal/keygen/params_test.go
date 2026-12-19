// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keygen

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/genstore"
	apkeys "github.com/aplane-algo/aplane/internal/keys"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// countingReader counts the reads of the random source it stands in for.
type countingReader struct {
	source io.Reader
	reads  int
}

func (r *countingReader) Read(p []byte) (int, error) {
	r.reads++
	return r.source.Read(p)
}

// Parameters are refused before anything secret is read or made: a phrase
// that does not decode is refused for the parameter beside it, not for the
// phrase, and a random key draws no entropy first.
func TestNativeGeneratorsRefuseParametersFirst(t *testing.T) {
	stray := map[string]string{"network": "testnet"}
	provenance := apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}
	for keyType, gen := range map[string]Generator{
		"native.ed25519":         &Ed25519Generator{},
		nativefalcon1024.KeyType: &NativeFalcon1024Generator{},
	} {
		t.Run(keyType, func(t *testing.T) {
			paths := storepaths.NewPaths(t.TempDir())
			generate := func(phrase string, params map[string]string) error {
				_, err := gen.GenerateFromMnemonic(context.Background(), paths, phrase, nil, keyType, params, provenance)
				return err
			}
			for _, phrase := range []string{"not a phrase", strings.TrimSpace(strings.Repeat("notaword ", 25))} {
				if err := generate(phrase, stray); !errors.Is(err, ErrInvalidParams) {
					t.Fatalf("GenerateFromMnemonic(%q, stray parameter) error = %v, want invalid parameters", phrase, err)
				}
				if err := generate(phrase, nil); err == nil || errors.Is(err, ErrInvalidParams) {
					t.Fatalf("GenerateFromMnemonic(%q) error = %v, want the phrase refused", phrase, err)
				}
			}

			random := &countingReader{source: rand.Reader}
			rand.Reader = random
			defer func() { rand.Reader = random.source }()
			if _, err := gen.GenerateRandom(context.Background(), paths, nil, keyType, stray, provenance); !errors.Is(err, ErrInvalidParams) {
				t.Fatalf("GenerateRandom(stray parameter) error = %v, want invalid parameters", err)
			}
			if random.reads != 0 {
				t.Fatalf("a refused generation read the random source %d times", random.reads)
			}
		})
	}
}

// A native key type takes no creation parameters. Each way its generator
// makes a key refuses one, as invalid parameters naming it, before it writes
// anything, rather than dropping it.
func TestNativeGeneratorsRefuseCreationParameters(t *testing.T) {
	registerNativeValidatorForKeygenTest()
	stray := map[string]string{"network": "testnet", "label": "x"}
	const want = ` takes no creation parameters, got ["label" "network"]`
	ed25519Seed := bytes.Repeat([]byte{3}, 32)
	ed25519Phrase, err := mnemonic.FromKey(ed25519Seed)
	if err != nil {
		t.Fatal(err)
	}
	falconEntropy := bytes.Repeat([]byte{5}, nativefalcon1024.RecoveryEntropySize)
	falconPhrase, err := mnemonic.FromKey(falconEntropy)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		keyType string
		gen     Generator
		seed    []byte
		phrase  string
	}{
		{"native.ed25519", &Ed25519Generator{}, ed25519Seed, ed25519Phrase},
		{nativefalcon1024.KeyType, &NativeFalcon1024Generator{}, falconEntropy, falconPhrase},
	} {
		t.Run(test.keyType, func(t *testing.T) {
			paths, cleanup := setupTestKeystore(t)
			defer cleanup()
			kr := cryptotest.Keyring(t, testMasterKey)
			provenance := apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}
			for name, generate := range map[string]func(map[string]string) (*GenerationResult, error){
				"GenerateRandom": func(params map[string]string) (*GenerationResult, error) {
					return test.gen.GenerateRandom(context.Background(), paths, kr, test.keyType, params, provenance)
				},
				"GenerateFromSeed": func(params map[string]string) (*GenerationResult, error) {
					return test.gen.GenerateFromSeed(context.Background(), paths, bytes.Clone(test.seed), kr, test.keyType, params, provenance)
				},
				"GenerateFromMnemonic": func(params map[string]string) (*GenerationResult, error) {
					return test.gen.GenerateFromMnemonic(context.Background(), paths, test.phrase, kr, test.keyType, params, provenance)
				},
			} {
				result, err := generate(stray)
				if result != nil || !errors.Is(err, ErrInvalidParams) || err.Error() != ErrInvalidParams.Error()+": "+test.keyType+want {
					t.Fatalf("%s(stray parameters) = %+v, %v", name, result, err)
				}
				// A parameter with no value is still one the type doesn't take.
				if result, err := generate(map[string]string{"network": ""}); result != nil || !errors.Is(err, ErrInvalidParams) {
					t.Fatalf("%s(empty-valued parameter) = %+v, %v, want invalid parameters", name, result, err)
				}
			}
			active, err := genstore.Resolve(paths)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(active.KeysDir())
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("a refused generation wrote %d files", len(entries))
			}
			if err := test.gen.CheckParams(test.keyType, map[string]string{}); err != nil {
				t.Fatalf("CheckParams(no parameters) error = %v", err)
			}
			if _, err := test.gen.GenerateRandom(context.Background(), paths, kr, test.keyType, nil, provenance); err != nil {
				t.Fatalf("GenerateRandom(no parameters) error = %v", err)
			}
		})
	}
}
