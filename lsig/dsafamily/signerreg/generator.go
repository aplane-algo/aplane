// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerreg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	mnemonicreg "github.com/aplane-algo/aplane/internal/mnemonic"
	"github.com/aplane-algo/aplane/internal/signingargs"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// LogicSigKeygenOps defines signer-side key generation for a versioned LogicSig key type.
type LogicSigKeygenOps interface {
	GenerateKeypair(seed []byte) (publicKey, privateKey []byte, err error)
}

type baseKeyTypeProvider interface {
	BaseKeyType() string
}

// rekeyListPreparer adds a rekey-to list's root to generation parameters once
// the spending key exists.
type rekeyListPreparer interface {
	PrepareRekeyList(privateKey []byte, params map[string]string) (map[string]string, error)
}

type hostMetadataProvider interface {
	BuildHostMetadata(publicKey []byte, params map[string]string, bytecode []byte) (*hostmeta.Metadata, error)
}

// LogicSigGenerator implements keygen.Generator for LogicSig-backed DSA
// families. It is family-neutral: keypair generation dispatches through the
// per-key-type ops map and mnemonic/seed derivation through the family's
// registered mnemonic handler, or, for a family with no mnemonic, a raw seed
// from crypto/rand.
type LogicSigGenerator struct {
	family          string
	keygenOpsByType map[string]LogicSigKeygenOps
	// rawSeedSize is the seed a family with no mnemonic draws for
	// GenerateRandom; zero for a mnemonic family.
	rawSeedSize int
}

// NewRawSeedLogicSigGenerator returns a generator for a family with no
// mnemonic: GenerateRandom hands its ops seedSize bytes from crypto/rand, and
// nothing derives the seed from words. Mnemonic generation finds no handler
// for the family and fails.
func NewRawSeedLogicSigGenerator(family string, keygenOpsByType map[string]LogicSigKeygenOps, seedSize int) *LogicSigGenerator {
	if seedSize <= 0 {
		panic("LogicSigGenerator requires a positive raw seed size")
	}
	generator := NewLogicSigGenerator(family, keygenOpsByType)
	generator.rawSeedSize = seedSize
	return generator
}

// NewLogicSigGenerator returns a generator for the specified family.
func NewLogicSigGenerator(family string, keygenOpsByType map[string]LogicSigKeygenOps) *LogicSigGenerator {
	if family == "" {
		panic("LogicSigGenerator requires a family name")
	}
	if len(keygenOpsByType) == 0 {
		panic("LogicSigGenerator requires keygen ops")
	}
	opsCopy := make(map[string]LogicSigKeygenOps, len(keygenOpsByType))
	for keyType, ops := range keygenOpsByType {
		if ops == nil {
			panic("LogicSigGenerator got nil keygen ops for key type: " + keyType)
		}
		opsCopy[keyType] = ops
	}
	return &LogicSigGenerator{
		family:          family,
		keygenOpsByType: opsCopy,
	}
}

// RoutingFamily returns the algorithm family this generator supports
func (g *LogicSigGenerator) RoutingFamily() string {
	return g.family
}

// generateKey is the internal helper that handles the common keygen logic:
// keypair generation, LSig derivation, key file saving, and result building.
// All sensitive data (seed, priv) is zeroed by this function.
func (g *LogicSigGenerator) generateKey(ctx context.Context, paths storepaths.Paths, seed []byte, kr *crypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*keygen.GenerationResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	defer crypto.ZeroBytes(seed) // Zero seed after use

	dsa, provider, params, err := checkedRequest(keyType, params)
	if err != nil {
		return nil, err
	}
	baseKeyType := keyType
	if b, ok := dsa.(baseKeyTypeProvider); ok && b.BaseKeyType() != "" {
		baseKeyType = b.BaseKeyType()
	}
	// v1 signing-metadata key files always persist base_key_type, even when it
	// equals key_type, so load/sign paths have an explicit signing authority.

	keygenOps := g.keygenOpsByType[keyType]
	if keygenOps == nil {
		keygenOps = g.keygenOpsByType[g.RoutingFamily()]
	}
	if keygenOps == nil {
		return nil, fmt.Errorf("no LogicSig keygen ops registered for %s", keyType)
	}

	// Generate key pair
	pub, priv, err := keygenOps.GenerateKeypair(seed)
	if err != nil {
		return nil, fmt.Errorf("failed to generate DSA key: %w", err)
	}
	defer crypto.ZeroBytes(priv)

	// A rekey-to list's root depends on the new spending key, so it is added
	// now, before the program is rendered. The request's own parameters still
	// decide the account's provenance.
	requestParams := params
	if preparer, ok := dsa.(rekeyListPreparer); ok {
		if params, err = preparer.PrepareRekeyList(priv, params); err != nil {
			return nil, fmt.Errorf("failed to prepare the rekey-to list: %w", err)
		}
	}

	// Derive LogicSig, off-curve salt metadata, and address.
	derived, err := deriveSaltedLogicSig(ctx, dsa, pub, params)
	if err != nil {
		return nil, fmt.Errorf("failed to derive LogicSig: %w", err)
	}
	lsigBytecode := derived.Bytecode
	address := derived.Address.String()

	// Capture TEAL source if DSA supports it
	var tealSource string
	if tg, ok := dsa.(logicsigdsa.TEALGenerator); ok {
		if tealSource, err = tg.GenerateTEAL(pub, params); err != nil {
			return nil, fmt.Errorf("failed to generate TEAL source: %w", err)
		}
	}

	signingArgs := signingargs.FromRuntimeDefs(provider.RuntimeArgs())
	var hostMetadata *hostmeta.Metadata
	if hostProvider, ok := dsa.(hostMetadataProvider); ok {
		hostMetadata, err = hostProvider.BuildHostMetadata(pub, params, lsigBytecode)
		if err != nil {
			return nil, fmt.Errorf("failed to capture host metadata: %w", err)
		}
	}
	opcodeProfile, err := lsigprovider.ResolveOpcodeProfile(dsa, hostMetadata != nil)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve LogicSig opcode profile: %w", err)
	}
	templateFingerprint, err := lsigprovider.CreationFingerprint(keyType, requestParams)
	if err != nil {
		return nil, err
	}
	var payload *keys.Payload
	if derived.CompilerAutoSalted {
		payload = keys.NewAutoSaltedDSALSigPayload(
			keyType, baseKeyType, pub, priv, params, lsigBytecode, tealSource,
			signingArgs, templateFingerprint,
		)
	} else {
		payload = keys.NewDSALSigPayload(
			keyType, baseKeyType, pub, priv, params, lsigBytecode,
			tealSource, signingArgs, templateFingerprint,
		)
	}
	defer payload.ZeroSecrets()
	if err := payload.SetLogicSigOpcodeProfile(opcodeProfile, hostMetadata != nil); err != nil {
		return nil, err
	}
	if hostMetadata != nil {
		if err := payload.SetHost(hostMetadata); err != nil {
			return nil, err
		}
	}

	// Cross-check the family derivation against the canonical payload selector
	// BEFORE persisting, so a mismatch cannot orphan a live key file on disk.
	selector, err := payload.Selector()
	if err != nil {
		return nil, fmt.Errorf("failed to derive payload selector: %w", err)
	}
	if selector != address {
		return nil, fmt.Errorf("derived LogicSig address mismatch: generated %s, payload derives %s", address, selector)
	}

	// Save key file
	keyFiles, err := keygen.SaveNewKey(paths, payload, provenance, kr)
	if err != nil {
		return nil, fmt.Errorf("failed to save keys: %w", err)
	}

	return &keygen.GenerationResult{
		Address:      address,
		KeyType:      keyType,
		PublicKeyHex: hex.EncodeToString(pub),
		KeyFiles:     keyFiles,
	}, nil
}

// CheckParams refuses what generateKey refuses before it makes a key: a
// LogicSig key type takes the creation parameters its provider declares.
func (g *LogicSigGenerator) CheckParams(keyType string, params map[string]string) error {
	_, _, _, err := checkedRequest(keyType, params)
	return err
}

// checkedRequest resolves keyType's provider, which is also its DSA, and
// returns params normalized as it declares them, once it has validated them.
func checkedRequest(keyType string, params map[string]string) (logicsigdsa.LogicSigDSA, lsigprovider.LSigProvider, map[string]string, error) {
	provider := lsigprovider.Get(keyType)
	dsa, ok := provider.(logicsigdsa.LogicSigDSA)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%s not registered", keyType)
	}
	normalized, err := lsigprovider.NormalizeCreationParams(params, provider.CreationParams())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: parameter normalization failed: %v", keygen.ErrInvalidParams, err)
	}
	if err := provider.ValidateCreationParams(normalized); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: parameter validation failed: %v", keygen.ErrInvalidParams, err)
	}
	return dsa, provider, normalized, nil
}

func deriveSaltedLogicSig(ctx context.Context, dsa logicsigdsa.LogicSigDSA, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	if salted, ok := dsa.(logicsigdsa.SaltedDeriver); ok {
		return salted.DeriveLsigWithSalt(ctx, publicKey, params)
	}

	return lsigsalt.FindResult{}, fmt.Errorf("%s does not implement salted LogicSig derivation", dsa.KeyType())
}

// GenerateFromSeed generates a LogicSig key from a deterministic seed.
// keyType must be a registered versioned type (e.g., "aplane.falcon1024.v1").
func (g *LogicSigGenerator) GenerateFromSeed(ctx context.Context, paths storepaths.Paths, seed []byte, kr *crypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*keygen.GenerationResult, error) {
	// Make a copy of seed since generateKey will zero it
	seedCopy := make([]byte, len(seed))
	copy(seedCopy, seed)

	return g.generateKey(ctx, paths, seedCopy, kr, keyType, params, provenance)
}

// GenerateFromMnemonic generates a LogicSig key from mnemonic words.
// keyType must be a registered versioned type (e.g., "aplane.falcon1024.v1").
// Seed and entropy derivation route through the family's registered mnemonic
// handler so families with a non-BIP-39 scheme derive correctly.
func (g *LogicSigGenerator) GenerateFromMnemonic(ctx context.Context, paths storepaths.Paths, mnemonic string, kr *crypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*keygen.GenerationResult, error) {
	handler, err := mnemonicreg.GetHandler(g.RoutingFamily())
	if err != nil {
		return nil, err
	}

	// Convert mnemonic to seed
	words := strings.Fields(mnemonic)
	seed, err := handler.SeedFromMnemonic(words, "")
	if err != nil {
		return nil, fmt.Errorf("failed to derive seed from mnemonic: %w", err)
	}

	return g.generateKey(ctx, paths, seed, kr, keyType, params, provenance)
}

// GenerateRandom generates a new random LogicSig key.
// keyType must be a registered versioned type (e.g., "aplane.falcon1024.v1").
// Seed and entropy come from the family's registered mnemonic handler so
// families with a non-BIP-39 scheme derive correctly. The handler derives the
// seed from the words, so it still makes them, but they go no further. A family
// with no mnemonic takes its raw seed from crypto/rand instead.
func (g *LogicSigGenerator) GenerateRandom(ctx context.Context, paths storepaths.Paths, kr *crypto.Keyring, keyType string, params map[string]string, provenance keys.Provenance) (*keygen.GenerationResult, error) {
	if g.rawSeedSize > 0 {
		// Nothing stands between the random bit generator and the key: no
		// words, no KDF. generateKey zeroes the seed.
		seed := make([]byte, g.rawSeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, fmt.Errorf("read key generation seed: %w", err)
		}
		return g.generateKey(ctx, paths, seed, kr, keyType, params, provenance)
	}
	handler, err := mnemonicreg.GetHandler(g.RoutingFamily())
	if err != nil {
		return nil, err
	}

	_, seed, entropy, err := handler.GenerateMnemonic()
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(entropy)

	return g.generateKey(ctx, paths, seed, kr, keyType, params, provenance)
}
