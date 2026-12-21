// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerreg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	keygenreg "github.com/aplane-algo/aplane/internal/keygen"
	apkeys "github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/lsigsalt/lsigsalttest"
	mnemonicreg "github.com/aplane-algo/aplane/internal/mnemonic"
	"github.com/aplane-algo/aplane/internal/mnemonic/bip39impl"
	utilkeys "github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/lsig/clientreg"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"

	"filippo.io/edwards25519"
	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/algorandfoundation/falcon-signatures/falcongo"
)

// init registers Falcon DSA for tests (avoiding import cycle with dsa/falcon)
func init() {
	// Only register if not already registered
	// Uses unique key type to avoid conflicts with real registrations from other test packages
	if logicsigdsa.Get("aplane.falcon1024.v1") == nil {
		logicsigdsa.Register(&testFalcon1024V1{})
	}
	// Creation records the key type's valid_rekey_target, which its catalog
	// entry declares.
	keytypecatalog.Register(clientreg.Falcon1024PlainHostEntry())
	// Also register the generator now that it's needed
	keygenreg.Register(NewLogicSigGenerator("aplane.falcon1024", map[string]LogicSigKeygenOps{
		"aplane.falcon1024":    signerops.New(),
		"aplane.falcon1024.v1": signerops.New(),
	}))
}

// registerTestCatalogEntry catalogs a compiled test key type, which declares
// its valid_rekey_target there: creating a key of it needs the declaration.
func registerTestCatalogEntry(keyType, family string) {
	keytypecatalog.Register(keytypecatalog.Entry{
		KeyType: keyType, Family: family, Availability: keytypecatalog.AvailabilityLibrary, ValidRekeyTarget: true,
	})
}

// testFalcon1024V1 is a minimal DSA implementation for tests.
// Implements both LogicSigDSA and LSigProvider interfaces.
type testFalcon1024V1 struct{}

// LogicSigDSA interface
func (f *testFalcon1024V1) KeyType() string          { return "aplane.falcon1024.v1" }
func (f *testFalcon1024V1) RoutingFamily() string    { return "aplane.falcon1024" }
func (f *testFalcon1024V1) Version() int             { return 1 }
func (f *testFalcon1024V1) CryptoSignatureSize() int { return family.MaxSignatureSize }
func (f *testFalcon1024V1) MnemonicScheme() string   { return "bip39" }
func (f *testFalcon1024V1) MnemonicWordCount() int   { return 24 }
func (f *testFalcon1024V1) DisplayColor() string     { return "33" }

// LSigProvider interface
func (f *testFalcon1024V1) Category() string    { return lsigprovider.CategoryDSALsig }
func (f *testFalcon1024V1) DisplayName() string { return "Falcon-1024" }
func (f *testFalcon1024V1) Description() string { return "Test DSA" }
func (f *testFalcon1024V1) CreationParams() []lsigprovider.ParameterDef {
	return nil
}
func (f *testFalcon1024V1) ValidateCreationParams(params map[string]string) error {
	return nil
}
func (f *testFalcon1024V1) RuntimeArgs() []lsigprovider.RuntimeArgDef {
	return nil
}
func (f *testFalcon1024V1) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling)
}
func (f *testFalcon1024V1) BuildArgs(signature []byte, runtimeArgs map[string][]byte) ([][]byte, error) {
	if signature == nil {
		return nil, fmt.Errorf("signature is required")
	}
	return [][]byte{signature}, nil
}

func (f *testFalcon1024V1) GenerateKeypair(seed []byte) ([]byte, []byte, error) {
	kp, err := falcongo.GenerateKeyPair(seed)
	if err != nil {
		return nil, nil, err
	}
	return kp.PublicKey[:], kp.PrivateKey[:], nil
}

func (f *testFalcon1024V1) DeriveLsig(_ context.Context, publicKey []byte, params map[string]string) ([]byte, string, error) {
	_ = params // Pure Falcon ignores params
	var pub falcongo.PublicKey
	copy(pub[:], publicKey)

	// Use v1 derivation
	lsigAcct, err := fakeDeriveLogicSig(pub)
	if err != nil {
		return nil, "", err
	}
	addr, err := lsigAcct.Address()
	if err != nil {
		return nil, "", err
	}
	return lsigAcct.Lsig.Logic, addr.String(), nil
}

func (f *testFalcon1024V1) DeriveLsigWithSalt(ctx context.Context, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	bytecode, _, err := f.DeriveLsig(ctx, publicKey, params)
	if err != nil {
		return lsigsalt.FindResult{}, err
	}
	return lsigsalt.UseUnmodifiedOffCurve(bytecode)
}

func (f *testFalcon1024V1) Sign(privateKey []byte, message []byte) ([]byte, error) {
	var priv falcongo.PrivateKey
	copy(priv[:], privateKey)
	var pub falcongo.PublicKey // Empty, not used for signing
	kp := falcongo.KeyPair{PublicKey: pub, PrivateKey: priv}
	sig, err := kp.Sign(message)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

type unsaltedTestDSA struct{}

func (unsaltedTestDSA) KeyType() string          { return "test.unsalted.v1" }
func (unsaltedTestDSA) RoutingFamily() string    { return "unsalted" }
func (unsaltedTestDSA) Version() int             { return 1 }
func (unsaltedTestDSA) CryptoSignatureSize() int { return 1 }
func (unsaltedTestDSA) MnemonicScheme() string   { return "bip39" }
func (unsaltedTestDSA) MnemonicWordCount() int   { return 24 }
func (unsaltedTestDSA) DisplayColor() string     { return "" }
func (unsaltedTestDSA) DeriveLsig(context.Context, []byte, map[string]string) ([]byte, string, error) {
	return nil, "", fmt.Errorf("DeriveLsig should not be called without SaltedDeriver")
}

type boundedGeneratorTestDSA struct{ testFalcon1024V1 }

func (*boundedGeneratorTestDSA) KeyType() string       { return "test.generator-bounded.v1" }
func (*boundedGeneratorTestDSA) RoutingFamily() string { return "generator-bounded" }
func (*boundedGeneratorTestDSA) BaseKeyType() string   { return "aplane.falcon1024.v1" }
func (*boundedGeneratorTestDSA) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return lsigresource.HostOpcodeProfile(
		lsigresource.SingleTransactionOpcodeCeiling,
		lsigresource.SingleTransactionOpcodeCeiling,
		lsigresource.SingleTransactionOpcodeCeiling,
	)
}
func (*boundedGeneratorTestDSA) BuildHostMetadata(_ []byte, _ map[string]string, bytecode []byte) (*hostmeta.Metadata, error) {
	return &hostmeta.Metadata{
		Contract:               hostmeta.Bounded2Contract,
		BaseSignatureArgLayout: hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{family.MaxSignatureSize}},
		ArgumentLayout:         hostmeta.BaseArgumentLayout(hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{family.MaxSignatureSize}}),
		Bounds:                 &hostmeta.Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(1_000)), Layer3Policy: hostmeta.Layer3PolicyCustom},
		Rekey:                  hostmeta.RekeyRefused,
		RuntimeArgs:            []hostmeta.RuntimeArg{},
	}, nil
}

// testMasterKey is a 32-byte key for testing (AES-256 requires exactly 32 bytes)
var testMasterKey = []byte("test-master-key-32-bytes-long!!!")

func newTestGenerator() *LogicSigGenerator {
	ops := &testFalcon1024V1{}
	return NewLogicSigGenerator("aplane.falcon1024", map[string]LogicSigKeygenOps{
		"aplane.falcon1024":    ops,
		"aplane.falcon1024.v1": ops,
	})
}

// setupTestKeystore sets up a temp directory and configures keystore paths for testing.
func setupTestKeystore(t *testing.T) (utilkeys.Paths, func()) {
	tmpDir := t.TempDir()
	oldDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	paths := utilkeys.NewPaths(".")
	paths = genstoretest.MintFirst(t, paths)
	return paths, func() {
		_ = os.Chdir(oldDir)
	}
}

// TestLogicSigGeneratorKeyType verifies the key type identifier
func TestLogicSigGeneratorKeyType(t *testing.T) {
	generator := newTestGenerator()

	if generator.RoutingFamily() != "aplane.falcon1024" {
		t.Errorf("Expected key type 'aplane.falcon1024', got '%s'", generator.RoutingFamily())
	}
}

func TestDeriveSaltedLogicSigRequiresSaltedDeriver(t *testing.T) {
	_, err := deriveSaltedLogicSig(context.Background(), unsaltedTestDSA{}, []byte{1}, nil)
	if err == nil {
		t.Fatal("deriveSaltedLogicSig() error = nil, want missing SaltedDeriver error")
	}
	if !strings.Contains(err.Error(), "does not implement salted LogicSig derivation") {
		t.Fatalf("deriveSaltedLogicSig() error = %v, want missing SaltedDeriver error", err)
	}
}

// TestGenerateFromSeed verifies deterministic Falcon key generation from seed
func TestGenerateFromSeed(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()

	// Create a deterministic 64-byte seed (Falcon requirement)
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i)
	}

	// Generate first key
	result1, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed failed: %v", err)
	}

	// Verify address is not empty
	if result1.Address == "" {
		t.Error("Generated address should not be empty")
	}

	// Verify public key is not empty
	if result1.PublicKeyHex == "" {
		t.Error("Generated public key should not be empty")
	}

	// Verify key files were created
	if result1.KeyFiles == nil {
		t.Fatal("KeyFiles should not be nil")
	}

	if result1.KeyFiles.PrivateFile == "" {
		t.Error("Private key file should be created")
	}

	// Verify file exists
	if _, err := os.Stat(result1.KeyFiles.PrivateFile); os.IsNotExist(err) {
		t.Error("Private key file does not exist")
	}

	// Generate second key with same seed (determinism test)
	result2, err := generator.GenerateFromSeed(context.Background(), genstoretest.MintFirst(t, utilkeys.NewPaths(t.TempDir())), seed, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("Second GenerateFromSeed failed: %v", err)
	}

	// Verify determinism
	if result1.Address != result2.Address {
		t.Error("Same seed should produce same address")
	}

	if result1.PublicKeyHex != result2.PublicKeyHex {
		t.Error("Same seed should produce same public key")
	}
}

func TestGenerateFromSeedPersistsBoundedMetadataAfterDerivation(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()
	const keyType = "test.generator-bounded.v1"
	dsa := &boundedGeneratorTestDSA{}
	logicsigdsa.Register(dsa)
	registerTestCatalogEntry(keyType, "generator-bounded")
	ops := &testFalcon1024V1{}
	generator := NewLogicSigGenerator("generator-bounded", map[string]LogicSigKeygenOps{keyType: ops})
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	result, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), keyType, nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed() error = %v", err)
	}
	keyJSON, err := apkeys.ReadDecryptedKeyJSONWithKeyring(result.KeyFiles.PrivateFile, cryptotest.Keyring(t, testMasterKey))
	if err != nil {
		t.Fatalf("ReadDecryptedKeyJSONWithKeyring() error = %v", err)
	}
	defer crypto.ZeroBytes(keyJSON)
	payload, err := apkeys.ParsePayload(keyJSON)
	if err != nil {
		t.Fatalf("ParsePayload() error = %v", err)
	}
	defer payload.ZeroSecrets()
	if payload.SigningMetadataVersion != apkeys.CurrentSigningMetadataVersion || payload.Host == nil {
		t.Fatalf("bounded authorization metadata = %#v", payload.Host)
	}
	if got, want := payload.Host.ArgumentBytesForPath(hostmeta.PathSpend), family.MaxSignatureSize; got != want {
		t.Fatalf("spend argument bytes = %d, want %d", got, want)
	}
}

// perKeyGeneratorDSA has a contract that depends on its parameters, so the
// provenance an account records must come from its shape.
type perKeyGeneratorDSA struct {
	testFalcon1024V1
}

const perKeyGeneratorKeyType = "test.per-key-generator.v1"

var perKeyGeneratorFingerprint = "1:" + strings.Repeat("a", 64)

func (d *perKeyGeneratorDSA) KeyType() string { return perKeyGeneratorKeyType }
func (d *perKeyGeneratorDSA) CompatibilityFingerprint() string {
	return "1:" + strings.Repeat("c", 64)
}
func (d *perKeyGeneratorDSA) CosignerComponentKeyTypes(map[string]string) ([]string, bool) {
	return nil, false
}
func (d *perKeyGeneratorDSA) ResolveInstance(params map[string]string) (*lsigprovider.Instance, error) {
	return &lsigprovider.Instance{Values: params, Fingerprint: perKeyGeneratorFingerprint}, nil
}
func (d *perKeyGeneratorDSA) StoredFingerprint(map[string]string, *hostmeta.Metadata) (string, error) {
	return perKeyGeneratorFingerprint, nil
}

func TestGenerateRecordsTheAccountsOwnFingerprint(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()
	logicsigdsa.Register(&perKeyGeneratorDSA{})
	t.Cleanup(func() { lsigprovider.Unregister(perKeyGeneratorKeyType) })
	registerTestCatalogEntry(perKeyGeneratorKeyType, "generator-per-key")

	generator := NewLogicSigGenerator("generator-per-key", map[string]LogicSigKeygenOps{perKeyGeneratorKeyType: &testFalcon1024V1{}})
	seed := make([]byte, 64)
	result, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), perKeyGeneratorKeyType, nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed() error = %v", err)
	}
	keyJSON, err := apkeys.ReadDecryptedKeyJSONWithKeyring(result.KeyFiles.PrivateFile, cryptotest.Keyring(t, testMasterKey))
	if err != nil {
		t.Fatalf("ReadDecryptedKeyJSONWithKeyring() error = %v", err)
	}
	defer crypto.ZeroBytes(keyJSON)
	stored, err := apkeys.ParsePayload(keyJSON)
	if err != nil {
		t.Fatalf("ParsePayload() error = %v", err)
	}
	defer stored.ZeroSecrets()
	if stored.TemplateFingerprint != perKeyGeneratorFingerprint {
		t.Fatalf("TemplateFingerprint = %q, want the shape fingerprint", stored.TemplateFingerprint)
	}
}

// A DSA LogicSig the compiler did not auto-salt is unsalted: its key file has
// no lsig_derivation.
func TestGenerateRecordsAnUnsaltedProgram(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()
	logicsigdsa.Register(&perKeyGeneratorDSA{})
	t.Cleanup(func() { lsigprovider.Unregister(perKeyGeneratorKeyType) })
	registerTestCatalogEntry(perKeyGeneratorKeyType, "generator-per-key")

	generator := NewLogicSigGenerator("generator-per-key", map[string]LogicSigKeygenOps{perKeyGeneratorKeyType: &testFalcon1024V1{}})
	result, err := generator.GenerateFromSeed(context.Background(), paths, make([]byte, 64), cryptotest.Keyring(t, testMasterKey), perKeyGeneratorKeyType, nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed() error = %v", err)
	}
	keyJSON, err := apkeys.ReadDecryptedKeyJSONWithKeyring(result.KeyFiles.PrivateFile, cryptotest.Keyring(t, testMasterKey))
	if err != nil {
		t.Fatalf("ReadDecryptedKeyJSONWithKeyring() error = %v", err)
	}
	defer crypto.ZeroBytes(keyJSON)
	stored, err := apkeys.ParsePayload(keyJSON)
	if err != nil {
		t.Fatalf("ParsePayload() error = %v", err)
	}
	defer stored.ZeroSecrets()
	if stored.LogicSigDerivation != "" {
		t.Fatalf("derivation = %q, want unsalted", stored.LogicSigDerivation)
	}
}

// autoSaltedGeneratorDSA reports its program as the compiler's auto-salted
// output.
type autoSaltedGeneratorDSA struct {
	perKeyGeneratorDSA
	program lsigsalt.FindResult
}

const autoSaltedGeneratorKeyType = "test.auto-salted-generator.v1"

func (d *autoSaltedGeneratorDSA) KeyType() string { return autoSaltedGeneratorKeyType }
func (d *autoSaltedGeneratorDSA) DeriveLsigWithSalt(context.Context, []byte, map[string]string) (lsigsalt.FindResult, error) {
	return d.program, nil
}

// The generator writes the same key file bytes, apart from created_at, for an
// unsalted and an auto-salted program. The digests were taken before
// salt_counter was retired; the unsalted one was retaken then, and differs
// only by that line.
func TestGenerateKeyFileIsUnchanged(t *testing.T) {
	autoSalted := lsigsalttest.OffCurve(t, []byte{13, 0x81, 0}, 2)
	autoSalted.CompilerAutoSalted = true
	for _, test := range []struct {
		name string
		dsa  logicsigdsa.LogicSigDSA
		want string
	}{
		{"unsalted", &perKeyGeneratorDSA{}, "f0acaa46b9dc2e5655d80f22566bf0cbffe1463f45dae6a055d8c0e2bdac907e"},
		{"auto-salted", &autoSaltedGeneratorDSA{program: autoSalted}, "e08472cf7262acebc47ff947e1650c423c9ffb180d327b5d9d1a39266f8dd6d1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			paths, cleanup := setupTestKeystore(t)
			defer cleanup()
			keyType := test.dsa.KeyType()
			logicsigdsa.Register(test.dsa)
			t.Cleanup(func() { lsigprovider.Unregister(keyType) })
			registerTestCatalogEntry(keyType, "generator-per-key")

			generator := NewLogicSigGenerator("generator-per-key", map[string]LogicSigKeygenOps{keyType: &testFalcon1024V1{}})
			result, err := generator.GenerateFromSeed(context.Background(), paths, bytes.Repeat([]byte{0x42}, 64), cryptotest.Keyring(t, testMasterKey), keyType, nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
			if err != nil {
				t.Fatalf("GenerateFromSeed() error = %v", err)
			}
			keyJSON, err := apkeys.ReadDecryptedKeyJSONWithKeyring(result.KeyFiles.PrivateFile, cryptotest.Keyring(t, testMasterKey))
			if err != nil {
				t.Fatalf("ReadDecryptedKeyJSONWithKeyring() error = %v", err)
			}
			defer crypto.ZeroBytes(keyJSON)
			sum := sha256.Sum256(regexp.MustCompile(`"created_at": "[^"]*"`).ReplaceAll(keyJSON, []byte(`"created_at": ""`)))
			if got := hex.EncodeToString(sum[:]); got != test.want {
				t.Fatalf("key file digest = %s, want %s", got, test.want)
			}
		})
	}
}

// TestGenerateFromSeedWithEncryption verifies encrypted key storage
func TestGenerateFromSeedWithEncryption(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()
	seed := make([]byte, 64)
	masterKey := testMasterKey

	result, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, masterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed with encryption failed: %v", err)
	}

	// Read the private key file
	data, err := os.ReadFile(result.KeyFiles.PrivateFile)
	if err != nil {
		t.Fatalf("Failed to read private key file: %v", err)
	}

	// Verify it's encrypted
	if !crypto.IsEncrypted(data) {
		t.Error("Private key file should be encrypted")
	}

	// Verify we can decrypt it (using master key encryption)
	_, err = cryptotest.Keyring(t, masterKey).Open(data, mustCredentialContextForTest(t, result.KeyFiles.PrivateFile))
	if err != nil {
		t.Errorf("Failed to decrypt private key file: %v", err)
	}
}

// TestGenerateFromSeedDifferentSizes verifies Falcon accepts various seed sizes
// Note: Falcon library doesn't strictly validate seed size
func TestGenerateFromSeedDifferentSizes(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()

	// Test with 64-byte seed (standard)
	seed64 := make([]byte, 64)
	for i := range seed64 {
		seed64[i] = byte(i)
	}

	result, err := generator.GenerateFromSeed(context.Background(), paths, seed64, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Errorf("64-byte seed should work: %v", err)
	}

	if result != nil && result.Address == "" {
		t.Error("Should generate valid address")
	}
}

// TestGenerateFromMnemonic verifies Falcon key generation from BIP-39 mnemonic
func registerTestMnemonicHandler() {
	mnemonicreg.Register(bip39impl.NewHandler("aplane.falcon1024"))
}

func TestGenerateFromMnemonic(t *testing.T) {
	registerTestMnemonicHandler()
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()

	// Use a known BIP-39 test mnemonic (24 words)
	testMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

	result, err := generator.GenerateFromMnemonic(context.Background(), paths, testMnemonic, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromMnemonic failed: %v", err)
	}

	// Verify address is generated
	if result.Address == "" {
		t.Error("Address should not be empty")
	}

	// Verify public key is generated
	if result.PublicKeyHex == "" {
		t.Error("Public key should not be empty")
	}

	// Verify key files were created
	if result.KeyFiles == nil || result.KeyFiles.PrivateFile == "" {
		t.Error("Private key file should be created")
	}

	// Verify determinism: same mnemonic should produce same address
	result2, err := generator.GenerateFromMnemonic(context.Background(), genstoretest.MintFirst(t, utilkeys.NewPaths(t.TempDir())), testMnemonic, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("Second GenerateFromMnemonic failed: %v", err)
	}

	if result.Address != result2.Address {
		t.Error("Same mnemonic should produce same address")
	}
}

// TestGenerateFromMnemonicInvalid verifies error handling for invalid mnemonics
func TestGenerateFromMnemonicInvalid(t *testing.T) {
	registerTestMnemonicHandler()
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()

	tests := []struct {
		name     string
		mnemonic string
	}{
		{
			name:     "empty mnemonic",
			mnemonic: "",
		},
		{
			name:     "too few words",
			mnemonic: "abandon abandon abandon",
		},
		{
			name:     "invalid word",
			mnemonic: "invalid notaword fake abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := generator.GenerateFromMnemonic(context.Background(), paths, tt.mnemonic, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
			if err == nil {
				t.Error("Expected error for invalid mnemonic")
			}
		})
	}
}

// TestGenerateRandom verifies random Falcon key generation
func TestGenerateRandom(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()

	result, err := generator.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateRandom failed: %v", err)
	}

	// Verify address is generated
	if result.Address == "" {
		t.Error("Address should not be empty")
	}

	// Verify Algorand address format (58 characters)
	if len(result.Address) != 58 {
		t.Errorf("Algorand address should be 58 characters, got %d", len(result.Address))
	}

	// Verify public key is generated (Falcon-1024 public key is 1793 bytes = 3586 hex chars)
	if result.PublicKeyHex == "" {
		t.Error("Public key should not be empty")
	}

	// Verify key files were created
	if result.KeyFiles == nil || result.KeyFiles.PrivateFile == "" {
		t.Error("Private key file should be created")
	}

	// Verify file exists with correct permissions
	info, err := os.Stat(result.KeyFiles.PrivateFile)
	if err != nil {
		t.Fatalf("Private key file does not exist: %v", err)
	}

	mode := info.Mode().Perm()
	if mode != 0600 {
		t.Errorf("Private key file should have 0600 permissions, got %o", mode)
	}
}

// TestGenerateRandomUniqueness verifies each random generation is unique
func TestGenerateRandomUniqueness(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()

	addresses := make(map[string]bool)
	iterations := 5

	for i := 0; i < iterations; i++ {
		result, err := generator.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
		if err != nil {
			t.Fatalf("GenerateRandom iteration %d failed: %v", i, err)
		}

		// Check for duplicate addresses
		if addresses[result.Address] {
			t.Errorf("Duplicate address generated at iteration %d", i)
		}
		addresses[result.Address] = true
	}

	if len(addresses) != iterations {
		t.Errorf("Expected %d unique addresses, got %d", iterations, len(addresses))
	}
}

// TestPublicKeyFormat verifies Falcon public key hex format
func TestPublicKeyFormat(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()
	seed := make([]byte, 64)

	result, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed failed: %v", err)
	}

	// Verify public key is valid hex
	_, err = hex.DecodeString(result.PublicKeyHex)
	if err != nil {
		t.Errorf("Public key should be valid hex: %v", err)
	}

	// Falcon-1024 public key is 1793 bytes = 3586 hex characters
	expectedLen := 1793 * 2
	if len(result.PublicKeyHex) != expectedLen {
		t.Errorf("Public key hex should be %d characters, got %d", expectedLen, len(result.PublicKeyHex))
	}
}

// TestKeysDirectoryCreation verifies automatic identities/default/keys/ directory creation
func TestKeysDirectoryCreation(t *testing.T) {
	_, cleanup := setupTestKeystore(t)
	defer cleanup()

	// Ensure identities directory doesn't exist
	_ = os.RemoveAll("identities")
	paths := utilkeys.NewPaths(".")

	generator := newTestGenerator()
	seed := make([]byte, 64)

	// An uninitialized store (no generation) refuses key generation.
	if _, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err == nil {
		t.Fatal("GenerateFromSeed succeeded on an uninitialized store")
	}
}

// TestKeyFileNaming verifies key file naming convention
func TestKeyFileNaming(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()
	seed := make([]byte, 64)

	result, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed failed: %v", err)
	}

	// Verify file naming inside the active generation.
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	expectedFile := filepath.Join(active.KeysDir(), result.Address+".key")
	if result.KeyFiles.PrivateFile != expectedFile {
		t.Errorf("Private key file = %q, want %q", result.KeyFiles.PrivateFile, expectedFile)
	}
}

// TestLSigBytecodeGeneration verifies LogicSig bytecode is generated
func TestLSigBytecodeGeneration(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()
	seed := make([]byte, 64)

	result, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed failed: %v", err)
	}

	// Read the key file
	data, err := os.ReadFile(result.KeyFiles.PrivateFile)
	if err != nil {
		t.Fatalf("Failed to read key file: %v", err)
	}

	decrypted, err := cryptotest.Keyring(t, testMasterKey).Open(data, mustCredentialContextForTest(t, result.KeyFiles.PrivateFile))
	if err != nil {
		t.Fatalf("Failed to decrypt key file: %v", err)
	}
	defer crypto.ZeroBytes(decrypted)

	// Parse as JSON
	var keyData map[string]interface{}
	if err := json.Unmarshal(decrypted, &keyData); err != nil {
		t.Fatalf("Key file is not valid JSON: %v", err)
	}

	// Verify lsig_bytecode field exists
	lsigHex, ok := keyData["lsig_bytecode"].(string)
	if !ok || lsigHex == "" {
		t.Error("Key file should contain lsig_bytecode field")
	}

	// Verify it's valid hex
	lsigBytes, err := hex.DecodeString(lsigHex)
	if err != nil {
		t.Errorf("lsig_bytecode should be valid hex: %v", err)
	}

	// Verify it's non-empty (LogicSig program)
	if len(lsigBytes) == 0 {
		t.Error("LogicSig bytecode should not be empty")
	}
}

// TestMnemonicRoundTrip verifies a mnemonic regenerates the key its seed
// makes, which is how GenerateRandom makes a key.
func TestMnemonicRoundTrip(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	generator := newTestGenerator()
	handler, err := mnemonicreg.GetHandler(generator.RoutingFamily())
	if err != nil {
		t.Fatalf("GetHandler failed: %v", err)
	}
	words, seed, entropy, err := handler.GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic failed: %v", err)
	}
	defer crypto.ZeroBytes(seed)
	defer crypto.ZeroBytes(entropy)

	result1, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed failed: %v", err)
	}

	// Regenerate from mnemonic
	result2, err := generator.GenerateFromMnemonic(context.Background(), genstoretest.MintFirst(t, utilkeys.NewPaths(t.TempDir())), words, cryptotest.Keyring(t, testMasterKey), "aplane.falcon1024.v1", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromMnemonic failed: %v", err)
	}

	// Verify same address
	if result1.Address != result2.Address {
		t.Error("Mnemonic should regenerate same address")
	}

	// Verify same public key
	if result1.PublicKeyHex != result2.PublicKeyHex {
		t.Error("Mnemonic should regenerate same public key")
	}

	data, err := os.ReadFile(result2.KeyFiles.PrivateFile)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	decrypted, err := cryptotest.Keyring(t, testMasterKey).Open(data, mustCredentialContextForTest(t, result2.KeyFiles.PrivateFile))
	if err != nil {
		t.Fatalf("decryptWithTermKey() error = %v", err)
	}
	defer crypto.ZeroBytes(decrypted)
	payload, err := apkeys.ParsePayload(decrypted)
	if err != nil {
		t.Fatalf("ParsePayload() error = %v", err)
	}
	defer payload.ZeroSecrets()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(decrypted, &fields); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	for _, removed := range []string{"entropy", "derivation", "address", "template", "params", "bytecode_hex"} {
		if _, exists := fields[removed]; exists {
			t.Fatalf("mnemonic-backed key persisted removed field %q", removed)
		}
	}
}

// mustCredentialContextForTest derives the context the store binds into a
// managed credential's envelope, so a test opening one directly agrees with
// the writer.
func mustCredentialContextForTest(t *testing.T, path string) crypto.ObjectContext {
	t.Helper()
	ctx, err := apkeys.CredentialContextForFile(path)
	if err != nil {
		t.Fatalf("CredentialContextForFile(%q): %v", path, err)
	}
	return ctx
}

type tealFailureTestDSA struct{ testFalcon1024V1 }

func (*tealFailureTestDSA) KeyType() string       { return "test.generator-teal-failure.v1" }
func (*tealFailureTestDSA) RoutingFamily() string { return "generator-teal-failure" }
func (*tealFailureTestDSA) GenerateTEAL([]byte, map[string]string) (string, error) {
	return "", fmt.Errorf("template render failed")
}

// A DSA that cannot render its TEAL source fails key generation instead of
// saving a key whose details show no TEAL.
func TestGenerateFromSeedFailsWhenTEALGenerationFails(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()
	const keyType = "test.generator-teal-failure.v1"
	logicsigdsa.Register(&tealFailureTestDSA{})
	generator := NewLogicSigGenerator("generator-teal-failure", map[string]LogicSigKeygenOps{keyType: &testFalcon1024V1{}})
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	_, err := generator.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), keyType, nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err == nil || !strings.Contains(err.Error(), "template render failed") {
		t.Fatalf("GenerateFromSeed() error = %v, want the TEAL generation failure", err)
	}
	active, resolveErr := genstore.Resolve(paths)
	if resolveErr != nil {
		t.Fatal(resolveErr)
	}
	if entries, _ := os.ReadDir(active.KeysDir()); len(entries) != 0 {
		t.Fatalf("failed generation saved %d key file(s)", len(entries))
	}
}

// fakeDeriveLogicSig is a deterministic, offline stand-in for Falcon address
// derivation: a program that only has to be stable and off-curve.
// It is not the production derivation (see lsig/falcon1024/v1 for that).
func fakeDeriveLogicSig(publicKey falcongo.PublicKey) (algocrypto.LogicSigAccount, error) {
	for counter := range 256 {
		logic := append([]byte{0x0c, 0x26, 0x01, 0x01, byte(counter), 0x31, 0x17, 0x2d, 0x80, 0x81, 0x0e}, publicKey[:]...)
		logic = append(logic, 0x85)
		lsig := algocrypto.LogicSigAccount{Lsig: types.LogicSig{Logic: logic}}
		addr, err := lsig.Address()
		if err != nil {
			return algocrypto.LogicSigAccount{}, err
		}
		if _, err := new(edwards25519.Point).SetBytes(addr[:]); err != nil {
			return lsig, nil
		}
	}
	return algocrypto.LogicSigAccount{}, fmt.Errorf("no off-curve counter found")
}

// A key type with no provider registered is refused, but not as invalid
// parameters: the signer's registration is at fault, not the request.
func TestCheckParamsRefusesAnUnregisteredKeyType(t *testing.T) {
	err := (&LogicSigGenerator{}).CheckParams("test.unregistered.v1", nil)
	if err == nil || !strings.Contains(err.Error(), "test.unregistered.v1 not registered") || errors.Is(err, keygenreg.ErrInvalidParams) {
		t.Fatalf("CheckParams() error = %v, want the key type refused as not registered", err)
	}
}
