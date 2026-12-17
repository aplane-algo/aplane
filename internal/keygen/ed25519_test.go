// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keygen

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"

	algocrypto "github.com/aplane-algo/aplane/internal/crypto"
	apkeys "github.com/aplane-algo/aplane/internal/keys"
	nativeed25519 "github.com/aplane-algo/aplane/internal/signing/ed25519"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	utilpaths "github.com/aplane-algo/aplane/internal/storepaths"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// testMasterKey is a 32-byte key for testing (AES-256 requires exactly 32 bytes)
var testMasterKey = []byte("test-master-key-32-bytes-long!!!")

// setupTestKeystore sets up a temp directory and configures keystore paths for testing.
func setupTestKeystore(t *testing.T) (utilpaths.Paths, func()) {
	// Creation records the key type's valid_rekey_target, which the native
	// key types declare in their catalog entries.
	nativeed25519.RegisterClient()
	nativefalcon1024.RegisterClient()
	tmpDir := t.TempDir()
	oldDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	paths := utilpaths.NewPaths(".")
	paths = genstoretest.MintFirst(t, paths)
	return paths, func() {
		_ = os.Chdir(oldDir)
	}
}

// TestEd25519GeneratorKeyType verifies the key type identifier
func TestEd25519GeneratorKeyType(t *testing.T) {
	gen := &Ed25519Generator{}
	if gen.RoutingFamily() != "native.ed25519" {
		t.Errorf("KeyType() = %q, want %q", gen.RoutingFamily(), "native.ed25519")
	}
}

// TestGenerateFromSeed verifies deterministic key generation from seed
func TestGenerateFromSeed(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	// Generate a test seed (32 bytes)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}

	masterKey := testMasterKey

	// Generate key from seed
	result, err := gen.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromSeed failed: %v", err)
	}

	// Verify result fields
	if result.Address == "" {
		t.Error("Address should not be empty")
	}
	if result.PublicKeyHex == "" {
		t.Error("PublicKeyHex should not be empty")
	}
	if result.KeyFiles == nil {
		t.Fatal("KeyFiles should not be nil")
	}
	if result.KeyFiles.PrivateFile == "" {
		t.Error("PrivateFile path should not be empty")
	}

	// Verify key file was created
	if _, err := os.Stat(result.KeyFiles.PrivateFile); os.IsNotExist(err) {
		t.Errorf("Private key file not created: %s", result.KeyFiles.PrivateFile)
	}

	// Verify determinism: same seed should produce same keys
	result2, err := gen.GenerateFromSeed(context.Background(), genstoretest.MintFirst(t, utilpaths.NewPaths(t.TempDir())), seed, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("Second GenerateFromSeed failed: %v", err)
	}

	if result.Address != result2.Address {
		t.Error("Same seed should produce same address")
	}
	if result.PublicKeyHex != result2.PublicKeyHex {
		t.Error("Same seed should produce same public key")
	}

	// Verify different seed produces different keys
	differentSeed := make([]byte, ed25519.SeedSize)
	for i := range differentSeed {
		differentSeed[i] = byte(255 - i)
	}

	result3, err := gen.GenerateFromSeed(context.Background(), paths, differentSeed, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("Third GenerateFromSeed failed: %v", err)
	}

	if result.Address == result3.Address {
		t.Error("Different seeds should produce different addresses")
	}
}

// TestGenerateFromSeedInvalidSize verifies error handling for invalid seed size
func TestGenerateFromSeedInvalidSize(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	tests := []struct {
		name     string
		seedSize int
	}{
		{"too short", 16},
		{"too long", 64},
		{"empty", 0},
		{"slightly wrong", 31},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seed := make([]byte, tt.seedSize)
			_, err := gen.GenerateFromSeed(context.Background(), paths, seed, cryptotest.Keyring(t, testMasterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
			if err == nil {
				t.Errorf("Expected error for seed size %d, got nil", tt.seedSize)
			}
			if !strings.Contains(err.Error(), "invalid seed size") {
				t.Errorf("Error should mention invalid seed size, got: %v", err)
			}
		})
	}
}

// TestGenerateFromMnemonic verifies key generation from Algorand mnemonic
func TestGenerateFromMnemonic(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	// Use a well-known test mnemonic (25 words)
	// This is Algorand's standard test mnemonic
	testMnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon invest"

	masterKey := testMasterKey

	// Generate key from mnemonic
	result, err := gen.GenerateFromMnemonic(context.Background(), paths, testMnemonic, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateFromMnemonic failed: %v", err)
	}

	// Verify result fields
	if result.Address == "" {
		t.Error("Address should not be empty")
	}
	if result.PublicKeyHex == "" {
		t.Error("PublicKeyHex should not be empty")
	}

	// Verify determinism: same mnemonic should produce same address
	result2, err := gen.GenerateFromMnemonic(context.Background(), genstoretest.MintFirst(t, utilpaths.NewPaths(t.TempDir())), testMnemonic, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("Second GenerateFromMnemonic failed: %v", err)
	}

	if result.Address != result2.Address {
		t.Error("Same mnemonic should produce same address")
	}

	// Verify the generated address matches Algorand SDK expectation
	privKey, err := mnemonic.ToPrivateKey(testMnemonic)
	if err != nil {
		t.Fatalf("Failed to derive private key for verification: %v", err)
	}

	// Derive expected address
	account, err := crypto.AccountFromPrivateKey(privKey)
	if err != nil {
		t.Fatalf("Failed to derive account: %v", err)
	}

	if result.Address != account.Address.String() {
		t.Errorf("Generated address %s doesn't match expected %s", result.Address, account.Address.String())
	}
}

// TestGenerateFromMnemonicInvalid verifies error handling for invalid mnemonics
func TestGenerateFromMnemonicInvalid(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	tests := []struct {
		name     string
		mnemonic string
	}{
		{"empty", ""},
		{"too few words", "abandon abandon abandon"},
		{"invalid word", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon invalid"},
		{"wrong checksum", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := gen.GenerateFromMnemonic(context.Background(), paths, tt.mnemonic, cryptotest.Keyring(t, testMasterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
			if err == nil {
				t.Error("Expected error for invalid mnemonic, got nil")
			}
		})
	}
}

func TestRegisterPanicsOnDuplicateFamily(t *testing.T) {
	original := registry
	registry = &GeneratorRegistry{generators: make(map[string]Generator)}
	defer func() { registry = original }()

	Register(&Ed25519Generator{})

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("Register() did not panic on duplicate family")
		} else if got := fmt.Sprint(r); !strings.Contains(got, "already registered") {
			t.Fatalf("panic = %q, want duplicate registration message", got)
		}
	}()

	Register(&Ed25519Generator{})
}

// TestGenerateRandom verifies random key generation
func TestGenerateRandom(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}
	masterKey := testMasterKey

	// Generate random key
	result, err := gen.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateRandom failed: %v", err)
	}

	// Verify result fields
	if result.Address == "" {
		t.Error("Address should not be empty")
	}
	if result.PublicKeyHex == "" {
		t.Error("PublicKeyHex should not be empty")
	}
	if result.KeyFiles == nil {
		t.Fatal("KeyFiles should not be nil")
	}

	// The key file keeps the private key, and the phrase an export derives
	// from it (25 words, Algorand standard) recovers the same account.
	words := exportedEd25519Phrase(t, result, cryptotest.Keyring(t, masterKey))
	if len(strings.Fields(words)) != 25 {
		t.Errorf("Mnemonic should have 25 words, got %d", len(strings.Fields(words)))
	}
	result2, err := gen.GenerateFromMnemonic(context.Background(), genstoretest.MintFirst(t, utilpaths.NewPaths(t.TempDir())), words, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("Failed to regenerate from mnemonic: %v", err)
	}

	if result.Address != result2.Address {
		t.Error("Regenerated address from mnemonic doesn't match original")
	}
	if result.PublicKeyHex != result2.PublicKeyHex {
		t.Error("Regenerated public key from mnemonic doesn't match original")
	}

	// Verify randomness: generate another key and ensure it's different
	result3, err := gen.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, masterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("Second GenerateRandom failed: %v", err)
	}

	if result.Address == result3.Address {
		t.Error("Two random generations should produce different addresses")
	}
}

// exportedEd25519Phrase reads a generated key's file and derives the recovery
// phrase from the private key it keeps, as an export does.
func exportedEd25519Phrase(t *testing.T, result *GenerationResult, kr *algocrypto.Keyring) string {
	t.Helper()
	data, err := apkeys.ReadDecryptedKeyJSONWithKeyring(result.KeyFiles.PrivateFile, kr)
	if err != nil {
		t.Fatalf("read generated key: %v", err)
	}
	defer algocrypto.ZeroBytes(data)
	payload, err := apkeys.ParsePayload(data)
	if err != nil {
		t.Fatalf("parse generated key: %v", err)
	}
	defer payload.ZeroSecrets()
	words, err := mnemonic.FromPrivateKey(payload.PrivateKey)
	if err != nil {
		t.Fatalf("derive the recovery phrase: %v", err)
	}
	return words
}

// TestSaveEd25519KeysWithEncryption verifies key file saving with encryption
func TestSaveEd25519KeysWithEncryption(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	// Generate test key pair
	account := crypto.GenerateAccount()
	masterKey := testMasterKey

	// Save keys
	keyFiles, err := saveEd25519Keys(
		paths,

		account.PublicKey,
		account.PrivateKey,
		apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, cryptotest.Keyring(t, masterKey),
	)
	if err != nil {
		t.Fatalf("saveEd25519Keys failed: %v", err)
	}

	// Verify key file exists
	if _, err := os.Stat(keyFiles.PrivateFile); os.IsNotExist(err) {
		t.Errorf("Private key file not created: %s", keyFiles.PrivateFile)
	}

	// Read and verify encrypted file
	encryptedData, err := os.ReadFile(keyFiles.PrivateFile)
	if err != nil {
		t.Fatalf("Failed to read key file: %v", err)
	}

	// Should be encrypted (valid JSON with version field)
	if !algocrypto.IsEncrypted(encryptedData) {
		t.Error("Key file should be encrypted")
	}

	// Decrypt and verify contents (using master key encryption)
	decrypted, err := cryptotest.Keyring(t, masterKey).Open(encryptedData, mustCredentialContextForTest(t, keyFiles.PrivateFile))
	if err != nil {
		t.Fatalf("Failed to decrypt key file: %v", err)
	}

	// Parse canonical key payload.
	payload, err := apkeys.ParsePayload(decrypted)
	if err != nil {
		t.Fatalf("Failed to parse decrypted key: %v", err)
	}
	defer payload.ZeroSecrets()

	// Verify key type
	if payload.KeyType != "native.ed25519" {
		t.Errorf("Key type = %q, want %q", payload.KeyType, "native.ed25519")
	}

	// Verify public key matches
	if !bytes.Equal(payload.PublicKey, account.PublicKey) {
		t.Error("Stored public key doesn't match original")
	}

	// Verify private key matches
	if !bytes.Equal(payload.PrivateKey, account.PrivateKey) {
		t.Error("Stored private key doesn't match original")
	}
}

// TestSaveEd25519KeysRejectsEmptyMasterKey verifies key saving cannot fall back to plaintext.
func TestSaveEd25519KeysRejectsEmptyMasterKey(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	account := crypto.GenerateAccount()

	keyFiles, err := saveEd25519Keys(
		paths,

		account.PublicKey,
		account.PrivateKey,
		apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, nil,
	)
	if keyFiles != nil {
		t.Fatalf("saveEd25519Keys result = %#v, want nil", keyFiles)
	}
	if err == nil {
		t.Fatal("saveEd25519Keys error = nil, want empty master key rejection")
	}
}

// TestKeyFilePermissions verifies proper file permissions
func TestKeyFilePermissions(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	// Generate random key
	result, err := gen.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, testMasterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateRandom failed: %v", err)
	}

	// Check file permissions
	info, err := os.Stat(result.KeyFiles.PrivateFile)
	if err != nil {
		t.Fatalf("Failed to stat key file: %v", err)
	}

	// Signer credentials are private to the service user.
	mode := info.Mode().Perm()
	expectedMode := os.FileMode(0600)
	if mode != expectedMode {
		t.Errorf("Key file permissions = %o, want %o", mode, expectedMode)
	}
}

// TestKeysDirectoryCreation verifies keys directory is created if missing
func TestKeysDirectoryCreation(t *testing.T) {
	_, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	// An uninitialized store (no generation) refuses key generation; keys
	// only ever land inside the committed generation.
	_ = os.RemoveAll("identities")
	paths := utilpaths.NewPaths(".")
	if _, err := gen.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, testMasterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err == nil {
		t.Fatal("GenerateRandom succeeded on an uninitialized store")
	}

}

// TestAddressFormat verifies generated addresses are valid Algorand format
func TestAddressFormat(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	result, err := gen.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, testMasterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateRandom failed: %v", err)
	}

	// Algorand addresses are 58 characters, base32 encoded
	if len(result.Address) != 58 {
		t.Errorf("Address length = %d, want 58", len(result.Address))
	}

	// Should be decodable as Algorand address
	_, err = types.DecodeAddress(result.Address)
	if err != nil {
		t.Errorf("Generated address is not valid Algorand address: %v", err)
	}

	// Verify filename matches address inside the active generation.
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	expectedFile := filepath.Join(active.KeysDir(), result.Address+".key")
	if result.KeyFiles.PrivateFile != expectedFile {
		t.Errorf("Private file path = %s, want %s", result.KeyFiles.PrivateFile, expectedFile)
	}
}

// TestPublicKeyHexFormat verifies public key hex encoding
func TestPublicKeyHexFormat(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()

	gen := &Ed25519Generator{}

	result, err := gen.GenerateRandom(context.Background(), paths, cryptotest.Keyring(t, testMasterKey), "native.ed25519", nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateRandom failed: %v", err)
	}

	// Public key should be hex encoded (64 hex chars = 32 bytes)
	if len(result.PublicKeyHex) != 64 {
		t.Errorf("PublicKeyHex length = %d, want 64", len(result.PublicKeyHex))
	}

	// Should be valid hex
	pubKeyBytes, err := hex.DecodeString(result.PublicKeyHex)
	if err != nil {
		t.Errorf("PublicKeyHex is not valid hex: %v", err)
	}

	// Should be 32 bytes (Ed25519 public key size)
	if len(pubKeyBytes) != 32 {
		t.Errorf("Decoded public key length = %d, want 32", len(pubKeyBytes))
	}
}

// mustCredentialContextForTest derives the context the store binds into a
// managed credential's envelope, so a test opening one directly agrees with
// the writer.
func mustCredentialContextForTest(t *testing.T, path string) algocrypto.ObjectContext {
	t.Helper()
	ctx, err := apkeys.CredentialContextForFile(path)
	if err != nil {
		t.Fatalf("CredentialContextForFile(%q): %v", path, err)
	}
	return ctx
}
