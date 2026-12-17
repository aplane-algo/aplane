// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
)

func TestSavePayloadEncrypted(t *testing.T) {
	masterKey := testMasterKey(t)
	paths := storepaths.NewPaths(t.TempDir())
	paths = genstoretest.MintFirst(t, paths)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	payload := NewEd25519Payload(publicKey, privateKey)
	selector, err := payload.Selector()
	if err != nil {
		t.Fatalf("Selector() error = %v", err)
	}

	result, err := SaveNewPayload(paths, payload, false, Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatalf("SaveNewPayload() error = %v", err)
	}
	if result.Address != selector {
		t.Fatalf("Address = %q, want %q", result.Address, selector)
	}
	if result.PrivateFile != accountKeyFileForTest(t, paths, selector) {
		t.Fatalf("PrivateFile = %q, want canonical selector path", result.PrivateFile)
	}

	data, err := os.ReadFile(result.PrivateFile)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if !crypto.IsEncrypted(data) {
		t.Fatal("saved key should be encrypted")
	}
	assertKeyFileMode(t, result.PrivateFile, fsutil.StoreFilePerm)

	decrypted, err := cryptotest.Keyring(t, masterKey).Open(data, mustCredentialContext(t, result.PrivateFile))
	if err != nil {
		t.Fatalf("decryptWithTermKey() error = %v", err)
	}
	defer crypto.ZeroBytes(decrypted)
	roundTripped, err := ParsePayload(decrypted)
	if err != nil {
		t.Fatalf("ParsePayload(round trip) error = %v", err)
	}
	defer roundTripped.ZeroSecrets()
	if roundTripped.KeyType != "native.ed25519" || roundTripped.Category != CategoryEd25519 {
		t.Fatalf("round trip payload = (%q, %q), want native.ed25519 native", roundTripped.KeyType, roundTripped.Category)
	}
	if _, err := os.Stat(WitnessPublicMetadataPathActive(mustResolveActiveForTest(t, paths), selector)); !os.IsNotExist(err) {
		t.Fatalf("component public metadata for ed25519 stat error = %v, want not exist", err)
	}
}

func TestSavePayloadWritesWitnessPublicMetadata(t *testing.T) {
	masterKey := testMasterKey(t)
	paths := storepaths.NewPaths(t.TempDir())
	paths = genstoretest.MintFirst(t, paths)
	publicKey, privateKey := canonicalFalconComponentPair(t, 0x41)
	payload := NewWitnessPayload(witness.Falcon1024V1, publicKey, privateKey)
	componentKey, err := payload.Selector()
	if err != nil {
		t.Fatalf("Selector() error = %v", err)
	}

	result, err := SaveNewPayload(paths, payload, false, Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatalf("SaveNewPayload() error = %v", err)
	}
	if result.Address != componentKey {
		t.Fatalf("Address = %q, want %q", result.Address, componentKey)
	}
	wantPrivateFile := cosignerCredentialFileForTest(t, paths, componentKey)
	if result.PrivateFile != wantPrivateFile {
		t.Fatalf("PrivateFile = %q, want %q", result.PrivateFile, wantPrivateFile)
	}
	privateData, err := os.ReadFile(result.PrivateFile)
	if err != nil {
		t.Fatalf("ReadFile(private credential) error = %v", err)
	}
	if !crypto.IsEncrypted(privateData) {
		t.Fatal("saved cosigner credential should be encrypted")
	}
	if _, err := os.Stat(accountKeyFileForTest(t, paths, componentKey)); !os.IsNotExist(err) {
		t.Fatalf("witness .key stat error = %v, want not exist", err)
	}

	path := WitnessPublicMetadataPathActive(mustResolveActiveForTest(t, paths), componentKey)
	assertKeyFileMode(t, path, fsutil.StoreFilePerm)
	env, ok, err := ReadWitnessPublicMetadataActive(mustResolveActiveForTest(t, paths), componentKey)
	if err != nil {
		t.Fatalf("ReadWitnessPublicMetadataActive(mustResolveActiveForTest(t, )) error = %v", err)
	}
	if !ok {
		t.Fatal("ReadWitnessPublicMetadataActive(mustResolveActiveForTest(t, )) ok = false, want true")
	}
	if env.WitnessKeyID != componentKey || env.KeyType != witness.Falcon1024V1 {
		t.Fatalf("component metadata = %+v, want selector/key type", env)
	}
	if wantPublicKey := fmt.Sprintf("%x", publicKey); env.PublicKeyHex != wantPublicKey {
		t.Fatalf("PublicKeyHex = %q, want %q", env.PublicKeyHex, wantPublicKey)
	}
}

func TestSavePayloadRejectsEmptyMasterKey(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	result, err := SaveNewPayload(storepaths.NewPaths(t.TempDir()), NewEd25519Payload(publicKey, privateKey), false, Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, nil)
	if result != nil {
		t.Fatalf("SaveNewPayload() result = %#v, want nil", result)
	}
	if err == nil {
		t.Fatal("SaveNewPayload() error = nil, want empty master key rejection")
	}
}

func TestSavePayloadDirectoryCreation(t *testing.T) {
	masterKey := testMasterKey(t)
	paths := storepaths.NewPaths(t.TempDir())
	paths = genstoretest.MintFirst(t, paths)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	if _, err := SaveNewPayload(paths, NewEd25519Payload(publicKey, privateKey), false, Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, cryptotest.Keyring(t, masterKey)); err != nil {
		t.Fatalf("SaveNewPayload() error = %v, keys dir should be created automatically", err)
	}
	info, err := os.Stat(activeKeysDirForTest(t, paths))
	if err != nil {
		t.Fatalf("keys directory should exist: %v", err)
	}
	if !info.IsDir() {
		t.Fatal("expected keys directory")
	}
	if got := info.Mode() & os.ModePerm; got != 0o700 {
		t.Fatalf("keys directory mode = %o, want 0700", got)
	}
	if info.Mode()&os.ModeSetgid != 0 {
		t.Fatalf("keys directory unexpectedly has setgid bit: %v", info.Mode())
	}
}

func assertKeyFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s) error = %v", path, err)
	}
	if got := info.Mode() & os.ModePerm; got != want {
		t.Fatalf("mode(%s) = %o, want %o", path, got, want)
	}
}

func TestSavePayloadRefusesCosignerCredentialPastCap(t *testing.T) {
	masterKey := testMasterKey(t)
	paths := storepaths.NewPaths(t.TempDir())
	paths = genstoretest.MintFirst(t, paths)
	active := mustResolveActiveForTest(t, paths)
	for i := range MaxCosignerCredentials {
		name := fmt.Sprintf("%c%c%c%s%s", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[i/1024%32],
			"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[i/32%32], "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[i%32],
			strings.Repeat("Z", 49), CosignerCredentialExtension)
		if err := os.WriteFile(filepath.Join(active.KeysDir(), name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	publicKey, privateKey := canonicalFalconComponentPair(t, 0x41)
	payload := NewWitnessPayload(witness.Falcon1024V1, publicKey, privateKey)
	if _, err := SaveNewPayload(paths, payload, false, Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, cryptotest.Keyring(t, masterKey)); !errors.Is(err, ErrCosignerCredentialLimit) {
		t.Fatalf("SaveNewPayload(past the cap) error = %v, want ErrCosignerCredentialLimit", err)
	}
	selector, _ := payload.Selector()
	if _, err := os.Stat(cosignerCredentialFileForTest(t, paths, selector)); !os.IsNotExist(err) {
		t.Fatalf("refused save wrote a credential: %v", err)
	}
}
