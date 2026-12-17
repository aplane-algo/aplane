// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package storemut

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt/lsigsalttest"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	"github.com/aplane-algo/aplane/internal/sourcetokens"
	utilkeys "github.com/aplane-algo/aplane/internal/storepaths"
	lsigsignerreg "github.com/aplane-algo/aplane/lsig/signerreg"
)

var testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon invest"
var registerProvidersOnce sync.Once

func registerProviders() {
	registerProvidersOnce.Do(func() {
		lsigsignerreg.RegisterSigner()
		ed25519signerreg.RegisterSigner()
	})
}

func setupKeystore(t *testing.T) (utilkeys.Paths, *crypto.Keyring, func()) {
	t.Helper()
	registerProviders()

	tmpDir := t.TempDir()
	paths := utilkeys.NewPaths(tmpDir)
	kr, active := genstoretest.MintFirstAtomic(t, paths, []byte("test-passphrase-for-storemut"))
	paths = genstoretest.BindActive(t, paths, active)
	cleanup := kr.Zero
	return paths, kr, cleanup
}

func TestDeleteKeyMovesFileToDeletedKeys(t *testing.T) {
	tmpDir := t.TempDir()
	paths := utilkeys.NewPaths(tmpDir)
	paths = genstoretest.MintFirst(t, paths)

	keyPath := keystest.AccountKeyFilePath(genstoretest.Active(t, paths), "ADDR")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("key-data"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	svc := New(paths)
	result, err := svc.DeleteKey("ADDR", keyPath)
	if err != nil {
		t.Fatalf("DeleteKey() error = %v", err)
	}

	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expected source file removed, stat err = %v", err)
	}
	if _, err := os.Stat(result.DeletedPath); err != nil {
		t.Fatalf("expected deleted key at %s: %v", result.DeletedPath, err)
	}
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if wantDir := active.DeletedKeysDir(); filepath.Dir(result.DeletedPath) != wantDir {
		t.Fatalf("deleted path dir = %s, want %s", filepath.Dir(result.DeletedPath), wantDir)
	}
}

func TestGenerateKeyCreatesPersistedKey(t *testing.T) {
	paths, masterKey, cleanup := setupKeystore(t)
	defer cleanup()

	svc := New(paths)
	result, err := svc.GenerateKeyWithActivatedContext(context.Background(), "native.ed25519", masterKey, nil, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	if result.Address == "" {
		t.Fatal("expected generated address")
	}
	if result.KeyFile == "" {
		t.Fatal("expected generated key file path")
	}
	if _, err := os.Stat(result.KeyFile); err != nil {
		t.Fatalf("expected key file at %s: %v", result.KeyFile, err)
	}
	if got, want := filepath.Dir(result.KeyFile), mustActiveKeysDirStoremut(t, paths); got != want {
		t.Fatalf("key dir = %s, want %s", got, want)
	}
}

func TestImportKeyFromMnemonicCreatesPersistedKey(t *testing.T) {
	paths, masterKey, cleanup := setupKeystore(t)
	defer cleanup()

	svc := New(paths)
	result, err := svc.ImportKeyFromMnemonicWithActivatedContext(context.Background(), "native.ed25519", testMnemonic, masterKey, nil, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("ImportKeyFromMnemonic() error = %v", err)
	}
	if result.Address == "" {
		t.Fatal("expected imported address")
	}
	if result.KeyFile == "" {
		t.Fatal("expected imported key file path")
	}
	if _, err := os.Stat(result.KeyFile); err != nil {
		t.Fatalf("expected key file at %s: %v", result.KeyFile, err)
	}
	if got, want := filepath.Dir(result.KeyFile), mustActiveKeysDirStoremut(t, paths); got != want {
		t.Fatalf("key dir = %s, want %s", got, want)
	}
}

func TestSaveGenericLSigCreatesPersistedKeyFile(t *testing.T) {
	paths, masterKey, cleanup := setupKeystore(t)
	defer cleanup()

	svc := New(paths)
	salted := lsigsalttest.OffCurve(t, []byte{0x06, 0x81, 0x01, 0x00}, 3)
	// Creation needs the template's valid_rekey_target declaration.
	keyType := registerRekeyTargetTemplate(t, "timed-policy", false)
	err := svc.SaveGenericLSig(
		keyType,
		map[string]string{"unlock_round": "123"},
		salted.Bytecode,
		false,
		"#pragma version 10\nint 1\nreturn",
		nil,
		lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling),
		keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, masterKey,
	)
	if err != nil {
		t.Fatalf("SaveGenericLSig() error = %v", err)
	}

	keyPath := keystest.AccountKeyFilePath(genstoretest.Active(t, paths), salted.Address.String())
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("expected generic lsig file at %s: %v", keyPath, err)
	}
	encrypted, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	credentialContext, err := keys.CredentialContextForFile(keyPath)
	if err != nil {
		t.Fatalf("CredentialContextForFile() error = %v", err)
	}
	decrypted, err := masterKey.Open(encrypted, credentialContext)
	if err != nil {
		t.Fatalf("decryptWithTermKey() error = %v", err)
	}
	defer crypto.ZeroBytes(decrypted)
	payload, err := keys.ParsePayload(decrypted)
	if err != nil {
		t.Fatalf("ParsePayload() error = %v", err)
	}
	if payload.Category != keys.CategoryGenericLsig || payload.KeyType != "test.timed-policy.v1" {
		t.Fatalf("payload = (%q, %q), want canonical generic LogicSig", payload.Category, payload.KeyType)
	}
	// A program the compiler did not auto-salt is unsalted.
	if payload.LogicSigDerivation != "" {
		t.Fatalf("derivation = %q, want unsalted", payload.LogicSigDerivation)
	}
}

func mustActiveKeysDirStoremut(t *testing.T, paths utilkeys.Paths) string {
	t.Helper()
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return active.KeysDir()
}

func TestDeleteCosignerKeyArchivesItsPolicy(t *testing.T) {
	const witnessKeyID = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	paths, kr, cleanup := setupKeystore(t)
	defer cleanup()
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(active.KeysDir(), witnessKeyID+keys.CosignerCredentialExtension)
	if err := os.WriteFile(keyPath, []byte("cosigner-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := []byte(policytest.MustDocument(noderole.RoleCosigner, witnessKeyID, ""))
	if err := policy.WriteKeyPolicy(active, noderole.RoleCosigner, witnessKeyID, doc, kr, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}

	if _, err := New(paths).DeleteKey(witnessKeyID, keyPath); err != nil {
		t.Fatalf("DeleteKey() error = %v", err)
	}
	if _, err := os.Stat(active.PolicyPath(witnessKeyID)); !os.IsNotExist(err) {
		t.Fatalf("live policy still present after key deletion: %v", err)
	}
	archived, err := os.ReadFile(filepath.Join(active.DeletedPoliciesDir(), witnessKeyID+".json"))
	if err != nil || string(archived) != string(doc) {
		t.Fatalf("archived policy = %q, %v", archived, err)
	}
}

func TestDeleteCosignerKeyRefusesWhenArchiveCannotHoldItsPolicy(t *testing.T) {
	const witnessKeyID = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	paths, kr, cleanup := setupKeystore(t)
	defer cleanup()
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatal(err)
	}
	// Room for the credential alone, not for the credential plus policy pair.
	for i := range genstore.DeletedArchiveMaxEntries - 2 {
		if err := os.WriteFile(filepath.Join(active.DeletedKeysDir(), fmt.Sprintf("K%d.key", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(active.KeysDir(), witnessKeyID+keys.CosignerCredentialExtension)
	if err := os.WriteFile(keyPath, []byte("cosigner-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := []byte(policytest.MustDocument(noderole.RoleCosigner, witnessKeyID, ""))
	if err := policy.WriteKeyPolicy(active, noderole.RoleCosigner, witnessKeyID, doc, kr, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}

	if _, err := New(paths).DeleteKey(witnessKeyID, keyPath); err == nil {
		t.Fatal("DeleteKey() succeeded past the archive limit")
	}
	for _, path := range []string{keyPath, active.PolicyPath(witnessKeyID)} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("refused deletion moved %s: %v", path, err)
		}
	}
	if usage, err := genstore.InspectDeletedArchive(active); err != nil || usage.Entries != genstore.DeletedArchiveMaxEntries-2 {
		t.Fatalf("archive after refused deletion = %+v, %v", usage, err)
	}
}

func writeTestSourceTokens(t *testing.T, active utilkeys.GenPaths, kr *crypto.Keyring, selector string) {
	t.Helper()
	f, err := sourcetokens.SetToken(nil, selector, "screening", []byte("token-value"), policy.ExternalTokenBinding{}, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Zero()
	if err := sourcetokens.WriteFile(active, f, kr); err != nil {
		t.Fatal(err)
	}
}

// Deleting a cosigner key moves its source token file into the deleted
// archive with the credential and its policy; another key's file and the
// default's stay.
func TestDeleteCosignerKeyArchivesItsSourceTokens(t *testing.T) {
	const witnessKeyID = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	const otherKeyID = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPQ"
	paths, kr, cleanup := setupKeystore(t)
	defer cleanup()
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(active.KeysDir(), witnessKeyID+keys.CosignerCredentialExtension)
	if err := os.WriteFile(keyPath, []byte("cosigner-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := []byte(policytest.MustDocument(noderole.RoleCosigner, witnessKeyID, ""))
	if err := policy.WriteKeyPolicy(active, noderole.RoleCosigner, witnessKeyID, doc, kr, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	for _, selector := range []string{witnessKeyID, otherKeyID, sourcetokens.DefaultSelector} {
		writeTestSourceTokens(t, active, kr, selector)
	}
	sealed, err := os.ReadFile(active.SourceTokenPath(witnessKeyID))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := New(paths).DeleteKey(witnessKeyID, keyPath); err != nil {
		t.Fatalf("DeleteKey() error = %v", err)
	}
	if _, err := os.Stat(active.SourceTokenPath(witnessKeyID)); !os.IsNotExist(err) {
		t.Fatalf("live source tokens still present after key deletion: %v", err)
	}
	archived, err := os.ReadFile(active.DeletedSourceTokenPath(witnessKeyID))
	if err != nil || string(archived) != string(sealed) {
		t.Fatalf("archived source tokens = %d bytes, %v; want the file moved unchanged", len(archived), err)
	}
	if err := sourcetokens.VerifyArchived(active, witnessKeyID+utilkeys.SourceTokenFileExtension, kr); err != nil {
		t.Fatalf("archived source tokens do not open: %v", err)
	}
	for _, selector := range []string{otherKeyID, sourcetokens.DefaultSelector} {
		if _, err := os.Stat(active.SourceTokenPath(selector)); err != nil {
			t.Fatalf("deleting one key moved the source tokens of %s: %v", selector, err)
		}
	}
	// Pruning accepts the archived file.
	pruned, err := genstore.PruneDeletedArchive(active, []string{"deleted/source_tokens/" + witnessKeyID + ".enc"})
	if err != nil || len(pruned) != 1 || pruned[0].AlreadyAbsent {
		t.Fatalf("PruneDeletedArchive(archived source tokens) = %+v, %v", pruned, err)
	}
}

func TestDeleteCosignerKeyRefusesWhenArchiveCannotHoldItsSourceTokens(t *testing.T) {
	const witnessKeyID = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	paths, kr, cleanup := setupKeystore(t)
	defer cleanup()
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatal(err)
	}
	// Room for the credential, its policy and sidecar, not for its token
	// file too.
	for i := range genstore.DeletedArchiveMaxEntries - 3 {
		if err := os.WriteFile(filepath.Join(active.DeletedKeysDir(), fmt.Sprintf("K%d.key", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(active.KeysDir(), witnessKeyID+keys.CosignerCredentialExtension)
	if err := os.WriteFile(keyPath, []byte("cosigner-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := []byte(policytest.MustDocument(noderole.RoleCosigner, witnessKeyID, ""))
	if err := policy.WriteKeyPolicy(active, noderole.RoleCosigner, witnessKeyID, doc, kr, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	writeTestSourceTokens(t, active, kr, witnessKeyID)

	if _, err := New(paths).DeleteKey(witnessKeyID, keyPath); err == nil {
		t.Fatal("DeleteKey() succeeded past the archive limit")
	}
	for _, path := range []string{keyPath, active.PolicyPath(witnessKeyID), active.SourceTokenPath(witnessKeyID)} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("refused deletion moved %s: %v", path, err)
		}
	}
}
