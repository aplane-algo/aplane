// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backup

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

func TestCreateAllKeysArchiveUsesPrivateManagedBackupPermissions(t *testing.T) {
	ed25519signerreg.RegisterSigner()
	oldUmask := syscall.Umask(0o077)
	defer syscall.Umask(oldUmask)

	paths := storepaths.NewPaths(t.TempDir())
	paths = mintFirstGenerationForBackupTest(t, paths)

	address, keyJSON := testEd25519BackupKeyJSON(t)
	encryptedKey, err := cryptotest.Keyring(t, testExportMasterKey).Seal(keyJSON, crypto.AccountKeyContext(address))
	if err != nil {
		t.Fatalf("encryptWithTermKey() error = %v", err)
	}
	if err := os.WriteFile(keystest.AccountKeyFilePath(genstoretest.Active(t, paths), address), encryptedKey, fsutil.StoreFilePerm); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}
	if _, err := noderole.SaveInitial(paths, noderole.RoleSigner, timeForBackupTest()); err != nil {
		t.Fatalf("SaveInitial(node role) error = %v", err)
	}
	if err := policy.WriteEmbeddedDefault(activePathsForBackupTest(t, paths), noderole.RoleSigner, cryptotest.Keyring(t, testExportMasterKey), timeForBackupTest()); err != nil {
		t.Fatalf("WriteEmbeddedDefault() error = %v", err)
	}

	archivePath := BuildManagedArchivePath(paths, "20260428-010203")
	if _, err := CreateKeysArchive(testCreateKeysArchiveRequest(
		paths,

		archivePath,
		nil,
		noderole.RoleSigner,
		cryptotest.Keyring(t, testExportMasterKey),
	)); err != nil {
		t.Fatalf("CreateKeysArchive() error = %v", err)
	}

	assertStoreDirMode(t, paths.BackupsRootDir())
	assertStoreDirMode(t, paths.ProductBackupsDir())
	assertFileMode(t, archivePath, fsutil.StoreFilePerm)

	extractDir := t.TempDir()
	if err := ExtractTarGzArchive(archivePath, extractDir); err != nil {
		t.Fatalf("ExtractTarGzArchive() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(extractDir, "apb", address+".apb")); err != nil {
		t.Fatalf("extracted backup payload stat error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(extractDir, "policy")); !os.IsNotExist(err) {
		t.Fatalf("credential archive must omit policy state, stat error = %v", err)
	}
	manifest, err := OpenSealedManifest(extractDir, []byte("export-passphrase"))
	if err != nil {
		t.Fatalf("OpenSealedManifest() error = %v", err)
	}
	if manifest.SourceNodeRole != string(noderole.RoleSigner) {
		t.Fatalf("manifest source node role = %q, want signer", manifest.SourceNodeRole)
	}
	// Every credential archive member is covered by the sealed manifest.
	covered := make(map[string]bool, len(manifest.Members))
	for _, member := range manifest.Members {
		covered[member.Path] = true
	}
	for _, required := range []string{
		"apb/" + address + ".apb",
		"README.md",
	} {
		if !covered[required] {
			t.Fatalf("archive member %q is not covered by the sealed manifest: %+v", required, manifest.Members)
		}
	}
}

func TestCreateAllKeysArchiveExportsCosignerCredential(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	paths = mintFirstGenerationForBackupTest(t, paths)
	selector, keyJSON := testCosignerComponentBackupKeyJSON(t)
	encrypted, err := cryptotest.Keyring(t, testExportMasterKey).Seal(keyJSON, crypto.CosignerCredentialContext(selector))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keystest.CosignerCredentialFilePath(genstoretest.Active(t, paths), selector), encrypted, fsutil.StoreFilePerm); err != nil {
		t.Fatal(err)
	}
	if _, err := noderole.SaveInitial(paths, noderole.RoleCosigner, timeForBackupTest()); err != nil {
		t.Fatal(err)
	}
	cosignerPolicy := []byte(policytest.MustDocument(noderole.RoleCosigner, selector, ""))
	if err := policy.WriteKeyPolicy(activePathsForBackupTest(t, paths), noderole.RoleCosigner, selector, cosignerPolicy, cryptotest.Keyring(t, testExportMasterKey), timeForBackupTest()); err != nil {
		t.Fatal(err)
	}

	archivePath := BuildManagedArchivePath(paths, "20260721-010203")
	result, err := CreateKeysArchive(testCreateKeysArchiveRequest(
		paths,

		archivePath,
		nil,
		noderole.RoleCosigner,
		cryptotest.Keyring(t, testExportMasterKey),
	))
	if err != nil {
		t.Fatalf("CreateKeysArchive() error = %v", err)
	}
	if result.KeyCount != 1 || len(result.Addresses) != 1 || result.Addresses[0] != selector {
		t.Fatalf("archive result = %#v, want cosigner witness %s", result, selector)
	}
	extractDir := t.TempDir()
	if err := ExtractTarGzArchive(archivePath, extractDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(extractDir, "apb", selector+".apb")); err != nil {
		t.Fatalf("cosigner witness .apb missing: %v", err)
	}
}

// A selected-keys backup that names an address twice would export it twice and
// count it twice. It is refused before anything is written, as restore refuses
// a duplicate selector; the same address named once is backed up.
func TestCreateSelectedKeysArchiveRefusesADuplicateAddress(t *testing.T) {
	ed25519signerreg.RegisterSigner()
	paths := storepaths.NewPaths(t.TempDir())
	paths = mintFirstGenerationForBackupTest(t, paths)
	address, keyJSON := testEd25519BackupKeyJSON(t)
	encryptedKey, err := cryptotest.Keyring(t, testExportMasterKey).Seal(keyJSON, crypto.AccountKeyContext(address))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keystest.AccountKeyFilePath(genstoretest.Active(t, paths), address), encryptedKey, fsutil.StoreFilePerm); err != nil {
		t.Fatal(err)
	}
	if _, err := noderole.SaveInitial(paths, noderole.RoleSigner, timeForBackupTest()); err != nil {
		t.Fatal(err)
	}
	if err := policy.WriteEmbeddedDefault(activePathsForBackupTest(t, paths), noderole.RoleSigner, cryptotest.Keyring(t, testExportMasterKey), timeForBackupTest()); err != nil {
		t.Fatal(err)
	}

	for _, selection := range [][]string{{address, address}, {address, "", address}} {
		archivePath := BuildManagedArchivePath(paths, "20261120-010203")
		result, err := CreateKeysArchive(testCreateKeysArchiveRequest(paths, archivePath, selection, noderole.RoleSigner, cryptotest.Keyring(t, testExportMasterKey)))
		if err == nil || !strings.Contains(err.Error(), "duplicate backup address") {
			t.Fatalf("CreateKeysArchive(%q) = %+v, %v; want a duplicate address refused", selection, result, err)
		}
		if _, statErr := os.Lstat(archivePath); !os.IsNotExist(statErr) {
			t.Fatalf("archive stat error = %v, want no archive", statErr)
		}
	}
	if _, err := CreateKeysArchive(testCreateKeysArchiveRequest(paths, BuildManagedArchivePath(paths, "20261120-010204"), []string{"", ""}, noderole.RoleSigner, cryptotest.Keyring(t, testExportMasterKey))); err == nil || !strings.Contains(err.Error(), "no addresses selected for backup") {
		t.Fatalf("CreateKeysArchive(empty entries) error = %v, want no addresses selected", err)
	}

	result, err := CreateKeysArchive(testCreateKeysArchiveRequest(paths, BuildManagedArchivePath(paths, "20261120-010205"), []string{"", address}, noderole.RoleSigner, cryptotest.Keyring(t, testExportMasterKey)))
	if err != nil {
		t.Fatalf("CreateKeysArchive(once) error = %v", err)
	}
	if result.KeyCount != 1 || len(result.Addresses) != 1 || result.Addresses[0] != address {
		t.Fatalf("archive result = %+v, want %s once", result, address)
	}
}

func timeForBackupTest() time.Time {
	return time.Unix(1700000000, 0)
}

func testCreateKeysArchiveRequest(
	paths storepaths.Paths,
	archivePath string,
	addresses []string,
	role noderole.Role,
	kr *crypto.Keyring,
) CreateKeysArchiveRequest {
	_ = role
	return CreateKeysArchiveRequest{
		Paths:            paths,
		ArchivePath:      archivePath,
		Addresses:        addresses,
		Keyring:          kr,
		ExportPassphrase: []byte("export-passphrase"),
	}
}

func assertStoreDirMode(t *testing.T, path string) {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s) error = %v", path, err)
	}
	if !info.IsDir() {
		t.Fatalf("%s is not a directory", path)
	}
	if got := info.Mode() & os.ModePerm; got != 0700 {
		t.Fatalf("mode(%s) = %o, want 0700", path, got)
	}
	if info.Mode()&os.ModeSetgid != 0 {
		t.Fatalf("mode(%s) unexpectedly has setgid bit: %v", path, info.Mode())
	}
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s) error = %v", path, err)
	}
	if got := info.Mode() & os.ModePerm; got != want {
		t.Fatalf("mode(%s) = %o, want %o", path, got, want)
	}
}

// A complete archive never silently omits a damaged managed credential.
func TestCreateAllKeysArchiveFailsIfAnyCredentialIsInvalid(t *testing.T) {
	ed25519signerreg.RegisterSigner()

	const badAddress = "BADCANONICALKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	paths := storepaths.NewPaths(t.TempDir())
	paths = mintFirstGenerationForBackupTest(t, paths)

	address, keyJSON := testEd25519BackupKeyJSON(t)
	encryptedKey, err := cryptotest.Keyring(t, testExportMasterKey).Seal(keyJSON, crypto.AccountKeyContext(address))
	if err != nil {
		t.Fatalf("encryptWithTermKey() error = %v", err)
	}
	if err := os.WriteFile(keystest.AccountKeyFilePath(genstoretest.Active(t, paths), address), encryptedKey, fsutil.StoreFilePerm); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}

	// Decryptable but non-canonical payload (pre-cutover shape with alias field).
	encryptedBad, err := cryptotest.Keyring(t, testExportMasterKey).Seal(
		[]byte(`{"key_type":"native.ed25519","params":{"a":"b"}}`),
		crypto.AccountKeyContext(badAddress),
	)
	if err != nil {
		t.Fatalf("Seal(bad) error = %v", err)
	}
	if err := os.WriteFile(keystest.AccountKeyFilePath(genstoretest.Active(t, paths), badAddress), encryptedBad, fsutil.StoreFilePerm); err != nil {
		t.Fatalf("WriteFile(bad key) error = %v", err)
	}

	if _, err := noderole.SaveInitial(paths, noderole.RoleSigner, timeForBackupTest()); err != nil {
		t.Fatalf("SaveInitial(node role) error = %v", err)
	}
	if err := policy.WriteEmbeddedDefault(activePathsForBackupTest(t, paths), noderole.RoleSigner, cryptotest.Keyring(t, testExportMasterKey), timeForBackupTest()); err != nil {
		t.Fatalf("WriteEmbeddedDefault() error = %v", err)
	}

	archivePath := BuildManagedArchivePath(paths, "20260710-010203")
	_, err = CreateKeysArchive(testCreateKeysArchiveRequest(
		paths,

		archivePath,
		nil,
		noderole.RoleSigner,
		cryptotest.Keyring(t, testExportMasterKey),
	))
	if err == nil || !strings.Contains(err.Error(), "failed to export "+badAddress) {
		t.Fatalf("CreateKeysArchive() error = %v, want damaged-credential failure", err)
	}

	// Explicitly selecting the invalid key still fails closed.
	selectedPath := BuildManagedArchivePath(paths, "20260710-020304")
	if _, err := CreateKeysArchive(testCreateKeysArchiveRequest(
		paths,

		selectedPath,
		[]string{badAddress},
		noderole.RoleSigner,
		cryptotest.Keyring(t, testExportMasterKey),
	)); err == nil {
		t.Fatal("CreateKeysArchive(selected invalid key) should fail closed")
	}
}

func TestCreateAllKeysArchiveFailsForInvalidOnlyCredential(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	paths = mintFirstGenerationForBackupTest(t, paths)
	const badAddress = "ONLYINVALIDKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	encryptedBad, err := cryptotest.Keyring(t, testExportMasterKey).Seal([]byte(`{"key_type":"native.ed25519"}`), crypto.AccountKeyContext(badAddress))
	if err != nil {
		t.Fatalf("Seal(bad) error = %v", err)
	}
	badFile := keystest.AccountKeyFilePath(genstoretest.Active(t, paths), badAddress)
	if err := os.WriteFile(badFile, encryptedBad, fsutil.StoreFilePerm); err != nil {
		t.Fatalf("WriteFile(bad key) error = %v", err)
	}

	archivePath := BuildManagedArchivePath(paths, "20260710-030405")
	_, err = CreateKeysArchive(testCreateKeysArchiveRequest(
		paths,

		archivePath,
		nil,
		noderole.RoleSigner,
		cryptotest.Keyring(t, testExportMasterKey),
	))
	if err == nil || !strings.Contains(err.Error(), "failed to export "+badAddress) {
		t.Fatalf("CreateKeysArchive() error = %v, want damaged-credential failure", err)
	}
}

// Infrastructure failures also abort the complete archive.
func TestCompleteExportStillAbortsOnDecryptFailure(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	paths = mintFirstGenerationForBackupTest(t, paths)
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	srcDir := active.KeysDir()
	corruptFile := keystest.AccountKeyFilePath(genstoretest.Active(t, paths), "UNDECRYPTABLEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err := os.WriteFile(corruptFile, []byte("not encrypted data"), fsutil.StoreFilePerm); err != nil {
		t.Fatalf("WriteFile(corrupt) error = %v", err)
	}

	_, err = exportCredentials(srcDir, t.TempDir(), nil, cryptotest.Keyring(t, testExportMasterKey), []byte("export-passphrase"))
	if err == nil || !strings.Contains(err.Error(), "failed to export") {
		t.Fatalf("exportCredentials() error = %v, want decrypt-failure abort", err)
	}
}

func activePathsForBackupTest(t *testing.T, paths storepaths.Paths) storepaths.GenPaths {
	t.Helper()
	active, err := genstore.Resolve(paths)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	return active
}
