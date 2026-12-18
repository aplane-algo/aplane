// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sshtunnel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func writeIdentity(t *testing.T, passphrase string) (path string, want ssh.PublicKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(privateKey, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(privateKey, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	path = filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	want, err = ssh.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey() error = %v", err)
	}
	return path, want
}

func TestReadIdentityPublicKeyDerivesTheExistingKey(t *testing.T) {
	path, want := writeIdentity(t, "")

	got, err := ReadIdentityPublicKey(path)
	if err != nil {
		t.Fatalf("ReadIdentityPublicKey() error = %v", err)
	}

	if got.Fingerprint != ssh.FingerprintSHA256(want) {
		t.Fatalf("Fingerprint = %q, want %q", got.Fingerprint, ssh.FingerprintSHA256(want))
	}
	parsed, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(got.AuthorizedKey))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey(%q) error = %v", got.AuthorizedKey, err)
	}
	if len(rest) != 0 || !bytes.Equal(parsed.Marshal(), want.Marshal()) {
		t.Fatalf("AuthorizedKey = %q, want the file's own key", got.AuthorizedKey)
	}
	if strings.ContainsAny(got.AuthorizedKey, "\r\n") {
		t.Fatalf("AuthorizedKey = %q, want one line", got.AuthorizedKey)
	}
}

func TestReadIdentityPublicKeyMatchesAGeneratedKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id")
	client := NewClient("example.com", 22, path, "")
	var created []IdentityCreated
	client.SetIdentityCreatedCallback(func(c IdentityCreated) { created = append(created, c) })
	signer, err := client.generateIdentityKey(path)
	if err != nil {
		t.Fatalf("generateIdentityKey() error = %v", err)
	}

	first, err := ReadIdentityPublicKey(path)
	if err != nil {
		t.Fatalf("ReadIdentityPublicKey() error = %v", err)
	}
	second, err := ReadIdentityPublicKey(path)
	if err != nil {
		t.Fatalf("second ReadIdentityPublicKey() error = %v", err)
	}

	if first != second || first.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("read %+v then %+v, want the generated key both times", first, second)
	}
	want := []IdentityCreated{{Path: path, Fingerprint: first.Fingerprint}}
	if !slices.Equal(created, want) {
		t.Fatalf("announced %+v, want %+v", created, want)
	}
}

func TestReadIdentityPublicKeyDoesNotCreateAMissingKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing", "id_ed25519")

	_, err := ReadIdentityPublicKey(path)

	if !errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("error = %v, want ErrNoIdentityKey", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("created %v; reading must not make a key", entries)
	}
}

func TestReadIdentityPublicKeyReportsAnEncryptedKey(t *testing.T) {
	path, _ := writeIdentity(t, "passphrase")
	if _, err := ReadIdentityPublicKey(path); !errors.Is(err, ErrIdentityKeyEncrypted) {
		t.Fatalf("error = %v, want ErrIdentityKeyEncrypted", err)
	}
}

func TestReadIdentityPublicKeyLeavesAnInvalidFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id")
	const content = "not a key\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	_, err := ReadIdentityPublicKey(path)
	if err == nil || errors.Is(err, ErrNoIdentityKey) || errors.Is(err, ErrIdentityKeyEncrypted) {
		t.Fatalf("error = %v, want a parse error", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Fatalf("error = %v, want the path for context", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != content {
		t.Fatalf("file now %q, %v; it must not change", data, err)
	}
}

func TestReadIdentityPublicKeyReportsAnUnreadablePath(t *testing.T) {
	_, err := ReadIdentityPublicKey(t.TempDir()) // A directory.
	if err == nil || errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("error = %v, want a read error", err)
	}
}

// CreateIdentityKey writes an owner-only key file, in an owner-only
// directory it makes, holding the key its signer signs with.
func TestCreateIdentityKeyWritesAnOwnerOnlyKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "credentials")
	path := filepath.Join(dir, "id_ed25519")
	sync := syncKeyFile
	t.Cleanup(func() { syncKeyFile = sync })
	var syncedBytes []int64
	syncKeyFile = func(f *os.File) error {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		syncedBytes = append(syncedBytes, info.Size())
		return sync(f)
	}

	signer, err := CreateIdentityKey(path)
	if err != nil {
		t.Fatalf("CreateIdentityKey() error = %v", err)
	}
	if len(syncedBytes) != 1 || syncedBytes[0] == 0 {
		t.Fatalf("synced the key file at sizes %v, want once, after the key was written", syncedBytes)
	}

	for name, want := range map[string]os.FileMode{path: 0o600, dir: 0o700} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatalf("Stat(%s) error = %v", name, err)
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode = %04o, want %04o", name, info.Mode().Perm(), want)
		}
	}
	public, err := ReadIdentityPublicKey(path)
	if err != nil {
		t.Fatalf("ReadIdentityPublicKey() error = %v", err)
	}
	if public.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("file holds %s, signer is %s", public.Fingerprint, ssh.FingerprintSHA256(signer.PublicKey()))
	}
	assertSignerWorks(t, signer, path)
}

// A write that fails once the file is created removes the file, so no partial
// key is left to block the next attempt or fail every reader, and the PEM is
// still zeroed.
func TestCreateIdentityKeyRemovesTheFileOfAFailedWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id_ed25519")
	watch := watchKeyBytes(t)
	sync := syncKeyFile
	t.Cleanup(func() { syncKeyFile = sync })
	injected := errors.New("injected sync failure")
	var writtenBytes int64
	syncKeyFile = func(f *os.File) error {
		if info, err := f.Stat(); err == nil {
			writtenBytes = info.Size()
		}
		return injected
	}

	signer, err := CreateIdentityKey(path)

	if !errors.Is(err, injected) || signer != nil {
		t.Fatalf("CreateIdentityKey() = %v, %v; want the sync failure", signer, err)
	}
	if writtenBytes == 0 {
		t.Fatal("the sync failed before any key bytes were written; the test proves nothing")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("Lstat(%s) = %v; the failed write left a file behind", path, err)
	}
	assertAllZeroed(t, "generated key", watch.generated, 1)
	assertAllZeroed(t, "PEM of the failed write", watch.written, 1)

	syncKeyFile = sync
	if _, err := CreateIdentityKey(path); err != nil {
		t.Fatalf("CreateIdentityKey() after the failure = %v, want the path free", err)
	}
}

// A leading "~" is the home directory, as it is for ReadIdentityPublicKey and
// the client: the key made at a configured path is the one they find there,
// and no literal "~" directory is made.
func TestCreateIdentityKeyExpandsTheHomeDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	const configured = "~/.aplane/id_ed25519"

	signer, err := CreateIdentityKey(configured)
	if err != nil {
		t.Fatalf("CreateIdentityKey(%q) error = %v", configured, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".aplane", "id_ed25519")); err != nil {
		t.Fatalf("key not in the home directory: %v", err)
	}
	if _, err := os.Stat("~"); !os.IsNotExist(err) {
		t.Fatalf("Stat(~) = %v; a literal ~ directory was made", err)
	}
	public, err := ReadIdentityPublicKey(configured)
	if err != nil || public.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("ReadIdentityPublicKey(%q) = %+v, %v; want the created key", configured, public, err)
	}
	client := NewClient("example.com", 22, configured, filepath.Join(home, "known_hosts"))
	client.RequireIdentityFile()
	if method, _, err := client.authMethod(nil); err != nil || method == nil {
		t.Fatalf("authMethod() = %v, %v; want the created key", method, err)
	}
}

// A file already at the path, which may be a key a node enrolled, is
// refused and left as it was, and the PEM made for it is still zeroed.
func TestCreateIdentityKeyRefusesAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id_ed25519")
	const content = "existing key"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	watch := watchKeyBytes(t)

	signer, err := CreateIdentityKey(path)

	if !errors.Is(err, fs.ErrExist) || signer != nil {
		t.Fatalf("CreateIdentityKey() = %v, %v; want an error wrapping fs.ErrExist", signer, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != content {
		t.Fatalf("file now %q, %v; it must not change", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("file mode = %v, %v; want 0644 unchanged", info, err)
	}
	assertAllZeroed(t, "generated key", watch.generated, 1)
	assertAllZeroed(t, "refused PEM", watch.written, 1)
}
