// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sshtunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/crypto"
)

var (
	// ErrNoIdentityKey means the identity file doesn't exist yet or, for a
	// client under RequireIdentityFile, that none is configured.
	ErrNoIdentityKey = errors.New("no SSH identity key")
	// ErrIdentityKeyEncrypted means the identity file needs a passphrase, which
	// the client neither asks for nor stores.
	ErrIdentityKeyEncrypted = errors.New("SSH identity key is encrypted")
)

// IdentityPublicKey is the public half of a client's SSH identity.
type IdentityPublicKey struct {
	// AuthorizedKey is one OpenSSH public-key line, with no trailing newline.
	AuthorizedKey string
	Fingerprint   string
}

// ReadIdentityPublicKey derives the public key of an existing identity file. It
// only reads: unlike connecting, it never creates a missing key, and a failure
// leaves the file as it was.
func ReadIdentityPublicKey(identityFile string) (IdentityPublicKey, error) {
	keyData, err := readKeyFile(expandUserPath(identityFile))
	if err != nil {
		if os.IsNotExist(err) {
			return IdentityPublicKey{}, fmt.Errorf("%w: %s", ErrNoIdentityKey, identityFile)
		}
		return IdentityPublicKey{}, fmt.Errorf("failed to read SSH identity file: %w", err)
	}
	defer crypto.ZeroBytes(keyData)

	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return IdentityPublicKey{}, fmt.Errorf("%w: %s", ErrIdentityKeyEncrypted, identityFile)
		}
		return IdentityPublicKey{}, fmt.Errorf("failed to parse SSH identity file %s: %w", identityFile, err)
	}
	publicKey := signer.PublicKey()
	return IdentityPublicKey{
		AuthorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey))),
		Fingerprint:   ssh.FingerprintSHA256(publicKey),
	}, nil
}

// CreateIdentityKey generates an Ed25519 key and writes it to path as an
// unencrypted OpenSSH private key file, mode 0600, making the directory (0700)
// when it is missing. A leading "~" is the home directory, as it is for
// ReadIdentityPublicKey and the client, so the key made at a configured path
// is the one they read there. It never replaces a file: one already at path is
// refused with an error that wraps fs.ErrExist, since that may be a key a node
// has enrolled. The file is synced before it is closed and removed if writing
// it fails. The PEM is zeroed once written, whether or not the write
// succeeded; the signer holds x/crypto/ssh's own copy of the key.
func CreateIdentityKey(path string) (ssh.Signer, error) {
	return createKeyFile(expandUserPath(path))
}

// createKeyFile is CreateIdentityKey for a path taken as written. The client
// passes its identity path already expanded, and the server its host key path,
// which it reads as written too.
func createKeyFile(path string) (ssh.Signer, error) {
	pemBytes, signer, err := newEd25519KeyPEM()
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(pemBytes)

	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("failed to create directory: %w", err)
		}
	}
	if err := writeNewKeyFile(path, pemBytes); err != nil {
		return nil, fmt.Errorf("failed to write private key: %w", err)
	}
	return signer, nil
}

// Private key file I/O and key generation. Tests replace them to watch the
// private key bytes aplane holds, or to fail a write.
var (
	readKeyFile        = os.ReadFile
	writeNewKeyFile    = writeNewPrivateKeyFile
	syncKeyFile        = (*os.File).Sync
	generateEd25519Key = ed25519.GenerateKey
)

// newEd25519KeyPEM generates an Ed25519 key and returns it as an OpenSSH PEM
// file, with a signer parsed from that file. The raw key and the marshalled
// block are zeroed before it returns; the caller writes the PEM and then
// zeroes it. The signer holds x/crypto/ssh's own copy of the key, apart from
// every buffer zeroed here.
func newEd25519KeyPEM() ([]byte, ssh.Signer, error) {
	_, privateKey, err := generateEd25519Key(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate Ed25519 key: %w", err)
	}
	defer crypto.ZeroBytes(privateKey)

	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode private key: %w", err)
	}
	defer crypto.ZeroBytes(block.Bytes)
	pemBytes := pem.EncodeToMemory(block)

	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		crypto.ZeroBytes(pemBytes)
		return nil, nil, fmt.Errorf("failed to create signer: %w", err)
	}
	return pemBytes, signer, nil
}

// writeNewPrivateKeyFile creates path and writes pemBytes to it durably.
// O_EXCL makes the file this call's own, so a failed write, sync or close
// removes it: a partial key left there would block every later attempt
// (fs.ErrExist) and fail every reader.
func writeNewPrivateKeyFile(path string, pemBytes []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(pemBytes)
	if err == nil {
		err = syncKeyFile(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
