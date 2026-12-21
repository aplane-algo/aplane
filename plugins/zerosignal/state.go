// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// stateDirEnv names the private state directory the host gives the plugin,
// $APCLIENT_DATA/plugin-state/zerosignal, which the host locks while the
// plugin runs, so no second shell can use the same payer.
const stateDirEnv = "APLANE_PLUGIN_STATE_DIR"

const (
	payerFile    = "payer.key"
	settingsFile = "settings.json"
	// hostLockFile is the file the host flocks while the plugin runs
	// (internal/plugin/manager/state_lock.go).
	hostLockFile = ".aplane-plugin-state.lock"
)

// ZeroBytes overwrites b. Secret bytes live in buffers the plugin owns and
// are wiped on every path out.
func ZeroBytes(b []byte) {
	clear(b)
}

// errInsecureState is a state directory or file whose type, owner or mode
// the plugin does not accept. It never repairs one: the person checks it.
var errInsecureState = errors.New("insecure plugin state")

// checkStateDir accepts a real directory, not a link, owned by this user and
// closed to everyone else.
func checkStateDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("%s is not set: the plugin needs the host's state directory", stateDirEnv)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", errInsecureState, dir)
	}
	return checkOwnerAndMode(dir, info, 0o700)
}

// checkHostLock refuses to run unless something holds the host's lock on the
// state directory. The host's lock is what keeps a second shell off the
// payer; this layered check stops the plugin from spending when it runs
// outside a host, where nothing holds it.
func checkHostLock(dir string) error {
	path := filepath.Join(dir, hostLockFile)
	if _, err := checkStateFile(path); err != nil {
		return fmt.Errorf("the host's state lock: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil
	}
	if err == nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		return fmt.Errorf("%w: nothing holds the state lock, so the plugin is not running under a host such as apshell or apdeploy", errInsecureState)
	}
	return fmt.Errorf("checking the host's state lock: %w", err)
}

// checkStateFile accepts a regular file, not a link, owned by this user with
// mode 0600.
func checkStateFile(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", errInsecureState, path)
	}
	return info, checkOwnerAndMode(path, info, 0o600)
}

func checkOwnerAndMode(path string, info fs.FileInfo, mode fs.FileMode) error {
	if perm := info.Mode().Perm(); perm != mode {
		return fmt.Errorf("%w: %s has mode %04o, not %04o", errInsecureState, path, perm, mode)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) != os.Getuid() {
		return fmt.Errorf("%w: %s is owned by uid %d, not this user", errInsecureState, path, stat.Uid)
	}
	return nil
}

// loadOrCreatePayer is the payer's address, from the seed in payer.key,
// which it creates on first use: a fresh 32-byte Ed25519 seed from
// crypto/rand. An existing seed is never replaced, and one the plugin cannot
// read whole and trust stops it.
func loadOrCreatePayer(dir string) (string, error) {
	payer, err := loadPayer(dir)
	if !errors.Is(err, fs.ErrNotExist) {
		return payer, err
	}
	if err := createSeed(dir); err != nil {
		return "", err
	}
	return loadPayer(dir)
}

// loadPayer is the address of the existing payer seed.
func loadPayer(dir string) (string, error) {
	seed, err := readSeed(filepath.Join(dir, payerFile))
	if err != nil {
		return "", err
	}
	defer ZeroBytes(seed)
	return seedAddress(seed), nil
}

// readSeed reads the payer seed into a buffer the caller wipes.
func readSeed(path string) ([]byte, error) {
	info, err := checkStateFile(path)
	if err != nil {
		return nil, err
	}
	if info.Size() != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: %s holds %d bytes, not a %d-byte seed", errInsecureState, path, info.Size(), ed25519.SeedSize)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(file, seed); err != nil {
		ZeroBytes(seed)
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return seed, nil
}

// createSeed writes a fresh seed to a temporary file, syncs it, and links it
// into place, which fails if payer.key exists: a crash leaves either no
// payer or a whole one, never a partial file under the payer's name.
func createSeed(dir string) error {
	seed := make([]byte, ed25519.SeedSize)
	defer ZeroBytes(seed)
	// crypto/rand.Read never fails.
	_, _ = rand.Read(seed)

	tmp, err := os.CreateTemp(dir, payerFile+".new-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := writeSynced(tmp, seed); err != nil {
		return fmt.Errorf("writing the payer seed: %w", err)
	}
	if err := os.Link(tmpPath, filepath.Join(dir, payerFile)); err != nil {
		return fmt.Errorf("creating %s: %w", payerFile, err)
	}
	return syncDir(dir)
}

// writeSynced writes data to file, which CreateTemp made 0600, syncs it and
// closes it.
func writeSynced(file *os.File, data []byte) error {
	_, err := file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// seedAddress is the Algorand address of seed's Ed25519 key.
func seedAddress(seed []byte) string {
	privateKey := ed25519.NewKeyFromSeed(seed)
	defer ZeroBytes(privateKey)
	var address types.Address
	copy(address[:], privateKey.Public().(ed25519.PublicKey))
	return address.String()
}

// writeFileAtomic replaces path with data durably: a synced temporary file,
// renamed over path, then the directory synced.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := writeSynced(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// readStateJSON decodes a state file, refusing unknown fields and anything
// after the document.
func readStateJSON(path string, v any) error {
	if _, err := checkStateFile(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return fmt.Errorf("%w: %s: %v", errInsecureState, path, err)
	}
	if decoder.More() {
		return fmt.Errorf("%w: %s has data after its document", errInsecureState, path)
	}
	return nil
}
