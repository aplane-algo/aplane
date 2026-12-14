// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// newStateDir is a 0700 state directory whose host lock the test holds, as
// the host does while the plugin runs.
func newStateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "zerosignal")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	holdHostLock(t, dir)
	return dir
}

func holdHostLock(t *testing.T, dir string) {
	t.Helper()
	file, err := os.OpenFile(filepath.Join(dir, hostLockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFirstOpenCreatesThePayerAndItsSettings(t *testing.T) {
	dir := newStateDir(t)
	state, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(filepath.Join(dir, payerFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != 0o600 || info.Size() != 32 {
		t.Fatalf("payer.key: mode %v, %d bytes; want 0600, 32 bytes", info.Mode(), info.Size())
	}
	if _, err := types.DecodeAddress(state.settings.Payer); err != nil {
		t.Fatalf("payer %q: %v", state.settings.Payer, err)
	}
	if want := defaultSettings(state.settings.Payer); state.settings != want {
		t.Fatalf("settings %+v, want the defaults %+v", state.settings, want)
	}
	if info, err := os.Lstat(filepath.Join(dir, settingsFile)); err != nil || info.Mode() != 0o600 {
		t.Fatalf("settings.json: %v, %v; want mode 0600", info, err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*.new-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}

	again, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.settings != state.settings {
		t.Fatalf("reopened settings %+v, want %+v", again.settings, state.settings)
	}
}

func TestEachStateDirectoryGetsItsOwnPayer(t *testing.T) {
	first, err := openState(newStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	second, err := openState(newStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if first.settings.Payer == second.settings.Payer {
		t.Fatal("two state directories made the same payer")
	}
}

func TestAPartialFirstStartKeepsTheSeed(t *testing.T) {
	dir := newStateDir(t)
	payer, err := loadOrCreatePayer(dir)
	if err != nil {
		t.Fatal(err)
	}
	seed := readFile(t, filepath.Join(dir, payerFile))

	state, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if state.settings.Payer != payer {
		t.Fatalf("payer %s, want the existing %s", state.settings.Payer, payer)
	}
	if !bytes.Equal(readFile(t, filepath.Join(dir, payerFile)), seed) {
		t.Fatal("the existing seed was replaced")
	}
}

func TestAnExistingSeedIsNeverReplaced(t *testing.T) {
	dir := newStateDir(t)
	if _, err := loadOrCreatePayer(dir); err != nil {
		t.Fatal(err)
	}
	seed := readFile(t, filepath.Join(dir, payerFile))
	if err := createSeed(dir); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("createSeed over an existing payer: %v, want ErrExist", err)
	}
	if !bytes.Equal(readFile(t, filepath.Join(dir, payerFile)), seed) {
		t.Fatal("the seed changed")
	}
}

func TestAMissingSeedIsNotReplaced(t *testing.T) {
	dir := newStateDir(t)
	if _, err := openState(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, payerFile)); err != nil {
		t.Fatal(err)
	}
	_, err := openState(dir)
	if err == nil || !strings.Contains(err.Error(), "restore it from your backup") {
		t.Fatalf("open without payer.key: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, payerFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a new payer.key was made: %v", err)
	}
}

func TestOpenRefusesStateItCannotTrust(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) string
	}{
		{"a group-readable directory", func(t *testing.T, dir string) string {
			mustChmod(t, dir, 0o750)
			return dir
		}},
		{"a linked directory", func(t *testing.T, dir string) string {
			link := filepath.Join(filepath.Dir(dir), "link")
			if err := os.Symlink(dir, link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{"a readable seed", func(t *testing.T, dir string) string {
			mustChmod(t, filepath.Join(dir, payerFile), 0o644)
			return dir
		}},
		{"a linked seed", func(t *testing.T, dir string) string {
			payer := filepath.Join(dir, payerFile)
			moved := filepath.Join(dir, "elsewhere")
			if err := os.Rename(payer, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, payer); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"a short seed", func(t *testing.T, dir string) string {
			if err := os.Truncate(filepath.Join(dir, payerFile), 31); err != nil {
				t.Fatal(err)
			}
			return dir
		}},
		{"a readable settings file", func(t *testing.T, dir string) string {
			mustChmod(t, filepath.Join(dir, settingsFile), 0o644)
			return dir
		}},
		{"settings with an unknown field", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["endpoint"] = "https://example.invalid" })
			return dir
		}},
		{"settings naming another payer", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["payer"] = types.ZeroAddress.String() })
			return dir
		}},
		{"settings with another deployment", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["deployment"] = "localnet" })
			return dir
		}},
		{"settings with another schema", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["schema_version"] = 2 })
			return dir
		}},
		{"a per-ask cap above the daily cap", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["per_ask_limit"] = 6_000_000 })
			return dir
		}},
		{"a zero cap", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["daily_limit"] = 0 })
			return dir
		}},
		{"an empty model", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["model"] = "" })
			return dir
		}},
		{"revision zero", func(t *testing.T, dir string) string {
			editJSONFile(t, filepath.Join(dir, settingsFile), func(m map[string]any) { m["revision"] = 0 })
			return dir
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := newStateDir(t)
			if _, err := openState(dir); err != nil {
				t.Fatal(err)
			}
			if _, err := openState(tc.setup(t, dir)); !errors.Is(err, errInsecureState) {
				t.Fatalf("open: %v, want errInsecureState", err)
			}
		})
	}
}

func TestOpenRefusesToRunWithoutTheHostLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zerosignal")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := openState(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("open with no lock file: %v, want ErrNotExist", err)
	}
	if err := os.WriteFile(filepath.Join(dir, hostLockFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openState(dir); !errors.Is(err, errInsecureState) {
		t.Fatalf("open with the lock free: %v, want errInsecureState", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, payerFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a payer was made without the lock: %v", err)
	}
}

func TestOpenNeedsTheHostsStateDirectory(t *testing.T) {
	if _, err := openState(""); err == nil || !strings.Contains(err.Error(), stateDirEnv) {
		t.Fatalf("open with no directory: %v", err)
	}
}

func mustChmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// editJSONFile rewrites a state file through a generic map, keeping its
// mode, so a test can write what the plugin never would.
func editJSONFile(t *testing.T, path string, edit func(map[string]any)) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(readFile(t, path), &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A directory another user owns is refused even with the right mode. Making
// one needs root, so this uses /root where it is root's 0700 directory.
func TestOpenRefusesADirectoryAnotherUserOwns(t *testing.T) {
	info, err := os.Lstat("/root")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || os.Getuid() == 0 {
		t.Skip("needs /root as another user's 0700 directory")
	}
	if err := checkStateDir("/root"); !errors.Is(err, errInsecureState) || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("check /root: %v", err)
	}
}
