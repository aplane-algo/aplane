// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceFileCreatesAFileWithTheMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "plugins.yaml")
	if err := ReplaceFile(path, []byte("new\n"), 0o644); err != nil {
		t.Fatalf("ReplaceFile() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, want 0644", info.Mode().Perm())
	}
}

func TestReplaceFileKeepsANarrowerMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := ReplaceFile(path, []byte("new\n"), 0o644); err != nil {
		t.Fatalf("ReplaceFile() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new\n" {
		t.Fatalf("ReadFile() = %q, %v; want the new content", data, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want the existing 0600", info.Mode().Perm())
	}
}

func TestReplaceFileRefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("old\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	link := filepath.Join(dir, "plugins.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	if err := ReplaceFile(link, []byte("new\n"), 0o644); err == nil {
		t.Fatal("ReplaceFile() replaced a symlink")
	}
	if data, _ := os.ReadFile(target); string(data) != "old\n" {
		t.Fatalf("symlink target = %q, want it unchanged", data)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("directory holds %d entries, want the target and the link only", len(entries))
	}
}
