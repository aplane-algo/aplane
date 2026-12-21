// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

//go:build unix

package apdeployapp

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWorkspaceRefusesAFIFO(t *testing.T) {
	ws, dir := newWorkspace(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ws.readFile("fifo.json", 100)
	requireWorkspaceRefusal(t, err)
}

// A file swapped after its check is refused, and a FIFO swapped in does not
// hold the run waiting for a writer.
func TestWorkspaceRefusesAFileSwappedAfterItsCheck(t *testing.T) {
	ws, dir := newWorkspace(t)
	path := filepath.Join(dir, "a.json")
	for name, swap := range map[string]func() error{
		"another file": func() error { return os.WriteFile(path, []byte("other"), 0o600) },
		"a FIFO":       func() error { return syscall.Mkfifo(path, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			_ = os.Remove(path)
			writeFile(t, path, "checked")
			info, err := ws.lstatComponents("a.json", "a.json")
			if err != nil {
				t.Fatal(err)
			}
			// Moved, not removed: a new file could take its inode.
			if err := os.Rename(path, filepath.Join(dir, "moved")); err != nil {
				t.Fatal(err)
			}
			if err := swap(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := ws.openChecked("a.json", "a.json", info)
				done <- err
			}()
			select {
			case err := <-done:
				requireWorkspaceRefusal(t, err)
			case <-time.After(10 * time.Second):
				t.Fatal("the open blocks")
			}
		})
	}
}
