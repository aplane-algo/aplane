// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

//go:build unix

package apdeployapp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/manager"
)

// Another host running the provider holds its state: the chat says so
// plainly, naming what to do.
func TestModelHostSaysWhenAnotherHostHoldsTheProvider(t *testing.T) {
	root := installPlugins(t, "model-zs")
	state := filepath.Join(root, "plugin-state", "model-zs")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(state, ".aplane-plugin-state.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	host, err := OpenModelHost(root)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	_, err = host.Provider().Status(t.Context())
	if !errors.Is(err, manager.ErrPluginStateInUse) ||
		!strings.Contains(err.Error(), "the model provider model-zs is in use by another apshell or apdeploy; close it, or wait") {
		t.Fatalf("Status() = %v, want the provider in use by another host", err)
	}
}
