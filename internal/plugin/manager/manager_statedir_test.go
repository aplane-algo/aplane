// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package manager

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

func TestPluginStateDir(t *testing.T) {
	tmp := t.TempDir()
	m := &Manager{dataDir: tmp}

	dir, err := m.pluginStateDir("swap-tools")
	if err != nil {
		t.Fatalf("pluginStateDir: %v", err)
	}
	want := filepath.Join(tmp, "plugin-state", "swap-tools")
	if dir != want {
		t.Fatalf("dir = %q, want %q", dir, want)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if !info.IsDir() {
		t.Fatal("state dir is not a directory")
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("perm = %o, want 700", perm)
	}

	t.Run("empty dataDir disables persistent state", func(t *testing.T) {
		m0 := &Manager{}
		dir, err := m0.pluginStateDir("foo")
		if err != nil || dir != "" {
			t.Fatalf("want empty dir and no error; got %q, %v", dir, err)
		}
	})

	t.Run("unsafe names rejected", func(t *testing.T) {
		for _, name := range []string{"", ".", "..", "../escape", "a/b", `a\b`, "x..y"} {
			if _, err := m.pluginStateDir(name); err == nil {
				t.Errorf("name %q should be rejected", name)
			}
		}
	})
}

func TestValidPluginStateName(t *testing.T) {
	valid := []string{"swap-tools", "mithras", "a", "a_b.c", "Plugin123"}
	for _, n := range valid {
		if !validPluginStateName(n) {
			t.Errorf("%q should be valid", n)
		}
	}
	invalid := []string{"", ".", "..", "../x", "a/b", `a\b`, "x..y", "/abs"}
	for _, n := range invalid {
		if validPluginStateName(n) {
			t.Errorf("%q should be invalid", n)
		}
	}
}

func TestPluginStateLockRejectsConcurrentManagerStart(t *testing.T) {
	tmp := t.TempDir()
	m1 := &Manager{dataDir: tmp}
	stateDir, err := m1.pluginStateDir("swap-tools")
	if err != nil {
		t.Fatalf("pluginStateDir: %v", err)
	}
	lock, err := lockPluginStateDir(stateDir)
	if err != nil {
		t.Fatalf("lockPluginStateDir(first): %v", err)
	}
	defer lock.Release()

	m2 := &Manager{dataDir: tmp}
	plugin := &discovery.Plugin{
		Dir: tmp,
		Manifest: &manifest.Manifest{
			Name:       "swap-tools",
			Executable: "missing-plugin-binary",
		},
	}
	_, err = m2.startPluginInstance(plugin)
	if !errors.Is(err, ErrPluginStateInUse) {
		t.Fatalf("startPluginInstance(second) error = %v, want ErrPluginStateInUse", err)
	}
	if !strings.Contains(err.Error(), "by another apshell or apdeploy") {
		t.Fatalf("startPluginInstance(second) error = %q, want clear contention message", err.Error())
	}
}

// Another host's lock on the state directory, its flock on the lockfile,
// refuses a start as plainly as this process's own.
func TestPluginStateLockRefusesAStateAnotherHostHolds(t *testing.T) {
	tmp := t.TempDir()
	m := &Manager{dataDir: tmp}
	stateDir, err := m.pluginStateDir("zerosignal")
	if err != nil {
		t.Fatalf("pluginStateDir: %v", err)
	}
	file, err := os.OpenFile(filepath.Join(stateDir, pluginStateLockFileName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	unlock, err := tryLockPluginStateFile(file)
	if err != nil {
		t.Fatalf("lock as the other host: %v", err)
	}
	defer unlock()

	plugin := &discovery.Plugin{Dir: tmp, Manifest: &manifest.Manifest{Name: "zerosignal", Executable: "missing-plugin-binary", ModelProvider: true}}
	_, err = m.startPluginInstance(plugin)
	if !errors.Is(err, ErrPluginStateInUse) || !strings.Contains(err.Error(), "in use by another apshell or apdeploy: "+stateDir) {
		t.Fatalf("startPluginInstance() error = %v, want the state in use by another host, named", err)
	}
	unlock()
	instance, err := m.startPluginInstance(plugin)
	if errors.Is(err, ErrPluginStateInUse) {
		t.Fatalf("startPluginInstance() after the other host let go = %v", err)
	}
	if instance != nil {
		instance.Stop()
	}
}

func TestPluginStateLockReleasedByInstanceStop(t *testing.T) {
	tmp := t.TempDir()
	m := &Manager{dataDir: tmp}
	stateDir, err := m.pluginStateDir("swap-tools")
	if err != nil {
		t.Fatalf("pluginStateDir: %v", err)
	}
	lock, err := lockPluginStateDir(stateDir)
	if err != nil {
		t.Fatalf("lockPluginStateDir(first): %v", err)
	}

	instance := &Instance{stateLock: lock}
	instance.Stop()

	lock2, err := lockPluginStateDir(stateDir)
	if err != nil {
		t.Fatalf("lockPluginStateDir(after stop): %v", err)
	}
	lock2.Release()
}
