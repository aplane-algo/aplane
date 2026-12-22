// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/integrity"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
)

// installPlugins writes plugins to a client data root, checksummed, and
// enables them: each a model provider when its name starts with "model".
func installPlugins(t *testing.T, names ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range names {
		dir := filepath.Join(root, "plugins.available", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "plugin.sh"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		manifest := fmt.Sprintf(`{"name": %q, "version": "1.0.0", "description": "test", "executable": "./plugin.sh",
 "model_provider": %t, "commands": [{"name": %q, "description": "x", "usage": %q}], "timeout": 10, "manifest_format": "2.0"}`,
			name, strings.HasPrefix(name, "model"), name, name)
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		checksums, err := integrity.GenerateChecksums(dir, []string{"manifest.json", "plugin.sh"})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(checksums), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	activation := "enabled_plugins:\n"
	for _, name := range names {
		activation += "  - " + name + "\n"
	}
	if err := os.WriteFile(filepath.Join(root, "plugins.yaml"), []byte(activation), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// The host takes the first enabled model provider, and starts no other
// plugin: asking the provider starts the provider alone.
func TestModelHostRunsTheModelProviderOnly(t *testing.T) {
	if _, err := OpenModelHost(""); !errors.Is(err, errNoClientData) {
		t.Fatalf("OpenModelHost(\"\") = %v", err)
	}
	if _, err := OpenModelHost(installPlugins(t, "swap")); !errors.Is(err, modelask.ErrNoProvider) {
		t.Fatalf("OpenModelHost() without a provider = %v", err)
	}
	if host, err := OpenModelHost(installPlugins(t, "model-b", "swap", "model-a")); err != nil || host.Name != "model-b" || !slices.Equal(host.PassedOver, []string{"model-a"}) {
		t.Fatalf("OpenModelHost() with two providers = %+v, %v, want model-b, the first in plugins.yaml", host, err)
	}

	// A provider that fails to load is skipped, and the next one is used.
	root := installPlugins(t, "model-broken", "model-next")
	if err := os.WriteFile(filepath.Join(root, "plugins.available", "model-broken", "plugin.sh"), []byte("#!/bin/sh\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if host, err := OpenModelHost(root); err != nil || host.Name != "model-next" || len(host.PassedOver) != 0 {
		t.Fatalf("OpenModelHost() with the first provider broken = %+v, %v, want model-next", host, err)
	}

	root = installPlugins(t, "swap", "model-zs", "tinyman")
	plugins := manager.NewManagerWithDataDir(root)
	var started []string
	plugins.SetTestHooks(manager.TestHooks{StartPluginInstance: func(plugin *discovery.Plugin) (*manager.Instance, error) {
		started = append(started, plugin.Manifest.Name)
		return nil, errors.New("not started in this test")
	}})
	host, err := openModelHost(plugins, root)
	if err != nil || host.Name != "model-zs" {
		t.Fatalf("openModelHost() = %+v, %v", host, err)
	}
	defer host.Close()
	provider := host.Provider()
	if _, err := provider.Status(t.Context()); err == nil {
		t.Fatal("Status() of a provider that did not start = nil")
	}
	if _, err := provider.Complete(t.Context(), jsonrpc.CompleteParams{}); err == nil {
		t.Fatal("Complete() of a provider that did not start = nil")
	}
	if !slices.Equal(started, []string{"model-zs", "model-zs"}) {
		t.Fatalf("started %q, want the provider alone", started)
	}
}
