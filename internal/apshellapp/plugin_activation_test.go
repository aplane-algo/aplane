// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/integrity"
	"github.com/aplane-algo/aplane/internal/plugin/manager"
)

// installCatalogPlugin puts a plugin named name, with the command of the same
// name, in dataDir's catalog. A tampered plugin fails its integrity check.
func installCatalogPlugin(t *testing.T, dataDir, name string, tampered bool) {
	t.Helper()
	dir := filepath.Join(dataDir, discovery.AvailableDirName, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	exec := name + ".sh"
	if err := os.WriteFile(filepath.Join(dir, exec), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	manifestJSON := `{"name": "` + name + `", "version": "1.2.0", "description": "test plugin", "executable": "` + exec +
		`", "commands": [{"name": "` + name + `", "description": "cmd"}], "manifest_format": "2.0"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifestJSON), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	checksums, err := integrity.GenerateChecksums(dir, []string{"manifest.json", exec})
	if err != nil {
		t.Fatalf("GenerateChecksums() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(checksums), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if tampered {
		if err := os.WriteFile(filepath.Join(dir, exec), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}
}

// startedApp is an App as apshell starts it on dataDir: plugins.yaml read
// once, its plugins loaded.
func startedApp(t *testing.T, dataDir string, enabled ...string) *App {
	t.Helper()
	if len(enabled) > 0 {
		text := "enabled_plugins:\n  - " + strings.Join(enabled, "\n  - ") + "\n"
		if err := os.WriteFile(filepath.Join(dataDir, discovery.ActivationConfigName), []byte(text), 0o644); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
	}
	app := &App{DataDir: dataDir, Plugins: manager.NewManagerWithDataDir(dataDir)}
	if _, err := app.Plugins.DiscoverPluginsCached(); err != nil {
		t.Fatalf("DiscoverPluginsCached() error = %v", err)
	}
	return app
}

func pluginsList(t *testing.T, app *App) *PluginsCommandResult {
	t.Helper()
	result, err := app.PluginsInfo(context.Background(), nil)
	if err != nil {
		t.Fatalf("PluginsInfo() error = %v", err)
	}
	return result
}

func TestEnablePluginEnablesAnInstalledPluginForTheNextStart(t *testing.T) {
	dataDir := t.TempDir()
	installCatalogPlugin(t, dataDir, "zerosignal", false)
	installCatalogPlugin(t, dataDir, "algokit-localnet", false)
	app := startedApp(t, dataDir)

	if got := pluginsList(t, app).Catalog; !reflect.DeepEqual(got, PluginCatalogState{
		InstalledNotEnabled: []string{"algokit-localnet", "zerosignal"},
	}) {
		t.Fatalf("catalog before enabling = %+v", got)
	}

	result, err := app.EnablePlugin(context.Background(), "zerosignal")
	if err != nil {
		t.Fatalf("EnablePlugin() error = %v", err)
	}
	want := PluginActivationResult{
		Name: "zerosignal", Enabled: true, Changed: true, Version: "1.2.0",
		Path: filepath.Join(dataDir, discovery.ActivationConfigName),
	}
	if *result != want {
		t.Fatalf("EnablePlugin() = %+v, want %+v", *result, want)
	}

	list := pluginsList(t, app)
	if len(list.Plugins) != 0 {
		t.Fatalf("an enabled plugin loaded before apshell restarted: %+v", list.Plugins)
	}
	if !reflect.DeepEqual(list.Catalog, PluginCatalogState{
		InstalledNotEnabled: []string{"algokit-localnet"},
		EnabledNotLoaded:    []string{"zerosignal"},
	}) {
		t.Fatalf("catalog after enabling = %+v", list.Catalog)
	}

	again, err := app.EnablePlugin(context.Background(), "zerosignal")
	if err != nil || again.Changed || !again.Enabled {
		t.Fatalf("second EnablePlugin() = %+v, %v; want enabled and unchanged", again, err)
	}

	restarted := startedApp(t, dataDir)
	if list := pluginsList(t, restarted); len(list.Plugins) != 1 || list.Plugins[0].Name != "zerosignal" {
		t.Fatalf("after a restart, loaded = %+v, want zerosignal", list.Plugins)
	}
}

func TestEnablePluginRefusesAPluginNotInstalled(t *testing.T) {
	dataDir := t.TempDir()
	installCatalogPlugin(t, dataDir, "zerosignal", false)
	app := startedApp(t, dataDir)

	_, err := app.EnablePlugin(context.Background(), "zerosignl")
	if !errors.Is(err, ErrPluginNotInstalled) {
		t.Fatalf("EnablePlugin() error = %v, want ErrPluginNotInstalled", err)
	}
	if !strings.Contains(err.Error(), "installed: zerosignal") {
		t.Fatalf("EnablePlugin() error = %v, want the installed plugins named", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, discovery.ActivationConfigName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused enable wrote plugins.yaml: %v", err)
	}
}

func TestEnablePluginRefusesAPluginThatFailsItsIntegrityCheck(t *testing.T) {
	dataDir := t.TempDir()
	installCatalogPlugin(t, dataDir, "zerosignal", true)
	app := startedApp(t, dataDir)

	_, err := app.EnablePlugin(context.Background(), "zerosignal")
	if err == nil || errors.Is(err, ErrPluginNotInstalled) || !strings.Contains(err.Error(), "integrity check failed") {
		t.Fatalf("EnablePlugin() error = %v, want the integrity failure", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, discovery.ActivationConfigName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused enable wrote plugins.yaml: %v", err)
	}
}

func TestDisablePluginKeepsALoadedPluginUntilTheNextStart(t *testing.T) {
	dataDir := t.TempDir()
	installCatalogPlugin(t, dataDir, "zerosignal", false)
	app := startedApp(t, dataDir, "zerosignal")

	result, err := app.DisablePlugin(context.Background(), "zerosignal")
	if err != nil {
		t.Fatalf("DisablePlugin() error = %v", err)
	}
	if result.Enabled || !result.Changed || !result.Loaded {
		t.Fatalf("DisablePlugin() = %+v, want disabled, changed and still loaded", result)
	}
	list := pluginsList(t, app)
	if len(list.Plugins) != 1 {
		t.Fatalf("a disabled plugin unloaded before apshell restarted: %+v", list.Plugins)
	}
	if !reflect.DeepEqual(list.Catalog, PluginCatalogState{LoadedNotEnabled: []string{"zerosignal"}}) {
		t.Fatalf("catalog after disabling = %+v", list.Catalog)
	}

	again, err := app.DisablePlugin(context.Background(), "zerosignal")
	if err != nil || again.Changed {
		t.Fatalf("second DisablePlugin() = %+v, %v; want unchanged", again, err)
	}
	enabled, err := app.EnablePlugin(context.Background(), "zerosignal")
	if err != nil || !enabled.Changed || !enabled.Loaded {
		t.Fatalf("EnablePlugin() after disabling = %+v, %v; want changed and loaded", enabled, err)
	}
}

func TestDisablePluginRemovesAPluginNoLongerInstalled(t *testing.T) {
	dataDir := t.TempDir()
	app := startedApp(t, dataDir, "removed")

	if got := pluginsList(t, app).Catalog; !reflect.DeepEqual(got, PluginCatalogState{EnabledNotLoaded: []string{"removed"}}) {
		t.Fatalf("catalog = %+v, want the missing plugin enabled and not loaded", got)
	}
	result, err := app.DisablePlugin(context.Background(), "removed")
	if err != nil || !result.Changed || result.Loaded {
		t.Fatalf("DisablePlugin() = %+v, %v; want changed and not loaded", result, err)
	}
}
