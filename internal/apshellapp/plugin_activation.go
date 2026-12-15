// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
)

// ErrPluginNotInstalled is plugins enable naming no directory in the
// plugins.available catalog.
var ErrPluginNotInstalled = errors.New("plugin not installed")

// PluginActivationResult is plugins enable or plugins disable. apshell reads
// plugins.yaml only when it starts, so Loaded, what this apshell is running,
// can differ from Enabled, what the file now says.
type PluginActivationResult struct {
	// Name is the plugin's directory in the catalog, the name plugins.yaml
	// lists.
	Name    string
	Enabled bool
	// Changed says whether plugins.yaml changed: false when the plugin was
	// already in the state asked for.
	Changed bool
	Loaded  bool
	// Version is the manifest version of a plugin being enabled.
	Version string
	// Path is plugins.yaml.
	Path string
}

// EnablePlugin enables the catalog plugin name in plugins.yaml, once it loads
// and passes its integrity check. It takes effect when apshell restarts.
func (a *App) EnablePlugin(_ context.Context, name string) (*PluginActivationResult, error) {
	loaded, err := a.pluginLoaded(name)
	if err != nil {
		return nil, err
	}
	plugin, err := discovery.NewWithDataDir(a.DataDir).Load(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, a.notInstalled(name)
	}
	if err != nil {
		return nil, fmt.Errorf("plugin %s cannot be enabled: %w", name, err)
	}
	changed, err := discovery.Enable(a.DataDir, name)
	if err != nil {
		return nil, err
	}
	return &PluginActivationResult{
		Name:    name,
		Enabled: true,
		Changed: changed,
		Loaded:  loaded,
		Version: plugin.Manifest.Version,
		Path:    filepath.Join(a.DataDir, discovery.ActivationConfigName),
	}, nil
}

// DisablePlugin removes name from plugins.yaml, installed or not. A loaded
// plugin keeps running until apshell restarts.
func (a *App) DisablePlugin(_ context.Context, name string) (*PluginActivationResult, error) {
	loaded, err := a.pluginLoaded(name)
	if err != nil {
		return nil, err
	}
	changed, err := discovery.Disable(a.DataDir, name)
	if err != nil {
		return nil, err
	}
	return &PluginActivationResult{
		Name:    name,
		Changed: changed,
		Loaded:  loaded,
		Path:    filepath.Join(a.DataDir, discovery.ActivationConfigName),
	}, nil
}

// pluginLoaded reports whether this apshell loaded the catalog plugin name.
// It reads the loaded set before plugins.yaml changes, which also fixes that
// set for the session.
func (a *App) pluginLoaded(name string) (bool, error) {
	loaded, err := a.loadedPluginDirs()
	if err != nil {
		return false, err
	}
	return slices.Contains(loaded, name), nil
}

// loadedPluginDirs is the catalog directory names of the plugins this apshell
// loaded.
func (a *App) loadedPluginDirs() ([]string, error) {
	if a.Plugins == nil {
		return nil, fmt.Errorf("plugin manager not initialized")
	}
	plugins, err := a.Plugins.DiscoverPluginsCached()
	if err != nil {
		return nil, fmt.Errorf("failed to discover plugins: %w", err)
	}
	return pluginDirNames(plugins), nil
}

// pluginDirNames is the catalog directory names of plugins, the names
// plugins.yaml lists, which may differ from their manifest names.
func pluginDirNames(plugins []*discovery.Plugin) []string {
	names := make([]string, len(plugins))
	for i, plugin := range plugins {
		names[i] = filepath.Base(plugin.Dir)
	}
	return names
}

func (a *App) notInstalled(name string) error {
	catalog := filepath.Join(a.DataDir, discovery.AvailableDirName)
	installed, err := discovery.Available(a.DataDir)
	if err != nil {
		return err
	}
	if len(installed) == 0 {
		return fmt.Errorf("%w: %s is not in %s, which holds no plugins", ErrPluginNotInstalled, name, catalog)
	}
	return fmt.Errorf("%w: %s is not in %s (installed: %s)", ErrPluginNotInstalled, name, catalog, strings.Join(installed, ", "))
}

// PluginCatalogState is how the catalog and plugins.yaml differ from the
// plugins this apshell loaded. apshell reads plugins.yaml only when it starts.
type PluginCatalogState struct {
	// InstalledNotEnabled is installed in the catalog, not enabled and not loaded.
	InstalledNotEnabled []string
	// EnabledNotLoaded is enabled but not loaded: enabled since apshell started, or
	// skipped at startup because it failed to load.
	EnabledNotLoaded []string
	// LoadedNotEnabled is loaded but no longer enabled; it unloads at restart.
	LoadedNotEnabled []string
}

func (a *App) pluginCatalogState(loaded []string) (PluginCatalogState, error) {
	installed, err := discovery.Available(a.DataDir)
	if err != nil {
		return PluginCatalogState{}, err
	}
	enabled, err := discovery.Enabled(a.DataDir)
	if err != nil {
		return PluginCatalogState{}, err
	}
	var state PluginCatalogState
	for _, name := range installed {
		if !slices.Contains(enabled, name) && !slices.Contains(loaded, name) {
			state.InstalledNotEnabled = append(state.InstalledNotEnabled, name)
		}
	}
	for _, name := range enabled {
		if !slices.Contains(loaded, name) {
			state.EnabledNotLoaded = append(state.EnabledNotLoaded, name)
		}
	}
	for _, name := range loaded {
		if !slices.Contains(enabled, name) {
			state.LoadedNotEnabled = append(state.LoadedNotEnabled, name)
		}
	}
	return state, nil
}
