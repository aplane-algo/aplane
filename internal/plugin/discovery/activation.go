// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package discovery

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/aplane-algo/aplane/internal/yamledit"
	"gopkg.in/yaml.v3"
)

// enabledPluginsKey is activationConfig's key in plugins.yaml.
const enabledPluginsKey = "enabled_plugins"

// Enable adds name to plugins.yaml in dataDir, creating the file if needed and
// keeping its comments and other entries. It does not look for the plugin in
// the catalog. It reports whether the file changed.
func Enable(dataDir, name string) (bool, error) {
	path, root, doc, err := loadActivation(dataDir, name)
	if err != nil {
		return false, err
	}
	seq, _, err := yamledit.EnsureSequence(root, enabledPluginsKey)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if yamledit.SequenceContains(seq, name) {
		return false, nil
	}
	// The installer writes an empty flow list, []; a block list puts each
	// plugin on its own line, as a person would write it.
	seq.Style &^= yaml.FlowStyle
	seq.Content = append(seq.Content, yamledit.StringNode(name, 0))
	if err := yamledit.WriteDocument(path, doc, 0o644); err != nil {
		return false, fmt.Errorf("write plugin activation config %s: %w", path, err)
	}
	return true, nil
}

// Disable removes name from plugins.yaml in dataDir, keeping the file's
// comments and other entries. It reports whether the file changed: false when
// name was not enabled.
func Disable(dataDir, name string) (bool, error) {
	path, root, doc, err := loadActivation(dataDir, name)
	if err != nil {
		return false, err
	}
	// loadActivation refused any value but a sequence or null, and a null has
	// no items to remove.
	seq := yamledit.MappingValue(root, enabledPluginsKey)
	if seq == nil {
		return false, nil
	}
	before := len(seq.Content)
	seq.Content = slices.DeleteFunc(seq.Content, func(item *yaml.Node) bool {
		return item.Kind == yaml.ScalarNode && item.Value == name
	})
	if len(seq.Content) == before {
		return false, nil
	}
	if err := yamledit.WriteDocument(path, doc, 0o644); err != nil {
		return false, fmt.Errorf("write plugin activation config %s: %w", path, err)
	}
	return true, nil
}

// loadActivation checks name and loads plugins.yaml in dataDir for an edit,
// refusing a file Discover would refuse.
func loadActivation(dataDir, name string) (path string, root, doc *yaml.Node, err error) {
	if dataDir == "" {
		return "", nil, nil, errors.New("no apshell data directory")
	}
	if err := validateEnabledPluginName(name); err != nil {
		return "", nil, nil, fmt.Errorf("plugin name %q: %w", name, err)
	}
	if _, err := loadEnabledPluginNames(dataDir); err != nil {
		return "", nil, nil, err
	}
	path = filepath.Join(dataDir, ActivationConfigName)
	if doc, err = yamledit.LoadDocument(path); err != nil {
		return "", nil, nil, err
	}
	if root, err = yamledit.DocumentMapping(doc); err != nil {
		return "", nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return path, root, doc, nil
}

// Enabled is the plugin names plugins.yaml in dataDir enables, in its order.
func Enabled(dataDir string) ([]string, error) {
	if dataDir == "" {
		return nil, nil
	}
	return loadEnabledPluginNames(dataDir)
}

// Available is the names of the directories in dataDir's plugins.available
// catalog, sorted, whether or not they hold a plugin that loads. A missing
// catalog has none.
func Available(dataDir string) ([]string, error) {
	if dataDir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, AvailableDirName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read plugin catalog: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}
