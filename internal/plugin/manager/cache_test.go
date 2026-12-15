// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package manager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
)

// With no plugin loaded, a later change to plugins.yaml must wait for the next
// start, as it does when some are.
func TestAnEmptyPluginSetIsReadOnceASession(t *testing.T) {
	dataDir := t.TempDir()
	m := NewManagerWithDataDir(dataDir)
	plugins, err := m.DiscoverPluginsCached()
	if err != nil || len(plugins) != 0 {
		t.Fatalf("DiscoverPluginsCached() = %d plugins, %v; want none", len(plugins), err)
	}

	// A file Discover would refuse shows whether it is read again.
	path := filepath.Join(dataDir, discovery.ActivationConfigName)
	if err := os.WriteFile(path, []byte("enabled_plugins:\n  - ../escape\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	plugins, err = m.DiscoverPluginsCached()
	if err != nil || len(plugins) != 0 {
		t.Fatalf("second DiscoverPluginsCached() = %d plugins, %v; want the cached empty set", len(plugins), err)
	}
}
