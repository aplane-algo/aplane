// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package discovery

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func readActivation(t *testing.T, dataDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dataDir, ActivationConfigName))
	if err != nil {
		t.Fatalf("ReadFile(%s) error = %v", ActivationConfigName, err)
	}
	return string(data)
}

func writeActivation(t *testing.T, dataDir, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dataDir, ActivationConfigName), []byte(text), 0o644); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", ActivationConfigName, err)
	}
}

func wantEnabled(t *testing.T, dataDir string, want ...string) {
	t.Helper()
	got, err := Enabled(dataDir)
	if err != nil {
		t.Fatalf("Enabled() error = %v", err)
	}
	if len(want) == 0 {
		want = []string{}
	}
	if got == nil {
		got = []string{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Enabled() = %q, want %q", got, want)
	}
}

func TestEnableKeepsTheFilesCommentsAndOtherPlugins(t *testing.T) {
	dataDir := t.TempDir()
	writeActivation(t, dataDir, "# apshell plugin activation.\nenabled_plugins:\n  - reti # staking\n")

	changed, err := Enable(dataDir, "zerosignal")
	if err != nil || !changed {
		t.Fatalf("Enable() = %v, %v; want true, nil", changed, err)
	}
	wantEnabled(t, dataDir, "reti", "zerosignal")
	text := readActivation(t, dataDir)
	for _, kept := range []string{"# apshell plugin activation.", "reti # staking"} {
		if !strings.Contains(text, kept) {
			t.Fatalf("plugins.yaml lost %q:\n%s", kept, text)
		}
	}

	changed, err = Enable(dataDir, "zerosignal")
	if err != nil || changed {
		t.Fatalf("second Enable() = %v, %v; want false, nil", changed, err)
	}
	if again := readActivation(t, dataDir); again != text {
		t.Fatalf("second Enable() rewrote plugins.yaml:\n%s", again)
	}
}

func TestEnableTurnsTheInstallersEmptyListIntoABlockList(t *testing.T) {
	dataDir := t.TempDir()
	writeActivation(t, dataDir, "enabled_plugins: []\n")

	if _, err := Enable(dataDir, "zerosignal"); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	if text := readActivation(t, dataDir); !strings.Contains(text, "enabled_plugins:\n  - zerosignal\n") {
		t.Fatalf("plugins.yaml is not a block list:\n%s", text)
	}
}

func TestEnableTreatsANullListAsEmpty(t *testing.T) {
	dataDir := t.TempDir()
	writeActivation(t, dataDir, "enabled_plugins:\n")

	if _, err := Enable(dataDir, "zerosignal"); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	wantEnabled(t, dataDir, "zerosignal")
}

func TestEnableCreatesTheFile(t *testing.T) {
	dataDir := t.TempDir()

	changed, err := Enable(dataDir, "zerosignal")
	if err != nil || !changed {
		t.Fatalf("Enable() = %v, %v; want true, nil", changed, err)
	}
	wantEnabled(t, dataDir, "zerosignal")
	info, err := os.Stat(filepath.Join(dataDir, ActivationConfigName))
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("plugins.yaml mode = %v, want 0644", info.Mode().Perm())
	}
}

func TestDisableRemovesEveryEntryForThePluginAndKeepsTheRest(t *testing.T) {
	dataDir := t.TempDir()
	writeActivation(t, dataDir, "# header\nenabled_plugins:\n  - a\n  - zerosignal\n  - b\n  - zerosignal\n")

	changed, err := Disable(dataDir, "zerosignal")
	if err != nil || !changed {
		t.Fatalf("Disable() = %v, %v; want true, nil", changed, err)
	}
	wantEnabled(t, dataDir, "a", "b")
	if text := readActivation(t, dataDir); !strings.Contains(text, "# header") {
		t.Fatalf("plugins.yaml lost its comment:\n%s", text)
	}

	changed, err = Disable(dataDir, "zerosignal")
	if err != nil || changed {
		t.Fatalf("second Disable() = %v, %v; want false, nil", changed, err)
	}
}

func TestDisableOfAPluginNotEnabledWritesNothing(t *testing.T) {
	dataDir := t.TempDir()
	changed, err := Disable(dataDir, "zerosignal")
	if err != nil || changed {
		t.Fatalf("Disable() without plugins.yaml = %v, %v; want false, nil", changed, err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, ActivationConfigName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Disable() created plugins.yaml: %v", err)
	}

	const text = "enabled_plugins: [a]\n"
	writeActivation(t, dataDir, text)
	changed, err = Disable(dataDir, "zerosignal")
	if err != nil || changed {
		t.Fatalf("Disable() = %v, %v; want false, nil", changed, err)
	}
	if got := readActivation(t, dataDir); got != text {
		t.Fatalf("Disable() rewrote plugins.yaml:\n%s", got)
	}
}

func TestActivationRefusesWhatDiscoverRefuses(t *testing.T) {
	dataDir := t.TempDir()
	for _, name := range []string{"", "..", "a/b", `a\b`} {
		if _, err := Enable(dataDir, name); err == nil {
			t.Errorf("Enable(%q) succeeded", name)
		}
		if _, err := Disable(dataDir, name); err == nil {
			t.Errorf("Disable(%q) succeeded", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, ActivationConfigName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused name created plugins.yaml: %v", err)
	}

	const text = "enabled_plugins:\n  - ../escape\n"
	writeActivation(t, dataDir, text)
	if _, err := NewWithDataDir(dataDir).Discover(); err == nil {
		t.Fatal("Discover() accepted the file, so it cannot stand for a refused one")
	}
	if _, err := Enable(dataDir, "zerosignal"); err == nil {
		t.Fatal("Enable() edited a plugins.yaml Discover refuses")
	}
	if _, err := Disable(dataDir, "../escape"); err == nil {
		t.Fatal("Disable() edited a plugins.yaml Discover refuses")
	}
	if got := readActivation(t, dataDir); got != text {
		t.Fatalf("a refused edit changed plugins.yaml:\n%s", got)
	}
}

func TestAvailableListsTheCatalogsDirectories(t *testing.T) {
	dataDir := t.TempDir()
	if got, err := Available(dataDir); err != nil || got != nil {
		t.Fatalf("Available() without a catalog = %q, %v; want nil, nil", got, err)
	}

	catalog := filepath.Join(dataDir, AvailableDirName)
	for _, dir := range []string{"zerosignal", "algokit-localnet"} {
		if err := os.MkdirAll(filepath.Join(catalog, dir), 0o755); err != nil {
			t.Fatalf("MkdirAll() error = %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(catalog, "README.md"), nil, 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := os.Symlink(filepath.Join(catalog, "zerosignal"), filepath.Join(catalog, "linked")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	got, err := Available(dataDir)
	if err != nil {
		t.Fatalf("Available() error = %v", err)
	}
	if want := []string{"algokit-localnet", "zerosignal"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Available() = %q, want %q", got, want)
	}
}

func TestLoadLoadsACatalogPluginWhetherOrNotItIsEnabled(t *testing.T) {
	dataDir := t.TempDir()
	createDiscoveryPlugin(t, filepath.Join(dataDir, AvailableDirName), "zerosignal", "zs", "zs")
	d := NewWithDataDir(dataDir)

	plugin, err := d.Load("zerosignal")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if plugin.Manifest.Name != "zerosignal" {
		t.Fatalf("Load() manifest name = %q", plugin.Manifest.Name)
	}
	if _, err := d.Load("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load(missing) error = %v, want fs.ErrNotExist", err)
	}
	// A plugin outside the catalog stays out of reach.
	createDiscoveryPlugin(t, dataDir, "outside", "out", "out")
	if _, err := d.Load("../outside"); err == nil {
		t.Fatal("Load(../outside) loaded a plugin outside the catalog")
	}
}
