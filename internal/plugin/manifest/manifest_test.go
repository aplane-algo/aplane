// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package manifest

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestValidate(t *testing.T) {
	tests := []struct {
		name     string
		manifest Manifest
		wantErr  bool
		errMsg   string
	}{
		{
			name: "valid minimal manifest",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands: []Command{
					{Name: "test", Description: "Test command"},
				},
			},
			wantErr: false,
		},
		{
			name: "valid full manifest",
			manifest: Manifest{
				Name:           "test-plugin",
				Version:        "1.0.0",
				Description:    "A test plugin",
				Author:         "Test Author",
				Executable:     "test-plugin",
				Args:           []string{"--mode", "production"},
				Commands:       []Command{{Name: "cmd1", Description: "Command 1"}},
				Networks:       []string{"testnet", "mainnet"},
				Env:            []string{"MY_PLUGIN_URL", "_MY_OPT_2"},
				Timeout:        60,
				ManifestFormat: "2.0",
			},
			wantErr: false,
		},
		{
			name: "invalid env name",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{{Name: "test", Description: "Test"}},
				Env:         []string{"BAD=NAME"},
			},
			wantErr: true,
			errMsg:  "invalid environment variable name",
		},
		{
			name: "duplicate env name",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{{Name: "test", Description: "Test"}},
				Env:         []string{"FOO", "FOO"},
			},
			wantErr: true,
			errMsg:  "duplicate environment variable name",
		},
		{
			name: "valid manifest format",
			manifest: Manifest{
				Name:           "test-plugin",
				Version:        "1.0.0",
				Description:    "A test plugin",
				Executable:     "test-plugin",
				Commands:       []Command{{Name: "test", Description: "Test"}},
				ManifestFormat: "2.0",
			},
			wantErr: false,
		},
		{
			name: "missing name",
			manifest: Manifest{
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{{Name: "test", Description: "Test"}},
			},
			wantErr: true,
			errMsg:  "name is required",
		},
		{
			name: "missing version",
			manifest: Manifest{
				Name:        "test-plugin",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{{Name: "test", Description: "Test"}},
			},
			wantErr: true,
			errMsg:  "version is required",
		},
		{
			name: "missing description",
			manifest: Manifest{
				Name:       "test-plugin",
				Version:    "1.0.0",
				Executable: "test-plugin",
				Commands:   []Command{{Name: "test", Description: "Test"}},
			},
			wantErr: true,
			errMsg:  "description is required",
		},
		{
			name: "missing executable",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Commands:    []Command{{Name: "test", Description: "Test"}},
			},
			wantErr: true,
			errMsg:  "executable is required",
		},
		{
			name: "no commands",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{},
			},
			wantErr: true,
			errMsg:  "at least one command is required",
		},
		{
			name: "command missing name",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{{Name: "", Description: "Test"}},
			},
			wantErr: true,
			errMsg:  "command[0]: name is required",
		},
		{
			name: "command missing description",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{{Name: "test", Description: ""}},
			},
			wantErr: true,
			errMsg:  "command[0]: description is required",
		},
		{
			name: "retired manifest format",
			manifest: Manifest{
				Name:           "test-plugin",
				Version:        "1.0.0",
				Description:    "A test plugin",
				Executable:     "test-plugin",
				Commands:       []Command{{Name: "test", Description: "Test"}},
				ManifestFormat: "1.0",
			},
			wantErr: true,
			errMsg:  `unsupported manifest_format "1.0"`,
		},
		{
			name: "negative timeout",
			manifest: Manifest{
				Name:        "test-plugin",
				Version:     "1.0.0",
				Description: "A test plugin",
				Executable:  "test-plugin",
				Commands:    []Command{{Name: "test", Description: "Test"}},
				Timeout:     -1,
			},
			wantErr: true,
			errMsg:  "timeout must be non-negative",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.manifest.Validate()

			if tt.wantErr {
				if err == nil {
					t.Error("expected error but got none")
					return
				}
				if tt.errMsg != "" && !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("error = %q, want containing %q", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}

func TestManifestValidateDefaults(t *testing.T) {
	m := Manifest{
		Name:        "test-plugin",
		Version:     "1.0.0",
		Description: "A test plugin",
		Executable:  "test-plugin",
		Commands:    []Command{{Name: "test", Description: "Test"}},
		// No Timeout or ManifestFormat set
	}

	err := m.Validate()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Check defaults were applied
	if m.Timeout != 30 {
		t.Errorf("Timeout = %d, want 30 (default)", m.Timeout)
	}
	if m.ManifestFormat != "2.0" {
		t.Errorf("ManifestFormat = %q, want %q (default)", m.ManifestFormat, "2.0")
	}
}

func TestManifestSupportsNetwork(t *testing.T) {
	tests := []struct {
		name     string
		networks []string
		query    string
		want     bool
	}{
		{
			name:     "no restriction supports all",
			networks: nil,
			query:    "testnet",
			want:     true,
		},
		{
			name:     "empty networks supports all",
			networks: []string{},
			query:    "mainnet",
			want:     true,
		},
		{
			name:     "explicit support",
			networks: []string{"testnet", "mainnet"},
			query:    "testnet",
			want:     true,
		},
		{
			name:     "not supported",
			networks: []string{"testnet"},
			query:    "mainnet",
			want:     false,
		},
		{
			name:     "betanet not in list",
			networks: []string{"testnet", "mainnet"},
			query:    "betanet",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Manifest{Networks: tt.networks}
			if got := m.SupportsNetwork(tt.query); got != tt.want {
				t.Errorf("SupportsNetwork(%q) = %v, want %v", tt.query, got, tt.want)
			}
		})
	}
}

func TestManifestFindCommand(t *testing.T) {
	m := &Manifest{
		Commands: []Command{
			{Name: "cmd1", Description: "Command 1"},
			{Name: "cmd2", Description: "Command 2"},
			{Name: "cmd3", Description: "Command 3"},
		},
	}

	tests := []struct {
		name      string
		cmdName   string
		wantFound bool
		wantDesc  string
	}{
		{"find first", "cmd1", true, "Command 1"},
		{"find middle", "cmd2", true, "Command 2"},
		{"find last", "cmd3", true, "Command 3"},
		{"not found", "cmd4", false, ""},
		{"empty name", "", false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := m.FindCommand(tt.cmdName)

			if tt.wantFound {
				if cmd == nil {
					t.Error("expected to find command but got nil")
					return
				}
				if cmd.Description != tt.wantDesc {
					t.Errorf("Description = %q, want %q", cmd.Description, tt.wantDesc)
				}
			} else {
				if cmd != nil {
					t.Errorf("expected nil but got command: %+v", cmd)
				}
			}
		})
	}
}

func TestManifestGetExecutablePath(t *testing.T) {
	// Create temp directory for testing
	tmpDir := t.TempDir()

	// Create a fake executable in the temp dir
	localExec := filepath.Join(tmpDir, "local-plugin")
	if err := os.WriteFile(localExec, []byte("#!/bin/sh\necho test"), 0755); err != nil {
		t.Fatalf("failed to create test executable: %v", err)
	}

	tests := []struct {
		name       string
		executable string
		pluginDir  string
		wantPath   string
		checkExact bool
	}{
		{
			name:       "absolute path unchanged",
			executable: "/usr/bin/test",
			pluginDir:  tmpDir,
			wantPath:   "/usr/bin/test",
			checkExact: true,
		},
		{
			name:       "relative path found locally",
			executable: "local-plugin",
			pluginDir:  tmpDir,
			wantPath:   localExec,
			checkExact: true,
		},
		{
			name:       "relative path not found falls back to local",
			executable: "nonexistent-plugin",
			pluginDir:  tmpDir,
			wantPath:   filepath.Join(tmpDir, "nonexistent-plugin"),
			checkExact: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Manifest{Executable: tt.executable}
			got := m.GetExecutablePath(tt.pluginDir)

			if tt.checkExact && got != tt.wantPath {
				t.Errorf("GetExecutablePath() = %q, want %q", got, tt.wantPath)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	// Create temp directory
	tmpDir := t.TempDir()

	tests := []struct {
		name     string
		content  string
		wantErr  bool
		errMsg   string
		validate func(*testing.T, *Manifest)
	}{
		{
			name: "valid manifest",
			content: `{
				"name": "test-plugin",
				"version": "1.0.0",
				"description": "A test plugin",
				"executable": "test-plugin",
				"commands": [{"name": "test", "description": "Test command"}]
			}`,
			wantErr: false,
			validate: func(t *testing.T, m *Manifest) {
				if m.Name != "test-plugin" {
					t.Errorf("Name = %q, want %q", m.Name, "test-plugin")
				}
				if len(m.Commands) != 1 {
					t.Errorf("len(Commands) = %d, want 1", len(m.Commands))
				}
			},
		},
		{
			name:    "invalid json",
			content: `{invalid json`,
			wantErr: true,
			errMsg:  "failed to parse manifest",
		},
		{
			name: "missing required field",
			content: `{
				"version": "1.0.0",
				"description": "No name",
				"executable": "test",
				"commands": [{"name": "test", "description": "Test"}]
			}`,
			wantErr: true,
			errMsg:  "name is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Write manifest file
			manifestPath := filepath.Join(tmpDir, tt.name+".json")
			if err := os.WriteFile(manifestPath, []byte(tt.content), 0644); err != nil {
				t.Fatalf("failed to write test manifest: %v", err)
			}

			m, err := load(manifestPath)

			if tt.wantErr {
				if err == nil {
					t.Error("expected error but got none")
					return
				}
				if tt.errMsg != "" && !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("error = %q, want containing %q", err.Error(), tt.errMsg)
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if tt.validate != nil {
				tt.validate(t, m)
			}
		})
	}
}

func TestLoadNonexistent(t *testing.T) {
	_, err := load("/nonexistent/path/manifest.json")
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
	if !strings.Contains(err.Error(), "failed to read manifest") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadFromDir(t *testing.T) {
	// Create temp directory with manifest
	tmpDir := t.TempDir()
	manifestContent := `{
		"name": "dir-plugin",
		"version": "1.0.0",
		"description": "Plugin loaded from directory",
		"executable": "plugin",
		"commands": [{"name": "test", "description": "Test"}]
	}`

	manifestPath := filepath.Join(tmpDir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(manifestContent), 0644); err != nil {
		t.Fatalf("failed to write manifest: %v", err)
	}

	m, err := LoadFromDir(tmpDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if m.Name != "dir-plugin" {
		t.Errorf("Name = %q, want %q", m.Name, "dir-plugin")
	}
}

func TestCommandFields(t *testing.T) {
	// Test that all command fields are preserved
	m := &Manifest{
		Name:        "test",
		Version:     "1.0",
		Description: "Test",
		Executable:  "test",
		Commands: []Command{
			{
				Name:        "complex-cmd",
				Description: "A complex command",
				Usage:       "complex-cmd <arg1> [arg2]",
				Examples:    []string{"complex-cmd foo", "complex-cmd foo bar"},
			},
		},
	}

	if err := m.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	cmd := m.FindCommand("complex-cmd")
	switch {
	case cmd == nil:
		t.Fatal("command not found")
	case cmd.Usage != "complex-cmd <arg1> [arg2]":
		t.Errorf("Usage = %q, want %q", cmd.Usage, "complex-cmd <arg1> [arg2]")
	case len(cmd.Examples) != 2:
		t.Errorf("len(Examples) = %d, want 2", len(cmd.Examples))
	}
}

// Manifest decoding is strict at every level: a field the schema does not
// have is refused, as is content after the manifest object.
func TestLoadRefusesUnknownFieldsAndTrailingContent(t *testing.T) {
	for name, tt := range map[string]struct{ content, want string }{
		"top level": {`{"name": "p", "version": "1", "description": "d", "executable": "p", "homepage": "https://x",
			"commands": [{"name": "c", "description": "c"}]}`, `failed to parse manifest: json: unknown field "homepage"`},
		"command": {`{"name": "p", "version": "1", "description": "d", "executable": "p",
			"commands": [{"name": "c", "description": "c", "category": "defi"}]}`, `failed to parse manifest: json: unknown field "category"`},
		"arg spec": {`{"name": "p", "version": "1", "description": "d", "executable": "p",
			"commands": [{"name": "c", "description": "c", "arg_specs": [{"type": "number", "hint": "x"}]}]}`, `failed to parse manifest: json: unknown field "hint"`},
		"branch condition": {`{"name": "p", "version": "1", "description": "d", "executable": "p",
			"commands": [{"name": "c", "description": "c", "arg_specs": [{"branches": [{"when": {"arg": 0, "matches": "", "not": true}, "specs": [{"type": "number"}]}]}]}]}`, `failed to parse manifest: json: unknown field "not"`},
		"second object": {`{"name": "p", "version": "1", "description": "d", "executable": "p",
			"commands": [{"name": "c", "description": "c"}]} {}`, "failed to parse manifest: unexpected content after the manifest object"},
		"garbage after the object": {`{"name": "p", "version": "1", "description": "d", "executable": "p",
			"commands": [{"name": "c", "description": "c"}]} x`, "failed to parse manifest: unexpected content after the manifest object"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(tt.content+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := LoadFromDir(dir)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("LoadFromDir() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// argSpecManifest is a valid manifest whose one command has the given
// arg_specs JSON.
func argSpecManifest(argSpecs string) string {
	return `{
		"name": "branchy",
		"version": "1.0.0",
		"description": "Plugin with branching arg_specs",
		"executable": "plugin",
		"commands": [{"name": "branchy", "description": "Test", "arg_specs": ` + argSpecs + `}]
	}`
}

func TestLoadRefusesArgSpecsTheInterpretersCannotRead(t *testing.T) {
	tests := []struct {
		name     string
		argSpecs string
		want     string
	}{
		{
			name:     "negative branch index",
			argSpecs: `[{"type": "keyword", "values": ["a"]}, {"branches": [{"when": {"arg": -1, "matches": "^a$"}, "specs": [{"type": "address"}]}]}]`,
			want:     `command[0] "branchy": arg_specs[1].branches[0]: when.arg is -1`,
		},
		{
			name:     "branch without specs",
			argSpecs: `[{"type": "keyword", "values": ["a"]}, {"branches": [{"when": {"arg": 0, "matches": "^a$"}, "specs": []}]}]`,
			want:     "arg_specs[1].branches[0]: specs is empty",
		},
		{
			name:     "branch with specs omitted",
			argSpecs: `[{"branches": [{"when": {"arg": 0, "matches": "^a$"}}]}]`,
			want:     "arg_specs[0].branches[0]: specs is empty",
		},
		{
			name:     "pattern that does not compile",
			argSpecs: `[{"type": "keyword", "values": ["a"]}, {"branches": [{"when": {"arg": 0, "matches": "(a"}, "specs": [{"type": "address"}]}]}]`,
			want:     "arg_specs[1].branches[0]: when.matches does not compile",
		},
		{
			name: "negative index in a nested branch",
			argSpecs: `[{"type": "keyword", "values": ["a"]}, {"branches": [{"when": {"arg": 0, "matches": "^a$"}, "specs": [
				{"type": "keyword", "values": ["b"]},
				{"branches": [{"when": {"arg": -2, "matches": "^b$"}, "specs": [{"type": "address"}]}]}
			]}]}]`,
			want: "arg_specs[1].branches[0].specs[1].branches[0]: when.arg is -2",
		},
		{
			name: "empty nested branch",
			argSpecs: `[{"branches": [{"when": {"arg": 0, "matches": "^a$"}, "specs": [
				{"branches": [{"when": {"arg": 0, "matches": "^a$"}, "specs": [{"type": "number"}]}, {"when": {"arg": 1, "matches": ""}, "specs": []}]}
			]}]}]`,
			want: "arg_specs[0].branches[0].specs[0].branches[1]: specs is empty",
		},
		{
			name: "bad pattern in a nested branch",
			argSpecs: `[{"branches": [{"when": {"arg": 0, "matches": "^a$"}, "specs": [
				{"type": "number"},
				{"branches": [{"when": {"arg": 1, "matches": "[0-"}, "specs": [{"type": "address"}]}]}
			]}]}]`,
			want: "arg_specs[0].branches[0].specs[1].branches[0]: when.matches does not compile",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(argSpecManifest(tt.argSpecs)), 0o644); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			_, err := LoadFromDir(dir)
			if err == nil {
				t.Fatal("LoadFromDir() error = nil, want the arg_specs refused")
			}
			if !strings.Contains(err.Error(), "invalid manifest: ") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadFromDir() error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestLoadAcceptsWellFormedNestedBranches(t *testing.T) {
	dir := t.TempDir()
	argSpecs := `[{"type": "keyword", "values": ["pay", "info"]}, {"branches": [
		{"when": {"arg": 0, "matches": "^pay$"}, "specs": [
			{"type": "keyword", "values": ["to", "from"]},
			{"branches": [{"when": {"arg": 1, "matches": "^(to|from)$"}, "specs": [{"type": "address"}]}]}
		]},
		{"when": {"arg": 0, "matches": ""}, "specs": [{"type": "address"}]}
	]}]`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(argSpecManifest(argSpecs)), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := LoadFromDir(dir); err != nil {
		t.Fatalf("LoadFromDir() error = %v", err)
	}
}

// TestInTreePluginManifestsValidate loads every bundled and example plugin
// manifest in the repository, so a manifest the loader would refuse cannot
// ship.
func TestInTreePluginManifestsValidate(t *testing.T) {
	var paths []string
	for _, pattern := range []string{"../../../plugins/*/manifest.json", "../../../examples/external_plugins/*/manifest.json"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("Glob(%s) error = %v", pattern, err)
		}
		paths = append(paths, matches...)
	}
	if len(paths) == 0 {
		t.Fatal("found no in-tree plugin manifests")
	}
	for _, path := range paths {
		if _, err := load(path); err != nil {
			t.Errorf("load(%s) error = %v", path, err)
		}
	}
}

// The plugins this repo ships load under the host's own rules.
func TestBundledPluginManifestsLoad(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("..", "..", "..", "plugins", "*", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	providers := map[string]bool{}
	for _, path := range dirs {
		m, err := LoadFromDir(filepath.Dir(path))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		providers[m.Name] = m.ModelProvider
	}
	if want := map[string]bool{"algokit-localnet": false, "zerosignal": true}; !maps.Equal(providers, want) {
		t.Fatalf("bundled plugins %v, want %v", providers, want)
	}
}
