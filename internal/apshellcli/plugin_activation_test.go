// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/command"
)

const activationTestManifest = `{
  "name": "reti-plugin",
  "version": "1.0.0",
  "description": "Reti integration",
  "executable": "reti-plugin.sh",
  "commands": [{"name": "reti", "description": "Interact with Reti staking pools"}],
  "manifest_format": "2.0"
}`

// newActivationTestState is apshell started with reti-plugin installed and
// not enabled.
func newActivationTestState(t *testing.T) (*REPLState, string) {
	t.Helper()
	dataDir := t.TempDir()
	t.Setenv("APCLIENT_DATA", dataDir)
	createHelpPlugin(t, dataDir, activationTestManifest)
	path := filepath.Join(dataDir, "plugins.yaml")
	if err := os.WriteFile(path, []byte("enabled_plugins: []\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return newHelpTestState(t, dataDir), path
}

func runPlugins(t *testing.T, state *REPLState, args ...string) string {
	t.Helper()
	result, err := state.cmdPlugins(args, &command.Context{})
	if err != nil {
		t.Fatalf("plugins %s error = %v", strings.Join(args, " "), err)
	}
	var out bytes.Buffer
	if err := result.RenderText(&out); err != nil {
		t.Fatalf("RenderText() error = %v", err)
	}
	return out.String()
}

func TestPluginsEnableAndDisableNeedAPersonAtTheTerminal(t *testing.T) {
	state, _ := newActivationTestState(t)

	for _, args := range [][]string{{"enable", "reti-plugin"}, {"disable", "reti-plugin"}, {"enable"}} {
		refusal := mcpAutomationRefusal(state.CommandRegistry, Command{Name: "plugins", Args: args})
		if refusal == nil {
			t.Fatalf("MCP may run plugins %s", strings.Join(args, " "))
		}
		if text := mcpResultText(t, refusal); !strings.Contains(text, "unavailable through MCP") {
			t.Fatalf("plugins %s refusal = %q", strings.Join(args, " "), text)
		}
	}
	simulated := Command{Name: "simulate", Args: []string{"plugins", "enable", "reti-plugin"}}
	if mcpAutomationRefusal(state.CommandRegistry, simulated) == nil {
		t.Fatal("MCP may run plugins enable through simulate")
	}
	for _, args := range [][]string{nil, {"reti-plugin"}} {
		if refusal := mcpAutomationRefusal(state.CommandRegistry, Command{Name: "plugins", Args: args}); refusal != nil {
			t.Fatalf("MCP refused plugins %s: %s", strings.Join(args, " "), mcpResultText(t, refusal))
		}
	}
}

func TestPluginsListShowsWhatCanBeEnabled(t *testing.T) {
	state, _ := newActivationTestState(t)

	if got, want := runPlugins(t, state), "No external plugins loaded\nInstalled, not enabled: reti-plugin (plugins enable <name>)\n"; got != want {
		t.Fatalf("plugins =\n%s\nwant\n%s", got, want)
	}
	if text := mcpResultText(t, mcpExecuteCommand(state, Command{Name: "plugins"}, false)); !strings.Contains(text, `"installed_not_enabled":["reti-plugin"]`) {
		t.Fatalf("MCP plugins result = %s, want the plugin installed and not enabled", text)
	}
}

func TestPluginsEnableAndDisableAtTheShell(t *testing.T) {
	state, path := newActivationTestState(t)

	if got, want := runPlugins(t, state, "enable", "reti-plugin"), "Enabled reti-plugin v1.0.0 in "+path+".\nRestart apshell to load it.\n"; got != want {
		t.Fatalf("plugins enable =\n%s\nwant\n%s", got, want)
	}
	if got := runPlugins(t, state); !strings.Contains(got, "No external plugins loaded\nEnabled, not loaded: reti-plugin (loads when apshell restarts") {
		t.Fatalf("plugins after enabling =\n%s", got)
	}
	if got, want := runPlugins(t, state, "enable", "reti-plugin"), "reti-plugin is already enabled.\nRestart apshell to load it.\n"; got != want {
		t.Fatalf("second plugins enable =\n%s\nwant\n%s", got, want)
	}
	if got, want := runPlugins(t, state, "disable", "reti-plugin"), "Disabled reti-plugin in "+path+".\n"; got != want {
		t.Fatalf("plugins disable =\n%s\nwant\n%s", got, want)
	}
	if got, want := runPlugins(t, state, "disable", "reti-plugin"), "reti-plugin is not enabled.\n"; got != want {
		t.Fatalf("second plugins disable =\n%s\nwant\n%s", got, want)
	}
	if _, err := state.cmdPlugins([]string{"enable"}, &command.Context{}); err == nil || err.Error() != "usage: plugins enable <name>" {
		t.Fatalf("plugins enable without a name error = %v", err)
	}
}

func TestPluginsDisableOfALoadedPluginSaysItStaysLoaded(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("APCLIENT_DATA", dataDir)
	createHelpPlugin(t, dataDir, activationTestManifest)
	state := newHelpTestState(t, dataDir)
	path := filepath.Join(dataDir, "plugins.yaml")

	if got, want := runPlugins(t, state, "disable", "reti-plugin"), "Disabled reti-plugin in "+path+".\nIt stays loaded until apshell restarts.\n"; got != want {
		t.Fatalf("plugins disable =\n%s\nwant\n%s", got, want)
	}
	if got := runPlugins(t, state); !strings.Contains(got, "Disabled, still loaded until apshell restarts: reti-plugin\n") {
		t.Fatalf("plugins after disabling =\n%s", got)
	}
	if got, want := runPlugins(t, state, "enable", "reti-plugin"), "Enabled reti-plugin v1.0.0 in "+path+".\n"; got != want {
		t.Fatalf("plugins enable of a loaded plugin =\n%s\nwant\n%s", got, want)
	}
}
