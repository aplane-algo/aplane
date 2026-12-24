// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chzyer/readline"

	"github.com/aplane-algo/aplane/internal/deployapp"
)

func TestDeployEditDescribesAMesh(t *testing.T) {
	s := newDeployShell(t, "")
	out := s.ok("deploy edit "+s.file, "network mainnet", "signer vault", "account a, b : ed25519 anchor, guarded by falcon", "account d : falcon, unrestricted",
		"a, b may send algo to each other", "a may sned algo", "", "show", "a, b may be rekeyed only to d", "b fee at most 0.01 algo", interrupted, "remove", "remove 99", "remove 8",
		"a, b fee at most 0.01 algo", "list", "show", "help", "exit")
	requireDeployGolden(t, "edit", out)
}

// Accounts of two kinds are not explained as one, though a line says the same of
// both.
func TestDeployEditExplainsEachKind(t *testing.T) {
	s := newDeployShell(t, "")
	out := s.ok("deploy edit "+s.file, "account a, b : falcon, bounded", "account c : ed25519 anchor, guarded by falcon", "a, b, c may never be rekeyed")
	for _, want := range []string{"\na, b: falcon, bounded\n  may never be rekeyed  on chain", "\nc: ed25519 anchor, guarded by falcon\n  may never be rekeyed  on chain"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// The prompt goes on after a plan, a refused apply and an apply that failed, each
// of which reads the file again.
func TestDeployEditApplies(t *testing.T) {
	s := newDeployShell(t, "").serve()
	out := s.ok("deploy edit "+s.file, "network mainnet", "apply", "signer vault", "account x : ed25519, unrestricted",
		"plan", "apply", "n", "apply", "another editor adds account y : ed25519, unrestricted", "exit")
	if !strings.Contains(out, "the signer is missing") || !strings.Contains(out, "Not applied: nothing was written.") ||
		!strings.Contains(out, "Error: ") || strings.Count(out, "Apply this?") != 2 || len(s.vault.Writes()) != 0 {
		t.Fatalf("writes %q:\n%s", s.vault.Writes(), out)
	}
	out = s.ok("deploy edit "+s.file, "apply", "y", "y", "exit")
	if !strings.Contains(out, "gen:vault.x  generate  created") || !strings.Contains(out, "Saved mesh-x, mesh-y.\n") {
		t.Fatalf("an apply printed:\n%s", out)
	}
}

// A command that is interrupted ends the prompt, whose context is over, and the
// file has every line.
func TestDeployEditEndsWithItsCommand(t *testing.T) {
	s := newDeployShell(t, "").serve()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.state.currentCommandCtx = ctx
	s.vault.OnRead(func(string) { cancel() })
	out := s.ok("deploy edit "+s.file, "network mainnet", "signer vault", "account x : ed25519, unrestricted", "plan", "list")
	if !strings.HasSuffix(out, "Every line you added is in the file.\n") || strings.Contains(out, "1  network") {
		t.Fatalf("printed:\n%s", out)
	}
	if data, err := os.ReadFile(s.file); err != nil || !strings.Contains(string(data), "account x") {
		t.Fatalf("file = %q, %v", data, err)
	}
}

// Tab reaches the prompt's completer while the command runs, and only while it
// waits for a statement.
func TestDeployEditCompletesAtThePrompt(t *testing.T) {
	s := newDeployShell(t, "").serve()
	completer := s.state.lockedCompleter(func() readline.AutoCompleter { return nil })
	s.state.commandRunning.Store(true)
	defer s.state.commandRunning.Store(false)
	offered := func() int {
		options, _ := completer.Do([]rune("n"), 1)
		return len(options)
	}
	lines := []string{"network mainnet", "signer vault", "account x : ed25519, unrestricted", "apply", "n", "exit"}
	seen := map[string]int{}
	prompt := ""
	s.state.SetOutput(&strings.Builder{})
	s.state.SetPrompt = func(p string) { prompt = p }
	s.state.LineReader = func() (string, error) {
		if _, known := seen[prompt]; !known {
			seen[prompt] = offered()
		}
		line := lines[0]
		lines = lines[1:]
		return line, nil
	}
	if err := typed(t, s.state, "deploy edit "+s.file); err != nil {
		t.Fatal(err)
	}
	if seen["mesh> "] != 1 || seen["Apply this? [y/N]: "] != 0 || len(seen) != 2 || offered() != 0 {
		t.Fatalf("options offered = %v", seen)
	}
}

// The prompt's own commands are offered beside the language's words, and only
// as a line's first.
func TestDeployEditCompleter(t *testing.T) {
	edit, err := deployapp.New(t.TempDir()).EditNetwork(filepath.Join(t.TempDir(), "mesh.net"))
	if err != nil {
		t.Fatal(err)
	}
	for typed, want := range map[string]struct {
		rest  string
		typed int
	}{
		"":           {"network |signer |cosigner |account |list |remove |show |plan |apply |help |exit ", 0},
		"s":          {"igner |how ", 1},
		"  s":        {"igner |how ", 1},
		"li":         {"st ", 2},
		"network ma": {"innet ", 2},
		"list ":      {"may send |may be rekeyed only to |may never be rekeyed |fee at most ", 0},
		"zz":         {"", 2},
	} {
		// What is after the cursor changes nothing.
		options, length := deployEditCompleter{edit, func() int { return 80 }}.Do([]rune(typed+"zz"), len(typed))
		got := make([]string, len(options))
		for i, option := range options {
			got[i] = string(option)
		}
		if strings.Join(got, "|") != want.rest || length != want.typed {
			t.Errorf("Do(%q) = %q, %d, want %q, %d", typed, strings.Join(got, "|"), length, want.rest, want.typed)
		}
	}
	// "ed25519 anchor, guarded by falcon " is 34 wide, a menu's column 35, and
	// readline leaves the terminal's last one free.
	for width, want := range map[int]int{35: 0, 36: 4} {
		if options, _ := (deployEditCompleter{edit, func() int { return width }}).Do([]rune("account x : "), 12); len(options) != want {
			t.Errorf("%d options at a width of %d, want %d", len(options), width, want)
		}
	}
	// One choice is typed, not listed.
	if options, _ := (deployEditCompleter{edit, func() int { return 10 }}).Do([]rune("account x : ed25519 a"), 21); len(options) != 1 {
		t.Errorf("%d options for one choice in a narrow terminal", len(options))
	}
}
