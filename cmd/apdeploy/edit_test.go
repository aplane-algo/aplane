// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chzyer/readline"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/cache"
)

// editSession types lines at the prompt for a new mesh.net, and returns what
// it printed, with its file.
func editSession(t *testing.T, dir string, lines ...string) (printed, file string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "mesh.net")
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	edit, err := agent.EditNetwork(file)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	e := &editor{edit: edit, name: "mesh.net", out: &out, read: func(prompt string) (string, error) {
		out.WriteString(prompt)
		if len(lines) == 0 {
			return "", io.EOF
		}
		line := lines[0]
		lines = lines[1:]
		out.WriteString(line + "\n")
		if text, ok := strings.CutPrefix(line, "another editor adds "); ok {
			// It does so while the question waits for its yes.
			data, _ := os.ReadFile(file)
			if err := os.WriteFile(file, append(data, text+"\n"...), 0o600); err != nil {
				t.Fatal(err)
			}
			return "y", nil
		}
		if line == "^C" {
			return "", readline.ErrInterrupt
		}
		return line, nil
	}}
	e.plan = func() (*apdeployapp.Plan, int) { return showPlan(t.Context(), dir, file, false, &out, &out) }
	e.apply = func(agreed *apdeployapp.Plan) int {
		return runApply(t.Context(), dir, apdeployapp.ApplyRequest{File: file, Agreed: agreed}, false, e.ask, &out, &out)
	}
	if code := e.run(); code != exitOK {
		t.Fatalf("edit exits %d:\n%s", code, out.String())
	}
	if len(lines) != 0 {
		t.Fatalf("edit left %q unread:\n%s", lines, out.String())
	}
	return out.String(), file
}

func TestEditDescribesAMesh(t *testing.T) {
	dir, _ := initDir(t)
	out, _ := editSession(t, dir, "network mainnet", "signer vault", "account a, b : ed25519 anchor, guarded by falcon", "account d : falcon, unrestricted",
		"a, b may send algo to each other", "a may sned algo", "", "show", "a, b may be rekeyed only to d", "b fee at most 0.01 algo", "^C", "remove", "remove 99", "remove 8",
		"a, b fee at most 0.01 algo", "list", "show", "help", "exit")
	requireGolden(t, "edit.golden", out)
}

// Accounts of two kinds are not explained as one, though a line says the same of
// both.
func TestEditExplainsEachKind(t *testing.T) {
	dir, _ := initDir(t)
	out, _ := editSession(t, dir, "account a, b : falcon, bounded", "account c : ed25519 anchor, guarded by falcon", "a, b, c may never be rekeyed")
	for _, want := range []string{"\na, b: falcon, bounded\n  may never be rekeyed  on chain", "\nc: ed25519 anchor, guarded by falcon\n  may never be rekeyed  on chain"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// An apply shows its plan and asks, and its question on aliases is asked at the
// same prompt.
func TestEditApplies(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	describe := []string{"network mainnet", "signer vault", "account x : ed25519, unrestricted"}

	out, _ := editSession(t, dir, append(describe, "apply", "n")...)
	if !strings.Contains(out, "PLAN") || !strings.Contains(out, "Apply this? [y/N]: n") || strings.Contains(out, "APPLY") || len(vault.Writes()) != 0 {
		t.Fatalf("a refused apply, with writes %v:\n%s", vault.Writes(), out)
	}
	out, _ = editSession(t, dir, append(describe, "apply", "y", "y")...)
	if !strings.Contains(out, "gen:vault.x  generate  created") || !strings.Contains(out, "Save them as aliases? [y/N]: y\nSaved mesh-x.\n") {
		t.Fatalf("an apply printed:\n%s", out)
	}
	if aliases := cache.LoadAliasCacheFromStore(cache.NewStore(dir)).Aliases; len(aliases) != 1 || aliases["mesh-x"] == "" {
		t.Fatalf("aliases = %v", aliases)
	}
	// A yes is to the plan that was shown.
	writes := len(vault.Writes())
	out, _ = editSession(t, dir, append(describe, "apply", "another editor adds account y : ed25519, unrestricted")...)
	if !strings.Contains(out, "changed after that plan was shown") || len(vault.Writes()) != writes {
		t.Fatalf("an apply of a file changed since its plan, with writes %v:\n%s", vault.Writes(), out)
	}
	// Nothing is asked when the plan does not stand.
	out, _ = editSession(t, dir, "network mainnet", "apply")
	if !strings.Contains(out, "the signer is missing") || !strings.Contains(out, "Not applied") || strings.Contains(out, "[y/N]") {
		t.Fatalf("an apply of an unfinished file printed:\n%s", out)
	}
}

func TestEditNeedsATerminal(t *testing.T) {
	dir, _ := initDir(t)
	file := filepath.Join(t.TempDir(), "mesh.net")
	if got := runApdeploy(t, "network mainnet\n", "-d", dir, "edit", file); got.code != exitUsage || !strings.Contains(got.stderr, "needs a terminal") {
		t.Fatalf("edit = %+v", got)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("edit without a terminal made the file: %v", err)
	}
}

// The prompt's own commands are offered beside the language's words, and only
// as a line's first.
func TestEditCompleter(t *testing.T) {
	dir, _ := initDir(t)
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	edit, err := agent.EditNetwork(filepath.Join(t.TempDir(), "mesh.net"))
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
		options, length := editCompleter{edit, func() int { return 80 }}.Do([]rune(typed+"zz"), len(typed))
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
		if options, _ := (editCompleter{edit, func() int { return width }}).Do([]rune("account x : "), 12); len(options) != want {
			t.Errorf("%d options at a width of %d, want %d", len(options), width, want)
		}
	}
	// One choice is typed, not listed.
	if options, _ := (editCompleter{edit, func() int { return 10 }}).Do([]rune("account x : ed25519 a"), 21); len(options) != 1 {
		t.Errorf("%d options for one choice in a narrow terminal", len(options))
	}
}
