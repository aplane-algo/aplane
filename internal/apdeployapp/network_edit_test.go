// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/netlang"
)

// The file has each line once Add returns, a refused line leaves it as it was,
// and what is written a line at a time is the file written whole.
func TestEditNetwork(t *testing.T) {
	agent, file := networkAgent(t, "")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	edit, err := agent.EditNetwork(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("a file with no line added: %v", err)
	}
	content := func() string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	written := netlang.Header + "\n"
	for line := range strings.Lines(strings.TrimPrefix(meshNetwork, written)) {
		change, err := edit.Add(strings.TrimSpace(line))
		if err != nil {
			t.Fatalf("Add(%q) error = %v", line, err)
		}
		if written += line; content() != written {
			t.Fatalf("after %q the file is\n%s", line, content())
		}
		if done := written == meshNetwork; done != (len(change.Problems) == 0) {
			t.Fatalf("after %q: %+v", line, change.Problems)
		}
	}
	if _, err := edit.Show(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("a new file's mode is %v, %v", info.Mode(), err)
	}

	for line, want := range map[string]string{
		"till can pay cold":            "not a statement",
		"till may send algo to nobody": "nobody is no account",
		"till fee at most 1 algo":      "line 13 already gives",
	} {
		var refused *netlang.Error
		if _, err := edit.Add(line); !errors.As(err, &refused) || len(refused.Problems) != 1 || refused.Problems[0].Line != 0 || !strings.Contains(refused.Problems[0].Detail, want) {
			t.Errorf("Add(%q) error = %v", line, err)
		}
	}
	// This makes another line wrong, and says which.
	if _, err := edit.Add("account a-guard : falcon, unrestricted"); !errors.Is(err, netlang.ErrInvalid) {
		t.Errorf("an account named as a guard: %v", err)
	}
	if content() != meshNetwork {
		t.Fatalf("refused lines left\n%s", content())
	}

	// The file keeps its permissions, and other lines may go wrong.
	if err := os.Chmod(file, 0o640); err != nil {
		t.Fatal(err)
	}
	removed, change, err := edit.Remove(5)
	if err != nil || removed != "account d : falcon, unrestricted" || len(change.Problems) != 1 || change.Problems[0].Lacks != "" {
		t.Fatalf("Remove() = %q, %+v, %v", removed, change.Problems, err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("the file's mode is %v, %v", info.Mode(), err)
	}
	if _, err := edit.Show(); !errors.Is(err, netlang.ErrInvalid) {
		t.Fatalf("Show() of a file that is wrong: %v", err)
	}
	// What was wrong before does not stop a line that is right.
	if change, err := edit.Add("account e : falcon, unrestricted"); err != nil || len(change.Problems) != 1 {
		t.Fatalf("Add() = %+v, %v", change.Problems, err)
	}
	if change, err := edit.Add("account d : falcon, unrestricted"); err != nil || len(change.Problems) != 0 {
		t.Fatalf("Add() = %+v, %v", change.Problems, err)
	}
	for _, n := range []int{0, 15} {
		if _, _, err := edit.Remove(n); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("Remove(%d) error = %v", n, err)
		}
	}
	if _, _, err := edit.Remove(1); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("the language's version was removed: %v", err)
	}
	if err := os.Chmod(file, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := edit.Add("# more"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("a read-only file was changed: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Dir(file)); err != nil || len(entries) != 1 {
		t.Fatalf("the directory holds %v, %v", entries, err)
	}
	if _, err := agent.EditNetwork(filepath.Join(filepath.Dir(file), "mesh.yaml")); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a file of another kind: %v", err)
	}
}

// A file a person wrote elsewhere, in whatever state.
func TestEditTakesUpAFile(t *testing.T) {
	const start = "aplane network v1\n"
	for name, tt := range map[string]struct{ holds, add, want, refused string }{
		"only a comment":   {"# mine\n\n", "network mainnet", "# mine\n\n" + start + "network mainnet\n", ""},
		"no last newline":  {start + "signer vault # ours", "network mainnet", start + "signer vault # ours\nnetwork mainnet\n", ""},
		"CRLF":             {"aplane network v1\r\nsigner vault\r\n", "network mainnet", start + "signer vault\nnetwork mainnet\n", ""},
		"no version":       {"network mainnet\n", "signer vault", "", "the first statement is"},
		"an unread line":   {start + "oops here\n", "till may send algo to nobody", "", "line 2: not a statement"},
		"a statement lost": {start + "x fee at most 0 algo\n", "network mainnet", "", "line 2: a fee limit is more than 0"},
		"a full file":      {start + strings.Repeat("#", netlang.MaxFileBytes-len(start)-2) + "\n", "#", "", "more than"},
	} {
		t.Run(name, func(t *testing.T) {
			agent, file := networkAgent(t, tt.holds)
			edit, err := agent.EditNetwork(file)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = edit.Add(tt.add); tt.refused == "" && err != nil || tt.refused != "" && (err == nil || !strings.Contains(err.Error(), tt.refused)) {
				t.Fatalf("Add() error = %v, want %q", err, tt.refused)
			}
			want := tt.want
			if tt.refused != "" {
				want = tt.holds
			}
			if data, err := os.ReadFile(file); err != nil || string(data) != want {
				t.Fatalf("the file holds %.200q, %v, want %.200q", data, err, want)
			}
		})
	}
}

func TestEditCompletesFromApshell(t *testing.T) {
	agent, file := networkAgent(t, "aplane network v1\nnetwork mainnet\naccount t : falcon, bounded\n")
	addEndpoint(t, agent, "vault", "ssh://127.0.0.1:1127")
	registry, err := config.LoadClientEndpointRegistry(agent.clientData)
	if err != nil {
		t.Fatal(err)
	}
	registry.Endpoints["guardian"] = config.ClientEndpointConfig{Role: config.ClientEndpointRoleCosigner, URL: "ssh://127.0.0.1:1128"}
	if err := config.SaveStoredClientEndpointRegistry(agent.clientData, registry); err != nil {
		t.Fatal(err)
	}
	settings := "network: mainnet\nnetworks_allowed: [mainnet, private]\nnetworks:\n  private: {algod: {server: \"http://127.0.0.1:4001\"}}\n"
	if err := os.WriteFile(filepath.Join(agent.clientData, "config.yaml"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	// Two assets of one unit name: it stands for neither.
	assets := cache.LoadASACacheFromStore(cache.NewStore(agent.clientData), "mainnet")
	assets.Assets[11] = cache.ASAInfo{UnitName: "TWIN"}
	assets.Assets[12] = cache.ASAInfo{UnitName: "twin"}
	assets.Assets[13] = cache.ASAInfo{UnitName: "ONLY"}
	if err := assets.SaveCacheLocked("mainnet"); err != nil {
		t.Fatal(err)
	}
	edit, err := agent.EditNetwork(file)
	if err != nil {
		t.Fatal(err)
	}
	for typed, want := range map[string]string{
		"network ":             "mainnet|private",
		"signer ":              "vault",
		"t may send on":        "only",
		"t may send usd":       "usdc",
		"t may send tw":        "",
		"t may send algo to ":  "anyone|cold|@suppliers",
		"t may send algo to @": "@suppliers",
	} {
		if options, _ := edit.Complete(typed); strings.Join(options, "|") != want {
			t.Errorf("Complete(%q) = %q, want %q", typed, options, want)
		}
	}
}
