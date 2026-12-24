// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/netlang"
)

const meshNetwork = `aplane network v1

network mainnet
signer  vault

account a, b, c : ed25519 anchor, guarded by falcon
account d       : falcon, unrestricted

a, b, c may send algo to each other
a       may send algo to cold
a, b, c may be rekeyed only to d
a, b, c fee at most 0.01 algo
`

func TestNetworkFile(t *testing.T) {
	dir, _ := initDir(t)
	aliases := cache.LoadAliasCacheFromStore(cache.NewStore(dir))
	aliases.Aliases = map[string]string{"cold": "AEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKE3PRHE"}
	if err := aliases.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	file := filepath.Join(workspace, "mesh.net")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(meshNetwork)

	shown := runApdeploy(t, "", "-d", dir, "show", file)
	if shown.code != exitOK || shown.stderr != "" {
		t.Fatalf("show = %+v", shown)
	}
	requireGolden(t, "show.golden", shown.stdout)
	var description netlang.Description
	if got := runApdeploy(t, "", "-d", dir, "show", file, "--json"); got.code != exitOK || json.Unmarshal([]byte(got.stdout), &description) != nil || len(description.Accounts) != 4 || len(description.Names) != 1 {
		t.Fatalf("show --json = %+v", got)
	}

	out := filepath.Join(workspace, "out")
	if got := runApdeploy(t, "", "-d", dir, "export", file, out); got.code != exitOK || strings.Count(got.stdout, "wrote "+out) != 4 {
		t.Fatalf("export = %+v", got)
	}
	if got := runApdeploy(t, "", "-d", dir, "export", file, out); got.code != exitUsage && got.code != exitFailed || !strings.Contains(got.stderr, "replaces no file") {
		t.Fatalf("a second export = %+v", got)
	}

	// No node is an endpoint yet: that is the plan's to say, after the names.
	for _, command := range []string{"plan", "apply", "status"} {
		if got := runApdeploy(t, "", "-d", dir, command, file); got.code == exitOK || !strings.Contains(got.stderr, "vault") {
			t.Errorf("%s with no endpoint = %+v", command, got)
		}
	}

	write(strings.Replace(meshNetwork, "to cold", "to warm", 1) + "a, b can pay c\n")
	for _, command := range []string{"show", "plan", "apply", "status"} {
		got := runApdeploy(t, "", "-d", dir, command, file)
		if got.code != exitUsage || got.stdout != "" || !strings.HasPrefix(got.stderr, "apdeploy: invalid network file:\n  line ") ||
			!strings.Contains(got.stderr, "  line 13: not a statement of the language") {
			t.Errorf("%s of a bad file = %+v", command, got)
		}
	}
}

// Each command that reads the nodes shows every name of apshell's a network uses, its addresses in full.
func TestANetworksNamesAreShown(t *testing.T) {
	dir, _ := initDir(t)
	fakeNodes(t, dir)
	sets := cache.LoadSetCacheFromStore(cache.NewStore(dir))
	addresses := []string{"AEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKE3PRHE", "AIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGFFWAF4"}
	sets.Sets = map[string][]string{"suppliers": addresses}
	if err := sets.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "shop.net")
	text := "aplane network v1\nnetwork mainnet\nsigner vault\naccount till : falcon, bounded\ntill may send algo to @suppliers\ntill may never be rekeyed\ntill fee at most 0.02 algo\n"
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	want := "\nNames from apshell\n  @suppliers            " + addresses[0] + "\n                        " + addresses[1] + "\n"
	for _, command := range []string{"plan", "apply", "status"} {
		if got := runApdeploy(t, "", "-d", dir, command, file); !strings.Contains(got.stdout, want) || !strings.Contains(got.stdout, "gen:vault.till") {
			t.Errorf("%s = %+v", command, got)
		}
	}
}
