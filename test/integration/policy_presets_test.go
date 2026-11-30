// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/test/integration/harness"
)

// TestApadminPolicyPresetsOnline saves, lists, shows, replaces and deletes
// one of the node's own policy presets against the running daemon. Each
// change mints a generation the daemon follows, and none changes the policy
// it signs under: a preset is only starting text.
func TestApadminPolicyPresetsOnline(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping policy preset integration test in short mode")
	}
	harness.CloneSharedTestEnv(t, harness.TestEnvCloneOptions{})

	signerd := harness.NewSignerHarness(t)
	if err := signerd.Start(); err != nil {
		t.Fatalf("failed to start signer: %v", err)
	}
	t.Cleanup(func() { _ = signerd.Stop() })
	apadmin := harness.NewApAdminHarness(t, signerd.GetWorkDir())
	t.Cleanup(apadmin.Cleanup)
	if err := apadmin.UnlockSigner(); err != nil {
		t.Fatalf("failed to unlock signer: %v", err)
	}

	dir := t.TempDir()
	writeFile := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("failed to write %s: %v", path, err)
		}
		return path
	}
	first := writeFile("first.json", describedPolicy(permissiveIntegrationPolicy(), "integration preset first"))
	second := writeFile("second.json", describedPolicy(permissiveIntegrationPolicy(), "integration preset second"))

	baseSHA := policyStatusSHA(t, apadmin)
	if out := runPolicy(t, apadmin, "", 0, "preset", "list").Stdout; !strings.Contains(out, "no presets of its own") {
		t.Fatalf("preset list before any:\n%s", out)
	}
	if out := runPolicy(t, apadmin, "", 0, "preset", "save", "integration", first).Stdout; !strings.Contains(out, "preset integration saved as generation ") {
		t.Fatalf("preset save:\n%s", out)
	}
	if out := runPolicy(t, apadmin, "", 0, "preset", "list").Stdout; !strings.Contains(out, "1 preset(s)") || !strings.Contains(out, "integration  integration preset first") {
		t.Fatalf("preset list after a save:\n%s", out)
	}
	if out := runPolicy(t, apadmin, "", 0, "preset", "show", "integration").Stdout; !strings.Contains(out, `"description": "integration preset first"`) || !strings.Contains(out, `"key": "default"`) {
		t.Fatalf("preset show:\n%s", out)
	}
	if again := runPolicy(t, apadmin, "", 1, "preset", "save", "integration", second); !strings.Contains(again.Stderr, "policy_preset_exists") {
		t.Fatalf("a second save under the name:\n%s", again.Stderr)
	}
	if out := runPolicy(t, apadmin, "", 0, "preset", "save", "--replace", "integration", second).Stdout; !strings.Contains(out, "saved as generation ") {
		t.Fatalf("preset replace:\n%s", out)
	}
	if out := runPolicy(t, apadmin, "", 0, "preset", "show", "integration").Stdout; !strings.Contains(out, "integration preset second") {
		t.Fatalf("preset show after the replace:\n%s", out)
	}
	if builtin := runPolicy(t, apadmin, "", 1, "preset", "save", "deny-all", first); !strings.Contains(builtin.Stderr, "policy_preset_name_invalid") {
		t.Fatalf("a save under a built-in name:\n%s", builtin.Stderr)
	}
	if sha := policyStatusSHA(t, apadmin); sha != baseSHA {
		t.Fatalf("saving presets changed the policy set: %s -> %s", baseSHA, sha)
	}

	if out := runPolicy(t, apadmin, "", 0, "preset", "delete", "integration").Stdout; !strings.Contains(out, "preset integration deleted as generation ") {
		t.Fatalf("preset delete:\n%s", out)
	}
	if out := runPolicy(t, apadmin, "", 0, "preset", "list").Stdout; !strings.Contains(out, "no presets of its own") {
		t.Fatalf("preset list after the delete:\n%s", out)
	}
	if missing := runPolicy(t, apadmin, "", 1, "preset", "show", "integration"); !strings.Contains(missing.Stderr, "not_found") {
		t.Fatalf("preset show after the delete:\n%s", missing.Stderr)
	}
	if sha := policyStatusSHA(t, apadmin); sha != baseSHA {
		t.Fatalf("the preset changes changed the policy set: %s -> %s", baseSHA, sha)
	}
}
