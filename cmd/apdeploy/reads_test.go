// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The read commands print what the tools of the same names answer: their
// --json is the tool's result, and the text says the same of it.
func TestReadCommandsAnswerAsTheTools(t *testing.T) {
	dir, _ := initDir(t)
	vault, control, _ := fakeNodes(t, dir)
	key, err := sshtunnel.ReadIdentityPublicKey(filepath.Join(dir, credentialDir, "id_ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	principal := auth.RoleAgent.PrincipalID(key.Fingerprint)
	hot := vault.AddKey(principal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot\x1b[2J"})
	witnessKey := control.AddKey(principal, signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	vault.AddCosigner("ops-witness", witness.Ed25519V1, witnessKey.Address)
	vault.AddChange(signerapi.Change{ID: "chg-0123456789abcdef0123456789abcdef", Kind: signerapi.ChangeKindReference, State: signerapi.ChangeStateRejected,
		CreatedAt: time.Date(2026, 12, 20, 23, 22, 58, 0, time.UTC), Reason: "not this one\x07",
		Reference: &signerapi.ReferenceChange{Name: "ops-witness", KeyType: witness.Ed25519V1, WitnessKeyID: witnessKey.Address}})

	agent, err := apdeployapp.Open(filepath.Join(dir, credentialDir))
	if err != nil {
		t.Fatal(err)
	}
	tools, err := apdeployapp.NewToolset(agent, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	call := func(name, arguments string) string {
		for _, tool := range tools.Tools() {
			if tool.Name == name {
				answer := tool.Call(t.Context(), json.RawMessage(arguments))
				if answer.Failed {
					t.Fatalf("%s failed: %s", name, answer.Text)
				}
				return answer.Text
			}
		}
		t.Fatalf("no tool %s", name)
		return ""
	}
	for _, tc := range []struct {
		args      []string
		tool      string
		arguments string
		text      []string
	}{
		{[]string{"keys", "vault"}, "list_keys", `{"node": "vault"}`, []string{"SELECTOR", hot.Address, `hot\x1b[2J`, "native.ed25519", principal}},
		{[]string{"keytypes", "vault"}, "list_keytypes", `{"node": "vault"}`,
			[]string{"native.ed25519\n", "aplane.falcon1024.v1\n  takes spend_effects (string), recipients (address[]),"}},
		{[]string{"references", "vault"}, "list_references", `{"node": "vault"}`, []string{"ops-witness", witnessKey.Address}},
		{[]string{"change", "list", "vault"}, "list_changes", `{"node": "vault"}`, []string{
			"chg-0123456789abcdef0123456789abcdef  rejected  2026-12-20 23:22:58 UTC  a change to import witness key " + witnessKey.Address + " as ops-witness\n",
			`    reason: not this one\a`}},
		{[]string{"policy", "context", "control"}, "policy_context", `{"node": "control"}`, []string{"Node role", "cosigner, policy rules version", "Context"}},
		{[]string{"policy", "template", "vault"}, "policy_template", `{"node": "vault"}`, []string{`"format": "aplane.policy.v1"`}},
	} {
		text := runApdeploy(t, "", append([]string{"-d", dir}, tc.args...)...)
		if text.code != exitOK || text.stderr != "" {
			t.Fatalf("%v = %+v", tc.args, text)
		}
		for _, want := range tc.text {
			if !strings.Contains(text.stdout, want) {
				t.Errorf("%v printed\n%s\nwant %q", tc.args, text.stdout, want)
			}
		}
		if strings.ContainsAny(text.stdout, "\x1b\x07") {
			t.Errorf("%v printed node text raw: %q", tc.args, text.stdout)
		}
		asJSON := runApdeploy(t, "", append([]string{"-d", dir}, append(tc.args, "--json")...)...)
		var got, want any
		if asJSON.code != exitOK || json.Unmarshal([]byte(asJSON.stdout), &got) != nil {
			t.Fatalf("%v --json = %+v", tc.args, asJSON)
		}
		if err := json.Unmarshal([]byte(call(tc.tool, tc.arguments)), &want); err != nil {
			t.Fatal(err)
		}
		if gotText, wantText := mustJSON(t, got), mustJSON(t, want); gotText != wantText {
			t.Errorf("%v --json = %s, want the tool's %s", tc.args, gotText, wantText)
		}
	}

	// The default APlane ships needs no node, nor a credential directory.
	t.Setenv("APCLIENT_DATA", "")
	shipped := runApdeploy(t, "", "policy", "template", "--role", "cosigner")
	if shipped.code != exitOK || !strings.Contains(shipped.stdout, `"role": "cosigner"`) {
		t.Fatalf("policy template --role cosigner = %+v", shipped)
	}
	if got := runApdeploy(t, "", "policy", "template", "--role", "admin"); got.code != exitUsage || !strings.Contains(got.stderr, "role is signer or cosigner") {
		t.Fatalf("policy template --role admin = %+v", got)
	}
	if got := runApdeploy(t, "", "policy", "context", "vault"); got.code != exitUsage || !strings.Contains(got.stderr, "no client data directory") {
		t.Fatalf("policy context with no directory = %+v", got)
	}
}

// A page that is not the last says how to read the next.
func TestChangeListPages(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	for i := range 101 {
		vault.AddChange(signerapi.Change{ID: "chg-" + strings.Repeat("0", 29) + string(rune('a'+i/26)) + string(rune('a'+i%26)), Kind: signerapi.ChangeKindAsset, State: signerapi.ChangeStatePending,
			Asset: &signerapi.AssetChange{Network: "mainnet", AssetID: uint64(i)}})
	}
	first := runApdeploy(t, "", "-d", dir, "change", "list", "vault")
	cursor := ""
	if i := strings.Index(first.stdout, "More: apdeploy change list vault --cursor "); i >= 0 {
		cursor = strings.TrimSpace(first.stdout[i+len("More: apdeploy change list vault --cursor "):])
	}
	if first.code != exitOK || cursor == "" || strings.Count(first.stdout, "\nchg-")+1 != 100 {
		t.Fatalf("change list = %+v", first)
	}
	second := runApdeploy(t, "", "-d", dir, "change", "list", "vault", "--cursor", cursor)
	if second.code != exitOK || !strings.HasPrefix(second.stdout, "chg-") || strings.Count(second.stdout, "\nchg-") != 0 || strings.Contains(second.stdout, "More:") {
		t.Fatalf("change list --cursor = %+v", second)
	}

	// A cursor that is no change ID is refused, by the command and the tool
	// alike, before it can be shown as a command to paste.
	vault.SetNextCursor("x; apdeploy node remove vault")
	for _, args := range [][]string{{"change", "list", "vault"}, {"change", "list", "vault", "--json"}} {
		if got := runApdeploy(t, "", append([]string{"-d", dir}, args...)...); got.code == exitOK || strings.Contains(got.stdout, "node remove") ||
			!strings.Contains(got.stderr, "which is no change ID") {
			t.Errorf("%v with a hostile cursor = %+v", args, got)
		}
	}
	agent, err := apdeployapp.Open(filepath.Join(dir, credentialDir))
	if err != nil {
		t.Fatal(err)
	}
	tools, err := apdeployapp.NewToolset(agent, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools() {
		if tool.Name == "list_changes" {
			if answer := tool.Call(t.Context(), json.RawMessage(`{"node": "vault"}`)); !answer.Failed || !strings.Contains(answer.Text, "which is no change ID") {
				t.Errorf("list_changes with a hostile cursor = %+v", answer)
			}
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
