// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/internal/apagentapp/fakenode"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// Three runs take empty nodes to the deployment, with the operators' reviews
// between them.
func TestDeploymentApply(t *testing.T) {
	dir, _ := initDir(t)
	vault, control, urls := fakeNodes(t, dir)
	file := planWorkspace(t, planDeployment)
	for run := 1; run <= 3; run++ {
		got := runApagent(t, "", "-d", dir, "deployment", "apply", file)
		if got.code != exitOK || got.stderr != "" {
			t.Fatalf("run %d = %+v", run, got)
		}
		text := got.stdout
		for name, url := range urls {
			text = strings.ReplaceAll(text, url, "ssh://"+name+":PORT")
		}
		requireGolden(t, fmt.Sprintf("apply_%d.golden", run), text)
		vault.Approve()
		control.Approve()
	}

	asJSON := runApagent(t, "", "-d", dir, "deployment", "apply", file, "--json")
	var result apagentapp.ApplyResult
	if asJSON.code != exitOK || json.Unmarshal([]byte(asJSON.stdout), &result) != nil || result.Plan == nil || len(result.Plan.Ops) != 7 ||
		!strings.Contains(asJSON.stdout, `"writes": []`) {
		t.Fatalf("deployment apply --json = %+v", asJSON)
	}
}

// A run that ends in a conflict, or with something blocked, exits 1, and one
// that only waits exits 0.
func TestDeploymentApplyExitCodes(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	vault.SetDirect(true)
	file := planWorkspace(t, planDeployment)
	vault.Inject("POST /changes", fakenode.Fault{Times: 1, Status: 429, Code: signerapi.ErrCodeRateLimited})
	if got := runApagent(t, "", "-d", dir, "deployment", "apply", file); got.code != exitOK || !strings.Contains(got.stdout, "Run apply again later") {
		t.Fatalf("out of requests = %+v", got)
	}
	vault.Inject("POST /changes", fakenode.Fault{Times: 1, Status: 401, Code: signerapi.ErrCodeUnauthorized})
	if got := runApagent(t, "", "-d", dir, "deployment", "apply", file); got.code != exitFailed || !strings.Contains(got.stdout, "agent_revoked") || !strings.Contains(got.stdout, "vault's operator acts on") {
		t.Fatalf("revoked = %+v", got)
	}
	vault.AddKey("agent:SHA256:other", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "treasury"})
	if got := runApagent(t, "", "-d", dir, "deployment", "apply", file, "--json"); got.code != exitFailed || !strings.Contains(got.stdout, `"code": "resolve_conflict"`) || !strings.Contains(got.stdout, `"writes": []`) {
		t.Fatalf("conflict = %+v", got)
	}
	invalid := planWorkspace(t, "schema: aplane.deployment.v0\n")
	if got := runApagent(t, "", "-d", dir, "deployment", "apply", invalid); got.code != exitUsage || got.stdout != "" {
		t.Fatalf("an invalid file = %+v", got)
	}
}

// Every kind of write and next step, with the text a node sent escaped,
// wherever it appears.
func TestRenderApply(t *testing.T) {
	result := apagentapp.ApplyResult{
		Writes: []apagentapp.Write{
			{Op: "gen:vault.hot", Node: "vault", Kind: apagentapp.WriteGenerate, Result: apagentapp.WriteCreated, Selector: "HOT" + hostile, Warnings: []string{"a fee " + hostile + "ceiling"}},
			{Op: "pol:vault", Node: "vault", Kind: apagentapp.WriteWithdraw, Result: apagentapp.WriteWithdrawn, Change: &apagentapp.OpChange{ID: "c1" + hostile}},
			{Op: "pol:vault", Node: "vault", Kind: apagentapp.WriteFile, Result: apagentapp.WriteFailed, Change: &apagentapp.OpChange{ID: "c2", Reason: "no " + hostile + "space"}},
			{Op: "asset:vault/mainnet/5", Node: "vault", Kind: apagentapp.WriteFile, Result: apagentapp.WriteUnknown, Change: &apagentapp.OpChange{RequestID: "ag1:abc:-:1"}, Detail: "connection " + hostile + "lost"},
		},
		Plan: &apagentapp.Plan{
			Nodes: []apagentapp.NodeSummary{{Name: "vault", Endpoint: "vault", URL: "ssh://v:22", Role: "signer", Read: apagentapp.NodeOK, State: "un" + hostile + "locked", AgentChanges: "direct"}},
			Ops:   []apagentapp.Op{{ID: "asset:vault/mainnet/5", Kind: apagentapp.OpAsset, Status: apagentapp.StatusBlocked, Code: apagentapp.CodeNodeRefused, Detail: "vault: " + hostile}},
		},
		Next: []apagentapp.NextStep{
			{Code: apagentapp.NextResolveConflict, Node: "vault", Ops: []string{"gen:vault.a"}},
			{Code: apagentapp.NextReviewChanges, Node: "vault", Ops: []string{"pol:vault"}, Changes: []string{"c3" + hostile, "c4"}},
			{Code: apagentapp.NextReviewChanges, Node: "control", Ops: []string{"pol:control"}},
			{Code: apagentapp.NextNodeOperator, Node: "vault", Ops: []string{"gen:vault.b"}},
			{Code: apagentapp.NextFixDeployment, Node: "vault", Ops: []string{"change:vault/c5" + hostile}},
			{Code: apagentapp.NextApplyAgain, Node: "vault", Ops: []string{"asset:vault/mainnet/5"}},
			{Code: apagentapp.NextRekey, Ops: []string{"rekey:mainnet/@vault.a", "rekey:mainnet/@vault.b"}},
		},
	}
	var out bytes.Buffer
	renderApply(&out, result)
	if strings.ContainsAny(out.String(), hostile[:1]+"\r\u202e") {
		t.Fatalf("hostile text printed: %q", out.String())
	}
	requireGolden(t, "apply_sections.golden", out.String())

	// A run interrupted before any write says so, and one after some does not.
	out.Reset()
	renderApply(&out, apagentapp.ApplyResult{Writes: []apagentapp.Write{}})
	if got := out.String(); !strings.Contains(got, "0 writes sent") || !strings.Contains(got, "Interrupted before the first write.") {
		t.Fatalf("interrupted at once: %q", got)
	}
	out.Reset()
	renderApply(&out, apagentapp.ApplyResult{Writes: result.Writes})
	if got := out.String(); !strings.Contains(got, "The nodes were not read after these writes") {
		t.Fatalf("interrupted: %q", got)
	}
}
