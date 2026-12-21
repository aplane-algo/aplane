// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/apdeployapp/fakenode"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// Three runs take empty nodes to the deployment, with the operators' reviews
// between them.
func TestDeploymentApply(t *testing.T) {
	dir, _ := initDir(t)
	vault, control, urls := fakeNodes(t, dir)
	file := planWorkspace(t, planDeployment)
	for run := 1; run <= 3; run++ {
		got := runApdeploy(t, "", "-d", dir, "deployment", "apply", file)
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

	asJSON := runApdeploy(t, "", "-d", dir, "deployment", "apply", file, "--json")
	var result apdeployapp.ApplyResult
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
	if got := runApdeploy(t, "", "-d", dir, "deployment", "apply", file); got.code != exitOK || !strings.Contains(got.stdout, "Run apply again later") {
		t.Fatalf("out of requests = %+v", got)
	}
	vault.Inject("POST /changes", fakenode.Fault{Times: 1, Status: 401, Code: signerapi.ErrCodeUnauthorized})
	if got := runApdeploy(t, "", "-d", dir, "deployment", "apply", file); got.code != exitFailed || !strings.Contains(got.stdout, "agent_revoked") || !strings.Contains(got.stdout, "vault's operator acts on") {
		t.Fatalf("revoked = %+v", got)
	}
	vault.AddKey("agent:SHA256:other", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "treasury"})
	if got := runApdeploy(t, "", "-d", dir, "deployment", "apply", file, "--json"); got.code != exitFailed || !strings.Contains(got.stdout, `"code": "resolve_conflict"`) || !strings.Contains(got.stdout, `"writes": []`) {
		t.Fatalf("conflict = %+v", got)
	}
	invalid := planWorkspace(t, "schema: aplane.deployment.v0\n")
	if got := runApdeploy(t, "", "-d", dir, "deployment", "apply", invalid); got.code != exitUsage || got.stdout != "" {
		t.Fatalf("an invalid file = %+v", got)
	}
}

// Every kind of write and next step, with the text a node sent escaped,
// wherever it appears.
func TestRenderApply(t *testing.T) {
	result := apdeployapp.ApplyResult{
		Writes: []apdeployapp.Write{
			{Op: "gen:vault.hot", Node: "vault", Kind: apdeployapp.WriteGenerate, Result: apdeployapp.WriteCreated, Selector: "HOT" + hostile, Warnings: []string{"a fee " + hostile + "ceiling"}},
			{Op: "pol:vault", Node: "vault", Kind: apdeployapp.WriteWithdraw, Result: apdeployapp.WriteWithdrawn, Change: &apdeployapp.OpChange{ID: "c1" + hostile}},
			{Op: "pol:vault", Node: "vault", Kind: apdeployapp.WriteFile, Result: apdeployapp.WriteFailed, Change: &apdeployapp.OpChange{ID: "c2", Reason: "no " + hostile + "space"}},
			{Op: "asset:vault/mainnet/5", Node: "vault", Kind: apdeployapp.WriteFile, Result: apdeployapp.WriteUnknown, Change: &apdeployapp.OpChange{RequestID: "ag1:abc:-:1"}, Detail: "connection " + hostile + "lost"},
		},
		Plan: &apdeployapp.Plan{
			Nodes: []apdeployapp.NodeSummary{{Name: "vault", Endpoint: "vault", URL: "ssh://v:22", Role: "signer", Read: apdeployapp.NodeOK, State: "un" + hostile + "locked", AgentChanges: "direct"}},
			Ops:   []apdeployapp.Op{{ID: "asset:vault/mainnet/5", Kind: apdeployapp.OpAsset, Status: apdeployapp.StatusBlocked, Code: apdeployapp.CodeNodeRefused, Detail: "vault: " + hostile}},
		},
		Next: []apdeployapp.NextStep{
			{Code: apdeployapp.NextResolveConflict, Node: "vault", Ops: []string{"gen:vault.a"}},
			{Code: apdeployapp.NextReviewChanges, Node: "vault", Ops: []string{"pol:vault"}, Changes: []string{"c3" + hostile, "c4"}},
			{Code: apdeployapp.NextReviewChanges, Node: "control", Ops: []string{"pol:control"}},
			{Code: apdeployapp.NextNodeOperator, Node: "vault", Ops: []string{"gen:vault.b"}},
			{Code: apdeployapp.NextFixDeployment, Node: "vault", Ops: []string{"change:vault/c5" + hostile}},
			{Code: apdeployapp.NextApplyAgain, Node: "vault", Ops: []string{"asset:vault/mainnet/5"}},
			{Code: apdeployapp.NextRekey, Ops: []string{"rekey:mainnet/@vault.a", "rekey:mainnet/@vault.b"}},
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
	renderApply(&out, apdeployapp.ApplyResult{Writes: []apdeployapp.Write{}})
	if got := out.String(); !strings.Contains(got, "0 writes sent") || !strings.Contains(got, "Interrupted before the first write.") {
		t.Fatalf("interrupted at once: %q", got)
	}
	out.Reset()
	renderApply(&out, apdeployapp.ApplyResult{Writes: result.Writes})
	if got := out.String(); !strings.Contains(got, "The nodes were not read after these writes") {
		t.Fatalf("interrupted: %q", got)
	}
}
