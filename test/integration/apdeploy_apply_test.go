// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// apply applies the workspace's deployment file.
func (w *planWorld) apply() apdeployapp.ApplyResult {
	w.t.Helper()
	return w.applyFile("deployment.yaml")
}

func (w *planWorld) applyFile(name string) apdeployapp.ApplyResult {
	w.t.Helper()
	result, err := w.agent.Apply(w.t.Context(), apdeployapp.ApplyRequest{File: filepath.Join(w.workspace, name)})
	if err != nil {
		w.t.Fatalf("apply: %v", err)
	}
	for _, write := range result.Writes {
		w.t.Logf("%s %s = %s %s %s", write.Kind, write.Op, write.Result, write.Code, write.Detail)
	}
	for _, op := range result.Plan.Ops {
		w.t.Logf("%s = %s %s: %s", op.ID, op.Status, op.Code, op.Detail)
	}
	return result
}

// requireWrites requires an apply's writes, given as "kind op result".
func (w *planWorld) requireWrites(result apdeployapp.ApplyResult, want ...string) {
	w.t.Helper()
	var got []string
	for _, write := range result.Writes {
		got = append(got, fmt.Sprintf("%s %s %s", write.Kind, write.Op, write.Result))
	}
	if !slices.Equal(got, want) {
		w.t.Fatalf("the apply sent %q, want %q", got, want)
	}
}

// approveNext approves what an apply's next steps ask each operator to
// review, and nothing else. A deployment file names a node as the test does; a
// network file names it by its endpoint (addNode).
func (w *planWorld) approveNext(result apdeployapp.ApplyResult) {
	w.t.Helper()
	for _, step := range result.Next {
		if step.Code != apdeployapp.NextReviewChanges {
			w.t.Fatalf("next = %+v, want reviews only", result.Next)
		}
		for _, id := range step.Changes {
			w.approve(strings.TrimSuffix(step.Node, "-node"), id)
		}
	}
}

// settle applies a file and approves what waits for review, until nothing
// does. It returns the last apply's result with the writes of them all.
func (w *planWorld) settle(name string) apdeployapp.ApplyResult {
	w.t.Helper()
	var writes []apdeployapp.Write
	for range 5 {
		result := w.applyFile(name)
		writes = append(writes, result.Writes...)
		if !slices.ContainsFunc(result.Next, func(s apdeployapp.NextStep) bool { return s.Code == apdeployapp.NextReviewChanges }) {
			result.Writes = writes
			return result
		}
		w.approveNext(result)
	}
	w.t.Fatalf("%s is still under review after %+v", name, writes)
	return apdeployapp.ApplyResult{}
}

// requireKeys requires how many keys each node holds: none was made twice.
func (w *planWorld) requireKeys(want map[string]int) {
	w.t.Helper()
	for name, count := range want {
		keys, err := w.nodes[name].client.GetKeysWithContext(w.t.Context())
		if err != nil || len(keys.Keys) != count {
			w.t.Fatalf("%s's keys = %+v, %v; want %d", name, keys, err, count)
		}
	}
}

// apdeploy takes an empty signer and an empty cosigner to a deployment
// through apply alone, with the operators approving what it asks them to.
func TestApdeployAppliesADeployment(t *testing.T) {
	w, text := startPlanWorld(t)
	assetOp := fmt.Sprintf("asset:vault/%s/%d", w.network, w.assetID)
	w.write("deployment.yaml", text)
	w.approveAgent("vault")
	w.approveAgent("control")

	first := w.apply()
	w.requireWrites(first,
		"generate gen:control.ops created", "generate gen:vault.hot created", "file "+assetOp+" pending",
		"generate gen:vault.reserve created", "file ref:vault/ops-cosigner pending")
	// Nothing more to send until the operator decides.
	w.requireWrites(w.apply())
	w.approveNext(first)

	second := w.apply()
	w.requireWrites(second, "generate gen:vault.treasury created", "file pol:control pending", "file pol:vault pending")

	// The file changes while its policies wait for review: the open change is
	// withdrawn, and its replacement filed.
	w.write("treasury.json", w.treasuryPolicy("3000"))
	third := w.apply()
	w.requireWrites(third, "withdraw pol:vault withdrawn", "file pol:vault pending")
	if state := w.change("vault", third.Writes[0].Change.ID).State; state != signerapi.ChangeStateWithdrawn {
		t.Fatalf("the superseded change is %s", state)
	}
	w.approveNext(third)

	last := w.apply()
	w.requireWrites(last)
	if last.Next != nil {
		t.Fatalf("next = %+v with everything in place", last.Next)
	}
	w.requireConverged(*last.Plan)
	w.requireConverged(w.plan(text))
	w.requireKeys(map[string]int{"vault": 3, "control": 1})

	// A file that contradicts a key that exists writes nothing, whatever else
	// it asks for.
	w.write("treasury.json", w.treasuryPolicy("4000"))
	w.write("reserve.yaml", "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@vault.hot\"]\nrekey: {authority: refused}\n")
	conflict := w.apply()
	w.requireWrites(conflict)
	w.requirePlanned(*conflict.Plan, map[string]string{"gen:vault.reserve": "conflict contract_differs"})
	if conflict.Next[0].Code != apdeployapp.NextResolveConflict {
		t.Fatalf("next = %+v", conflict.Next)
	}
}

// An apply interrupted on the way is taken up by the next, with nothing made
// twice.
func TestApdeployTakesUpAnInterruptedApply(t *testing.T) {
	w, text := startPlanWorld(t)
	w.write("deployment.yaml", text)
	for _, node := range []string{"vault", "control"} {
		w.approveAgent(node)
	}

	// Interrupt a run once its first key exists, wherever it has got to.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		defer cancel()
		for ctx.Err() == nil {
			if keys, err := w.nodes["control"].client.GetKeysWithContext(ctx); err != nil || len(keys.Keys) > 0 {
				return
			}
		}
	}()
	interrupted, err := w.agent.Apply(ctx, apdeployapp.ApplyRequest{File: filepath.Join(w.workspace, "deployment.yaml")})
	if !errors.Is(err, context.Canceled) || interrupted.Plan != nil || len(interrupted.Writes) == 0 {
		t.Fatalf("the interrupted apply = %+v, %v", interrupted, err)
	}
	t.Logf("interrupted after %+v", interrupted.Writes)

	result := w.settle("deployment.yaml")
	for _, write := range result.Writes {
		if write.Kind == apdeployapp.WriteWithdraw {
			t.Errorf("withdrew %+v", write)
		}
	}
	w.requireConverged(*result.Plan)
	w.requireWrites(w.apply())
	w.requireKeys(map[string]int{"vault": 3, "control": 1})

	w.rekeyAsHandedOver(text)
	w.applyManualsAnchorAccounts()
}

// applyManualsAnchorAccounts puts the manual's example of accounts limited to
// each other on vault, where nothing but its rekeys is left to do.
func (w *planWorld) applyManualsAnchorAccounts() {
	w.t.Helper()
	manual, err := os.ReadFile(filepath.Join("..", "..", "docs", "USER_APDEPLOY_MCP_MANUAL.md"))
	if err != nil {
		w.t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(manual), "\n### Anchor accounts\n")
	blocks := strings.Split(section, "\n```")
	if len(blocks) < 4 {
		w.t.Fatalf("the section has %d parts", len(blocks))
	}
	here := strings.NewReplacer("finance-signer", "vault-node", "mainnet", w.network)
	guard := here.Replace(strings.TrimPrefix(blocks[3], "json\n"))
	if err := os.MkdirAll(filepath.Join(w.workspace, "policies"), 0o700); err != nil {
		w.t.Fatal(err)
	}
	w.write("policies/a-guard.json", guard)
	w.write("policies/b-guard.json", strings.NewReplacer("@vault.a", "@vault.b", "@vault.b", "@vault.a").Replace(guard))
	w.write("deployment.yaml", here.Replace(strings.TrimPrefix(blocks[1], "yaml\n")))

	result := w.settle("deployment.yaml")
	if len(result.Writes) != 6 || !result.Plan.Settled() || len(result.Plan.Warnings) != 0 {
		w.t.Fatalf("writes %+v, warnings %+v", result.Writes, result.Plan.Warnings)
	}
	status := w.status(apdeployapp.StatePending, "deployment.yaml", "")
	w.requirePlanned(status.Plan, map[string]string{
		"pol:vault": "matched", "rekey:" + w.network + "/@vault.a": "waiting rekey_pending", "rekey:" + w.network + "/@vault.b": "waiting rekey_pending",
	})
	for _, key := range status.Handoff[0].Keys {
		if strings.HasSuffix(key.Key, "-guard") && (key.Rekey != "only_these" || len(key.RekeyTo) != 1 || len(key.Recipients) != 1) {
			w.t.Errorf("handoff of %s = %+v", key.Key, key)
		}
	}
}
