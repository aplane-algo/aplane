// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	asaregistry "github.com/aplane-algo/aplane/internal/asa/registry"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// assetTestSigner is routeTestSigner reading testnet assets from node.
func assetTestSigner(t *testing.T) (server *Signer, client, agent string, node *algodAssets) {
	t.Helper()
	server, client, agent = routeTestSigner(t)
	node = &algodAssets{}
	serveAlgod(server, node)
	return server, client, agent, node
}

func assetProposal(requestID string, assetID uint64) signerapi.FileChangeRequest {
	return signerapi.FileChangeRequest{RequestID: requestID, Kind: signerapi.ChangeKindAsset,
		Asset: &signerapi.AssetChangeRequest{Network: "testnet", AssetID: assetID}}
}

// builtinTestnetAsset is a built-in testnet asset and its unit.
func builtinTestnetAsset() (uint64, string) {
	for id, info := range asaregistry.AllBuiltinMetadata("testnet") {
		return id, info.UnitName
	}
	panic("no built-in testnet asset")
}

// inASASet reports whether the node's ASA set holds assetID as the
// operator's.
func inASASet(t *testing.T, server *Signer, assetID uint64) bool {
	t.Helper()
	list := server.adminServices().adminApp().ListASASet()
	for _, asset := range list.Assets {
		if asset.AssetID == assetID && asset.Origin == "operator" {
			return true
		}
	}
	return false
}

// An asset filing names a network and an asset; the node reads the asset
// from its own algod and files what it read, which the agent reads back
// while the change is open. An agent can't send an observation of its own.
// A network the node does not know, an asset the set has, one the node's
// algod does not have and a failed read are refused as the lookup refuses
// them; the same agent proposes an asset once at a time, and another agent
// may propose it as well.
func TestAssetFilingRunsTheFirstLookup(t *testing.T) {
	server, client, agent, node := assetTestSigner(t)
	routeError(t, "a client's filing", serveAs(server, client, auth.RoleClient, http.MethodPost, "/changes", assetProposal("", 777)),
		http.StatusForbidden, signerapi.ErrCodeForbidden)

	filed := fileAs(t, server, agent, assetProposal("a1", 777), http.StatusCreated)
	if filed.Kind != signerapi.ChangeKindAsset || filed.State != signerapi.ChangeStatePending || filed.Selectors == nil || len(filed.Selectors) != 0 ||
		filed.Asset == nil || filed.Asset.Network != "testnet" || filed.Asset.GenesisHash != testnetGenesisB64 || filed.Asset.AssetID != 777 ||
		filed.Asset.Observation != nil || filed.Policies != nil {
		t.Fatalf("filed = %+v %+v", filed, filed.Asset)
	}
	if node.readCount() != 1 {
		t.Fatalf("asset reads = %d, want 1", node.readCount())
	}
	got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+filed.ID, nil)).Change
	if a := got.Asset; a == nil || a.Observation == nil || a.Observation.Name != "Widget" || a.Observation.UnitName != "WDG" ||
		a.Observation.Total != "18446744073709551615" || a.Observation.AssetID != 777 || a.ObservedAt.IsZero() {
		t.Fatalf("GET /changes/{id} = %+v %+v", got, got.Asset)
	}
	if rec := changeRecord(t, server, filed.ID); rec.Asset == nil || rec.Asset.Observation == nil || rec.Asset.Observation.Total != 1<<64-1 || rec.Keys != nil {
		t.Fatalf("the record = %+v", rec)
	}

	builtin, _ := builtinTestnetAsset()
	other := enrollTestAgent(t, server, "other")
	reads := node.readCount()
	for name, tc := range map[string]struct {
		req    any
		status int
		code   string
	}{
		"an observation of the agent's own": {map[string]any{"kind": "asset", "asset": map[string]any{
			"network": "testnet", "asset_id": 778, "observation": map[string]any{"name": "Widget"}}}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		"policies with an asset": {map[string]any{"kind": "asset", "asset": map[string]any{"network": "testnet", "asset_id": 778},
			"policies": map[string]any{}}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		"no asset ID":     {assetProposal("", 0), http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		"unknown network": {signerapi.FileChangeRequest{Kind: signerapi.ChangeKindAsset, Asset: &signerapi.AssetChangeRequest{Network: "nowhere", AssetID: 778}}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		"a built-in":      {assetProposal("", builtin), http.StatusConflict, signerapi.ErrCodeAssetInSet},
	} {
		routeError(t, name, serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", tc.req), tc.status, tc.code)
	}
	if node.readCount() != reads {
		t.Fatal("a filing refused before its read read the asset")
	}
	routeError(t, "an asset the node's algod does not have", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("", 404)),
		http.StatusNotFound, signerapi.ErrCodeNotFound)
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("", 500))
	routeError(t, "a failed read", w, http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
	if body := w.Body.String(); strings.Contains(body, "SECRET") || strings.Contains(body, "mock-algod") {
		t.Fatalf("a failed read told the agent about the node's algod: %s", body)
	}
	routeError(t, "the same asset again", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("", 777)),
		http.StatusConflict, signerapi.ErrCodeChangeConflict)
	if theirs := fileAs(t, server, other, assetProposal("", 777), http.StatusCreated); theirs.ID == filed.ID {
		t.Fatal("another agent's proposal is the first agent's")
	}

	w = serveAs(server, agent, auth.RoleAgent, http.MethodDelete, "/changes/"+filed.ID, nil)
	receipt := decodeRouteReply[signerapi.ChangeResponse](t, w).Change
	if w.Code != http.StatusOK || receipt.State != signerapi.ChangeStateWithdrawn || receipt.Asset == nil || receipt.Asset.AssetID != 777 || receipt.Asset.Observation != nil {
		t.Fatalf("withdrawn = %d %+v", w.Code, receipt)
	}
	if got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+filed.ID, nil)).Change; got.Asset == nil || got.Asset.Observation != nil || got.Asset.AssetID != 777 {
		t.Fatalf("the receipt = %+v", got.Asset)
	}
}

// A retried asset filing is answered from its request ID, matched on the
// chain and the asset, without reading the chain again: not even once the
// asset is gone. Another asset under the same request ID is a conflict.
func TestAnAssetRetryIsReplayedWithoutARead(t *testing.T) {
	server, _, agent, node := assetTestSigner(t)
	filed := fileAs(t, server, agent, assetProposal("a1", 777), http.StatusCreated)
	node.set(func(a *algodAssets) { a.gone = true })
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("a1", 777))
	if reply := decodeRouteReply[signerapi.ChangeResponse](t, w); w.Code != http.StatusOK || !reply.Replayed || reply.Change.ID != filed.ID {
		t.Fatalf("replay = %d %+v", w.Code, reply)
	}
	if node.readCount() != 1 {
		t.Fatalf("asset reads = %d, want only the filing's", node.readCount())
	}
	routeError(t, "another asset under the request ID", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("a1", 778)),
		http.StatusConflict, signerapi.ErrCodeChangeConflict)
	routeError(t, "a policies change under the request ID", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes",
		proposal(policyBase(t, server, agent), "a1", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey, Document: testSignerPolicy})),
		http.StatusConflict, signerapi.ErrCodeChangeConflict)
}

// An asset filing counts against the agent's change-write budget and its
// chain-read budget both.
func TestAnAssetFilingChargesBothBudgets(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	lookup := func(fingerprint string) *httptest.ResponseRecorder {
		return serveAs(server, fingerprint, auth.RoleAgent, http.MethodPost, "/assets/lookup", signerapi.AssetLookupRequest{Network: "testnet", AssetID: 777})
	}
	fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	for i := 1; i < 20; i++ {
		if w := lookup(agent); w.Code != http.StatusOK {
			t.Fatalf("lookup %d = %d %s", i+1, w.Code, w.Body.String())
		}
	}
	routeError(t, "a lookup past the filing's share", lookup(agent), http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
	routeError(t, "an asset filing past the lookups", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("", 779)),
		http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)

	other := enrollTestAgent(t, server, "other")
	fileAs(t, server, other, assetProposal("", 778), http.StatusCreated)
	for i := 1; i < 30; i++ {
		if w := serveAs(server, other, auth.RoleAgent, http.MethodDelete, "/changes/chg-0000000000000000", nil); w.Code != http.StatusNotFound {
			t.Fatalf("withdrawal %d = %d %s", i+1, w.Code, w.Body.String())
		}
	}
	routeError(t, "a withdrawal past the filing's share", serveAs(server, other, auth.RoleAgent, http.MethodDelete, "/changes/chg-0000000000000000", nil),
		http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
}

// The operator approves an asset change: the node reads the asset again,
// finds it as filed, and adds it to the ASA set in a generation carrying
// the change's operation ID. The agent reads it applied, and the audit log
// names the asset at every step.
func TestOperatorApprovesAnAssetChange(t *testing.T) {
	server, _, agent, node := assetTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	filed := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	approved := approve(server, filed)
	if !approved.Success || approved.GenerationID == "" || approved.Change.State != string(changequeue.StateApplied) || approved.PolicySetSHA256 != "" {
		t.Fatalf("approval = %+v", approved)
	}
	if node.readCount() != 2 {
		t.Fatalf("asset reads = %d, want the filing's and the approval's", node.readCount())
	}
	if got := currentOperationID(t, server); got != changequeue.OperationIDFor(filed.ID) {
		t.Fatalf("operation ID = %q", got)
	}
	if !inASASet(t, server, 777) {
		t.Fatal("the asset is not in the ASA set")
	}
	got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+filed.ID, nil)).Change
	if got.State != signerapi.ChangeStateApplied || got.GenerationID != approved.GenerationID || got.Asset == nil || got.Asset.Observation != nil {
		t.Fatalf("the agent reads %+v", got)
	}
	entries := auditEntries(t, auditPath, "CHANGE_FILED", "CHANGE_APPLY_INTENT", "CHANGE_APPLIED")
	if len(entries) != 3 {
		t.Fatalf("audit = %+v", entries)
	}
	for i, e := range entries {
		if e["network"] != "testnet" || e["genesis_hash"] != testnetGenesisB64 || e["asset_id"] != float64(777) {
			t.Fatalf("audit entry %d = %+v", i, e)
		}
	}
	// The asset is in the set now: a new proposal of it is refused.
	routeError(t, "a proposal of an asset in the set", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("", 777)),
		http.StatusConflict, signerapi.ErrCodeAssetInSet)
}

// An approval reads the asset again and compares every field with what the
// filing observed: a changed field, or an asset the node's algod no longer
// has, makes the change stale and mints nothing. The operator, and the
// audit log, read which fields changed; the agent reads only that the
// change is stale.
func TestAssetApprovalComparesEveryField(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*algodAssets)
		names  string
	}{
		"a new manager":     {func(a *algodAssets) { a.manager = "NEWMANAGER" }, "manager"},
		"a new unit":        {func(a *algodAssets) { a.units = map[uint64]string{777: "WDG2"} }, "unit_name"},
		"a destroyed asset": {func(a *algodAssets) { a.gone = true }, "no longer has the asset"},
	} {
		t.Run(name, func(t *testing.T) {
			server, _, agent, node := assetTestSigner(t)
			auditPath := useTestAuditLog(t, server)
			filed := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
			before := currentOperationID(t, server)
			node.set(tc.change)
			result := approve(server, filed)
			if result.Success || result.Code != protocol.ResultCodeASAConfirmationStale || !strings.Contains(result.Error, tc.names) ||
				result.Change.State != string(changequeue.StateStale) {
				t.Fatalf("approval = %+v", result)
			}
			if currentOperationID(t, server) != before || inASASet(t, server, 777) {
				t.Fatal("a stale approval minted a generation")
			}
			w := serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+filed.ID, nil)
			if got := decodeRouteReply[signerapi.ChangeResponse](t, w).Change; got.State != signerapi.ChangeStateStale || strings.Contains(w.Body.String(), tc.names) {
				t.Fatalf("the agent reads %s", w.Body.String())
			}
			stale := auditEntries(t, auditPath, "CHANGE_STALE")
			if len(stale) != 1 || stale[0]["result_code"] != protocol.ResultCodeASAConfirmationStale || !strings.Contains(stale[0]["reason"].(string), tc.names) ||
				stale[0]["asset_id"] != float64(777) {
				t.Fatalf("audit = %+v", stale)
			}
		})
	}
}

// A read that fails at approval refuses it with nothing reserved, and the
// change stays pending for the operator to approve again.
func TestAFailedReadAtApprovalLeavesTheChangePending(t *testing.T) {
	server, _, agent, node := assetTestSigner(t)
	useTestAuditLog(t, server)
	filed := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	node.set(func(a *algodAssets) { a.failing = true })
	result := approve(server, filed)
	if result.Success || result.Code != protocol.ResultCodeASALookupFailed {
		t.Fatalf("approval = %+v", result)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending || rec.ReservedGenerationID != "" {
		t.Fatalf("the change after a failed read = %+v", rec)
	}
	node.set(func(a *algodAssets) { a.failing = false })
	if again := approve(server, filed); !again.Success {
		t.Fatalf("approval once the read works = %+v", again)
	}
}

// An asset the operator adds to the set while a proposal of it is pending
// makes the proposal stale: the list says so, and its approval marks it
// stale without reading the chain's answer into the set again.
func TestAnAssetTheOperatorAddedMakesItsProposalStale(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	app := server.adminServices().adminApp()
	filed := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	looked := app.LookupASA(context.Background(), adminproto.LookupASARequest{Network: "testnet", AssetID: 777})
	if added := app.AddASA(context.Background(), adminproto.AddASARequest{Confirmed: looked.Asset}); !added.Success {
		t.Fatalf("AddASA() = %+v", added)
	}
	list := app.ListChanges(adminproto.ListChangesRequest{})
	if len(list.Changes) != 1 || !list.Changes[0].Stale {
		t.Fatalf("list = %+v", list)
	}
	if review := app.ReviewChange(adminproto.ChangeReviewRequest{ID: filed.ID}); !review.Success || review.Asset == nil || len(review.Errors) == 0 {
		t.Fatalf("review = %+v", review)
	}
	before := currentOperationID(t, server)
	result := approve(server, filed)
	if result.Success || result.Code != protocol.ResultCodeASAConfirmationStale || result.Change.State != string(changequeue.StateStale) {
		t.Fatalf("approval = %+v", result)
	}
	if currentOperationID(t, server) != before {
		t.Fatal("a stale approval minted a generation")
	}
}

// The approval's second read happens before the store lock: while algod
// holds it, the store can be inspected. So does the filing's first read.
func TestAssetApprovalReadsOutsideTheStoreLock(t *testing.T) {
	server, _, agent, node := assetTestSigner(t)
	useTestAuditLog(t, server)
	deps := signerAdminAppDeps{signer: server}
	hold := func(read func()) {
		t.Helper()
		gate, reading := make(chan struct{}), make(chan struct{})
		node.set(func(a *algodAssets) { a.gate, a.reading = gate, reading })
		done := make(chan struct{})
		go func() { defer close(done); read() }()
		select {
		case <-reading:
		case <-done:
			t.Fatal("the asset was not read")
		case <-time.After(10 * time.Second):
			t.Fatal("the asset was not read within 10s")
		}
		ran := false
		err := deps.TryWithStoreInspection(func() error { ran = true; return nil })
		close(gate)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the request did not end within 10s of its read")
		}
		node.set(func(a *algodAssets) { a.gate, a.reading = nil, nil })
		if err != nil || !ran {
			t.Fatalf("store inspection during the read: %v, ran %v", err, ran)
		}
	}
	var filed signerapi.Change
	hold(func() { filed = fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated) })
	var result adminproto.ApproveChangeResult
	hold(func() { result = approve(server, filed) })
	if !result.Success {
		t.Fatalf("approval = %+v", result)
	}
}

// Approving an asset changes the ASA set, which every pending policy
// change's snapshot digests: each reads as stale at once, and its approval
// is refused as one.
func TestApprovingAnAssetStalesPendingPolicyChanges(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	policies := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	asset := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	if approved := approve(server, asset); !approved.Success {
		t.Fatalf("asset approval = %+v", approved)
	}
	got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+policies.ID, nil)).Change
	if !got.Stale {
		t.Fatalf("the policy change after the asset's approval = %+v", got)
	}
	result := approve(server, policies)
	if result.Success || result.Code != protocol.ResultCodePolicySnapshotChanged || result.Change.State != string(changequeue.StateStale) {
		t.Fatalf("policy approval = %+v", result)
	}
}

// failRenameAfter makes every rename of a file named name fail after the
// first skip.
func failRenameAfter(t *testing.T, name string, skip int) {
	t.Helper()
	seen := 0
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && filepath.Base(path) == name {
			if seen++; seen > skip {
				return errors.New("injected rename failure")
			}
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
}

// An asset change an interrupted approval left applying is resolved from
// the lineage, under the ASA set's operation: one whose commit landed reads
// applied with its generation, one whose commit never ran failed, and one
// whose lineage a missing prior cuts off unknown.
func TestAnInterruptedAssetApprovalIsResolvedFromTheLineage(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	app := server.adminServices().adminApp()
	ir := server.productRuntime()
	other := enrollTestAgent(t, server, "other")
	landed := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	never := fileAs(t, server, agent, assetProposal("", 778), http.StatusCreated)
	cutOff := fileAs(t, server, other, assetProposal("", 779), http.StatusCreated)

	// The first one's commit lands, and the queue write recording its
	// outcome fails, as a crash there would leave it.
	failRenameAfter(t, storepaths.ChangeQueueName, 1)
	result := approve(server, landed)
	fsutil.TestHook = nil
	if !result.Success || result.ReceiptError == "" || result.GenerationID == "" {
		t.Fatalf("approval = %+v", result)
	}
	if rec := changeRecord(t, server, landed.ID); rec.State != changequeue.StateApplying {
		t.Fatalf("the landed change before the resolution = %+v", rec)
	}
	resolve := func() {
		t.Helper()
		if result := app.ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: "chg-0000000000000000"}, nil); result.Code != protocol.ResultCodeNotFound {
			t.Fatalf("approval of no change = %+v", result)
		}
	}
	resolve()
	if rec := changeRecord(t, server, landed.ID); rec.State != changequeue.StateApplied || rec.GenerationID != result.GenerationID {
		t.Fatalf("the landed change = %+v", rec)
	}

	reserve := func(id string) {
		t.Helper()
		active, err := ir.ActivePaths()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ir.UpdateChanges(time.Now(), func(q *changequeue.Queue) (*changequeue.Queue, error) {
			next, _, err := q.Reserve(id, "operator", active.GenerationID(), time.Now())
			return next, err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// One change is reserved, two generations follow, and the first of
	// them goes missing, so the lineage from the current one no longer
	// reaches its reservation. The other is reserved at the current one,
	// where its commit never ran.
	reserve(cutOff.ID)
	var minted []string
	for _, fee := range []string{"7000", "8000"} {
		base := policyBase(t, server, agent)
		committed := app.ApplyPolicy(adminproto.ApplyPolicyRequest{
			Documents: []adminproto.PolicyDocument{{Key: policy.DefaultKey,
				Document: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"`+fee+`"}`)}},
			ExpectedPolicySetSHA256: base.PolicySetSHA256, ExpectedSnapshotSHA256: base.SnapshotSHA256,
		})
		if !committed.Success {
			t.Fatalf("commit: %s %s", committed.Code, committed.Error)
		}
		minted = append(minted, committed.GenerationID)
	}
	reserve(never.ID)
	if err := os.Remove(app.Deps.KeyPaths().GenerationPaths(minted[0]).SealPath()); err != nil {
		t.Fatal(err)
	}
	resolve()
	if rec := changeRecord(t, server, never.ID); rec.State != changequeue.StateFailed || rec.GenerationID != "" {
		t.Fatalf("the change never committed = %+v", rec)
	}
	if rec := changeRecord(t, server, cutOff.ID); rec.State != changequeue.StateUnknown {
		t.Fatalf("the change whose lineage is cut off = %+v", rec)
	}
}

// An asset approval whose store root is not durable is uncertain, as a
// policy approval's is: the change stays applying until the reconcile
// syncs the root and reads its outcome from the lineage, under the ASA
// set's operation.
func TestAnUncertainAssetApprovalWaitsForTheReconcile(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	filed := fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
	failDirSyncAfter(t, "store-root.enc", true)
	result := approve(server, filed)
	fsutil.TestHook = nil
	if !result.CommitUncertain || result.Success || result.Code != protocol.ResultCodeASACommitUncertain {
		t.Fatalf("approval = %+v, want an uncertain commit", result)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplying {
		t.Fatalf("the change after an uncertain commit = %+v", rec)
	}
	if reconciled := server.adminServices().backupServices().ReconcileStore(); !reconciled.Success {
		t.Fatalf("ReconcileStore() = %+v", reconciled)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplied || rec.GenerationID == "" || rec.GenerationID != result.GenerationID {
		t.Fatalf("the change after the reconcile = %+v, result %+v", rec, result)
	}
	if !inASASet(t, server, 777) {
		t.Fatal("the asset is not in the ASA set after the reconcile")
	}
}
