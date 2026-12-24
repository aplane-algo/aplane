// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// failRecording has the node fail to record what became of a change: its
// change queue is not durable or, once the store has committed when committed
// is set, not written, until fsutil.TestHook is cleared.
func failRecording(t *testing.T, committed bool) {
	stored, queue := false, false
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename {
			queue = filepath.Base(path) == storepaths.ChangeQueueName
			if committed && stored && queue {
				return errors.New("injected rename failure")
			}
			stored = stored || filepath.Base(path) == "store-root.enc"
		}
		if op == fsutil.OpDirSync && queue && !committed {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
}

// Both holds of an asset filing resolve the changes left applying before
// their replay. The first answers a retry of an asset filing whose approval
// was left applying with its outcome; the second resolves a change left
// applying while the asset was read.
func TestBothHoldsOfAnAssetFilingResolveFirst(t *testing.T) {
	approveUnrecorded := func(t *testing.T, server *Signer, change signerapi.Change) {
		t.Helper()
		failRecording(t, true)
		result := approve(server, change)
		fsutil.TestHook = nil
		if rec := changeRecord(t, server, change.ID); rec.State != changequeue.StateApplying {
			t.Fatalf("after an approval whose receipt was not written (%+v) = %+v, want it applying", result, rec)
		}
	}
	t.Run("a retry in the first", func(t *testing.T) {
		server, _, deployer, _ := assetTestSigner(t)
		useTestAuditLog(t, server)
		approveUnrecorded(t, server, fileAs(t, server, deployer, assetProposal("a1", 777), http.StatusCreated))
		w := serveAs(server, deployer, http.MethodPost, "/changes", assetProposal("a1", 777))
		if replayed := decodeRouteReply[signerapi.ChangeResponse](t, w); w.Code != http.StatusOK || !replayed.Replayed ||
			replayed.Change.State != signerapi.ChangeStateApplied {
			t.Fatalf("the retry = %d %+v, want the change applied", w.Code, replayed)
		}
	})
	t.Run("left applying during the read", func(t *testing.T) {
		server, _, deployer, node := assetTestSigner(t)
		useTestAuditLog(t, server)
		mine := generateAs(t, server, deployer, "mine")
		filed := fileAs(t, server, deployer, proposal(policyBase(t, server, deployer), "p1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
		gate, reading := make(chan struct{}), make(chan struct{})
		node.set(func(a *algodAssets) { a.gate, a.reading = gate, reading })
		replied := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			replied <- serveAs(server, deployer, http.MethodPost, "/changes", assetProposal("a1", 777))
		}()
		<-reading
		approveUnrecorded(t, server, filed)
		close(gate)
		if w := <-replied; w.Code != http.StatusCreated {
			t.Fatalf("the asset filing = %d %s", w.Code, w.Body.String())
		}
		if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplied {
			t.Fatalf("the change left applying during the read = %+v, want it applied", rec)
		}
	})
}

// kindFilings are a client's filing of each kind through the admin app,
// as the HTTP handler hands it over: a policies change of key, an asset
// change of asset 777, and a reference change importing key 0xcd as ops.
func kindFilings(t *testing.T, base signerapi.PolicyContextResponse, key string) map[changequeue.Kind]adminproto.FileChangeRequest {
	t.Helper()
	envelope, err := json.Marshal(witnessEnvelope(0xcd))
	if err != nil {
		t.Fatal(err)
	}
	return map[changequeue.Kind]adminproto.FileChangeRequest{
		changequeue.KindPolicies: {Kind: string(changequeue.KindPolicies),
			BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
			Documents: []adminproto.PolicyDocument{{Key: key, Document: keyDocument(key, `{"max_fee_microalgos":"5000"}`).Document}}},
		changequeue.KindAsset: {Kind: string(changequeue.KindAsset), Asset: adminproto.LookupASARequest{Network: "testnet", AssetID: 777}},
		changequeue.KindReference: {Kind: string(changequeue.KindReference),
			Reference: adminproto.ImportCosignerReferenceRequest{Name: "ops", EnvelopeJSON: string(envelope)}},
	}
}

// requireNothingFiled checks that nothing was filed, committed, added or
// imported since before.
func requireNothingFiled(t *testing.T, server *Signer, what, before string) {
	t.Helper()
	if q, err := server.productRuntime().Changes(time.Now()); err != nil || len(q.Records()) != 0 {
		t.Fatalf("%s: filed %v (%v)", what, q.Records(), err)
	}
	if got := currentOperationID(t, server); got != before {
		t.Fatalf("%s: committed %q", what, got)
	}
	if inASASet(t, server, 777) || referenceHolds(t, server, "ops") != "" {
		t.Fatalf("%s: the asset was added or the reference imported", what)
	}
}

// A change of each kind waits for the operator: filing it leaves it pending
// and commits, adds or imports nothing, and neither does filing it again or an
// unlock, which resolves changes an approval left applying. Only the
// operator's approval applies it.
func TestEveryKindOfFilingWaitsForTheOperator(t *testing.T) {
	for _, kind := range []changequeue.Kind{changequeue.KindPolicies, changequeue.KindAsset, changequeue.KindReference} {
		t.Run(string(kind), func(t *testing.T) {
			server, _, deployer, _ := assetTestSigner(t)
			useTestAuditLog(t, server)
			base := policyBase(t, server, deployer)
			mine := generateAs(t, server, deployer, "mine")
			filing := kindFilings(t, base, mine)[kind]
			filing.RequestID = "r1"
			ctx := deployerContext(deployer)
			before := currentOperationID(t, server)
			filed := server.adminServices().adminApp().FileChange(ctx, filing)
			if !filed.Success {
				t.Fatalf("filing = %+v", filed)
			}
			requireWaiting := func(what string) {
				t.Helper()
				if rec := changeRecord(t, server, filed.Change.ID); rec.State != changequeue.StatePending {
					t.Fatalf("%s: the change = %+v, want it pending", what, rec)
				}
				if got := currentOperationID(t, server); got != before {
					t.Fatalf("%s: committed %q", what, got)
				}
				if inASASet(t, server, 777) || referenceHolds(t, server, "ops") != "" {
					t.Fatalf("%s: the asset was added or the reference imported", what)
				}
			}
			requireWaiting("filed")
			if again := server.adminServices().adminApp().FileChange(ctx, filing); !again.Success || again.Change.ID != filed.Change.ID {
				t.Fatalf("filing again = %+v", again)
			}
			requireWaiting("filed again")
			server.productRuntime().Lock()
			if success, _, errMsg, _ := server.adminServices().UnlockIdentity(context.Background(), testPassphrase); !success {
				t.Fatalf("unlock: %s", errMsg)
			}
			requireWaiting("after an unlock")
			if result := approve(server, signerapi.Change{ID: filed.Change.ID, ContentSHA256: filed.Change.ContentSHA256}); !result.Success {
				t.Fatalf("approval = %+v", result)
			}
			if rec := changeRecord(t, server, filed.Change.ID); rec.State != changequeue.StateApplied {
				t.Fatalf("approved: the change = %+v, want it applied", rec)
			}
		})
	}
}

// A filing of each kind is admitted only for a connection not revoked whose
// key is still enrolled: a revoked connection, its key still enrolled, and a
// key no longer enrolled, its connection never flagged, are each refused, with
// nothing filed or applied.
func TestEveryKindOfFilingAdmitsOnlyAnEnrolledClient(t *testing.T) {
	for _, who := range []string{"revoked", "unenrolled"} {
		for _, kind := range []changequeue.Kind{changequeue.KindPolicies, changequeue.KindAsset, changequeue.KindReference} {
			t.Run(who+"/"+string(kind), func(t *testing.T) {
				server, _, deployer, node := assetTestSigner(t)
				useTestAuditLog(t, server)
				base := policyBase(t, server, deployer)
				mine := generateAs(t, server, deployer, "mine")
				revocation := &auth.Revocation{}
				if who == "revoked" {
					revocation.Revoke()
				} else if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, deployer); err != nil {
					t.Fatal(err)
				}
				before := currentOperationID(t, server)
				ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleClient, deployer, "builder", revocation))
				result := server.adminServices().adminApp().FileChange(ctx, kindFilings(t, base, mine)[kind])
				if result.Success || result.Code != protocol.ErrCodeAuthorizationDenied {
					t.Fatalf("filing = %+v", result)
				}
				requireNothingFiled(t, server, "the refused filing", before)
				if node.readCount() != 0 {
					t.Fatalf("asset reads = %d, want none", node.readCount())
				}
			})
		}
	}
}

// An asset filing reads the asset outside the store mutation lock, so its
// second hold admits its client again: a revocation, or an unenrollment,
// that lands during the read refuses the filing, with nothing filed or
// added.
func TestARevocationDuringAnAssetReadRefusesTheFiling(t *testing.T) {
	for _, who := range []string{"revoked", "unenrolled"} {
		t.Run(who, func(t *testing.T) {
			server, _, deployer, node := assetTestSigner(t)
			useTestAuditLog(t, server)
			before := currentOperationID(t, server)
			revocation := &auth.Revocation{}
			ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleClient, deployer, "builder", revocation))
			gate, reading := make(chan struct{}), make(chan struct{})
			node.set(func(a *algodAssets) { a.gate, a.reading = gate, reading })
			done := make(chan adminproto.ChangeResult, 1)
			go func() {
				done <- server.adminServices().adminApp().FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindAsset),
					Asset: adminproto.LookupASARequest{Network: "testnet", AssetID: 777}})
			}()
			select {
			case <-reading:
			case result := <-done:
				t.Fatalf("the filing ended before its read: %+v", result)
			case <-time.After(10 * time.Second):
				t.Fatal("the asset was not read within 10s")
			}
			if who == "revoked" {
				revocation.Revoke()
			} else if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, deployer); err != nil {
				t.Fatal(err)
			}
			close(gate)
			var result adminproto.ChangeResult
			select {
			case result = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the filing did not end within 10s of its read")
			}
			node.set(func(a *algodAssets) { a.gate, a.reading = nil, nil })
			if result.Success || result.Code != protocol.ErrCodeAuthorizationDenied {
				t.Fatalf("filing = %+v", result)
			}
			requireNothingFiled(t, server, "the refused filing", before)
		})
	}
}

// A filing of each kind is refused while the signer is locked or in recovery,
// with nothing filed or applied, a reference included, whose import checks no
// lock of its own.
func TestEveryKindOfFilingIsRefusedLockedOrInRecovery(t *testing.T) {
	for name, state := range map[string]struct {
		enter func(*Signer)
		code  string
	}{
		"locked":   {func(s *Signer) { s.productRuntime().Lock() }, protocol.ErrCodeSignerLocked},
		"recovery": {func(s *Signer) { s.productRuntime().EnterRecovery(nil) }, protocol.ResultCodeRecoveryBlocked},
	} {
		for _, kind := range []changequeue.Kind{changequeue.KindPolicies, changequeue.KindAsset, changequeue.KindReference} {
			t.Run(name+"/"+string(kind), func(t *testing.T) {
				server, _, deployer, node := assetTestSigner(t)
				useTestAuditLog(t, server)
				base := policyBase(t, server, deployer)
				mine := generateAs(t, server, deployer, "mine")
				filing := kindFilings(t, base, mine)[kind]
				state.enter(server)
				ctx := deployerContext(deployer)
				result := server.adminServices().adminApp().FileChange(ctx, filing)
				if result.Success || result.Code != state.code || result.Change.ID != "" {
					t.Fatalf("filing = %+v, want %s", result, state.code)
				}
				if node.readCount() != 0 {
					t.Fatalf("asset reads = %d, want none", node.readCount())
				}
				if referenceHolds(t, server, "ops") != "" {
					t.Fatal("the reference was imported")
				}
			})
		}
	}
}

// A filing whose judgement passes but whose node base cannot be read is
// refused policy_unavailable with nothing filed: what it would mark stale,
// and the base its answer reports, are unknown.
func TestAFilingNeedsTheNodesBase(t *testing.T) {
	server, _, deployer, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, deployer)
	before := currentOperationID(t, server)
	server.productRuntime().SetVerifiedPolicyState(nil, nil, nil)
	ctx := deployerContext(deployer)
	result := server.adminServices().adminApp().FileChange(ctx, kindFilings(t, base, "")[changequeue.KindReference])
	if result.Success || result.Code != protocol.ResultCodePolicyUnavailable {
		t.Fatalf("filing = %+v", result)
	}
	requireNothingFiled(t, server, "the refused filing", before)
}
