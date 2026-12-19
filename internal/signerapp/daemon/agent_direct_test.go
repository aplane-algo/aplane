// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	signeradmin "github.com/aplane-algo/aplane/internal/signerapp/admin"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"golang.org/x/crypto/ssh"
)

var settingUpdates atomic.Int64

// setAgentChanges sets agent_changes to mode as the operator's setting
// update does, under the store mutation lock.
func setAgentChanges(t *testing.T, server *Signer, mode string) error {
	t.Helper()
	return server.adminServices().adminApp().UpdateAdminSetting(context.Background(), adminproto.UpdateAdminSettingRequest{
		OperationID: fmt.Sprintf("agent-changes-%s-%d", mode, settingUpdates.Add(1)),
		Key:         adminproto.AdminSettingAgentChanges, Value: mode,
	})
}

func mustSetAgentChanges(t *testing.T, server *Signer, mode string) {
	t.Helper()
	if err := setAgentChanges(t, server, mode); err != nil {
		t.Fatalf("agent_changes %s: %v", mode, err)
	}
}

// operatorSummary is change id as the operator's listing shows it.
func operatorSummary(t *testing.T, server *Signer, id string) adminproto.ChangeSummary {
	t.Helper()
	list := server.adminServices().adminApp().ListChanges(adminproto.ListChangesRequest{Limit: 100})
	for _, change := range list.Changes {
		if change.ID == id {
			return change
		}
	}
	t.Fatalf("the operator's listing has no change %s: %+v", id, list)
	return adminproto.ChangeSummary{}
}

// requireDirectAudit checks change id's audit: no CHANGE_FILED, an intent,
// and then event, each naming its agent as the approver under direct.
func requireDirectAudit(t *testing.T, auditPath, id, principal, event string) {
	t.Helper()
	var events []string
	for _, e := range auditEntries(t, auditPath, "CHANGE_FILED", "CHANGE_APPLY_INTENT", event) {
		if e["change_id"] != id {
			continue
		}
		events = append(events, e["event"].(string))
		if e["approver_principal"] != principal || e["requester_principal"] != principal || e["agent_changes"] != adminproto.AgentChangesDirect {
			t.Fatalf("audit entry %+v, want its agent %s as requester and approver under direct", e, principal)
		}
	}
	if !slices.Equal(events, []string{"CHANGE_APPLY_INTENT", event}) {
		t.Fatalf("audit of %s = %v, want the intent then %s, and no filing", id, events, event)
	}
}

// Under agent_changes direct an agent's change of each kind is applied at
// once and answered 201 with its receipt: committed under its own
// operation ID, decided by its agent, audited with no filing, its intent
// and outcome naming the agent as the approver under direct. An asset is
// read once, by the filing. A retry by request ID returns the receipt.
func TestDirectModeAppliesEachKindAtOnce(t *testing.T) {
	server, _, agent, node := assetTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	principal := auth.RoleAgent.PrincipalID(agent)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)

	applied := fileAs(t, server, agent, proposal(base, "d1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	if applied.State != signerapi.ChangeStateApplied || applied.GenerationID == "" || applied.Reason != "" {
		t.Fatalf("policies change = %+v", applied)
	}
	if got := currentOperationID(t, server); got != changequeue.OperationIDFor(applied.ID) {
		t.Fatalf("operation ID = %q", got)
	}
	if rec := changeRecord(t, server, applied.ID); rec.DecidedBy != principal || rec.Policies != nil {
		t.Fatalf("record = %+v", rec)
	}
	if summary := operatorSummary(t, server, applied.ID); summary.DecidedBy != adminproto.ChangeDecidedByAgent {
		t.Fatalf("the operator reads decided_by %q", summary.DecidedBy)
	}
	requireDirectAudit(t, auditPath, applied.ID, principal, "CHANGE_APPLIED")
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", proposal(base, "d1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)))
	if reply := decodeRouteReply[signerapi.ChangeResponse](t, w); w.Code != http.StatusOK || !reply.Replayed || reply.Change.ID != applied.ID ||
		reply.Change.State != signerapi.ChangeStateApplied {
		t.Fatalf("replay = %d %+v", w.Code, reply)
	}

	asset := fileAs(t, server, agent, assetProposal("a1", 777), http.StatusCreated)
	if asset.State != signerapi.ChangeStateApplied || asset.GenerationID == "" || !inASASet(t, server, 777) {
		t.Fatalf("asset change = %+v", asset)
	}
	if node.readCount() != 1 {
		t.Fatalf("asset reads = %d, want the filing's only", node.readCount())
	}
	requireDirectAudit(t, auditPath, asset.ID, principal, "CHANGE_APPLIED")

	ref := fileAs(t, server, agent, referenceProposal("ops", 0xcd), http.StatusCreated)
	if ref.State != signerapi.ChangeStateApplied || ref.GenerationID != "" || referenceHolds(t, server, "ops") != witnessEnvelope(0xcd).WitnessKeyID {
		t.Fatalf("reference change = %+v", ref)
	}
	requireDirectAudit(t, auditPath, ref.ID, principal, "CHANGE_APPLIED")
}

// A direct filing judges its change as an approval would before anything
// is written: a moved base or no change refuses it with nothing filed. A
// pending change whose base a direct change moved reads as stale, and the
// next direct filing's publish marks it so.
func TestADirectFilingIsJudgedBeforeItIsFiled(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	other := generateAs(t, server, agent, auth.RoleAgent, "other")
	pending := fileAs(t, server, agent, proposal(base, "", keyDocument(other, `{"max_fee_microalgos":"6000"}`)), http.StatusCreated)
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)

	moved := base
	moved.SnapshotSHA256 = "00" + base.SnapshotSHA256[2:]
	routeError(t, "a moved base", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", proposal(moved, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))),
		http.StatusConflict, signerapi.ErrCodePolicySnapshotChanged)
	routeError(t, "no change", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", proposal(base, "", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey, Document: testSignerPolicy})),
		http.StatusConflict, signerapi.ErrCodeNoChange)
	if list := decodeRouteReply[signerapi.ChangeListResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes", nil)); len(list.Changes) != 1 {
		t.Fatalf("a refused direct filing filed something: %+v", list.Changes)
	}

	applied := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	if applied.State != signerapi.ChangeStateApplied {
		t.Fatalf("direct change = %+v", applied)
	}
	if got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+pending.ID, nil)).Change; !got.Stale ||
		got.State != signerapi.ChangeStatePending {
		t.Fatalf("the pending change on the old base = %+v", got)
	}
	fileAs(t, server, agent, proposal(policyBase(t, server, agent), "", keyDocument(mine, `{"max_fee_microalgos":"6000"}`)), http.StatusCreated)
	if rec := changeRecord(t, server, pending.ID); rec.State != changequeue.StateStale {
		t.Fatalf("the pending change after the next direct filing is %s", rec.State)
	}
}

// Every refusal the node makes for its own state after a direct change is
// reserved ends it failed, answered 201: no review follows that could
// approve it again. Its agent reads only the code. The queue filed it, so
// its charge to the direct budget is kept.
func TestADirectRefusalAfterTheReservationEndsTheChangeFailed(t *testing.T) {
	for name, tc := range map[string]struct {
		spy   func(*Signer) changeAuditSpy
		fault func(*testing.T)
		code  string
		// detail is what the audit's reason names; events, the change's
		// audit entries.
		detail string
		events []string
	}{
		"audit write fails": {spy: func(*Signer) changeAuditSpy {
			return changeAuditSpy{err: errors.New("write audit.log: no space left on device")}
		}, code: protocol.ResultCodeAuditWriteFailed, detail: "no space left on device", events: []string{"CHANGE_APPLY_FAILED"}},
		"locked after admission": {spy: func(server *Signer) changeAuditSpy {
			return changeAuditSpy{before: func() { server.productRuntime().Lock() }}
		}, code: protocol.ErrCodeSignerLocked, detail: "locked", events: []string{"CHANGE_APPLY_INTENT", "CHANGE_APPLY_FAILED"}},
		"reservation not durable": {fault: func(t *testing.T) { failDirSyncAfter(t, storepaths.ChangeQueueName, true) },
			code: protocol.ResultCodeChangeQueueUnavailable, detail: "could not record the change's reservation durably", events: []string{"CHANGE_APPLY_FAILED"}},
	} {
		t.Run(name, func(t *testing.T) {
			server, _, agent := routeTestSigner(t)
			auditPath := useTestAuditLog(t, server)
			base := policyBase(t, server, agent)
			mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
			mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
			before := currentOperationID(t, server)
			app := server.adminServices().adminApp()
			warnings := &warnRecorder{Deps: app.Deps}
			app.Deps = warnings
			if tc.spy != nil {
				var released []string
				spy := tc.spy(server)
				spy.released, spy.log = &released, app.ChangeAudit
				app.ChangeAudit = spy
				defer func() {
					if len(released) != 0 {
						t.Errorf("a direct change was released: %v", released)
					}
				}()
			}
			if tc.fault != nil {
				tc.fault(t)
			}
			ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", &auth.Revocation{}))
			asked, kept := 0, 0
			result := app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies),
				BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
				Documents: []adminproto.PolicyDocument{{Key: mine, Document: keyDocument(mine, `{"max_fee_microalgos":"5000"}`).Document}}},
				func() (func(), error) {
					asked++
					kept++
					return func() { kept-- }, nil
				})
			fsutil.TestHook = nil
			if asked != 1 || kept != 1 {
				t.Fatalf("the failed change was charged %d times, %d kept; want its one charge kept", asked, kept)
			}
			want := "the node could not apply the change (" + tc.code + ")"
			if !result.Success || result.Change.State != string(changequeue.StateFailed) || result.Change.Reason != want ||
				result.Change.DecidedBy != adminproto.ChangeDecidedByAgent {
				t.Fatalf("filing = %+v", result)
			}
			// A locked signer's store cannot be read; it was refused before
			// its commit all the same.
			if server.productRuntime().IsUnlocked() {
				if got := currentOperationID(t, server); got != before {
					t.Fatalf("committed %q", got)
				}
			}
			if rec := changeRecord(t, server, result.Change.ID); rec.State != changequeue.StateFailed || rec.Reason != want {
				t.Fatalf("record = %+v", rec)
			}
			// The audit log keeps what the agent does not read: the
			// detail, under the refusal's code.
			var events []string
			principal := auth.RoleAgent.PrincipalID(agent)
			for _, e := range auditEntries(t, auditPath, "CHANGE_FILED", "CHANGE_APPLY_INTENT", "CHANGE_APPLY_FAILED", "CHANGE_RELEASED") {
				if e["change_id"] != result.Change.ID {
					continue
				}
				events = append(events, e["event"].(string))
				if e["approver_principal"] != principal || e["agent_changes"] != adminproto.AgentChangesDirect {
					t.Fatalf("audit entry %+v, want its agent as the approver under direct", e)
				}
				if e["event"] != "CHANGE_APPLY_FAILED" {
					continue
				}
				if reason, _ := e["reason"].(string); e["result_code"] != tc.code || reason == want || !strings.Contains(reason, tc.detail) {
					t.Fatalf("CHANGE_APPLY_FAILED = %+v, want %s naming %q", e, tc.code, tc.detail)
				}
			}
			if !slices.Equal(events, tc.events) {
				t.Fatalf("audit of the change = %v, want %v", events, tc.events)
			}
			// So does the daemon log, which still has it when the audit
			// log is what failed.
			if len(warnings.warned) != 1 || !strings.Contains(warnings.warned[0], result.Change.ID+" failed ("+tc.code+")") ||
				!strings.Contains(warnings.warned[0], tc.detail) {
				t.Fatalf("daemon log warnings = %q", warnings.warned)
			}
		})
	}
}

// warnRecorder records the warnings the admin app writes to the daemon
// log.
type warnRecorder struct {
	signeradmin.Deps
	warned []string
}

func (w *warnRecorder) Warnf(format string, args ...any) {
	w.warned = append(w.warned, fmt.Sprintf(format, args...))
}

// A direct change the node refuses after its reservation, whose failure the
// queue then cannot record (one full disk failed both), stays applying. No
// audit entry has the cause, and the resolution that later records it
// failed does not know it, so the daemon log names the refusal's code and
// cause as well as the receipt's failure.
func TestARefusalTheQueueCannotRecordIsLoggedWithItsCause(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	app := server.adminServices().adminApp()
	warnings := &warnRecorder{Deps: app.Deps}
	app.Deps = warnings
	var released []string
	app.ChangeAudit = changeAuditSpy{
		err: errors.New("write audit.log: no space left on device"), released: &released, log: app.ChangeAudit,
		before: func() { failRenameAfter(t, storepaths.ChangeQueueName, 0) },
	}
	ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", &auth.Revocation{}))
	result := app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies),
		BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
		Documents: []adminproto.PolicyDocument{{Key: mine, Document: keyDocument(mine, `{"max_fee_microalgos":"5000"}`).Document}}}, freeCharge)
	fsutil.TestHook = nil
	if !result.Success || result.Change.State != string(changequeue.StateApplying) {
		t.Fatalf("filing = %+v, want it applying", result)
	}
	for _, entry := range auditEntries(t, auditPath, "CHANGE_APPLY_INTENT", "CHANGE_APPLY_FAILED") {
		if entry["change_id"] == result.Change.ID {
			t.Fatalf("the audit log has an entry for it: %+v", entry)
		}
	}
	if len(warnings.warned) != 1 {
		t.Fatalf("daemon log warnings = %q, want one", warnings.warned)
	}
	for _, want := range []string{result.Change.ID + " stays applying", "(" + protocol.ResultCodeAuditWriteFailed + ")",
		"no space left on device", "the change's outcome could not be recorded in the queue"} {
		if !strings.Contains(warnings.warned[0], want) {
			t.Fatalf("daemon log warning = %q, want it to name %q", warnings.warned[0], want)
		}
	}
}

// Both holds of an asset filing resolve the changes left applying before
// their replay. The first answers a retry of an asset filing left applying
// with its outcome; the second resolves one left applying while the asset
// was read.
func TestBothHoldsOfAnAssetFilingResolveFirst(t *testing.T) {
	t.Run("a retry in the first", func(t *testing.T) {
		server, _, agent, _ := assetTestSigner(t)
		useTestAuditLog(t, server)
		mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
		failDirSyncAfter(t, storepaths.ChangeQueueName, false)
		if w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("a1", 777)); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("filing = %d %s", w.Code, w.Body.String())
		}
		fsutil.TestHook = nil
		w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("a1", 777))
		if replayed := decodeRouteReply[signerapi.ChangeResponse](t, w); w.Code != http.StatusOK || !replayed.Replayed ||
			replayed.Change.State != signerapi.ChangeStateFailed || replayed.Change.Reason != "the commit did not land" {
			t.Fatalf("the retry = %d %+v, want the change failed", w.Code, replayed)
		}
	})
	t.Run("left applying during the read", func(t *testing.T) {
		server, _, agent, node := assetTestSigner(t)
		useTestAuditLog(t, server)
		base := policyBase(t, server, agent)
		mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
		mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
		gate, reading := make(chan struct{}), make(chan struct{})
		node.set(func(a *algodAssets) { a.gate, a.reading = gate, reading })
		replied := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			replied <- serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("a1", 777))
		}()
		<-reading
		failDirSyncAfter(t, storepaths.ChangeQueueName, false)
		if w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", proposal(base, "p1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("the filing during the read = %d %s", w.Code, w.Body.String())
		}
		fsutil.TestHook = nil
		q, err := server.productRuntime().Changes(time.Now())
		if err != nil || len(q.Records()) != 1 || q.Records()[0].State != changequeue.StateApplying {
			t.Fatalf("queue during the read = %v %v, want one change applying", q, err)
		}
		id := q.Records()[0].ID
		close(gate)
		if w := <-replied; w.Code != http.StatusCreated {
			t.Fatalf("the asset filing = %d %s", w.Code, w.Body.String())
		}
		if rec := changeRecord(t, server, id); rec.State != changequeue.StateFailed {
			t.Fatalf("the change left applying during the read = %+v, want it failed", rec)
		}
	})
}

// A direct change whose reservation is not durable, and whose failure
// cannot be recorded either, is answered change_not_durable: the queue may
// not hold it. Its agent's poll only reads it, applying, but every filing
// hold resolves changes left applying before its replay, so a retry by
// request ID, once the queue is durable, answers it failed from the
// lineage, which never reached its operation, and so does any new filing
// of any kind, under either mode. The failure is audited.
func TestADirectChangeTheQueueMayNotHoldIsResolvedLater(t *testing.T) {
	for _, resolver := range []string{"a retry", "a new filing under review", "a reference filing", "an asset filing"} {
		t.Run(resolver, func(t *testing.T) {
			server, _, agent, _ := assetTestSigner(t)
			auditPath := useTestAuditLog(t, server)
			base := policyBase(t, server, agent)
			mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
			mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
			before := currentOperationID(t, server)
			failDirSyncAfter(t, storepaths.ChangeQueueName, false)

			req := proposal(base, "d1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))
			w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req)
			failed := decodeRouteReply[signerapi.ErrorResponse](t, w)
			if w.Code != http.StatusServiceUnavailable ||
				failed.Code != signerapi.ErrCodeUnavailable || failed.Error != "the change was filed but is not yet durable; retry with the same request ID" {
				t.Fatalf("filing = %d %+v", w.Code, failed)
			}
			fsutil.TestHook = nil
			q, err := server.productRuntime().Changes(time.Now())
			if err != nil || len(q.Records()) != 1 {
				t.Fatalf("queue = %v %v", q, err)
			}
			id := q.Records()[0].ID
			polled := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+id, nil))
			if polled.Change.State != signerapi.ChangeStateApplying {
				t.Fatalf("a poll = %+v, want it only read, applying", polled)
			}

			if resolver == "a retry" {
				w = serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req)
				replayed := decodeRouteReply[signerapi.ChangeResponse](t, w)
				if w.Code != http.StatusOK || !replayed.Replayed || replayed.Change.ID != id ||
					replayed.Change.State != signerapi.ChangeStateFailed || replayed.Change.Reason != "the commit did not land" {
					t.Fatalf("retry once durable = %d %+v", w.Code, replayed)
				}
			} else {
				var next signerapi.Change
				switch resolver {
				case "a reference filing":
					next = fileAs(t, server, agent, referenceProposal("ops", 0xcd), http.StatusCreated)
				case "an asset filing":
					next = fileAs(t, server, agent, assetProposal("", 777), http.StatusCreated)
				default:
					mustSetAgentChanges(t, server, adminproto.AgentChangesReview)
					next = fileAs(t, server, agent, proposal(base, "", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey,
						Document: keyDocument(policy.DefaultKey, `{"max_fee_microalgos":"7000"}`).Document}), http.StatusCreated)
				}
				if next.State == signerapi.ChangeStateApplying {
					t.Fatalf("the new filing = %+v", next)
				}
			}
			if rec := changeRecord(t, server, id); rec.State != changequeue.StateFailed || rec.Reason != "the commit did not land" {
				t.Fatalf("the change left applying, after %s = %+v", resolver, rec)
			}
			// An asset filing under direct commits its own change; the one
			// left applying never committed.
			if got := currentOperationID(t, server); got != before && (resolver != "an asset filing" || got == changequeue.OperationIDFor(id)) {
				t.Fatalf("committed %q", got)
			}
			var audited []string
			for _, entry := range auditEntries(t, auditPath, "CHANGE_APPLY_FAILED") {
				if entry["change_id"] == id {
					audited = append(audited, fmt.Sprint(entry["reason"]))
				}
			}
			if len(audited) != 1 || audited[0] != "the commit did not land" {
				t.Fatalf("CHANGE_APPLY_FAILED entries for the change = %q", audited)
			}
		})
	}
}

// A direct commit whose store root is not durable is uncertain: the change
// is answered 201 applying, and the store's reconcile records it applied.
func TestAnUncertainDirectCommitIsAnsweredApplying(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	failDirSyncAfter(t, "store-root.enc", true)

	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	fsutil.TestHook = nil
	if filed.State != signerapi.ChangeStateApplying {
		t.Fatalf("filing = %+v", filed)
	}
	if reconciled := server.adminServices().backupServices().ReconcileStore(); !reconciled.Success {
		t.Fatalf("ReconcileStore() = %+v", reconciled)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplied || rec.GenerationID == "" {
		t.Fatalf("the change after the reconcile = %+v", rec)
	}
}

// An asset filing reads the mode in both its holds of the store mutation
// lock, and a switch between them, either way, refuses it with nothing
// filed: a filing begun under review is never applied, and one begun under
// direct never waits for a review its agent did not ask for.
func TestAModeSwitchDuringAnAssetFilingRefusesIt(t *testing.T) {
	for _, switched := range []struct{ from, to string }{
		{adminproto.AgentChangesReview, adminproto.AgentChangesDirect},
		{adminproto.AgentChangesDirect, adminproto.AgentChangesReview},
	} {
		t.Run(switched.from+" to "+switched.to, func(t *testing.T) {
			server, _, agent, node := assetTestSigner(t)
			useTestAuditLog(t, server)
			if switched.from == adminproto.AgentChangesDirect {
				mustSetAgentChanges(t, server, switched.from)
			}
			gate, reading := make(chan struct{}), make(chan struct{})
			node.set(func(a *algodAssets) { a.gate, a.reading = gate, reading })
			replied := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				replied <- serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", assetProposal("a1", 777))
			}()
			<-reading
			mustSetAgentChanges(t, server, switched.to)
			close(gate)
			w := <-replied
			if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusConflict || reply.Code != signerapi.ErrCodeAgentChangesChanged ||
				reply.Error != "the node's agent_changes mode changed while the change was being filed; nothing was filed. Read /status and submit again" {
				t.Fatalf("filing = %d %+v", w.Code, reply)
			}
			node.set(func(a *algodAssets) { a.gate, a.reading = nil, nil })
			if list := decodeRouteReply[signerapi.ChangeListResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes", nil)); len(list.Changes) != 0 || inASASet(t, server, 777) {
				t.Fatalf("a refused filing left %+v", list.Changes)
			}
			// Nothing was recorded, so the same request ID files afresh
			// under the mode now in effect.
			want := signerapi.ChangeStateApplied
			if switched.to == adminproto.AgentChangesReview {
				want = signerapi.ChangeStatePending
			}
			if again := fileAs(t, server, agent, assetProposal("a1", 777), http.StatusCreated); again.State != want {
				t.Fatalf("the retry = %+v, want %s", again, want)
			}
		})
	}
}

// A switch to direct while a policies or reference filing holds the lock
// waits for it: the change files pending, and stays so.
func TestAChangeFiledBeforeASwitchToDirectStaysPending(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	pending := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	if rec := changeRecord(t, server, pending.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change filed for review is %s under direct", rec.State)
	}
	if approved := approve(server, pending); !approved.Success || approved.Change.DecidedBy != adminproto.ChangeDecidedByOperator {
		t.Fatalf("the operator's approval under direct = %+v", approved)
	}
}

// Direct changes that mint a generation are bounded per agent, sixty an
// hour: past the budget a policies or an asset change is refused
// rate_limited, saying what it bounds, with nothing filed, and still counts
// as a change write. A review filing, and a direct reference change, which
// mints none, are not charged.
func TestDirectChangesAreBudgeted(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	principal := auth.RoleAgent.PrincipalID(agent)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	allowed := 0
	for {
		if _, err := server.agentBudgets.ChargeDirectChange(principal); err != nil {
			break
		}
		allowed++
	}
	if allowed != 60 {
		t.Fatalf("the direct budget allowed %d, want 60", allowed)
	}
	req := proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))

	// Under review the direct budget is never read.
	pending := fileAs(t, server, agent, req, http.StatusCreated)
	serveAs(server, agent, auth.RoleAgent, http.MethodDelete, "/changes/"+pending.ID, nil)

	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	const limited = "too many direct changes: each one copies the node's store into a new generation, so an agent applies at most 60 an hour; try again later"
	for name, filing := range map[string]signerapi.FileChangeRequest{"policies": req, "asset": assetProposal("", 777)} {
		w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", filing)
		if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusTooManyRequests || reply.Code != signerapi.ErrCodeRateLimited ||
			reply.Error != limited {
			t.Fatalf("a direct %s change past the budget = %d %+v", name, w.Code, reply)
		}
	}
	if list := decodeRouteReply[signerapi.ChangeListResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes", nil)); len(list.Changes) != 1 {
		t.Fatalf("a refused direct change filed something: %+v", list.Changes)
	}
	if inASASet(t, server, 777) {
		t.Fatal("the refused asset change was added")
	}
	if ref := fileAs(t, server, agent, referenceProposal("ops", 0xcd), http.StatusCreated); ref.State != signerapi.ChangeStateApplied {
		t.Fatalf("a direct reference change past the budget = %+v", ref)
	}
	// Five change writes so far, the refused direct changes included: the
	// rest of the minute's thirty are all there are.
	for range 30 - 5 {
		if w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req); w.Code != http.StatusTooManyRequests {
			t.Fatalf("a direct change past its budget = %d", w.Code)
		}
	}
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req)
	if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusTooManyRequests ||
		reply.Error != "too many change filings or withdrawals; try again in a minute" {
		t.Fatalf("a filing past the change-write budget = %d %+v", w.Code, reply)
	}
}

// The direct budget is charged only once the filing's hold decides direct
// and has judged the change, and the charge is refunded when the queue
// then files nothing: a change filed for review is not charged, one the
// queue refuses as a conflict is refunded, a charge refused files nothing,
// and a change filed is charged.
func TestTheDirectBudgetIsChargedOnlyForADirectChange(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	other := generateAs(t, server, agent, auth.RoleAgent, "other")
	third := generateAs(t, server, agent, auth.RoleAgent, "third")
	app := server.adminServices().adminApp()
	ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", &auth.Revocation{}))
	// file reports how often the filing asked for a charge and how many
	// charges it kept, its refunds taken back.
	file := func(key, sparse string, allow bool) (result adminproto.ChangeResult, asked, kept int) {
		charge := func() (func(), error) {
			asked++
			if !allow {
				return nil, errors.New("over the budget")
			}
			kept++
			return func() { kept-- }, nil
		}
		result = app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies),
			BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
			Documents: []adminproto.PolicyDocument{{Key: key, Document: keyDocument(key, sparse).Document}}}, charge)
		return result, asked, kept
	}
	if result, asked, _ := file(mine, `{"max_fee_microalgos":"5000"}`, true); !result.Success || asked != 0 {
		t.Fatalf("under review: %+v, asked %d", result, asked)
	}
	if result, asked, _ := file(other, `{"max_fee_microalgos":"5000"}`, true); result.Change.State != string(changequeue.StatePending) || asked != 0 {
		t.Fatalf("a second change under review: %+v, asked %d", result, asked)
	}
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	if result, asked, kept := file(mine, `{"max_fee_microalgos":"6000"}`, true); result.Code != protocol.ResultCodeChangeConflict || asked != 1 || kept != 0 {
		t.Fatalf("a conflict under direct: %+v, asked %d, kept %d", result, asked, kept)
	}
	if result, asked, _ := file(third, `{"max_fee_microalgos":"5000"}`, false); result.Code != protocol.ResultCodeDirectChangeLimit ||
		result.Error != "over the budget" || asked != 1 {
		t.Fatalf("a refused charge: %+v, asked %d", result, asked)
	}
	if q, _ := server.productRuntime().Changes(time.Now()); len(q.Records()) != 2 {
		t.Fatalf("a refused charge filed something: %+v", q.Records())
	}
	// A caller that carries no budget is refused, not let through uncharged.
	if result := app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies),
		BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
		Documents: []adminproto.PolicyDocument{{Key: third, Document: keyDocument(third, `{"max_fee_microalgos":"5000"}`).Document}}}, nil); result.Code != protocol.ResultCodeDirectChangeLimit {
		t.Fatalf("a filing with no budget: %+v", result)
	}
	if q, _ := server.productRuntime().Changes(time.Now()); len(q.Records()) != 2 {
		t.Fatalf("a filing with no budget filed something: %+v", q.Records())
	}
	if result, asked, kept := file(third, `{"max_fee_microalgos":"5000"}`, true); result.Change.State != string(changequeue.StateApplied) || asked != 1 || kept != 1 {
		t.Fatalf("under direct: %+v, asked %d, kept %d", result, asked, kept)
	}
}

// A direct filing whose queue publish fails outright files nothing, so it
// is not charged: its charge is refunded and the agent's sixty remain.
func TestADirectFilingThatFilesNothingIsNotCharged(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	principal := auth.RoleAgent.PrincipalID(agent)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && filepath.Base(path) == storepaths.ChangeQueueName {
			return errors.New("injected rename failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a filing whose publish fails = %d %s", w.Code, w.Body.String())
	}
	fsutil.TestHook = nil
	if q, _ := server.productRuntime().Changes(time.Now()); len(q.Records()) != 0 {
		t.Fatalf("something was filed: %+v", q.Records())
	}
	left := 0
	for {
		if _, err := server.agentBudgets.ChargeDirectChange(principal); err != nil {
			break
		}
		left++
	}
	if left != 60 {
		t.Fatalf("direct budget left = %d, want all 60", left)
	}
}

// A review that is not saved stays review: changes wait for the operator.
func TestUnsavedReviewFilesForReview(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	failSettingSave(t, server)
	if err := setAgentChanges(t, server, adminproto.AgentChangesReview); protocol.CodeForError(err) != protocol.ResultCodeAppliedNotSaved {
		t.Fatalf("review whose save fails: %v", err)
	}
	fsutil.TestHook = nil
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	if filed.State != signerapi.ChangeStatePending || filed.Reason != "" {
		t.Fatalf("filing under review not saved = %+v", filed)
	}
}

// A restore that gives a key to an enrolled agent is refused while
// agent_changes is review in effect but direct in the file, the state a
// failed save of review leaves: a restart would put the key under direct,
// which the operator never confirmed. Once review is saved the restore goes
// through, and the agent's change to the key waits for review.
func TestARestoreThatGivesAnAgentAKeyIsRefusedWhileAgentChangesIsUnsaved(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	archive := filepath.Base(backupForTokenTest(t, server))
	if result := server.adminServices().keyApp().DeleteKey(context.Background(), adminproto.DeleteKeyRequest{Address: mine}); !result.Success {
		t.Fatalf("DeleteKey() = %+v", result)
	}
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	failSettingSave(t, server)
	if err := setAgentChanges(t, server, adminproto.AgentChangesReview); protocol.CodeForError(err) != protocol.ResultCodeAppliedNotSaved {
		t.Fatalf("review whose save fails: %v", err)
	}
	fsutil.TestHook = nil
	backups := server.adminServices().backupServices()
	preview := backups.PreviewRestore(adminproto.PreviewRestoreRequest{ArchivePath: archive, ExportPassphrase: []byte("export-passphrase")})
	if preview.AgentChanges != adminproto.AgentChangesReview || !preview.AgentChangesUnsaved {
		t.Fatalf("preview = %+v, want review not saved", preview)
	}
	digest := adminproto.DelegationDigest(adminproto.AgentChangesReview, []adminproto.Delegation{{Selector: mine, Fingerprint: agent}})
	restore := func(id string) adminproto.RestoreBackupResult {
		return backups.RestoreBackup(adminproto.RestoreBackupRequest{
			OperationID: id, ArchivePath: archive, Addresses: []string{mine},
			ExportPassphrase: []byte("export-passphrase"), DelegationDigest: digest,
		})
	}
	if refused := restore("restore-unsaved"); refused.Success || refused.Code != protocol.ResultCodeAgentChangesUnsaved {
		t.Fatalf("restore while not saved = %+v", refused)
	}
	if _, held := server.productRuntime().KeyIndexSnapshot().KeyMetadata[mine]; held {
		t.Fatal("the refused restore wrote the key")
	}

	mustSetAgentChanges(t, server, adminproto.AgentChangesReview)
	if restored := restore("restore-saved"); !restored.Success || len(restored.Delegated) != 1 {
		t.Fatalf("restore once saved = %+v", restored)
	}
	filed := fileAs(t, server, agent, proposal(policyBase(t, server, agent), "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	if filed.State != signerapi.ChangeStatePending {
		t.Fatalf("the agent's change to the restored key = %+v, want it pending", filed)
	}
}

// In recovery, where apadmin opens no Settings, a restore refused while
// agent_changes is not saved says to restart the daemon, and that works:
// the daemon starts under the saved mode, reported saved, its unlock enters
// recovery again for the same damage, and the restore, confirmed under that
// mode, repairs the store.
func TestARestartClearsAnUnsavedModeForARecoveryRestore(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	archive := filepath.Base(backupForTokenTest(t, server))
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	failSettingSave(t, server)
	if err := setAgentChanges(t, server, adminproto.AgentChangesReview); protocol.CodeForError(err) != protocol.ResultCodeAppliedNotSaved {
		t.Fatalf("review whose save fails: %v", err)
	}
	fsutil.TestHook = nil
	active, err := server.productRuntime().ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(active.KeysDir(), mine+".key"), []byte("not a key file"), 0o600); err != nil {
		t.Fatal(err)
	}
	unlockIntoRecovery(t, server)

	restore := func(id, mode string) adminproto.RestoreBackupResult {
		return server.adminServices().backupServices().RestoreBackup(adminproto.RestoreBackupRequest{
			OperationID: id, ArchivePath: archive, Addresses: []string{mine}, ReplaceExisting: true,
			ExportPassphrase: []byte("export-passphrase"),
			DelegationDigest: adminproto.DelegationDigest(mode, []adminproto.Delegation{{Selector: mine, Fingerprint: agent}}),
		})
	}
	if refused := restore("restore-unsaved", adminproto.AgentChangesReview); refused.Code != protocol.ResultCodeAgentChangesUnsaved ||
		!strings.Contains(refused.Error, "in recovery, restart the daemon, which starts under the saved mode, then restore again") {
		t.Fatalf("recovery restore while not saved = %+v", refused)
	}

	restarted, err := signerstartup.BuildProductRuntime(testProductBuildOptions(server), server.productBuildHooks())
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.LoadRegistries(); err != nil {
		t.Fatal(err)
	}
	server.runtime = restarted
	if cfg := restarted.Config(); cfg.AgentChanges() != adminproto.AgentChangesDirect || cfg.IsUnsaved(adminproto.AdminSettingAgentChanges) {
		t.Fatalf("the restarted daemon's mode = %s, unsaved %v; want direct, saved", cfg.AgentChanges(), cfg.IsUnsaved(adminproto.AdminSettingAgentChanges))
	}
	unlockIntoRecovery(t, server)
	if restored := restore("restore-restarted", adminproto.AgentChangesDirect); !restored.Success || len(restored.Delegated) != 1 || !restarted.IsUnlocked() {
		t.Fatalf("restore after the restart = %+v, unlocked %v", restored, restarted.IsUnlocked())
	}
}

// freeCharge is a direct-change budget that never refuses.
func freeCharge() (func(), error) { return func() {}, nil }

// failSettingSave fails each rename of the product runtime config, so a
// setting's save never lands.
func failSettingSave(t *testing.T, server *Signer) {
	t.Helper()
	target := productruntime.ConfigPath(server.dataDir)
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && path == target {
			return errors.New("injected rename failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
}

// An agent's enrollment approval is refused while agent_changes is not
// saved, whatever digest it sends, and its listing says why; a client's is
// not. Once the mode is saved, by setting it again, the agent is enrolled.
func TestAnAgentIsNotEnrolledWhileAgentChangesIsUnsaved(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	wire := newEnrollmentWire(t, server)
	svc := server.enrollmentService()
	agentKey, clientKey := testClientKey(t), testClientKey(t)
	agent, client := ssh.FingerprintSHA256(agentKey), ssh.FingerprintSHA256(clientKey)
	if _, err := svc.Request(agentKey, auth.RoleAgent, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Request(clientKey, auth.RoleClient, "laptop", "10.0.0.1:2"); err != nil {
		t.Fatal(err)
	}
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	failSettingSave(t, server)
	if err := setAgentChanges(t, server, adminproto.AgentChangesReview); protocol.CodeForError(err) != protocol.ResultCodeAppliedNotSaved {
		t.Fatalf("review whose save fails: %v", err)
	}
	fsutil.TestHook = nil

	listed := wire.pending(agent)
	review := agentDigest("review", agent)
	if listed["agent_changes"] != "review" || listed["agent_changes_unsaved"] != true || listed["delegation_digest"] != review {
		t.Fatalf("listing = %v, want review not saved", listed)
	}
	if listed := wire.pending(client); listed["agent_changes_unsaved"] != nil {
		t.Fatalf("a client's listing = %v", listed)
	}
	refused := wire.approve(agent, auth.RoleAgent, review)
	if refused["success"] == true || refused["code"] != protocol.ResultCodeAgentChangesUnsaved {
		t.Fatalf("approval while not saved = %v", refused)
	}
	if _, enrolled := ir.EnrolledRole(agentKey); enrolled {
		t.Fatal("the agent was enrolled under a mode not saved")
	}
	if approved := wire.approve(client, auth.RoleClient, ""); approved["success"] != true {
		t.Fatalf("a client's approval while not saved = %v", approved)
	}

	mustSetAgentChanges(t, server, adminproto.AgentChangesReview)
	if listed := wire.pending(agent); listed["agent_changes_unsaved"] != nil {
		t.Fatalf("listing once saved = %v", listed)
	}
	if approved := wire.approve(agent, auth.RoleAgent, review); approved["success"] != true {
		t.Fatalf("approval once saved = %v", approved)
	}
}

// revokeDuringIntent revokes its agent while a direct change's intent is
// written, under the store mutation lock, and records whether the
// revocation had returned when the change's outcome was logged.
type revokeDuringIntent struct {
	signeradmin.ChangeAudit
	revoke   func()
	returned func() bool
	logged   *[]bool
}

func (a revokeDuringIntent) LogChangeApplyIntentDurable(ctx context.Context, rec changequeue.Record) error {
	a.revoke()
	return a.ChangeAudit.LogChangeApplyIntentDurable(ctx, rec)
}

func (a revokeDuringIntent) LogChange(ctx context.Context, rec changequeue.Record, code, reason string) {
	*a.logged = append(*a.logged, a.returned())
	a.ChangeAudit.LogChange(ctx, rec, code, reason)
}

// A revocation that lands while a direct change is being applied waits for
// the store mutation lock to flag the agent's connections and retire its
// changes: the change was admitted before it and is applied, and the
// agent's next filing is refused.
func TestARevocationDuringADirectApplicationWaitsForIt(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	ir := server.productRuntime()
	app := server.adminServices().adminApp()
	revoked := make(chan error, 1)
	var logged []bool
	app.ChangeAudit = revokeDuringIntent{ChangeAudit: app.ChangeAudit, logged: &logged,
		returned: func() bool { return len(revoked) != 0 },
		revoke: func() {
			go func() {
				_, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, agent)
				revoked <- err
			}()
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
				if _, enrolled := ir.EnrolledKey(auth.RoleAgent, agent); !enrolled {
					return
				}
			}
			t.Error("the revocation did not unenroll the agent within 10s")
		}}
	revocation := &auth.Revocation{}
	ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", revocation))
	result := app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies),
		BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
		Documents: []adminproto.PolicyDocument{{Key: mine, Document: keyDocument(mine, `{"max_fee_microalgos":"5000"}`).Document}}}, freeCharge)
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the revocation did not return within 10s of the application")
	}
	if !result.Success || result.Change.State != string(changequeue.StateApplied) {
		t.Fatalf("the application admitted before the revocation = %+v", result)
	}
	if !slices.Equal(logged, []bool{false}) {
		t.Fatalf("the revocation had returned when the outcome was logged: %v", logged)
	}
	if again := app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies),
		BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
		Documents: []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: keyDocument(policy.DefaultKey, `{"max_fee_microalgos":"7000"}`).Document}}}, freeCharge); again.Code != protocol.ErrCodeAuthorizationDenied {
		t.Fatalf("a filing after the revocation = %+v", again)
	}
}

// A direct application whose commit landed, but whose outcome the queue
// did not record, as a crash there would leave it, is answered 201
// applying; its agent's poll reads it applying, and the next unlock
// resolves it from the lineage, applied with its generation.
func TestAnInterruptedDirectApplicationIsResolvedAtUnlock(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)

	req := proposal(base, "d1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))
	failRenameAfter(t, storepaths.ChangeQueueName, 1)
	filed := fileAs(t, server, agent, req, http.StatusCreated)
	fsutil.TestHook = nil
	if filed.State != signerapi.ChangeStateApplying {
		t.Fatalf("filing = %+v", filed)
	}
	if got := currentOperationID(t, server); got != changequeue.OperationIDFor(filed.ID) {
		t.Fatalf("operation ID = %q, want the change's commit", got)
	}
	w := serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+filed.ID, nil)
	if reply := decodeRouteReply[signerapi.ChangeResponse](t, w); w.Code != http.StatusOK || reply.Change.State != signerapi.ChangeStateApplying {
		t.Fatalf("poll = %d %+v", w.Code, reply)
	}

	ir.Lock()
	if success, _, errMsg, _ := server.adminServices().UnlockIdentity(context.Background(), testPassphrase); !success {
		t.Fatalf("unlock: %s", errMsg)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplied || rec.GenerationID == "" {
		t.Fatalf("the change after an unlock = %+v", rec)
	}
}

// Under direct a reference filing applies at once, so it judges the name's
// hold itself, as an approval does: while another change's import is not
// yet recorded durably, a change to the name is refused
// reference_name_held, with nothing filed, and the agent reads only that
// the node cannot take changes now.
func TestADirectReferenceFilingWaitsForTheNameHold(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	second := enrollTestAgent(t, server, "second")
	filed := fileAs(t, server, agent, referenceProposal("ops", 0xab), http.StatusCreated)
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	fault := queueSyncFault{onAfter: "ops.json"}
	fault.install(t)
	app := server.adminServices().adminApp()
	if result := app.ApproveChange(t.Context(), adminproto.ApproveChangeRequest{
		ID: filed.ID, ContentSHA256: filed.ContentSHA256, Principal: "operator",
	}, allowReferences); !result.Success || !fault.on {
		t.Fatalf("approval = %+v (fault on %v)", result, fault.on)
	}

	envelope, err := json.Marshal(witnessEnvelope(0xee))
	if err != nil {
		t.Fatal(err)
	}
	ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, second, "second", &auth.Revocation{}))
	refused := app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindReference),
		Reference: adminproto.ImportCosignerReferenceRequest{Name: "ops", EnvelopeJSON: string(envelope)}}, freeCharge)
	if refused.Code != protocol.ResultCodeReferenceNameHeld {
		t.Fatalf("a direct change to the held name = %+v", refused)
	}
	routeError(t, "a direct change to the held name", serveAs(server, second, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("ops", 0xee)),
		http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)

	fault.stopped = true
	routeError(t, "a direct change to the name once its receipt is durable", serveAs(server, second, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("ops", 0xee)),
		http.StatusConflict, signerapi.ErrCodeReferenceInUse)
	if q, _ := server.productRuntime().Changes(time.Now()); len(q.Records()) != 1 {
		t.Fatalf("a refused direct change filed something: %+v", q.Records())
	}
}

// A direct reference filing reads the library durably, as an approval
// does: a sync of the library's directory that fails refuses it with
// nothing filed (import_failed, which the agent reads only as the node
// unable to take changes), while a filing for review, which its approval
// judges again, goes through.
func TestADirectReferenceFilingSyncsTheLibraryFirst(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	if imported := importAsOperator(t, server, "lab", 0xab); !imported.Success {
		t.Fatalf("import = %+v", imported)
	}
	dir := server.productRuntime().KeyPaths().CosignerRefsDir()
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpDirSync && path == dir {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if pending := fileAs(t, server, agent, referenceProposal("ops", 0xcd), http.StatusCreated); pending.State != signerapi.ChangeStatePending {
		t.Fatalf("a filing for review = %+v", pending)
	}
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	envelope, err := json.Marshal(witnessEnvelope(0xee))
	if err != nil {
		t.Fatal(err)
	}
	ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", &auth.Revocation{}))
	if refused := server.adminServices().adminApp().FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindReference),
		Reference: adminproto.ImportCosignerReferenceRequest{Name: "zz", EnvelopeJSON: string(envelope)}}, nil); refused.Code != protocol.ResultCodeImportFailed {
		t.Fatalf("a direct filing whose library sync fails = %+v", refused)
	}
	routeError(t, "a direct filing whose library sync fails", serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", referenceProposal("zz", 0xee)),
		http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
	if q, _ := server.productRuntime().Changes(time.Now()); len(q.Records()) != 1 {
		t.Fatalf("a refused direct filing filed something: %+v", q.Records())
	}
}

// A daemon whose audit log could not be opened applies no change at once:
// a direct filing is refused audit_unavailable with nothing filed, as an
// approval is, and the agent reads only that the node cannot take changes.
func TestADirectFilingNeedsTheAuditLog(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	app := server.adminServices().adminApp()
	app.ChangeAudit = nil
	ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", &auth.Revocation{}))
	refused := app.FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies),
		BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
		Documents: []adminproto.PolicyDocument{{Key: mine, Document: keyDocument(mine, `{"max_fee_microalgos":"5000"}`).Document}}}, freeCharge)
	if refused.Code != protocol.ResultCodeAuditUnavailable {
		t.Fatalf("a direct filing with no audit log = %+v", refused)
	}
	if q, _ := server.productRuntime().Changes(time.Now()); len(q.Records()) != 0 {
		t.Fatalf("a refused direct filing filed something: %+v", q.Records())
	}
}

// kindFilings are an agent's filing of each kind through the admin app,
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

// Under either mode, a filing of each kind is admitted only for a
// connection not revoked whose key is still enrolled: a revoked
// connection, its key still enrolled, and a key no longer enrolled, its
// connection never flagged, are each refused, with nothing filed or
// applied.
func TestEveryKindOfFilingAdmitsOnlyAnEnrolledAgent(t *testing.T) {
	for _, mode := range []string{adminproto.AgentChangesReview, adminproto.AgentChangesDirect} {
		for _, who := range []string{"revoked", "unenrolled"} {
			for _, kind := range []changequeue.Kind{changequeue.KindPolicies, changequeue.KindAsset, changequeue.KindReference} {
				t.Run(mode+"/"+who+"/"+string(kind), func(t *testing.T) {
					server, _, agent, node := assetTestSigner(t)
					useTestAuditLog(t, server)
					base := policyBase(t, server, agent)
					mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
					mustSetAgentChanges(t, server, mode)
					revocation := &auth.Revocation{}
					if who == "revoked" {
						revocation.Revoke()
					} else if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, agent); err != nil {
						t.Fatal(err)
					}
					before := currentOperationID(t, server)
					ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", revocation))
					result := server.adminServices().adminApp().FileChange(ctx, kindFilings(t, base, mine)[kind], freeCharge)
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
}

// An asset filing reads the asset outside the store mutation lock, so its
// second hold admits its agent again: a revocation, or an unenrollment,
// that lands during the read refuses the filing under either mode, with
// nothing filed or added.
func TestARevocationDuringAnAssetReadRefusesTheFiling(t *testing.T) {
	for _, mode := range []string{adminproto.AgentChangesReview, adminproto.AgentChangesDirect} {
		for _, who := range []string{"revoked", "unenrolled"} {
			t.Run(mode+"/"+who, func(t *testing.T) {
				server, _, agent, node := assetTestSigner(t)
				useTestAuditLog(t, server)
				mustSetAgentChanges(t, server, mode)
				before := currentOperationID(t, server)
				revocation := &auth.Revocation{}
				ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", revocation))
				gate, reading := make(chan struct{}), make(chan struct{})
				node.set(func(a *algodAssets) { a.gate, a.reading = gate, reading })
				done := make(chan adminproto.ChangeResult, 1)
				go func() {
					done <- server.adminServices().adminApp().FileChange(ctx, adminproto.FileChangeRequest{Kind: string(changequeue.KindAsset),
						Asset: adminproto.LookupASARequest{Network: "testnet", AssetID: 777}}, freeCharge)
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
				} else if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, agent); err != nil {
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
}

// Under either mode, a filing of each kind is refused while the signer is
// locked or in recovery, with nothing filed or applied, a reference
// included, whose import checks no lock of its own.
func TestEveryKindOfFilingIsRefusedLockedOrInRecovery(t *testing.T) {
	for _, mode := range []string{adminproto.AgentChangesReview, adminproto.AgentChangesDirect} {
		for name, state := range map[string]struct {
			enter func(*Signer)
			code  string
		}{
			"locked":   {func(s *Signer) { s.productRuntime().Lock() }, protocol.ErrCodeSignerLocked},
			"recovery": {func(s *Signer) { s.productRuntime().EnterRecovery(nil) }, protocol.ResultCodeRecoveryBlocked},
		} {
			for _, kind := range []changequeue.Kind{changequeue.KindPolicies, changequeue.KindAsset, changequeue.KindReference} {
				t.Run(mode+"/"+name+"/"+string(kind), func(t *testing.T) {
					server, _, agent, node := assetTestSigner(t)
					useTestAuditLog(t, server)
					base := policyBase(t, server, agent)
					mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
					mustSetAgentChanges(t, server, mode)
					filing := kindFilings(t, base, mine)[kind]
					state.enter(server)
					ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", &auth.Revocation{}))
					result := server.adminServices().adminApp().FileChange(ctx, filing, freeCharge)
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
}

// Under direct an agent cannot change the policy of a key another agent
// or a client generated, alone or beside one of its own: each is refused
// 403 with nothing filed or committed, since the filing is the approval
// and no operator reviews it. The node default stays its to change.
func TestADirectFilingChangesOnlyTheAgentsOwnKeys(t *testing.T) {
	server, client, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	second := enrollTestAgent(t, server, "second")
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	theirs := generateAs(t, server, second, auth.RoleAgent, "theirs")
	clients := generateAs(t, server, client, auth.RoleClient, "clients")
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	before := currentOperationID(t, server)
	base := policyBase(t, server, agent)
	for name, docs := range map[string][]signerapi.PolicyChangeDocument{
		"another agent's key":            {keyDocument(theirs, `{"max_fee_microalgos":"5000"}`)},
		"a client's key":                 {keyDocument(clients, `{"max_fee_microalgos":"5000"}`)},
		"its own beside another agent's": {keyDocument(mine, `{"max_fee_microalgos":"5000"}`), keyDocument(theirs, `{"max_fee_microalgos":"5000"}`)},
	} {
		w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", proposal(base, "", docs...))
		if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusForbidden || reply.Code != signerapi.ErrCodeForbidden {
			t.Fatalf("%s = %d %+v", name, w.Code, reply)
		}
	}
	if got := currentOperationID(t, server); got != before {
		t.Fatalf("something committed: %q", got)
	}
	if list := decodeRouteReply[signerapi.ChangeListResponse](t, serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes", nil)); len(list.Changes) != 0 {
		t.Fatalf("something filed: %+v", list.Changes)
	}
	applied := fileAs(t, server, agent, proposal(base, "", keyDocument(policy.DefaultKey, `{"max_fee_microalgos":"7000"}`)), http.StatusCreated)
	if applied.State != signerapi.ChangeStateApplied {
		t.Fatalf("the node default under direct = %+v", applied)
	}
}

// A direct filing whose judgement passes but whose node base cannot be
// read is refused policy_unavailable with nothing filed or applied: what
// it would mark stale, and the base its receipt reports, are unknown.
func TestADirectFilingNeedsTheNodesBase(t *testing.T) {
	server, _, agent, _ := assetTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mustSetAgentChanges(t, server, adminproto.AgentChangesDirect)
	before := currentOperationID(t, server)
	server.productRuntime().SetVerifiedPolicyState(nil, nil, nil)
	ctx := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", &auth.Revocation{}))
	result := server.adminServices().adminApp().FileChange(ctx, kindFilings(t, base, "")[changequeue.KindReference], freeCharge)
	if result.Success || result.Code != protocol.ResultCodePolicyUnavailable {
		t.Fatalf("filing = %+v", result)
	}
	requireNothingFiled(t, server, "the refused filing", before)
}
