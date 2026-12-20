// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/protocol"
	signeradmin "github.com/aplane-algo/aplane/internal/signerapp/admin"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"golang.org/x/crypto/ssh"
)

// changeRecord reads change id from the daemon's queue.
func changeRecord(t *testing.T, server *Signer, id string) changequeue.Record {
	t.Helper()
	q, err := server.productRuntime().Changes(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := q.Lookup(id)
	if !ok {
		t.Fatalf("no change %s", id)
	}
	return rec
}

// failDirSyncAfter makes the directory sync after the next rename of a file
// named name fail, once or for as long as the test runs.
func failDirSyncAfter(t *testing.T, name string, once bool) {
	t.Helper()
	armed, fired := false, false
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename {
			armed = filepath.Base(path) == name
		}
		if op == fsutil.OpDirSync && armed && (!once || !fired) {
			fired = true
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
}

// approve approves change as the operator.
func approve(server *Signer, change signerapi.Change) adminproto.ApproveChangeResult {
	return server.adminServices().adminApp().ApproveChange(context.Background(),
		adminproto.ApproveChangeRequest{ID: change.ID, ContentSHA256: change.ContentSHA256, Principal: "operator"}, allowReferences)
}

// changeAuditSpy is a change audit whose intent write runs before and
// returns err, writing the intent to log, when set, only on success. It
// records the releases, and writes every other entry to log, when set.
type changeAuditSpy struct {
	before   func()
	err      error
	released *[]string
	log      signeradmin.ChangeAudit
}

func (a changeAuditSpy) LogChangeApplyIntentDurable(ctx context.Context, rec changequeue.Record) error {
	if a.before != nil {
		a.before()
	}
	if a.err == nil && a.log != nil {
		return a.log.LogChangeApplyIntentDurable(ctx, rec)
	}
	return a.err
}

func (a changeAuditSpy) LogChange(ctx context.Context, rec changequeue.Record, code, reason string) {
	if a.log != nil {
		a.log.LogChange(ctx, rec, code, reason)
	}
}

func (a changeAuditSpy) LogChangeReleased(_ context.Context, rec changequeue.Record, code, _ string) {
	*a.released = append(*a.released, rec.ID+" "+code)
}

// A filing written but not durable is not answered as filed by its retry
// until the queue is durable again.
func TestAFilingIsReplayedOnlyOnceDurable(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	failDirSyncAfter(t, storepaths.ChangeQueueName, false)
	req := proposal(base, "r1", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))
	w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req)
	if reply := decodeRouteReply[signerapi.ErrorResponse](t, w); w.Code != http.StatusServiceUnavailable ||
		reply.Error != "the change was filed but is not yet durable; retry with the same request ID" {
		t.Fatalf("filing = %d %+v", w.Code, reply)
	}
	if w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("retry while the queue is not durable = %d %s", w.Code, w.Body.String())
	}
	fsutil.TestHook = nil
	w = serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req)
	if reply := decodeRouteReply[signerapi.ChangeResponse](t, w); w.Code != http.StatusOK || !reply.Replayed {
		t.Fatalf("retry once durable = %d %+v", w.Code, reply)
	}
}

// An approval the node refuses for its own state before committing returns
// the change to pending, audited as released, and the operator approves it
// again once the cause is gone.
func TestANodeSideRefusalReturnsTheChangeToPending(t *testing.T) {
	for name, spy := range map[string]func(*Signer) changeAuditSpy{
		"audit write fails": func(*Signer) changeAuditSpy {
			return changeAuditSpy{err: errors.New("write audit.log: no space left on device")}
		},
		"locked after admission": func(server *Signer) changeAuditSpy {
			return changeAuditSpy{before: func() { server.productRuntime().Lock() }}
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, _, agent := routeTestSigner(t)
			useTestAuditLog(t, server)
			base := policyBase(t, server, agent)
			mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
			filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
			before := currentOperationID(t, server)

			var released []string
			app := server.adminServices().adminApp()
			audit := spy(server)
			audit.released = &released
			app.ChangeAudit = audit
			result := app.ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: filed.ID, ContentSHA256: filed.ContentSHA256, Principal: "operator"}, nil)
			want := map[string]string{
				"audit write fails":      protocol.ResultCodeAuditWriteFailed,
				"locked after admission": protocol.ErrCodeSignerLocked,
			}[name]
			if result.Success || result.Code != want || result.Change.State != string(changequeue.StatePending) {
				t.Fatalf("approval = %+v, want %s with the change pending", result, want)
			}
			if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending || rec.ReservedGenerationID != "" || rec.Policies == nil {
				t.Fatalf("the change = %+v", rec)
			}
			if len(released) != 1 || released[0] != filed.ID+" "+want {
				t.Fatalf("released = %v", released)
			}
			if name == "audit write fails" {
				if got := currentOperationID(t, server); got != before {
					t.Fatalf("committed %q without an intent", got)
				}
				if again := approve(server, filed); !again.Success {
					t.Fatalf("approval once the audit log works = %+v", again)
				}
			}
		})
	}
}

// A reservation the queue cannot make durable is returned to pending, and
// nothing is committed.
func TestAReservationNotDurableReturnsTheChangeToPending(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	before := currentOperationID(t, server)
	failDirSyncAfter(t, storepaths.ChangeQueueName, true)

	result := approve(server, filed)
	if result.Success || result.Code != protocol.ResultCodeChangeQueueUnavailable || result.Change.State != string(changequeue.StatePending) {
		t.Fatalf("approval = %+v", result)
	}
	if got := currentOperationID(t, server); got != before {
		t.Fatalf("committed %q after a reservation that was not durable", got)
	}
	if again := approve(server, filed); !again.Success {
		t.Fatalf("approval once the queue is durable = %+v", again)
	}
}

// A commit whose store root is not durable is uncertain. A crash could
// still return the root to its parent, so the change stays applying until
// the reconcile syncs the root; then its outcome is read from the lineage,
// which carries the change's operation ID, and the agent reads it applied.
func TestAnUncertainApprovalWaitsForTheReconcile(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	failDirSyncAfter(t, "store-root.enc", true)

	result := approve(server, filed)
	fsutil.TestHook = nil
	if !result.CommitUncertain || result.Success {
		t.Fatalf("approval = %+v, want an uncertain commit", result)
	}
	if got := currentOperationID(t, server); got != changequeue.OperationIDFor(filed.ID) {
		t.Fatalf("current operation ID = %q", got)
	}
	// The root may not be durable, so the approval does not read the
	// lineage: the change stays applying until the reconcile syncs the
	// root and records it.
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateApplying {
		t.Fatalf("the change after an uncertain commit = %+v", rec)
	}
	if reconciled := server.adminServices().backupServices().ReconcileStore(); !reconciled.Success {
		t.Fatalf("ReconcileStore() = %+v", reconciled)
	}
	rec := changeRecord(t, server, filed.ID)
	if rec.State != changequeue.StateApplied || rec.GenerationID == "" || rec.GenerationID != result.GenerationID {
		t.Fatalf("the change after the reconcile = %+v, result %+v", rec, result)
	}
}

// An approval is refused, with the change left pending, while the signer
// is locked or in recovery.
func TestApprovalRefusesALockedOrRecoveringSigner(t *testing.T) {
	for name, state := range map[string]struct {
		enter func(*Signer)
		code  string
	}{
		"locked":   {func(s *Signer) { s.productRuntime().Lock() }, protocol.ErrCodeSignerLocked},
		"recovery": {func(s *Signer) { s.productRuntime().EnterRecovery(nil) }, protocol.ResultCodeRecoveryBlocked},
	} {
		t.Run(name, func(t *testing.T) {
			server, _, agent := routeTestSigner(t)
			useTestAuditLog(t, server)
			base := policyBase(t, server, agent)
			mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
			filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
			state.enter(server)
			if result := approve(server, filed); result.Success || result.Code != state.code {
				t.Fatalf("approval = %+v, want %s", result, state.code)
			}
			if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending {
				t.Fatalf("the change is %s", rec.State)
			}
		})
	}
}

// A change naming a key its agent no longer holds is refused and stays
// pending for the operator to reject.
func TestApprovalRechecksTheAgentsKeys(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	if deleted := server.adminServices().keyApp().DeleteKey(context.Background(), adminproto.DeleteKeyRequest{Address: mine}); !deleted.Success {
		t.Fatalf("DeleteKey() = %+v", deleted)
	}
	if result := approve(server, filed); result.Success || result.Code != protocol.ResultCodeChangeKeyNotOwned {
		t.Fatalf("approval = %+v", result)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change is %s", rec.State)
	}
}

// Revoking every key retires every agent's pending changes.
func TestRevokingEveryKeyRetiresTheChanges(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	if _, _, err := server.enrollmentService().RevokeAll(adminserver.SessionContext{}); err != nil {
		t.Fatal(err)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateRevoked {
		t.Fatalf("the change is %s", rec.State)
	}
}

// A withdrawal is admitted as a filing is: a revoked connection's is
// refused under the store mutation lock.
func TestWithdrawalAdmitsOnlyALiveConnection(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	revocation := &auth.Revocation{}
	revocation.Revoke()
	revoked := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleAgent, agent, "builder", revocation))
	if result := server.adminServices().adminApp().WithdrawChange(revoked, filed.ID); result.Success || result.Code != protocol.ErrCodeAuthorizationDenied {
		t.Fatalf("a revoked connection's withdrawal = %+v", result)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change is %s", rec.State)
	}
}

// Filings and withdrawals share a per-agent budget; past it they are
// refused before the node judges or writes anything.
func TestChangeWritesAreRateLimited(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	req := proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))
	limited := 0
	for range 40 {
		w := serveAs(server, agent, auth.RoleAgent, http.MethodPost, "/changes", req)
		if w.Code == http.StatusTooManyRequests {
			limited++
			continue
		}
		var filed signerapi.Change
		if w.Code == http.StatusCreated {
			filed = decodeRouteReply[signerapi.ChangeResponse](t, w).Change
		}
		if filed.ID != "" {
			serveAs(server, agent, auth.RoleAgent, http.MethodDelete, "/changes/"+filed.ID, nil)
		}
	}
	// Twenty filings and twenty withdrawals fit; the rest are refused.
	if limited != 25 {
		t.Fatalf("%d filings refused, want 25", limited)
	}
	if w := serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes", nil); w.Code != http.StatusOK {
		t.Fatalf("a read past the write budget = %d", w.Code)
	}
}

// While the change queue cannot be read, an agent key is not enrolled
// again: a file repaired rather than discarded would otherwise bring back
// the changes it filed before its revocation, approvable. Other roles'
// enrollment does not depend on the queue.
func TestADamagedQueueRefusesAnAgentsEnrollment(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode 000 files")
	}
	server, _, _ := routeTestSigner(t)
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	key := enrollTestAgentKey(t, server, "again")
	agent := ssh.FingerprintSHA256(key)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)

	path := server.adminServices().adminApp().Deps.KeyPaths().ChangeQueuePath()
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	if err := ir.LoadChangeQueue(); err == nil {
		t.Fatal("a mode 000 queue loaded")
	}
	if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, agent); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ir.QueueEnrollment(key, auth.RoleAgent, "again", ""); err != nil {
		t.Fatal(err)
	}
	// The approval confirms the key the agent generated, so what refuses it
	// is the queue.
	confirmed := agentDigest("review", agent, mine)
	if _, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: agent, Role: auth.RoleAgent, ShownLabel: "again", DelegationDigest: confirmed}); err == nil || protocol.CodeForError(err) == protocol.ResultCodeEnrollmentDelegationMismatch {
		t.Fatalf("an agent key enrolled again while the queue could not be read: %v", err)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ir.QueueEnrollment(client, auth.RoleClient, "phone", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: ssh.FingerprintSHA256(client), Role: auth.RoleClient, ShownLabel: "phone"}); err != nil {
		t.Fatalf("a client's enrollment while the queue could not be read: %v", err)
	}

	// The operator repairs the file instead of discarding it.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ir.LoadChangeQueue(); err != nil {
		t.Fatal(err)
	}
	if result := approve(server, filed); result.Success || result.Code != protocol.ResultCodeChangeFilerNotEnrolled {
		t.Fatalf("approval of the change filed before the revocation = %+v", result)
	}
	if _, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: agent, Role: auth.RoleAgent, ShownLabel: "again", DelegationDigest: confirmed}); err != nil {
		t.Fatal(err)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateRevoked {
		t.Fatalf("after the enrollment the change is %s", rec.State)
	}
}

// A commit that fails before the store root moves ends the change failed.
// The operator reads the node's error; the agent reads only its code.
func TestAFailedCommitGivesTheAgentOnlyItsCode(t *testing.T) {
	server, _, agent := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, agent)
	mine := generateAs(t, server, agent, auth.RoleAgent, "mine")
	filed := fileAs(t, server, agent, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	before := currentOperationID(t, server)
	fired := false
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpFileSync && !fired && strings.Contains(path, string(filepath.Separator)+"generations"+string(filepath.Separator)) {
			fired = true
			return errors.New("injected file sync failure at " + path)
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })

	result := approve(server, filed)
	fsutil.TestHook = nil
	if !fired || result.Success || result.CommitUncertain || !strings.Contains(result.Error, "injected file sync failure") {
		t.Fatalf("approval = %+v (fired %v)", result, fired)
	}
	if got := currentOperationID(t, server); got != before {
		t.Fatalf("committed %q", got)
	}
	want := "the node could not apply the change (" + result.Code + ")"
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateFailed || rec.Reason != want {
		t.Fatalf("the change = %+v, want failed with %q", rec, want)
	}
	w := serveAs(server, agent, auth.RoleAgent, http.MethodGet, "/changes/"+filed.ID, nil)
	if got := decodeRouteReply[signerapi.ChangeResponse](t, w).Change; got.Reason != want {
		t.Fatalf("the agent reads %q, want %q", got.Reason, want)
	}
}
