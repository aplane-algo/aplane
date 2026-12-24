// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"golang.org/x/crypto/ssh"
)

// currentOperationID is the operation ID the current generation records.
func currentOperationID(t *testing.T, server *Signer) string {
	t.Helper()
	var operationID string
	err := server.productRuntime().WithKeyring(func(kr *crypto.Keyring) error {
		current, err := genstore.ResolveStoreRootWithKeyring(server.adminServices().adminApp().Deps.KeyPaths(), kr)
		if err != nil {
			return err
		}
		manifest, err := genstore.ReadManifest(current)
		if err != nil {
			return err
		}
		operationID = manifest.OperationID
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return operationID
}

// The operator lists a client's change with the client's label, reviews it
// against the policy governing its key, reads its document, and approves it
// by its content digest: the change is committed under its own operation ID,
// its summary names the operator as the decider, which it named no one
// before, the client reads it as applied, and every step is audited.
func TestOperatorReviewsAndApprovesAChange(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	app := server.adminServices().adminApp()
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	tighter := keyDocument(mine, `{"max_fee_microalgos":"5000"}`)
	filed := fileAs(t, server, deployer, proposal(base, "r1", tighter), http.StatusCreated)

	list := app.ListChanges(adminproto.ListChangesRequest{})
	if !list.Success || len(list.Changes) != 1 || list.Changes[0].ID != filed.ID || list.Changes[0].FilerLabel != "builder" ||
		list.Changes[0].DecidedBy != "" {
		t.Fatalf("list = %+v", list)
	}
	filer := list.Changes[0].Filer
	review := app.ReviewChange(adminproto.ChangeReviewRequest{ID: filed.ID})
	if !review.Success || review.Change.ContentSHA256 != filed.ContentSHA256 || len(review.Documents) != 1 || review.Change.Stale {
		t.Fatalf("review = %+v", review)
	}
	sum := sha256.Sum256([]byte(tighter.Document))
	if d := review.Documents[0]; d.Key != mine || d.KeyLabel != "mine" || d.SHA256 != hex.EncodeToString(sum[:]) || d.Size != len(tighter.Document) {
		t.Fatalf("document review = %+v", d)
	}
	if doc := app.ChangeDocument(adminproto.ChangeDocumentRequest{ID: filed.ID, Key: mine}); !doc.Success || doc.Document != tighter.Document {
		t.Fatalf("document = %+v", doc)
	}

	wrong := app.ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: filed.ID, ContentSHA256: base.SnapshotSHA256, Principal: "operator"}, nil)
	if wrong.Success || wrong.Code != protocol.ResultCodeChangeContentMismatch {
		t.Fatalf("approval of other content = %+v", wrong)
	}
	approved := app.ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: filed.ID, ContentSHA256: filed.ContentSHA256, Principal: "operator"}, nil)
	if !approved.Success || approved.GenerationID == "" || approved.Change.State != string(changequeue.StateApplied) ||
		approved.Change.GenerationID != approved.GenerationID || approved.Change.DecidedBy != adminproto.ChangeDecidedByOperator ||
		approved.ReceiptError != "" {
		t.Fatalf("approval = %+v", approved)
	}
	if got := currentOperationID(t, server); got != changequeue.OperationIDFor(filed.ID) {
		t.Fatalf("operation ID = %q, want %q", got, changequeue.OperationIDFor(filed.ID))
	}
	if doc := app.GetPolicyDocumentAt(adminproto.GetPolicyDocumentRequest{Key: mine}); !doc.Success || doc.Document != tighter.Document {
		t.Fatalf("the key's policy = %+v", doc)
	}
	got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, deployer, http.MethodGet, "/changes/"+filed.ID, nil)).Change
	if got.State != signerapi.ChangeStateApplied || got.GenerationID != approved.GenerationID || got.Policies != nil {
		t.Fatalf("the client reads %+v", got)
	}
	again := app.ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: filed.ID, ContentSHA256: filed.ContentSHA256, Principal: "operator"}, nil)
	if again.Success || again.Code != protocol.ResultCodeChangeNotPending {
		t.Fatalf("a second approval = %+v", again)
	}

	entries := auditEntries(t, auditPath, "CHANGE_FILED", "CHANGE_APPLY_INTENT", "CHANGE_APPLIED")
	if len(entries) != 3 {
		t.Fatalf("audit = %+v", entries)
	}
	for i, event := range []string{"CHANGE_FILED", "CHANGE_APPLY_INTENT", "CHANGE_APPLIED"} {
		e := entries[i]
		if e["event"] != event || e["change_id"] != filed.ID || e["content_sha256"] != filed.ContentSHA256 || e["requester_principal"] != filer {
			t.Fatalf("audit entry %d = %+v", i, e)
		}
	}
	if entries[1]["operation_id"] != changequeue.OperationIDFor(filed.ID) || entries[1]["parent_generation_id"] == "" ||
		entries[2]["generation_id"] != approved.GenerationID {
		t.Fatalf("apply entries = %+v", entries[1:])
	}
}

// A rejection ends a change with the operator's reason, which its client
// reads, naming the operator as the decider. An approval of a change whose
// base moved marks it stale instead, decided by no one, and changes nothing.
func TestRejectionAndAStaleApproval(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	useTestAuditLog(t, server)
	app := server.adminServices().adminApp()
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	first := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	second := fileAs(t, server, deployer, proposal(base, "", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey,
		Document: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"7000"}`)}), http.StatusCreated)

	rejected := app.RejectChange(context.Background(), adminproto.RejectChangeRequest{ID: first.ID, Reason: "keep the fee ceiling", Principal: "operator"})
	if !rejected.Success || rejected.Change.State != string(changequeue.StateRejected) || rejected.Change.DecidedBy != adminproto.ChangeDecidedByOperator {
		t.Fatalf("reject = %+v", rejected)
	}
	got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, deployer, http.MethodGet, "/changes/"+first.ID, nil)).Change
	if got.State != signerapi.ChangeStateRejected || got.Reason != "keep the fee ceiling" {
		t.Fatalf("the client reads %+v", got)
	}

	if applied := app.ApplyPolicy(adminproto.ApplyPolicyRequest{
		Documents:               []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"9000"}`)}},
		ExpectedPolicySetSHA256: base.PolicySetSHA256, ExpectedSnapshotSHA256: base.SnapshotSHA256,
	}); !applied.Success {
		t.Fatalf("operator apply: %s %s", applied.Code, applied.Error)
	}
	moved := currentOperationID(t, server)
	if review := app.ReviewChange(adminproto.ChangeReviewRequest{ID: second.ID}); !review.Success || !review.Change.Stale {
		t.Fatalf("review of a moved base = %+v", review)
	}
	stale := app.ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: second.ID, ContentSHA256: second.ContentSHA256, Principal: "operator"}, nil)
	if stale.Success || stale.Code != protocol.ResultCodePolicySnapshotChanged || stale.Change.State != string(changequeue.StateStale) ||
		stale.Change.DecidedBy != "" {
		t.Fatalf("approval of a stale change = %+v", stale)
	}
	if got := currentOperationID(t, server); got != moved {
		t.Fatalf("a stale approval committed %q", got)
	}
}

// Without an audit log no change is approved: the approval is refused
// before the change is reserved, and the change stays pending.
func TestApprovalNeedsTheAuditLog(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	before := currentOperationID(t, server)

	server.auditLog = nil
	result := server.adminServices().adminApp().ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: filed.ID, ContentSHA256: filed.ContentSHA256}, nil)
	if result.Success || result.Code != protocol.ResultCodeAuditUnavailable {
		t.Fatalf("approval without an audit log = %+v", result)
	}
	if got := currentOperationID(t, server); got != before {
		t.Fatalf("committed %q without an intent", got)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change is %s, want pending", rec.State)
	}
}

// A change an interrupted approval left applying is resolved from the
// store's lineage before the next approval: one whose commit landed reads
// as applied with its generation, and one whose commit never ran as failed.
func TestAnInterruptedApprovalIsResolvedFromTheLineage(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	useTestAuditLog(t, server)
	app := server.adminServices().adminApp()
	ir := server.productRuntime()
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	landed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	never := fileAs(t, server, deployer, proposal(base, "", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey,
		Document: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"7000"}`)}), http.StatusCreated)

	active, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ir.UpdateChanges(time.Now(), func(q *changequeue.Queue) (*changequeue.Queue, error) {
		for _, id := range []string{landed.ID, never.ID} {
			next, _, err := q.Reserve(id, "operator", active.GenerationID(), time.Now())
			if err != nil {
				return nil, err
			}
			q = next
		}
		return q, nil
	}); err != nil {
		t.Fatal(err)
	}
	// The first one's commit lands, as an approval's would, and the process
	// stops before it records the outcome.
	q, _ := ir.Changes(time.Now())
	rec, _ := q.Lookup(landed.ID)
	committed := app.ApplyPolicy(adminproto.ApplyPolicyRequest{
		Documents:               []adminproto.PolicyDocument{{Key: mine, Document: rec.Policies.Documents[0].Document}},
		ExpectedPolicySetSHA256: base.PolicySetSHA256, ExpectedSnapshotSHA256: base.SnapshotSHA256,
		OperationID: rec.OperationID,
	})
	if !committed.Success {
		t.Fatalf("commit: %s %s", committed.Code, committed.Error)
	}

	if result := app.ApproveChange(context.Background(), adminproto.ApproveChangeRequest{ID: "chg-0000000000000000"}, nil); result.Code != protocol.ResultCodeNotFound {
		t.Fatalf("approval of no change = %+v", result)
	}
	q, _ = ir.Changes(time.Now())
	if rec, _ := q.Lookup(landed.ID); rec.State != changequeue.StateApplied || rec.GenerationID != committed.GenerationID {
		t.Fatalf("the landed change = %+v", rec)
	}
	if rec, _ := q.Lookup(never.ID); rec.State != changequeue.StateFailed || rec.GenerationID != "" {
		t.Fatalf("the change never committed = %+v", rec)
	}
}

// enrollTestDeployerKey enrolls a fresh key as a client that may deploy and returns the key,
// so a test can ask to enroll it again.
func enrollTestDeployerKey(t *testing.T, server *Signer, label string) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	ir := server.productRuntime()
	if _, _, err := ir.QueueEnrollment(key, auth.RoleClient, label, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ir.ApproveEnrollment(ssh.FingerprintSHA256(key), auth.RoleClient, label, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ir.SetClientDeploy(ssh.FingerprintSHA256(key), true); err != nil {
		t.Fatal(err)
	}
	return key
}

// Revoking a client ends its pending changes, audited as the operator's.
func TestRevokingAClientRetiresItsChanges(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)

	if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, deployer); err != nil {
		t.Fatal(err)
	}
	q, _ := server.productRuntime().Changes(time.Now())
	if rec, _ := q.Lookup(filed.ID); rec.State != changequeue.StateRevoked || rec.Policies != nil {
		t.Fatalf("the revoked client's change = %+v", rec)
	}
	if entries := auditEntries(t, auditPath, "CHANGE_REVOKED"); len(entries) != 1 || entries[0]["change_id"] != filed.ID {
		t.Fatalf("audit = %+v", entries)
	}
}

// A change filed before its key was revoked, or before the grant was taken
// away, is never approved, whatever is enrolled, imported or granted after,
// and also when ending it then failed: enrolling the key leaves the change as
// it is and gives no grant, so its approval is refused, and the next grant ends
// it first, or is refused.
func TestAChangeFiledBeforeARevocationIsNeverApproved(t *testing.T) {
	enrolls := map[string]func(server *Signer, key ssh.PublicKey) error{
		"approval": func(server *Signer, key ssh.PublicKey) error {
			if _, _, err := server.productRuntime().QueueEnrollment(key, auth.RoleClient, "again", ""); err != nil {
				return err
			}
			_, err := server.enrollmentService().Approve(adminserver.SessionContext{},
				adminproto.ApproveEnrollmentRequest{Fingerprint: ssh.FingerprintSHA256(key), Role: auth.RoleClient, ShownLabel: "again"})
			return err
		},
		"import": func(server *Signer, key ssh.PublicKey) error {
			_, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, string(ssh.MarshalAuthorizedKey(key)), "again")
			return err
		},
	}
	for enrolled, enroll := range enrolls {
		for _, offFirst := range []bool{false, true} {
			for _, endingFails := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, off first %v, ending fails %v", enrolled, offFirst, endingFails), func(t *testing.T) {
					testEarlierChangeNeverApproved(t, enroll, offFirst, endingFails)
				})
			}
		}
	}
}

func testEarlierChangeNeverApproved(t *testing.T, enroll func(server *Signer, key ssh.PublicKey) error, offFirst, endingFails bool) {
	server, _, _ := routeTestSigner(t)
	useTestAuditLog(t, server)
	key := enrollTestDeployerKey(t, server, "again")
	deployer := ssh.FingerprintSHA256(key)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	state := changequeue.StateRevoked
	refused := func(when, code string) {
		t.Helper()
		if !endingFails {
			code = protocol.ResultCodeChangeNotPending
		}
		if result := approve(server, filed); result.Success || result.Code != code {
			t.Fatalf("%s, the approval = %+v, want %s", when, result, code)
		}
		if rec := changeRecord(t, server, filed.ID); rec.State != state {
			t.Fatalf("%s, the change is %s, want %s", when, rec.State, state)
		}
	}
	if endingFails {
		state = changequeue.StatePending
		failRenameAfter(t, filepath.Base(server.adminServices().adminApp().Deps.KeyPaths().ChangeQueuePath()), 0)
	}

	if offFirst {
		if err := setDeploy(server, deployer, false); (err != nil) != endingFails {
			t.Fatalf("taking the grant away = %v", err)
		}
		refused("without the grant", protocol.ResultCodeDeployNotAllowed)
	}
	if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, deployer); err != nil {
		t.Fatal(err)
	}
	refused("revoked", protocol.ResultCodeChangeFilerNotEnrolled)
	if err := enroll(server, key); err != nil {
		t.Fatal(err)
	}
	refused("enrolled again", protocol.ResultCodeDeployNotAllowed)
	if endingFails {
		if err := setDeploy(server, deployer, true); err == nil || !strings.Contains(err.Error(), "was not allowed to deploy") {
			t.Fatalf("the grant while the change cannot be ended = %v", err)
		}
		refused("once the grant is refused", protocol.ResultCodeDeployNotAllowed)
	}

	fsutil.TestHook = nil
	if err := setDeploy(server, deployer, true); err != nil {
		t.Fatal(err)
	}
	endingFails, state = false, changequeue.StateRevoked
	refused("let deploy again", "")
}

// A key let deploy again before its revocation, or the grant's removal, gets to
// ending its changes loses none: the grant ended those it filed before, and
// the ones it filed since stay pending.
func TestRetiringForAKeyThatMayDeployEndsNothing(t *testing.T) {
	server, _, _ := routeTestSigner(t)
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	key := enrollTestDeployerKey(t, server, "enrolled")
	deployer := ssh.FingerprintSHA256(key)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)

	server.storeMutationLock.Lock()
	err := server.adminServices().adminApp().RetireChangesLocked(context.Background(), auth.RoleClient.PrincipalID(deployer))
	server.storeMutationLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	q, _ := ir.Changes(time.Now())
	if rec, _ := q.Lookup(filed.ID); rec.State != changequeue.StatePending {
		t.Fatalf("an enrolled client's change after a retirement = %+v", rec)
	}
}

// An unlock resolves a change an interrupted approval left applying: the
// reconcile it runs reads the lineage with the keyring it opened.
func TestUnlockResolvesAnInterruptedApproval(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	useTestAuditLog(t, server)
	ir := server.productRuntime()
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	active, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ir.UpdateChanges(time.Now(), func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, _, err := q.Reserve(filed.ID, "operator", active.GenerationID(), time.Now())
		return next, err
	}); err != nil {
		t.Fatal(err)
	}

	ir.Lock()
	if success, _, errMsg, _ := server.adminServices().UnlockIdentity(context.Background(), testPassphrase); !success {
		t.Fatalf("unlock: %s", errMsg)
	}
	q, _ := ir.Changes(time.Now())
	if rec, _ := q.Lookup(filed.ID); rec.State != changequeue.StateFailed || rec.Reason != "the commit did not land" {
		t.Fatalf("the change after an unlock = %+v", rec)
	}
}
