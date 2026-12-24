// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// setDeploy lets the key with fingerprint deploy, or stops it, as the
// operator.
func setDeploy(server *Signer, fingerprint string, mayDeploy bool) error {
	now, err := server.adminServices().SetClientDeploy(adminserver.SessionContext{}, fingerprint, mayDeploy)
	if err == nil && now != mayDeploy {
		return errors.New("the answer is not what was asked")
	}
	return err
}

func requireDeployNotAllowed(t *testing.T, what, fingerprint string, w *httptest.ResponseRecorder) {
	t.Helper()
	var reply signerapi.ErrorResponse
	if w.Code == http.StatusForbidden {
		reply = decodeRouteReply[signerapi.ErrorResponse](t, w)
	}
	if reply.Code != signerapi.ErrCodeDeployNotAllowed || !strings.Contains(reply.Error, fingerprint) {
		t.Fatalf("%s = %d %s, want deploy_not_allowed naming the key", what, w.Code, w.Body.String())
	}
}

// The grant is read for each request: an open connection may deploy from the
// moment it is given until the moment it is taken away. Each step is audited,
// and the list of enrolled keys shows it.
func TestMayDeployHoldsForEachRequest(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	conn := newRouteConnection(client)
	listed := func() bool {
		for _, key := range server.adminServices().EnrolledKeys() {
			if key.Fingerprint == client {
				return key.MayDeploy
			}
		}
		t.Fatal("the client is not listed")
		return false
	}
	for _, mayDeploy := range []bool{false, true, false, true} {
		if err := setDeploy(server, client, mayDeploy); err != nil {
			t.Fatal(err)
		}
		if listed() != mayDeploy {
			t.Fatalf("the list says the key may deploy: %v", listed())
		}
		w := serveOn(server, conn, http.MethodGet, "/policy/context", nil)
		if mayDeploy && w.Code != http.StatusOK {
			t.Fatalf("a key that may deploy = %d %s", w.Code, w.Body.String())
		}
		if !mayDeploy {
			requireDeployNotAllowed(t, "a key that may not", client, w)
		}
		if w := serveOn(server, conn, http.MethodGet, "/keys", nil); w.Code != http.StatusOK {
			t.Fatalf("/keys with the grant %v = %d %s", mayDeploy, w.Code, w.Body.String())
		}
	}
	if intents := auditEntries(t, auditPath, "CLIENT_DEPLOY_INTENT"); len(intents) != 2 || intents[0]["ssh_fingerprint"] != client {
		t.Fatalf("intents = %+v", intents)
	}
	changed := auditEntries(t, auditPath, "CLIENT_DEPLOY_CHANGED")
	var outcomes []any
	for _, entry := range changed {
		outcomes = append(outcomes, entry["outcome"])
	}
	if len(outcomes) != 3 || outcomes[0] != "allowed" || outcomes[1] != "removed" || outcomes[2] != "allowed" {
		t.Fatalf("changes audited = %v", outcomes)
	}
}

// A key starts without the grant however it is enrolled, also when it had it
// before it was revoked.
func TestEnrollingStartsWithoutTheGrant(t *testing.T) {
	for name, enroll := range map[string]func(server *Signer, key ssh.PublicKey) error{
		"approval": func(server *Signer, key ssh.PublicKey) error {
			if _, err := server.enrollmentService().Request(key, auth.RoleClient, "again", ""); err != nil {
				return err
			}
			_, err := server.adminServices().ApproveEnrollment(adminserver.SessionContext{},
				adminproto.ApproveEnrollmentRequest{Fingerprint: ssh.FingerprintSHA256(key), Role: auth.RoleClient, ShownLabel: "again"})
			return err
		},
		"import": func(server *Signer, key ssh.PublicKey) error {
			_, err := server.adminServices().ImportClientKey(adminserver.SessionContext{}, string(ssh.MarshalAuthorizedKey(key)), "again")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, _, _ := routeTestSigner(t)
			useTestAuditLog(t, server)
			key := testClientKey(t)
			fingerprint := ssh.FingerprintSHA256(key)
			mayDeploy := func() bool {
				entry, enrolled := server.productRuntime().EnrolledKey(auth.RoleClient, fingerprint)
				if !enrolled {
					t.Fatal("the key is not enrolled")
				}
				return entry.MayDeploy
			}
			for range 2 {
				if err := enroll(server, key); err != nil {
					t.Fatal(err)
				}
				if mayDeploy() {
					t.Fatal("a key enrolled may deploy")
				}
				if err := setDeploy(server, fingerprint, true); err != nil {
					t.Fatal(err)
				}
				// Importing a key that is enrolled changes nothing.
				if _, err := server.adminServices().ImportClientKey(adminserver.SessionContext{}, string(ssh.MarshalAuthorizedKey(key)), ""); err != nil || !mayDeploy() {
					t.Fatalf("importing an enrolled key: %v, may deploy %v", err, mayDeploy())
				}
				if _, err := server.enrollmentService().Revoke(adminserver.SessionContext{}, fingerprint); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// A filing the routes admitted while the key could deploy, still waiting for
// the store mutation lock when the operator takes the grant away, is refused,
// and files nothing.
func TestAWaitingFilingIsRefusedOnceTheKeyMayNotDeploy(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	request := proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`))
	fileOnce := make(chan *httptest.ResponseRecorder, 1)
	off := make(chan error, 1)

	server.storeMutationLock.Lock()
	go func() { fileOnce <- serveAs(server, deployer, http.MethodPost, "/changes", request) }()
	select {
	case w := <-fileOnce:
		server.storeMutationLock.Unlock()
		t.Fatalf("the filing did not wait: %d %s", w.Code, w.Body.String())
	case <-time.After(500 * time.Millisecond):
	}
	go func() { off <- setDeploy(server, deployer, false) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if entry, _ := server.productRuntime().EnrolledKey(auth.RoleClient, deployer); !entry.MayDeploy {
			break
		}
		if time.Now().After(deadline) {
			server.storeMutationLock.Unlock()
			t.Fatal("the grant is not taken away while the lock is held")
		}
	}
	server.storeMutationLock.Unlock()
	requireDeployNotAllowed(t, "the waiting filing", deployer, <-fileOnce)
	if err := <-off; err != nil {
		t.Fatal(err)
	}
	q, err := server.productRuntime().Changes(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if records := q.Records(); len(records) != 0 {
		t.Fatalf("the refused filing left %+v", records)
	}
}

// A change filed before the operator took the grant away is ended with it,
// and cannot be approved then nor once the key may deploy again.
func TestTakingTheGrantAwayEndsTheKeysChanges(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)

	for _, mayDeploy := range []bool{false, true} {
		if err := setDeploy(server, deployer, mayDeploy); err != nil {
			t.Fatal(err)
		}
		if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateRevoked || rec.Policies != nil {
			t.Fatalf("with the grant %v the change = %+v", mayDeploy, rec)
		}
		if result := approve(server, filed); result.Success || result.Code != protocol.ResultCodeChangeNotPending {
			t.Fatalf("with the grant %v its approval = %+v", mayDeploy, result)
		}
	}
	if entries := auditEntries(t, auditPath, "CHANGE_REVOKED"); len(entries) != 1 || entries[0]["change_id"] != filed.ID {
		t.Fatalf("audit = %+v", entries)
	}
}

// While the queue cannot be written, taking the grant away still takes
// effect, its change is refused at approval, and the grant is not given again:
// the change would be the key's to have approved. Once it can be written,
// giving the grant ends the change first.
func TestAChangeThatOutlivesTheGrantIsNeverApproved(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)
	mayDeploy := func() bool {
		entry, _ := server.productRuntime().EnrolledKey(auth.RoleClient, deployer)
		return entry.MayDeploy
	}
	path := server.adminServices().adminApp().Deps.KeyPaths().ChangeQueuePath()
	failRenameAfter(t, filepath.Base(path), 0)

	if err := setDeploy(server, deployer, false); err == nil || !strings.Contains(err.Error(), "may no longer deploy, but its pending changes were not ended") || mayDeploy() {
		t.Fatalf("taking the grant away = %v, may deploy %v", err, mayDeploy())
	}
	if result := approve(server, filed); result.Success || result.Code != protocol.ResultCodeDeployNotAllowed {
		t.Fatalf("approval once the filer may not deploy = %+v", result)
	}
	if err := setDeploy(server, deployer, true); err == nil || !strings.Contains(err.Error(), "was not allowed to deploy") || mayDeploy() {
		t.Fatalf("giving the grant = %v, may deploy %v", err, mayDeploy())
	}

	fsutil.TestHook = nil
	if err := setDeploy(server, deployer, true); err != nil || !mayDeploy() {
		t.Fatalf("giving the grant once the queue can be written = %v, may deploy %v", err, mayDeploy())
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateRevoked {
		t.Fatalf("the change filed before is %s", rec.State)
	}
	if result := approve(server, filed); result.Success || result.Code != protocol.ResultCodeChangeNotPending {
		t.Fatalf("its approval = %+v", result)
	}
}

// A registry write that fails before it applies leaves the grant as it was,
// its change pending, and says the key may still deploy; one that applies and
// is not durable takes the grant away, ends the change, and says so.
func TestTakingTheGrantAwayWhenTheRegistryCannotBeWritten(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	useTestAuditLog(t, server)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)

	failRenameAfter(t, "authorized_keys", 0)
	now, err := server.adminServices().SetClientDeploy(adminserver.SessionContext{}, deployer, false)
	if !now || err == nil || !strings.Contains(err.Error(), "the key may still deploy") {
		t.Fatalf("a write that fails before it applies = %v, %v", now, err)
	}
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StatePending {
		t.Fatalf("the change is %s", rec.State)
	}
	fsutil.TestHook = nil
	if w := serveAs(server, deployer, http.MethodGet, "/policy/context", nil); w.Code != http.StatusOK {
		t.Fatalf("the key is refused: %d %s", w.Code, w.Body.String())
	}
	if _, err := server.productRuntime().DurableClient(deployer); err != nil {
		t.Fatal(err)
	}

	failDirSyncAfter(t, "authorized_keys", true)
	now, err = server.adminServices().SetClientDeploy(adminserver.SessionContext{}, deployer, false)
	if now || !errors.Is(err, productruntime.ErrAppliedNotDurable) {
		t.Fatalf("a write that applies and is not durable = %v, %v", now, err)
	}
	requireDeployNotAllowed(t, "the key", deployer, serveAs(server, deployer, http.MethodGet, "/policy/context", nil))
	if rec := changeRecord(t, server, filed.ID); rec.State != changequeue.StateRevoked {
		t.Fatalf("the change is %s", rec.State)
	}
	// Asked again, it is durable.
	if err := setDeploy(server, deployer, false); err != nil {
		t.Fatal(err)
	}
}

// The grant is not given without a durable record of it.
func TestGivingTheGrantNeedsTheAuditLog(t *testing.T) {
	server, client, _ := routeTestSigner(t)
	server.auditLog = nil
	if err := setDeploy(server, client, true); protocol.CodeForError(err) != protocol.ResultCodeAuditUnavailable {
		t.Fatalf("without an audit log = %v", err)
	}
	requireDeployNotAllowed(t, "the key", client, serveAs(server, client, http.MethodGet, "/changes", nil))
}
