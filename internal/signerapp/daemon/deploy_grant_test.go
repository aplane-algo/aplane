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

// deployerContext is a request's context from the client key with
// fingerprint, past its route's admission.
func deployerContext(fingerprint string) context.Context {
	return auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleClient, fingerprint, "builder", &auth.Revocation{}))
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

// A filing of each kind, and a withdrawal, that the routes admitted while the
// key could deploy, still waiting for the store mutation lock when the
// operator takes the grant away, is refused, files nothing, and reads no
// asset.
func TestAWaitingRequestIsRefusedOnceTheKeyMayNotDeploy(t *testing.T) {
	for _, name := range []string{"policies filing", "asset filing", "reference filing", "withdrawal"} {
		t.Run(name, func(t *testing.T) {
			server, _, deployer, node := assetTestSigner(t)
			useTestAuditLog(t, server)
			app := server.adminServices().adminApp()
			mine := generateAs(t, server, deployer, "mine")
			filings := kindFilings(t, policyBase(t, server, deployer), mine)
			ctx := deployerContext(deployer)
			request := func() adminproto.ChangeResult {
				return app.FileChange(ctx, filings[changequeue.Kind(strings.TrimSuffix(name, " filing"))])
			}
			before := 0
			if name == "withdrawal" {
				filed := app.FileChange(ctx, filings[changequeue.KindPolicies])
				if !filed.Success {
					t.Fatalf("filing = %+v", filed)
				}
				before = 1
				request = func() adminproto.ChangeResult { return app.WithdrawChange(ctx, filed.Change.ID) }
			}
			reads := node.readCount()
			replied := make(chan adminproto.ChangeResult, 1)
			off := make(chan error, 1)

			server.storeMutationLock.Lock()
			go func() { replied <- request() }()
			select {
			case result := <-replied:
				server.storeMutationLock.Unlock()
				t.Fatalf("the request did not wait: %+v", result)
			case <-time.After(200 * time.Millisecond):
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
			if result := <-replied; result.Success || result.Code != protocol.ResultCodeDeployNotAllowed || !strings.Contains(result.Error, deployer) {
				t.Fatalf("the waiting request = %+v, want deploy_not_allowed naming the key", result)
			}
			if err := <-off; err != nil {
				t.Fatal(err)
			}
			q, err := server.productRuntime().Changes(time.Now())
			if err != nil || len(q.Records()) != before || (before == 1 && q.Records()[0].State != changequeue.StateRevoked) {
				t.Fatalf("the refused request left %+v (%v)", q.Records(), err)
			}
			if got := node.readCount(); got != reads {
				t.Fatalf("the refused request read %d asset(s)", got-reads)
			}
		})
	}
}

// An asset filing whose key loses the grant while the asset is read is
// refused once it is, and files nothing.
func TestAnAssetFilingIsRefusedOnceTheKeyMayNotDeployDuringTheRead(t *testing.T) {
	server, _, deployer, node := assetTestSigner(t)
	useTestAuditLog(t, server)
	gate, reading := make(chan struct{}), make(chan struct{})
	node.set(func(a *algodAssets) { a.gate, a.reading = gate, reading })
	replied := make(chan adminproto.ChangeResult, 1)
	go func() {
		replied <- server.adminServices().adminApp().FileChange(deployerContext(deployer), adminproto.FileChangeRequest{
			Kind: string(changequeue.KindAsset), Asset: adminproto.LookupASARequest{Network: "testnet", AssetID: 777}})
	}()
	<-reading
	err := setDeploy(server, deployer, false)
	close(gate)
	if result := <-replied; err != nil || result.Success || result.Code != protocol.ResultCodeDeployNotAllowed {
		t.Fatalf("the filing = %+v (off: %v), want deploy_not_allowed", result, err)
	}
	if q, err := server.productRuntime().Changes(time.Now()); err != nil || len(q.Records()) != 0 {
		t.Fatalf("the refused filing left %+v (%v)", q.Records(), err)
	}
}

// A grant whose registry write fails with the file unreadable is reported
// failed, and never takes effect: not when the file reads again, whatever the
// operator asked meanwhile, and not by another key's request.
func TestAGrantThatFailedOnAnUnreadableRegistryNeverTakesEffect(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode 000 files")
	}
	server, client, _ := routeTestSigner(t)
	auditPath := useTestAuditLog(t, server)
	if err := setDeploy(server, client, false); err != nil {
		t.Fatal(err)
	}
	changes := len(auditEntries(t, auditPath, "CLIENT_DEPLOY_CHANGED"))
	path := server.productRuntime().RegistryPath(auth.RoleClient)
	failRenameAfter(t, filepath.Base(path), 0)
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	if err := setDeploy(server, client, true); err == nil || errors.Is(err, productruntime.ErrAppliedNotDurable) || !strings.Contains(err.Error(), "was not allowed to deploy") {
		t.Fatalf("on = %v, want it refused", err)
	}
	if err := setDeploy(server, client, false); err == nil || !strings.Contains(err.Error(), "may not deploy now") {
		t.Fatalf("off while the registry is unreadable = %v", err)
	}

	fsutil.TestHook = nil
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := server.enrollmentService().Request(testClientKey(t), auth.RoleClient, "someone", ""); err != nil {
		t.Fatal(err)
	}
	if entry, enrolled := server.productRuntime().EnrolledKey(auth.RoleClient, client); !enrolled || entry.MayDeploy {
		t.Fatalf("once the registry reads again: enrolled %v, may deploy %v", enrolled, entry.MayDeploy)
	}
	requireDeployNotAllowed(t, "the key", client, serveAs(server, client, http.MethodGet, "/policy/context", nil))
	if got := len(auditEntries(t, auditPath, "CLIENT_DEPLOY_CHANGED")); got != changes {
		t.Fatalf("%d change(s) audited for a grant that failed", got-changes)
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
