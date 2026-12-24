// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
)

// enrollmentWire drives a signer's enrollment through the admin protocol, as
// apadmin does.
type enrollmentWire struct {
	t      *testing.T
	server *Signer
	ipc    *IPCServer
}

func newEnrollmentWire(t *testing.T, server *Signer) enrollmentWire {
	return enrollmentWire{t: t, server: server, ipc: &IPCServer{signer: server}}
}

func (w enrollmentWire) send(msg any) map[string]any {
	w.t.Helper()
	recorder := &ipcJSONRecorderConn{}
	dispatchIPCMessage(w.t, newBoundTestSession(w.ipc, recorder, w.server.productRuntime()), msg)
	messages := recorder.messages(w.t)
	if len(messages) != 1 {
		w.t.Fatalf("got %d replies, want one: %v", len(messages), messages)
	}
	return messages[0]
}

// pending is the listing of fingerprint's waiting request.
func (w enrollmentWire) pending(fingerprint string) map[string]any {
	w.t.Helper()
	reply := w.send(protocol.ListPendingEnrollmentsMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListPendingEnrollments, ID: "list"}})
	requests, _ := reply["requests"].([]any)
	for _, request := range requests {
		if entry, _ := request.(map[string]any); entry["fingerprint"] == fingerprint {
			return entry
		}
	}
	w.t.Fatalf("no request of %s is listed: %v", fingerprint, reply)
	return nil
}

// approve approves fingerprint's request under the label it waits with.
func (w enrollmentWire) approve(fingerprint string) map[string]any {
	w.t.Helper()
	label := ""
	for _, entry := range w.server.productRuntime().PendingEnrollments() {
		if entry.Fingerprint == fingerprint {
			label = entry.Label
		}
	}
	return w.approveShown(fingerprint, auth.RoleClient, label)
}

// approveShown approves fingerprint's request as shown under label.
func (w enrollmentWire) approveShown(fingerprint string, role auth.Role, label string) map[string]any {
	w.t.Helper()
	return w.send(protocol.ApproveEnrollmentMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeApproveEnrollment, ID: "approve"},
		Fingerprint: fingerprint, Role: string(role), ShownLabel: label,
	})
}

func generateKeyFor(t *testing.T, server *Signer, principal, label string) string {
	t.Helper()
	result := server.adminServices().keyApp().GenerateKey(context.Background(), adminproto.GenerateKeyRequest{KeyType: "native.ed25519", Label: label, Principal: principal})
	if !result.Success {
		t.Fatalf("GenerateKey(%s) = %+v", label, result)
	}
	return result.Address
}

// An enrollment, by approval or import, runs under the daemon's store
// mutation lock, the one every filing and approval of a change runs under:
// while that lock is held elsewhere it does not answer, and once it is
// released it enrolls the key.
func TestEnrollmentWaitsForTheStoreMutationLock(t *testing.T) {
	for name, enroll := range map[string]func(server *Signer, key ssh.PublicKey) error{
		"approval": func(server *Signer, key ssh.PublicKey) error {
			_, err := server.adminServices().ApproveEnrollment(adminserver.SessionContext{},
				adminproto.ApproveEnrollmentRequest{Fingerprint: ssh.FingerprintSHA256(key), Role: auth.RoleClient})
			return err
		},
		"import": func(server *Signer, key ssh.PublicKey) error {
			_, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, string(ssh.MarshalAuthorizedKey(key)), "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, cleanup := setupTestSigner(t)
			defer cleanup()
			useTestAuditLog(t, server)
			key := testClientKey(t)
			if _, err := server.enrollmentService().Request(key, auth.RoleClient, "", "10.0.0.1:1"); err != nil {
				t.Fatal(err)
			}
			server.storeMutationLock.Lock()
			done := make(chan error, 1)
			go func() { done <- enroll(server, key) }()
			select {
			case err := <-done:
				server.storeMutationLock.Unlock()
				t.Fatalf("answered %v while the store mutation lock was held", err)
			case <-time.After(500 * time.Millisecond):
			}
			server.storeMutationLock.Unlock()
			if err := <-done; err != nil {
				t.Fatalf("once the lock was released: %v", err)
			}
			if _, enrolled := server.productRuntime().EnrolledRole(key); !enrolled {
				t.Fatal("the key is not enrolled")
			}
		})
	}
}

// A queue write that fails and leaves the file unreadable holds an empty
// placeholder until the file reads again. The approval looks the request up
// in the queue the runtime stands committed to, so it is refused while the
// file is unreadable, by the queue's repair, and once the operator has
// repaired the file it republishes the queue and enrolls the key.
func TestApprovalAfterTheQueueIsRepairedEnrolls(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	first, second := testClientKey(t), testClientKey(t)
	if _, _, err := ir.QueueEnrollment(first, auth.RoleClient, "first", ""); err != nil {
		t.Fatal(err)
	}
	path := ir.PendingEnrollmentsPath()
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op != fsutil.OpDirSync {
			return nil
		}
		fsutil.TestHook = nil
		if err := os.WriteFile(path, []byte("not a queue line\n"), 0o600); err != nil {
			t.Error(err)
		}
		return errors.New("injected dir sync failure")
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if _, _, err := ir.QueueEnrollment(second, auth.RoleClient, "second", ""); err == nil {
		t.Fatal("QueueEnrollment() with a failed sync succeeded")
	}

	fingerprint := ssh.FingerprintSHA256(first)
	approve := func() error {
		_, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleClient, ShownLabel: "first"})
		return err
	}
	if err := approve(); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("Approve() while the queue is unreadable = %v, want the repair asked for", err)
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := approve(); err != nil {
		t.Fatalf("Approve() after the repair = %v", err)
	}
	if _, enrolled := ir.EnrolledRole(first); !enrolled {
		t.Fatal("the approval after the repair did not enroll the key")
	}
	if pending := ir.PendingEnrollments(); len(pending) != 1 || pending[0].Fingerprint != ssh.FingerprintSHA256(second) {
		t.Fatalf("waiting after the approval = %+v, want the second request", pending)
	}
}

// A client is enrolled whether the signer is locked, in recovery or
// unlocked. Its listing and its announcement count the aplane keys its key
// generated, as one enrolled before leaves them, and show no count while the
// signer is locked, where they can't be read.
func TestAClientIsEnrolledWhateverTheSignersState(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ipcServer := &IPCServer{manager: adminserver.NewSessionManager()}
	server.ipcServer = ipcServer
	server.hub = server.ipcServer
	adminConn := addActiveProductSession(t, ipcServer)
	ir := server.productRuntime()
	wire := newEnrollmentWire(t, server)
	svc := server.enrollmentService()
	first, second := testClientKey(t), testClientKey(t)
	builder, laptop := ssh.FingerprintSHA256(first), ssh.FingerprintSHA256(second)
	generateKeyFor(t, server, auth.RoleClient.PrincipalID(builder), "builder-1")
	if _, err := svc.Request(first, auth.RoleClient, "builder", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if listed := wire.pending(builder); listed["generated_keys"] != float64(1) {
		t.Fatalf("listing = %v, want the key counted", listed)
	}
	var announced map[string]any
	for _, message := range adminConn.messages(t) {
		if message["type"] == protocol.MsgTypeClientEnrollmentRequest {
			announced = message
		}
	}
	if announced["generated_keys"] != float64(1) || announced["role"] != "client" {
		t.Fatalf("announcement = %v, want the key counted", announced)
	}

	if _, err := svc.Request(second, auth.RoleClient, "laptop", "10.0.0.1:2"); err != nil {
		t.Fatal(err)
	}
	ir.EnterRecovery(errors.New("simulated recovery"))
	if reply := wire.approve(builder); reply["success"] != true {
		t.Fatalf("approval in recovery = %v", reply)
	}
	if !ir.Lock() {
		t.Fatal("Lock() from recovery = false")
	}
	if listed := wire.pending(laptop); listed["generated_keys"] != nil {
		t.Fatalf("listing while locked = %v, want no count", listed)
	}
	if reply := wire.approve(laptop); reply["success"] != true {
		t.Fatalf("approval while locked = %v", reply)
	}
	for _, key := range []ssh.PublicKey{first, second} {
		if _, enrolled := ir.EnrolledRole(key); !enrolled {
			t.Fatalf("%s is not enrolled", ssh.FingerprintSHA256(key))
		}
	}
}
