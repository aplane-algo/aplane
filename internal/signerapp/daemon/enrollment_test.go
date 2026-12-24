// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/clientregistry"
	"github.com/aplane-algo/aplane/internal/signerapp/enrollqueue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
)

// enrolledAsClient reports whether the client registry holds key now.
func enrolledAsClient(ir *productruntime.Runtime, key ssh.PublicKey) bool {
	role, ok := ir.EnrolledRole(key)
	return ok && role == auth.RoleClient
}

func testClientKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A request is queued, announced to the connected operator, and enrolled
// when the operator approves it; a repeat request refreshes the same entry,
// and a request for an enrolled key is answered as such.
func TestEnrollmentRequestQueuesNotifiesAndApproves(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	ipcServer := &IPCServer{manager: adminserver.NewSessionManager()}
	server.ipcServer = ipcServer
	server.hub = server.ipcServer
	adminConn := addActiveProductSession(t, ipcServer)

	key := testClientKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	svc := server.enrollmentService()
	pending, err := svc.Request(key, auth.RoleClient, "laptop", "10.0.0.1:1")
	if err != nil || !pending {
		t.Fatalf("Request() = %v, %v, want pending", pending, err)
	}

	var messages []map[string]any
	deadline := time.After(2 * time.Second)
	for len(messages) == 0 {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for the enrollment request notification")
		case <-time.After(10 * time.Millisecond):
			messages = adminConn.messages(t)
		}
	}
	if !reflectJSONSubset(messages[0], map[string]any{
		"kind":            string(protocol.MessageKindNotification),
		"type":            protocol.MsgTypeClientEnrollmentRequest,
		"id":              "enroll-" + fingerprint,
		"ssh_fingerprint": fingerprint,
		"label":           "laptop",
		"remote_addr":     "10.0.0.1:1",
	}) {
		t.Fatalf("enrollment request notification shape mismatch: %#v", messages[0])
	}

	if pending, err := svc.Request(key, auth.RoleClient, "", "10.0.0.2:2"); err != nil || !pending {
		t.Fatalf("repeat Request() = %v, %v, want pending", pending, err)
	}
	ir := server.productRuntime()
	queued := ir.PendingEnrollments()
	if len(queued) != 1 || queued[0].Fingerprint != fingerprint || queued[0].Label != "laptop" || queued[0].RemoteAddr != "10.0.0.2:2" {
		t.Fatalf("pending = %+v, want one refreshed request", queued)
	}

	approved, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleClient, ShownLabel: "laptop"})
	if err != nil || approved.Label != "laptop" {
		t.Fatalf("Approve() = %q, %v", approved.Label, err)
	}
	if !enrolledAsClient(ir, key) {
		t.Fatal("approved key is not enrolled")
	}
	if got := ir.PendingEnrollments(); len(got) != 0 {
		t.Fatalf("pending after approval = %+v, want none", got)
	}
	if _, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleClient, ShownLabel: "laptop"}); err == nil || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
		t.Fatalf("second approval error = %v, want invalid_request", err)
	}
	if pending, err := svc.Request(key, auth.RoleClient, "", "10.0.0.3:3"); err != nil || pending {
		t.Fatalf("Request() for an enrolled key = %v, %v, want not pending", pending, err)
	}
}

// Rejection drops the request without enrolling; import enrolls a supplied
// key directly, clears a waiting request for it, and refuses bad input.
func TestEnrollmentRejectAndImport(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	svc := server.enrollmentService()

	rejected := testClientKey(t)
	if _, err := svc.Request(rejected, auth.RoleClient, "", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if err := server.enrollmentService().Reject(adminserver.SessionContext{}, ssh.FingerprintSHA256(rejected)); err != nil {
		t.Fatalf("Reject() error = %v", err)
	}
	if enrolledAsClient(ir, rejected) || len(ir.PendingEnrollments()) != 0 {
		t.Fatal("rejected key was enrolled or left pending")
	}
	if err := server.enrollmentService().Reject(adminserver.SessionContext{}, ssh.FingerprintSHA256(rejected)); err == nil || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
		t.Fatalf("second rejection error = %v, want invalid_request", err)
	}

	imported := testClientKey(t)
	if _, err := svc.Request(imported, auth.RoleClient, "requested-label", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(imported))) + " ops-laptop"
	result, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, line, "")
	if err != nil || !result.Added || result.Fingerprint != ssh.FingerprintSHA256(imported) || result.Label != "ops-laptop" || result.CommentRefused {
		t.Fatalf("ImportClient() = %+v, %v", result, err)
	}
	if !enrolledAsClient(ir, imported) || len(ir.PendingEnrollments()) != 0 {
		t.Fatal("imported key is not enrolled or its request was left pending")
	}
	if result, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, line, "other"); err != nil || result.Added {
		t.Fatalf("repeat ImportClient() added = %v, err = %v, want no change", result.Added, err)
	}
	if _, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, "not a key", ""); err == nil || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
		t.Fatalf("invalid import error = %v, want invalid_request", err)
	}
	var coded interface{ Code() string }
	if errors.As(err, &coded) {
		_ = coded
	}
}

// An imported line carries no authorized_keys option: one is refused instead
// of being enrolled without the restriction it asks for, and the registry's own,
// which lets a key deploy, is only the operator's to give an enrolled key. A
// second line after the key is refused too; the import takes one line.
func TestImportClientKeyRefusesOptionsAndExtraLines(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()

	key := testClientKey(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	other := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(testClientKey(t))))
	for _, input := range []string{
		`from="127.0.0.1",restrict ` + line + " laptop",
		"restrict " + line,
		"no-pty " + line,
		"aplane-future " + line,
		clientregistry.DeployOption + " " + line,
		line + "\n" + other,
	} {
		result, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, input, "")
		if err == nil || result.Added || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
			t.Fatalf("ImportClientKey(%q) = added %v, err %v, want invalid_request", input, result.Added, err)
		}
	}
	if enrolledAsClient(ir, key) || len(ir.EnrolledKeys()) != 0 {
		t.Fatalf("a refused line enrolled a key: enrolled = %d", len(ir.EnrolledKeys()))
	}
	if result, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, line+" laptop\n", ""); err != nil || !result.Added {
		t.Fatalf("ImportClientKey(plain line) = added %v, err %v", result.Added, err)
	}
}

// Labels supplied over the admin protocol follow the registry's label rule:
// a line break or an over-long label is refused before anything is written,
// since the registry emits labels verbatim on the key's authorized_keys
// line.
func TestAdminEnrollmentLabelsAreValidated(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	svc := server.enrollmentService()

	requested := testClientKey(t)
	if _, err := svc.Request(requested, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(requested)
	for _, label := range []string{"lab\nssh-ed25519 AAAA evil", strings.Repeat("x", clientregistry.MaxLabelBytes+1)} {
		if _, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleClient, ShownLabel: "laptop", Label: label}); err == nil || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
			t.Fatalf("Approve(label %q) error = %v, want invalid_request", label, err)
		}
		if enrolledAsClient(ir, requested) || len(ir.PendingEnrollments()) != 1 {
			t.Fatalf("a refused label changed state: authorized = %v, pending = %d", enrolledAsClient(ir, requested), len(ir.PendingEnrollments()))
		}
	}
	if _, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleClient, ShownLabel: "laptop", Label: "  ops laptop  "}); err != nil {
		t.Fatalf("Approve() error = %v", err)
	}
	if entry, ok := ir.EnrolledKey(auth.RoleClient, fingerprint); !ok || entry.Label != "ops laptop" {
		t.Fatalf("enrolled entry = %+v, %v, want the trimmed label", entry, ok)
	}

	imported := testClientKey(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(imported)))
	for _, label := range []string{"lab\nssh-ed25519 AAAA evil", "\u7530\u4e2d"} {
		if _, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, line, label); err == nil || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
			t.Fatalf("ImportClientKey(label %q) error = %v, want invalid_request", label, err)
		}
	}
	if enrolledAsClient(ir, imported) {
		t.Fatal("a refused label enrolled the key")
	}
	// A comment that is not a label the registry admits is not the label:
	// the operator typed none, so the key is enrolled without one, and the
	// result says the comment was left out.
	for _, comment := range []string{strings.Repeat("x", clientregistry.MaxLabelBytes+1), "\u7530\u4e2d\u306e\u30ce\u30fc\u30c8PC"} {
		key := testClientKey(t)
		keyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + comment
		result, err := server.enrollmentService().ImportClient(adminserver.SessionContext{}, keyLine, "")
		if err != nil || !result.Added || result.Label != "" || !result.CommentRefused {
			t.Fatalf("ImportClientKey(comment %q) = %+v, %v, want enrolled without a label, the comment refused", comment, result, err)
		}
		if entry, ok := ir.EnrolledKey(auth.RoleClient, ssh.FingerprintSHA256(key)); !ok || entry.Label != "" {
			t.Fatalf("enrolled entry = %+v, %v, want no label", entry, ok)
		}
	}
	if reg, err := clientregistry.Load(ir.RegistryPath(auth.RoleClient)); err != nil || len(reg.Entries()) != 3 {
		t.Fatalf("registry on disk: err = %v, len = %d, want the approved key and the two imported without a label", err, len(reg.Entries()))
	}
}

// Rejecting a request whose key is already enrolled is refused: the request
// is left for a repeat approval to clear, and the key stays enrolled.
func TestRejectEnrollmentRefusesEnrolledKey(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	svc := server.enrollmentService()

	key := testClientKey(t)
	if _, err := svc.Request(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && strings.Contains(path, enrollqueue.FileName) {
			return errors.New("injected queue rename failure")
		}
		return nil
	}
	if _, err := server.enrollmentService().Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fingerprint, Role: auth.RoleClient, ShownLabel: "laptop"}); err == nil {
		t.Fatal("Approve() succeeded despite the queue failure")
	}
	fsutil.TestHook = nil
	if !enrolledAsClient(ir, key) || len(ir.PendingEnrollments()) != 1 {
		t.Fatalf("setup: authorized = %v, pending = %d", enrolledAsClient(ir, key), len(ir.PendingEnrollments()))
	}
	err := server.enrollmentService().Reject(adminserver.SessionContext{}, fingerprint)
	if err == nil || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("Reject() error = %v, want invalid_request naming the enrolled key", err)
	}
	if !enrolledAsClient(ir, key) || len(ir.PendingEnrollments()) != 1 {
		t.Fatal("a refused rejection changed state")
	}
}

// An approval whose queue write failed enrolled the key but left its request
// listed; the retry enrolls nothing and clears the request, and that is a
// change to the list, so it is announced. Importing an enrolled key that has
// a request waiting is the same shape.
func TestEnrollmentRetriesAnnounceQueueChanges(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	hub := &recordingAdminHub{}
	server.hub = hub
	ir := server.productRuntime()
	svc := server.enrollmentService()
	ctx := adminserver.SessionContext{}

	failQueueWrites := func() {
		fsutil.TestHook = func(op fsutil.HookOp, path string) error {
			if op == fsutil.OpRename && strings.Contains(path, enrollqueue.FileName) {
				return errors.New("injected queue rename failure")
			}
			return nil
		}
	}
	defer func() { fsutil.TestHook = nil }()

	retried := testClientKey(t)
	retriedFP := ssh.FingerprintSHA256(retried)
	if _, err := svc.Request(retried, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	failQueueWrites()
	if _, err := server.enrollmentService().Approve(ctx, adminproto.ApproveEnrollmentRequest{Fingerprint: retriedFP, Role: auth.RoleClient, ShownLabel: "laptop"}); err == nil {
		t.Fatal("Approve() succeeded despite the queue failure")
	}
	fsutil.TestHook = nil
	if !enrolledAsClient(ir, retried) || len(ir.PendingEnrollments()) != 1 {
		t.Fatalf("setup: authorized = %v, pending = %d", enrolledAsClient(ir, retried), len(ir.PendingEnrollments()))
	}
	if _, err := server.enrollmentService().Approve(ctx, adminproto.ApproveEnrollmentRequest{Fingerprint: retriedFP, Role: auth.RoleClient, ShownLabel: "laptop"}); err != nil {
		t.Fatalf("retry Approve() error = %v", err)
	}
	if len(ir.PendingEnrollments()) != 0 {
		t.Fatal("retry did not clear the request")
	}

	imported := testClientKey(t)
	importedFP := ssh.FingerprintSHA256(imported)
	if _, err := svc.Request(imported, auth.RoleClient, "desk", "10.0.0.2:1"); err != nil {
		t.Fatal(err)
	}
	failQueueWrites()
	if _, err := server.enrollmentService().Approve(ctx, adminproto.ApproveEnrollmentRequest{Fingerprint: importedFP, Role: auth.RoleClient, ShownLabel: "desk"}); err == nil {
		t.Fatal("Approve() succeeded despite the queue failure")
	}
	fsutil.TestHook = nil
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(imported)))
	if result, err := server.enrollmentService().ImportClient(ctx, line, ""); err != nil || result.Added {
		t.Fatalf("ImportClient() of an enrolled key = added %v, err %v", result.Added, err)
	}
	if len(ir.PendingEnrollments()) != 0 {
		t.Fatal("import did not clear the request")
	}

	want := []adminproto.EnrollmentChangedNotification{
		{Reason: protocol.EnrollmentChangeRequested, Fingerprint: retriedFP},
		{Reason: protocol.EnrollmentChangeApproved, Fingerprint: retriedFP}, // enrolled, request left behind
		{Reason: protocol.EnrollmentChangeApproved, Fingerprint: retriedFP}, // retry: request cleared
		{Reason: protocol.EnrollmentChangeRequested, Fingerprint: importedFP},
		{Reason: protocol.EnrollmentChangeApproved, Fingerprint: importedFP},
		{Reason: protocol.EnrollmentChangeImported, Fingerprint: importedFP}, // import: request cleared
	}
	if !reflect.DeepEqual(hub.enrollmentChanges, want) {
		t.Fatalf("notifications = %+v, want %+v", hub.enrollmentChanges, want)
	}
}

// Every change to the enrollment queue or the client registry is announced
// with enrollment_changed, whatever path made it, so an admin client showing
// either list can re-fetch it. A refused change announces nothing.
func TestEnrollmentChangesAreNotified(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	hub := &recordingAdminHub{}
	server.hub = hub
	svc := server.enrollmentService()
	ctx := adminserver.SessionContext{}

	var want []adminproto.EnrollmentChangedNotification
	expect := func(step, reason, fingerprint string) {
		t.Helper()
		want = append(want, adminproto.EnrollmentChangedNotification{Reason: reason, Fingerprint: fingerprint})
		if !reflect.DeepEqual(hub.enrollmentChanges, want) {
			t.Fatalf("after %s: notifications = %+v, want %+v", step, hub.enrollmentChanges, want)
		}
	}

	approved := testClientKey(t)
	approvedFP := ssh.FingerprintSHA256(approved)
	if _, err := svc.Request(approved, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	expect("request", protocol.EnrollmentChangeRequested, approvedFP)
	if _, err := svc.Request(approved, auth.RoleClient, "", "10.0.0.1:2"); err != nil {
		t.Fatal(err)
	}
	expect("repeat request (refreshes the entry's address)", protocol.EnrollmentChangeRequested, approvedFP)
	if _, err := server.enrollmentService().Approve(ctx, adminproto.ApproveEnrollmentRequest{Fingerprint: approvedFP, Role: auth.RoleClient, ShownLabel: "laptop"}); err != nil {
		t.Fatal(err)
	}
	expect("approve", protocol.EnrollmentChangeApproved, approvedFP)
	if _, err := server.enrollmentService().Approve(ctx, adminproto.ApproveEnrollmentRequest{Fingerprint: approvedFP, Role: auth.RoleClient, ShownLabel: "laptop"}); err == nil {
		t.Fatal("second approval succeeded")
	}
	if len(hub.enrollmentChanges) != len(want) {
		t.Fatalf("a refused approval was announced: %+v", hub.enrollmentChanges)
	}

	rejected := testClientKey(t)
	rejectedFP := ssh.FingerprintSHA256(rejected)
	if _, err := svc.Request(rejected, auth.RoleClient, "", "10.0.0.2:1"); err != nil {
		t.Fatal(err)
	}
	expect("request", protocol.EnrollmentChangeRequested, rejectedFP)
	if err := server.enrollmentService().Reject(ctx, rejectedFP); err != nil {
		t.Fatal(err)
	}
	expect("reject", protocol.EnrollmentChangeRejected, rejectedFP)

	imported := testClientKey(t)
	importedFP := ssh.FingerprintSHA256(imported)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(imported))) + " ops"
	if _, err := server.enrollmentService().ImportClient(ctx, line, ""); err != nil {
		t.Fatal(err)
	}
	expect("import", protocol.EnrollmentChangeImported, importedFP)
	if result, err := server.enrollmentService().ImportClient(ctx, line, ""); err != nil || result.Added {
		t.Fatalf("repeat import = added %v, err %v", result.Added, err)
	}
	if len(hub.enrollmentChanges) != len(want) {
		t.Fatalf("an import that changed nothing was announced: %+v", hub.enrollmentChanges)
	}

	if _, err := server.enrollmentService().Revoke(ctx, importedFP); err != nil {
		t.Fatal(err)
	}
	expect("revoke", protocol.EnrollmentChangeRevoked, importedFP)
	if _, err := server.enrollmentService().Revoke(ctx, importedFP); err == nil {
		t.Fatal("revoking an unknown key succeeded")
	}
	if len(hub.enrollmentChanges) != len(want) {
		t.Fatalf("a refused revocation was announced: %+v", hub.enrollmentChanges)
	}

	if revoked, _, err := server.enrollmentService().RevokeAll(ctx); err != nil || revoked != 1 {
		t.Fatalf("RevokeAll() = %d, %v", revoked, err)
	}
	expect("revoke all", protocol.EnrollmentChangeRevokedAll, "")
}

// The notification reaches the admin session as enrollment_changed, after
// the request announcement it accompanies.
func TestEnrollmentRequestIsFollowedByChangeNotification(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ipcServer := &IPCServer{manager: adminserver.NewSessionManager()}
	server.ipcServer = ipcServer
	server.hub = server.ipcServer
	adminConn := addActiveProductSession(t, ipcServer)

	key := testClientKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	if _, err := server.enrollmentService().Request(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	var messages []map[string]any
	deadline := time.After(2 * time.Second)
	for len(messages) < 2 {
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for both notifications; got %#v", messages)
		case <-time.After(10 * time.Millisecond):
			messages = adminConn.messages(t)
		}
	}
	if messages[0]["type"] != protocol.MsgTypeClientEnrollmentRequest {
		t.Fatalf("first message = %#v, want the request announcement", messages[0])
	}
	if !reflectJSONSubset(messages[1], map[string]any{
		"kind":        string(protocol.MessageKindNotification),
		"type":        protocol.MsgTypeEnrollmentChanged,
		"reason":      protocol.EnrollmentChangeRequested,
		"fingerprint": fingerprint,
	}) {
		t.Fatalf("enrollment_changed shape mismatch: %#v", messages[1])
	}
}

// An enrolled key's client connection opening or closing is announced as a
// connected/disconnected enrollment change, since the Enrolled Clients list
// shows which keys are connected. An enrollment-request session is not: its
// request is announced when queued.
func TestSSHSessionCallbackAnnouncesEnrolledConnections(t *testing.T) {
	hub := &recordingAdminHub{}
	server := &Signer{hub: hub}
	cb := server.sshSessionCallback(nil)

	cb(sshtunnel.SessionEvent{RemoteAddr: "10.0.0.1:1", Fingerprint: "SHA256:req", Connected: true})
	cb(sshtunnel.SessionEvent{RemoteAddr: "10.0.0.1:1", Fingerprint: "SHA256:req"})
	if len(hub.enrollmentChanges) != 0 {
		t.Fatalf("an enrollment-request session was announced: %+v", hub.enrollmentChanges)
	}

	cb(sshtunnel.SessionEvent{RemoteAddr: "10.0.0.2:1", Fingerprint: "SHA256:key", Role: auth.RoleClient, Connected: true})
	cb(sshtunnel.SessionEvent{RemoteAddr: "10.0.0.2:1", Fingerprint: "SHA256:key", Role: auth.RoleClient})
	want := []adminproto.EnrollmentChangedNotification{
		{Reason: protocol.EnrollmentChangeConnected, Fingerprint: "SHA256:key"},
		{Reason: protocol.EnrollmentChangeDisconnected, Fingerprint: "SHA256:key"},
	}
	if !reflect.DeepEqual(hub.enrollmentChanges, want) {
		t.Fatalf("notifications = %+v, want %+v", hub.enrollmentChanges, want)
	}
}

// The race the label binding closes, through the admin protocol in each
// role: the operator lists a request, the key asks again under another
// label, and the approval of what was listed is refused with the request as
// it waits, the key unenrolled. Listed again, it is enrolled under the label
// the listing then shows. Another key's request, and a rejection, are not
// touched by it.
func TestAnApprovalIsBoundToTheLabelListed(t *testing.T) {
	for _, role := range auth.Roles() {
		t.Run(string(role), func(t *testing.T) {
			server, cleanup := setupTestSigner(t)
			defer cleanup()
			ir, svc, wire := server.productRuntime(), server.enrollmentService(), newEnrollmentWire(t, server)
			key, other := testClientKey(t), testClientKey(t)
			fingerprint, otherFP := ssh.FingerprintSHA256(key), ssh.FingerprintSHA256(other)
			ask := func(key ssh.PublicKey, label, from string) {
				t.Helper()
				if pending, err := svc.Request(key, role, label, from); err != nil || !pending {
					t.Fatalf("Request(%q) = %v, %v", label, pending, err)
				}
			}
			approveListed := func(fingerprint string, listed map[string]any) map[string]any {
				label, _ := listed["label"].(string)
				return wire.approveShown(fingerprint, role, label)
			}

			ask(key, "laptop", "10.0.0.1:1")
			ask(other, "desk", "10.0.0.9:9")
			listed, otherListed := wire.pending(fingerprint), wire.pending(otherFP)
			ask(key, "ops-root", "10.0.0.2:2")
			again := wire.pending(fingerprint)
			reply := approveListed(fingerprint, listed)
			waiting, _ := reply["waiting"].(map[string]any)
			if reply["success"] != false || reply["code"] != protocol.ResultCodeEnrollmentLabelChanged ||
				waiting["label"] != "ops-root" || waiting["remote_addr"] != "10.0.0.2:2" || waiting["requested_at"] == nil || waiting["requested_at"] != again["requested_at"] {
				t.Fatalf("approval of the request listed before = %v, want enrollment_label_changed with the request as it waits", reply)
			}
			if _, enrolled := ir.EnrolledRole(key); enrolled || len(ir.PendingEnrollments()) != 2 {
				t.Fatal("the refused approval enrolled the key or dropped a request")
			}
			if reply := approveListed(otherFP, otherListed); reply["success"] != true || reply["label"] != "desk" || reply["waiting"] != nil {
				t.Fatalf("approval of the other key's unchanged request = %v", reply)
			}
			if reply := approveListed(fingerprint, wire.pending(fingerprint)); reply["success"] != true || reply["label"] != "ops-root" {
				t.Fatalf("approval of the request listed again = %v", reply)
			}
			if held, enrolled := ir.EnrolledRole(key); !enrolled || held != role {
				t.Fatalf("the key is enrolled %v as %q, want %s", enrolled, held, role)
			}

			// A request that is gone is refused as gone, whatever label the
			// approval was shown, and a rejection names none.
			third := testClientKey(t)
			ask(third, "phone", "10.0.0.3:3")
			listed = wire.pending(ssh.FingerprintSHA256(third))
			ask(third, "tablet", "10.0.0.3:4")
			if err := svc.Reject(adminserver.SessionContext{}, ssh.FingerprintSHA256(third)); err != nil {
				t.Fatalf("Reject() after a change of label = %v", err)
			}
			if reply := approveListed(ssh.FingerprintSHA256(third), listed); reply["code"] != protocol.ErrCodeInvalidRequest || reply["waiting"] != nil {
				t.Fatalf("approval of a rejected request = %v, want invalid_request", reply)
			}
		})
	}
}
