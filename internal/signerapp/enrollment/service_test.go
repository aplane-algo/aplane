// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package enrollment

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	"github.com/aplane-algo/aplane/internal/signerapp/clientregistry"
	"github.com/aplane-algo/aplane/internal/signerapp/enrollqueue"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// auditRecorder records each enrollment event as "<event> <role> <fingerprint>".
type auditRecorder struct {
	events       []string
	label        string
	remoteAddr   string
	agentChanges string
	delegated    []adminproto.Delegation
}

func (a *auditRecorder) LogClientEnrollmentRequested(fp string, role auth.Role, label, remoteAddr string) {
	a.events = append(a.events, fmt.Sprintf("requested %s %s", role, fp))
	a.label, a.remoteAddr = label, remoteAddr
}

func (a *auditRecorder) LogClientEnrolledContext(_ adminserver.SessionContext, fp string, role auth.Role, label, remoteAddr, agentChanges string, delegated []adminproto.Delegation) {
	a.events = append(a.events, fmt.Sprintf("enrolled %s %s", role, fp))
	a.label, a.remoteAddr, a.agentChanges, a.delegated = label, remoteAddr, agentChanges, delegated
}

func (a *auditRecorder) LogClientEnrollmentRejectedContext(_ adminserver.SessionContext, fp string, role auth.Role, label string) {
	a.events = append(a.events, fmt.Sprintf("rejected %s %s", role, fp))
	a.label = label
}

func (a *auditRecorder) LogClientKeyRevokedContext(_ adminserver.SessionContext, fp string, role auth.Role, label string, closed int) {
	a.events = append(a.events, fmt.Sprintf("revoked %s %s %d", role, fp, closed))
	a.label = label
}

// fakeRegistry answers each Registry method from its fields.
type fakeRegistry struct {
	queue    func(key ssh.PublicKey, role auth.Role, label, remoteAddr string) (bool, bool, error)
	approve  func(fingerprint string, role auth.Role, shownLabel, label string) (enrollqueue.Entry, bool, bool, error)
	reject   func(fingerprint string) (enrollqueue.Entry, bool, error)
	revoke   func(fingerprint string) (productruntime.Enrollment, bool, error)
	all      func() ([]productruntime.Enrollment, bool, error)
	pending  []enrollqueue.Entry
	approved int
}

func (r *fakeRegistry) PendingEnrollments() []enrollqueue.Entry { return r.pending }

func (r *fakeRegistry) QueueEnrollment(key ssh.PublicKey, role auth.Role, label, remoteAddr string) (bool, bool, error) {
	return r.queue(key, role, label, remoteAddr)
}

func (r *fakeRegistry) ApproveEnrollment(fingerprint string, role auth.Role, shownLabel, label string) (enrollqueue.Entry, bool, bool, error) {
	r.approved++
	return r.approve(fingerprint, role, shownLabel, label)
}

func (r *fakeRegistry) RejectEnrollment(fingerprint string) (enrollqueue.Entry, bool, error) {
	return r.reject(fingerprint)
}

func (r *fakeRegistry) ImportClientKey(ssh.PublicKey, string) (bool, bool, error) {
	return false, false, errors.New("not used")
}

func (r *fakeRegistry) RevokeAuthorizedKey(fingerprint string) (productruntime.Enrollment, bool, error) {
	return r.revoke(fingerprint)
}

func (r *fakeRegistry) RevokeAllAuthorizedKeys() ([]productruntime.Enrollment, bool, error) {
	return r.all()
}

// recordingLock is a sync.Locker that remembers whether it is held.
type recordingLock struct{ held bool }

func (l *recordingLock) Lock()   { l.held = true }
func (l *recordingLock) Unlock() { l.held = false }

// fakeConnections records each call and whether the mutation lock was held
// during it.
type fakeConnections struct {
	lock  *recordingLock
	calls []string
}

func (c *fakeConnections) record(call string) {
	c.calls = append(c.calls, fmt.Sprintf("%s locked=%v", call, c.lock.held))
}

func (c *fakeConnections) RevokeConnectionsForFingerprint(fp string) {
	c.record("revoke " + fp)
}

func (c *fakeConnections) CloseConnectionsForFingerprint(fp, _ string) int {
	c.record("close " + fp)
	return 2
}

func (c *fakeConnections) RevokeAllConnections() {
	c.record("revoke all")
}

func (c *fakeConnections) CloseAllClientConnections(string) int {
	c.record("close all")
	return 3
}

func testKey(t *testing.T) ssh.PublicKey {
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

func queueAnswer(pending, added bool, err error) *fakeRegistry {
	return &fakeRegistry{queue: func(ssh.PublicKey, auth.Role, string, string) (bool, bool, error) { return pending, added, err }}
}

func TestServiceRequestQueuesAuditsAndNotifies(t *testing.T) {
	key := testKey(t)
	audit := &auditRecorder{}
	var notified []Request
	now := time.Unix(1700000000, 0)
	svc := Service{
		Registry: &fakeRegistry{queue: func(got ssh.PublicKey, role auth.Role, label, remoteAddr string) (bool, bool, error) {
			if ssh.FingerprintSHA256(got) != ssh.FingerprintSHA256(key) || role != auth.RoleAgent || label != "builder" || remoteAddr != "10.0.0.1" {
				t.Fatalf("queue args = %s %q %q %q", ssh.FingerprintSHA256(got), role, label, remoteAddr)
			}
			return true, true, nil
		}},
		Notify:   func(req Request) { notified = append(notified, req) },
		AuditLog: audit,
		Now:      func() time.Time { return now },
	}
	pending, err := svc.Request(key, auth.RoleAgent, "builder", "10.0.0.1")
	if err != nil || !pending {
		t.Fatalf("Request() = %v, %v", pending, err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if len(audit.events) != 1 || audit.events[0] != "requested agent "+fingerprint || audit.label != "builder" || audit.remoteAddr != "10.0.0.1" {
		t.Fatalf("audit = %+v", audit)
	}
	if len(notified) != 1 || notified[0].ID != RequestID(fingerprint) || notified[0].Fingerprint != fingerprint ||
		notified[0].Role != auth.RoleAgent || !notified[0].RequestedAt.Equal(now) {
		t.Fatalf("notified = %+v", notified)
	}
}

func TestServiceRequestRefreshAndAlreadyEnrolledAreQuiet(t *testing.T) {
	key := testKey(t)
	audit := &auditRecorder{}
	notified := 0
	changed := 0
	svc := Service{
		Registry: queueAnswer(true, false, nil),
		Notify:   func(Request) { notified++ },
		Changed:  func(string, string) { changed++ },
		AuditLog: audit,
	}
	if pending, err := svc.Request(key, auth.RoleClient, "", ""); err != nil || !pending {
		t.Fatalf("refresh Request() = %v, %v", pending, err)
	}
	// A refresh updates the waiting entry, so it is a change to the queue
	// even though it is neither audited nor announced as a new request.
	if changed != 1 {
		t.Fatalf("changed after refresh = %d, want 1", changed)
	}
	svc.Registry = queueAnswer(false, false, nil)
	if pending, err := svc.Request(key, auth.RoleClient, "", ""); err != nil || pending {
		t.Fatalf("enrolled Request() = %v, %v", pending, err)
	}
	if len(audit.events) != 0 || notified != 0 || changed != 1 {
		t.Fatalf("audit = %v notified = %d changed = %d, want none, none, 1", audit.events, notified, changed)
	}
}

// The refusals a requester can act on are told to it; any other failure is
// logged and told only that the request could not be recorded.
func TestServiceRequestExplainsRefusalsAndHidesOtherFailures(t *testing.T) {
	key := testKey(t)
	var logged []string
	svc := Service{Logf: func(format string, args ...interface{}) { logged = append(logged, format) }}
	for cause, want := range map[error]string{
		enrollqueue.ErrQueueFull:              "queue is full",
		enrollqueue.ErrRoleConflict:           "another role is waiting",
		productruntime.ErrEnrolledInOtherRole: "enrolled in another role",
	} {
		svc.Registry = queueAnswer(false, false, fmt.Errorf("wrapped: %w", cause))
		if _, err := svc.Request(key, auth.RoleClient, "", "10.0.0.1"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: error = %v, want it to say %q", cause, err, want)
		}
	}
	if len(logged) != 0 {
		t.Fatalf("an explained refusal was logged as a failure: %v", logged)
	}
	svc.Registry = queueAnswer(false, false, errors.New("disk is read-only"))
	_, err := svc.Request(key, auth.RoleClient, "", "10.0.0.1")
	if err == nil || strings.Contains(err.Error(), "read-only") {
		t.Fatalf("storage failure error = %v, want a generic message", err)
	}
	if len(logged) == 0 {
		t.Fatal("storage failure was not logged")
	}
}

// A request that reached the live queue through a write that is not yet
// durable is recorded and announced, but the client is answered with an
// error so it retries.
func TestServiceRequestAppliedNotDurableIsRecordedButRefused(t *testing.T) {
	key := testKey(t)
	audit := &auditRecorder{}
	var notified []Request
	svc := Service{
		Registry: queueAnswer(true, true, fmt.Errorf("%w: injected dir sync failure", productruntime.ErrAppliedNotDurable)),
		Notify:   func(req Request) { notified = append(notified, req) },
		AuditLog: audit,
	}
	pending, err := svc.Request(key, auth.RoleClient, "laptop", "10.0.0.1")
	if err == nil || !strings.Contains(err.Error(), "not yet durable") || !pending {
		t.Fatalf("Request() = (%v, %v), want pending with the not-yet-durable error", pending, err)
	}
	if len(audit.events) != 1 || len(notified) != 1 {
		t.Fatalf("audit = %v, notified = %d, want the request recorded and announced once", audit.events, len(notified))
	}
}

// An approval names a role the table knows, and one naming another role
// than its request's is refused as invalid, saying which role the request
// asks for; a successful one is audited with its role.
func TestServiceApproveChecksTheRole(t *testing.T) {
	fp := ssh.FingerprintSHA256(testKey(t))
	audit := &auditRecorder{}
	entry := enrollqueue.Entry{Fingerprint: fp, Role: auth.RoleAgent, Label: "builder", RemoteAddr: "10.0.0.1:1"}
	registry := &fakeRegistry{pending: []enrollqueue.Entry{entry}, approve: func(_ string, role auth.Role, _, _ string) (enrollqueue.Entry, bool, bool, error) {
		if role != auth.RoleAgent {
			return entry, false, false, fmt.Errorf("mismatch: %w", productruntime.ErrRoleMismatch)
		}
		return entry, true, true, nil
	}}
	svc := Service{Registry: registry, Keys: newKeyStore(t), MutationLock: &sync.Mutex{}, AuditLog: audit}
	ctx := adminserver.SessionContext{}
	approve := func(role auth.Role) (adminproto.ApproveEnrollmentResult, error) {
		return svc.Approve(ctx, adminproto.ApproveEnrollmentRequest{Fingerprint: fp, Role: role, ShownLabel: "builder", DelegationDigest: digestOf("review", fp)})
	}

	for _, role := range []auth.Role{"", "admin"} {
		if _, err := approve(role); protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
			t.Fatalf("Approve(role %q) = %v, want an invalid request", role, err)
		}
	}
	if registry.approved != 0 {
		t.Fatal("an approval naming no known role reached the registry")
	}
	_, err := approve(auth.RoleClient)
	if protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest || !strings.Contains(err.Error(), "as agent, not client") {
		t.Fatalf("Approve(client) of an agent request = %v, want an invalid request naming both roles", err)
	}
	if len(audit.events) != 0 {
		t.Fatalf("a refused approval was audited: %v", audit.events)
	}
	if result, err := approve(auth.RoleAgent); err != nil || result.Label != "builder" {
		t.Fatalf("Approve(agent) = %+v, %v", result, err)
	}
	if len(audit.events) != 1 || audit.events[0] != "enrolled agent "+fp {
		t.Fatalf("audit = %v", audit.events)
	}
}

// A revocation sets its connections' flags under the mutation lock, then
// closes them outside it, and audits the role the key held.
func TestServiceRevokeFlagsUnderTheLockThenCloses(t *testing.T) {
	const fp = "SHA256:abc"
	lock := &recordingLock{}
	conns := &fakeConnections{lock: lock}
	audit := &auditRecorder{}
	svc := Service{
		Registry: &fakeRegistry{revoke: func(string) (productruntime.Enrollment, bool, error) {
			return productruntime.Enrollment{Role: auth.RoleAgent, Entry: clientregistry.Entry{Fingerprint: fp, Label: "builder"}}, true, nil
		}},
		Connections:  conns,
		MutationLock: lock,
		AuditLog:     audit,
	}
	closed, err := svc.Revoke(adminserver.SessionContext{}, fp)
	if err != nil || closed != 2 {
		t.Fatalf("Revoke() = %d, %v", closed, err)
	}
	if want := []string{"revoke " + fp + " locked=true", "close " + fp + " locked=false"}; strings.Join(conns.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("connection calls = %v, want %v", conns.calls, want)
	}
	if len(audit.events) != 1 || audit.events[0] != "revoked agent "+fp+" 2" || audit.label != "builder" {
		t.Fatalf("audit = %v", audit.events)
	}
	// With no SSH server running there is nothing to flag or close.
	svc.Connections = nil
	if closed, err := svc.Revoke(adminserver.SessionContext{}, fp); err != nil || closed != 0 {
		t.Fatalf("Revoke() without an SSH server = %d, %v", closed, err)
	}
}

// Revoking every key flags every connection under the lock, closes them
// outside it, and audits each key with its role.
func TestServiceRevokeAllFlagsUnderTheLockThenCloses(t *testing.T) {
	lock := &recordingLock{}
	conns := &fakeConnections{lock: lock}
	audit := &auditRecorder{}
	svc := Service{
		Registry: &fakeRegistry{all: func() ([]productruntime.Enrollment, bool, error) {
			return []productruntime.Enrollment{
				{Role: auth.RoleClient, Entry: clientregistry.Entry{Fingerprint: "SHA256:c"}},
				{Role: auth.RoleAgent, Entry: clientregistry.Entry{Fingerprint: "SHA256:a"}},
			}, true, nil
		}},
		Connections:  conns,
		MutationLock: lock,
		AuditLog:     audit,
	}
	keys, closed, err := svc.RevokeAll(adminserver.SessionContext{})
	if err != nil || keys != 2 || closed != 3 {
		t.Fatalf("RevokeAll() = %d, %d, %v", keys, closed, err)
	}
	if want := []string{"revoke all locked=true", "close all locked=false"}; strings.Join(conns.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("connection calls = %v, want %v", conns.calls, want)
	}
	if want := []string{"revoked client SHA256:c 0", "revoked agent SHA256:a 0"}; strings.Join(audit.events, "|") != strings.Join(want, "|") {
		t.Fatalf("audit = %v, want %v", audit.events, want)
	}
}

// A rejection is audited with the role its request asked for.
func TestServiceRejectAuditsTheRequestsRole(t *testing.T) {
	audit := &auditRecorder{}
	svc := Service{
		Registry: &fakeRegistry{reject: func(fp string) (enrollqueue.Entry, bool, error) {
			return enrollqueue.Entry{Fingerprint: fp, Role: auth.RoleAgent}, true, nil
		}},
		AuditLog: audit,
	}
	if err := svc.Reject(adminserver.SessionContext{}, "SHA256:a"); err != nil {
		t.Fatal(err)
	}
	if len(audit.events) != 1 || audit.events[0] != "rejected agent SHA256:a" {
		t.Fatalf("audit = %v", audit.events)
	}
}

// An approval publishes the registry under the store mutation lock: while a
// store mutation holds it, such as a restore between deciding which enrolled
// agents it gives keys to and minting, the approval waits.
func TestApprovalPublishesUnderTheMutationLock(t *testing.T) {
	fp := ssh.FingerprintSHA256(testKey(t))
	var lock sync.Mutex
	published := make(chan struct{}, 1)
	registry := &fakeRegistry{pending: []enrollqueue.Entry{{Fingerprint: fp, Role: auth.RoleAgent}}, approve: func(string, auth.Role, string, string) (enrollqueue.Entry, bool, bool, error) {
		if lock.TryLock() {
			lock.Unlock()
			t.Error("the registry was published without the mutation lock held")
		}
		published <- struct{}{}
		return enrollqueue.Entry{Fingerprint: fp, Role: auth.RoleAgent}, true, true, nil
	}}
	svc := Service{Registry: registry, Keys: newKeyStore(t), MutationLock: &lock}

	lock.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := svc.Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: fp, Role: auth.RoleAgent, DelegationDigest: digestOf("review", fp)})
		done <- err
	}()
	select {
	case <-published:
		t.Fatal("the approval published while a mutation held the lock")
	case <-time.After(100 * time.Millisecond):
	}
	lock.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("Approve() = %v", err)
	}
	<-published
}

// An approval shown another label than the request carries is refused in
// either role, under its own code and with the request as it waits, before
// anything is read for it or the key's earlier changes are ended. A key that
// asks again after that check, before the registry is published, is caught
// by the registry's own, and answered the same.
func TestServiceApproveRefusesAnotherLabel(t *testing.T) {
	at := time.Unix(1790000000, 0)
	for _, role := range auth.Roles() {
		for name, tc := range map[string]struct {
			waits, shown string
			says         string
		}{
			"changed":   {waits: "ops", shown: "laptop", says: `its label is now "ops"`},
			"not named": {waits: "ops", shown: "", says: `its label is now "ops"`},
			"case":      {waits: "ops", shown: "Ops", says: `its label is now "ops"`},
			"dropped":   {waits: "", shown: "laptop", says: "it has no label now"},
		} {
			t.Run(string(role)+" "+name, func(t *testing.T) {
				w := newApprovalWorld(t)
				now := enrollqueue.Entry{Fingerprint: w.agent, Role: role, Label: tc.waits, RemoteAddr: "10.0.0.2:2", RequestedAt: at}
				req := adminproto.ApproveEnrollmentRequest{Fingerprint: w.agent, Role: role, ShownLabel: tc.shown, Label: "mine"}
				if role == auth.RoleAgent {
					req.DelegationDigest = digestOf("review", w.agent)
				}
				refused := func(what string) {
					t.Helper()
					result, err := w.svc.Approve(adminserver.SessionContext{}, req)
					if protocol.CodeForError(err) != protocol.ResultCodeEnrollmentLabelChanged || !strings.Contains(err.Error(), tc.says) {
						t.Fatalf("%s: Approve() = %v, want enrollment_label_changed saying %s", what, err, tc.says)
					}
					if want := (adminproto.WaitingEnrollment{Label: tc.waits, RemoteAddr: "10.0.0.2:2", RequestedAt: at}); result.Waiting == nil || *result.Waiting != want {
						t.Fatalf("%s: the refusal reports %+v, want %+v", what, result.Waiting, want)
					}
					if len(w.audit.events) != 0 {
						t.Fatalf("%s: a refused approval was audited: %v", what, w.audit.events)
					}
				}

				w.registry.pending = []enrollqueue.Entry{now}
				refused("before the check")
				if w.registry.approved != 0 || len(w.events) != 0 {
					t.Fatalf("the refused approval went on to %v", w.events)
				}

				before := now
				before.Label = tc.shown
				w.registry.pending = []enrollqueue.Entry{before}
				w.registry.approve = func(_ string, _ auth.Role, shown, label string) (enrollqueue.Entry, bool, bool, error) {
					if shown != tc.shown || label != "mine" {
						t.Errorf("the registry was passed (%q, %q), want the label shown and the replacement", shown, label)
					}
					return now, false, false, productruntime.ErrLabelChanged
				}
				refused("after the check")
				if w.registry.approved != 1 {
					t.Fatal("the registry's own check was not reached")
				}
			})
		}
	}
}
