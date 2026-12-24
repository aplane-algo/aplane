// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package enrollment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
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
	events     []string
	label      string
	remoteAddr string
	intentErr  error
}

func (a *auditRecorder) LogClientEnrollmentRequested(fp string, role auth.Role, label, remoteAddr string) {
	a.events = append(a.events, fmt.Sprintf("requested %s %s", role, fp))
	a.label, a.remoteAddr = label, remoteAddr
}

func (a *auditRecorder) LogClientEnrolledContext(_ adminserver.SessionContext, fp string, role auth.Role, label, remoteAddr string) {
	a.events = append(a.events, fmt.Sprintf("enrolled %s %s", role, fp))
	a.label, a.remoteAddr = label, remoteAddr
}

func (a *auditRecorder) LogClientEnrollmentRejectedContext(_ adminserver.SessionContext, fp string, role auth.Role, label string) {
	a.events = append(a.events, fmt.Sprintf("rejected %s %s", role, fp))
	a.label = label
}

func (a *auditRecorder) LogClientKeyRevokedContext(_ adminserver.SessionContext, fp string, role auth.Role, label string, closed int) {
	a.events = append(a.events, fmt.Sprintf("revoked %s %s %d", role, fp, closed))
	a.label = label
}

func (a *auditRecorder) LogClientDeployIntentDurable(_ adminserver.SessionContext, fp, label string) error {
	a.events = append(a.events, "deploy intent "+fp)
	a.label = label
	return a.intentErr
}

func (a *auditRecorder) LogClientDeployChangedContext(_ adminserver.SessionContext, fp, label string, mayDeploy bool) {
	a.events = append(a.events, fmt.Sprintf("deploy %s %v", fp, mayDeploy))
	a.label = label
}

// fakeRegistry answers each Registry method from its fields. deploy holds
// the client keys and whether each may deploy.
type fakeRegistry struct {
	queue    func(key ssh.PublicKey, role auth.Role, label, remoteAddr string) (bool, bool, error)
	approve  func(fingerprint string, role auth.Role, shownLabel, label string) (enrollqueue.Entry, bool, bool, error)
	reject   func(fingerprint string) (enrollqueue.Entry, bool, error)
	revoke   func(fingerprint string) (productruntime.Enrollment, bool, error)
	all      func() ([]productruntime.Enrollment, bool, error)
	imported func(key ssh.PublicKey, label string) (bool, bool, error)
	deploy   map[string]bool
	set      func(mayDeploy bool) (applied bool, err error)
}

func (r *fakeRegistry) EnrolledKey(_ auth.Role, fingerprint string) (clientregistry.Entry, bool) {
	mayDeploy, ok := r.deploy[fingerprint]
	return clientregistry.Entry{Fingerprint: fingerprint, Label: "builder", MayDeploy: mayDeploy}, ok
}

func (r *fakeRegistry) DurableClient(fingerprint string) (clientregistry.Entry, error) {
	entry, ok := r.EnrolledKey(auth.RoleClient, fingerprint)
	if !ok {
		return clientregistry.Entry{}, clientregistry.ErrNotEnrolled
	}
	return entry, nil
}

func (r *fakeRegistry) SetClientDeploy(fingerprint string, mayDeploy bool) (bool, error) {
	if _, ok := r.deploy[fingerprint]; !ok {
		return false, clientregistry.ErrNotEnrolled
	}
	applied, err := r.set(mayDeploy)
	if applied {
		r.deploy[fingerprint] = mayDeploy
	}
	return applied, err
}

func (r *fakeRegistry) QueueEnrollment(key ssh.PublicKey, role auth.Role, label, remoteAddr string) (bool, bool, error) {
	return r.queue(key, role, label, remoteAddr)
}

func (r *fakeRegistry) ApproveEnrollment(fingerprint string, role auth.Role, shownLabel, label string) (enrollqueue.Entry, bool, bool, error) {
	return r.approve(fingerprint, role, shownLabel, label)
}

func (r *fakeRegistry) RejectEnrollment(fingerprint string) (enrollqueue.Entry, bool, error) {
	return r.reject(fingerprint)
}

func (r *fakeRegistry) ImportClientKey(key ssh.PublicKey, label string) (bool, bool, error) {
	return r.imported(key, label)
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
			if ssh.FingerprintSHA256(got) != ssh.FingerprintSHA256(key) || role != auth.RoleClient || label != "builder" || remoteAddr != "10.0.0.1" {
				t.Fatalf("queue args = %s %q %q %q", ssh.FingerprintSHA256(got), role, label, remoteAddr)
			}
			return true, true, nil
		}},
		Notify:   func(req Request) { notified = append(notified, req) },
		AuditLog: audit,
		Now:      func() time.Time { return now },
	}
	pending, err := svc.Request(key, auth.RoleClient, "builder", "10.0.0.1")
	if err != nil || !pending {
		t.Fatalf("Request() = %v, %v", pending, err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if len(audit.events) != 1 || audit.events[0] != "requested client "+fingerprint || audit.label != "builder" || audit.remoteAddr != "10.0.0.1" {
		t.Fatalf("audit = %+v", audit)
	}
	if len(notified) != 1 || notified[0].ID != RequestID(fingerprint) || notified[0].Fingerprint != fingerprint ||
		notified[0].Role != auth.RoleClient || !notified[0].RequestedAt.Equal(now) {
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
	w := newApprovalWorld(t)
	approve := func() (adminproto.ApproveEnrollmentResult, error) { return w.approve(auth.RoleClient) }
	for _, role := range []auth.Role{"", "admin"} {
		if _, err := w.approve(role); protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
			t.Fatalf("Approve(role %q) = %v, want an invalid request", role, err)
		}
	}
	enroll := w.registry.approve
	refuse := func(entry enrollqueue.Entry, err error) {
		w.registry.approve = func(string, auth.Role, string, string) (enrollqueue.Entry, bool, bool, error) {
			return entry, false, false, err
		}
	}
	refuse(enrollqueue.Entry{Fingerprint: w.client, Role: "another", Label: "builder"}, productruntime.ErrRoleMismatch)
	if _, err := approve(); protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest || !strings.Contains(err.Error(), "as another, not client") {
		t.Fatalf("Approve(client) of a request for another role = %v, want an invalid request naming both roles", err)
	}
	refuse(enrollqueue.Entry{}, enrollqueue.ErrNotPending)
	if _, err := approve(); protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest || !strings.Contains(err.Error(), "no enrollment request is waiting") {
		t.Fatalf("Approve() with no waiting request = %v", err)
	}
	if len(w.audit.events) != 0 {
		t.Fatalf("a refused approval was audited: %v", w.audit.events)
	}
	w.registry.approve = enroll
	if result, err := approve(); err != nil || result.Label != "builder" {
		t.Fatalf("Approve(client) = %+v, %v", result, err)
	}
	if len(w.audit.events) != 1 || w.audit.events[0] != "enrolled client "+w.client {
		t.Fatalf("audit = %v", w.audit.events)
	}
}

// fakeRetirer records each retirement and whether the lock was held, and
// fails with err.
type fakeRetirer struct {
	lock   *recordingLock
	events *[]string
	err    error
}

func (r fakeRetirer) RetireChangesLocked(_ context.Context, principal string) error {
	*r.events = append(*r.events, fmt.Sprintf("retire %s locked=%v", principal, r.lock.held))
	return r.err
}

// approvalWorld is an enrollment service with a client's request waiting:
// the registry enrolls it and records the order of what was done.
type approvalWorld struct {
	svc      Service
	lock     *recordingLock
	audit    *auditRecorder
	registry *fakeRegistry
	events   []string
	client   string
	key      ssh.PublicKey
}

func newApprovalWorld(t *testing.T) *approvalWorld {
	t.Helper()
	w := &approvalWorld{lock: &recordingLock{}, audit: &auditRecorder{}, key: testKey(t)}
	w.client = ssh.FingerprintSHA256(w.key)
	publish := func() { w.events = append(w.events, fmt.Sprintf("publish locked=%v", w.lock.held)) }
	w.registry = &fakeRegistry{
		approve: func(fp string, role auth.Role, _, _ string) (enrollqueue.Entry, bool, bool, error) {
			publish()
			return enrollqueue.Entry{Fingerprint: fp, Role: role, Label: "builder"}, true, true, nil
		},
		imported: func(ssh.PublicKey, string) (bool, bool, error) {
			publish()
			return true, false, nil
		},
	}
	w.svc = Service{
		Registry: w.registry, MutationLock: w.lock, AuditLog: w.audit,
		Changes: fakeRetirer{lock: w.lock, events: &w.events},
	}
	return w
}

// approve approves the waiting request under the label it carries.
func (w *approvalWorld) approve(role auth.Role) (adminproto.ApproveEnrollmentResult, error) {
	return w.svc.Approve(adminserver.SessionContext{}, adminproto.ApproveEnrollmentRequest{Fingerprint: w.client, Role: role, ShownLabel: "builder"})
}

// Enrolling a key, by approval or import, neither waits for the store mutation
// lock nor touches the change queue: it gives no grant to deploy, so a queue
// that cannot be read keeps no client out.
func TestEnrollingLeavesTheChangeQueueAlone(t *testing.T) {
	for name, enroll := range map[string]func(w *approvalWorld) error{
		"approve": func(w *approvalWorld) error {
			_, err := w.approve(auth.RoleClient)
			return err
		},
		"import": func(w *approvalWorld) error {
			_, err := w.svc.ImportClient(adminserver.SessionContext{}, string(ssh.MarshalAuthorizedKey(w.key)), "builder")
			return err
		},
	} {
		w := newApprovalWorld(t)
		w.svc.Changes = fakeRetirer{lock: w.lock, events: &w.events, err: errors.New("queue damaged")}
		if err := enroll(w); err != nil || !slices.Equal(w.events, []string{"publish locked=false"}) {
			t.Fatalf("%s: %v, did %v", name, err, w.events)
		}
	}
}

// deployCase is one SetDeploy call: whether the key may deploy before it,
// what fails, and what must be done, in order, answered and audited.
type deployCase struct {
	name             string
	before, ask      bool
	intent, retire   error
	set              error // with applied, what the registry's write answers
	applied          bool
	did, audited     []string
	now              bool
	wantErr          error
	wantCode, notice string
}

// Letting a key deploy records the intent, ends the key's earlier changes and
// publishes, in that order and under the store mutation lock, and any failure
// before the last grants nothing. Stopping it publishes first, outside the
// lock, and then ends its pending changes under it, unless the publish did not
// apply.
func TestSetDeployOrder(t *testing.T) {
	const fp = "SHA256:abc"
	const retired = "retire client:" + fp + " locked=true"
	failed := errors.New("failed")
	notDurable := fmt.Errorf("%w: failed", productruntime.ErrAppliedNotDurable)
	for _, tc := range []deployCase{
		{name: "on", ask: true, applied: true, now: true,
			did: []string{retired, "publish true locked=true"}, audited: []string{"deploy intent " + fp, "deploy " + fp + " true"}},
		{name: "on, not durable", ask: true, applied: true, set: notDurable, now: true, wantErr: productruntime.ErrAppliedNotDurable, notice: "in effect but not yet saved for certain",
			did: []string{retired, "publish true locked=true"}, audited: []string{"deploy intent " + fp, "deploy " + fp + " true"}},
		{name: "on, not written", ask: true, set: failed, wantErr: failed, notice: "was not allowed to deploy",
			did: []string{retired, "publish true locked=true"}, audited: []string{"deploy intent " + fp}},
		{name: "on, no intent", ask: true, intent: failed, wantErr: failed, wantCode: protocol.ResultCodeAuditWriteFailed, notice: "was not allowed to deploy",
			audited: []string{"deploy intent " + fp}},
		{name: "on, earlier changes not ended", ask: true, retire: failed, wantErr: failed, notice: "was not allowed to deploy",
			did: []string{retired}, audited: []string{"deploy intent " + fp}},
		{name: "on already", before: true, ask: true, now: true},
		{name: "off", before: true, applied: true,
			did: []string{"publish false locked=false", retired}, audited: []string{"deploy " + fp + " false"}},
		{name: "off, not durable", before: true, applied: true, set: notDurable, wantErr: productruntime.ErrAppliedNotDurable, notice: "in effect but not yet saved for certain",
			did: []string{"publish false locked=false", retired}, audited: []string{"deploy " + fp + " false"}},
		{name: "off, not written", before: true, set: failed, now: true, wantErr: failed, notice: "the key may still deploy; ",
			did: []string{"publish false locked=false"}},
		{name: "off, refused for now", set: failed, wantErr: failed, notice: "the key may not deploy now, but could again",
			did: []string{"publish false locked=false"}},
		{name: "off, changes not ended", before: true, applied: true, retire: failed, wantErr: failed, notice: "may no longer deploy, but its pending changes were not ended",
			did: []string{"publish false locked=false", retired}, audited: []string{"deploy " + fp + " false"}},
		{name: "off already", did: []string{"publish false locked=false", retired}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lock := &recordingLock{}
			var did, changed, warned []string
			audit := &auditRecorder{intentErr: tc.intent}
			registry := &fakeRegistry{deploy: map[string]bool{fp: tc.before}, set: func(mayDeploy bool) (bool, error) {
				did = append(did, fmt.Sprintf("publish %v locked=%v", mayDeploy, lock.held))
				return tc.applied, tc.set
			}}
			svc := Service{Registry: registry, MutationLock: lock, AuditLog: audit,
				Changes: fakeRetirer{lock: lock, events: &did, err: tc.retire},
				Changed: func(reason, fingerprint string) { changed = append(changed, reason+" "+fingerprint) },
				Warnf:   func(format string, args ...any) { warned = append(warned, fmt.Sprintf(format, args...)) }}
			now, err := svc.SetDeploy(adminserver.SessionContext{}, fp, tc.ask)
			if now != tc.now || !errors.Is(err, tc.wantErr) || lock.held {
				t.Fatalf("SetDeploy() = %v, %v, lock held %v", now, err, lock.held)
			}
			if tc.wantErr != nil && !strings.Contains(err.Error(), tc.notice) {
				t.Errorf("error = %q, want it to say %q", err, tc.notice)
			}
			if tc.wantCode != "" && protocol.CodeForError(err) != tc.wantCode {
				t.Errorf("code = %q, want %q", protocol.CodeForError(err), tc.wantCode)
			}
			if !slices.Equal(did, tc.did) {
				t.Errorf("did %q, want %q", did, tc.did)
			}
			if !slices.Equal(audit.events, tc.audited) || (len(audit.events) != 0 && audit.label != "builder") {
				t.Errorf("audited %q for %q, want %q", audit.events, audit.label, tc.audited)
			}
			notEnded := "the pending changes of client:" + fp + " were not ended: failed"
			if want := !tc.ask && tc.retire != nil; slices.Contains(warned, notEnded) != want {
				t.Errorf("warned %q, of changes not ended %v", warned, want)
			}
			if want := tc.applied; (len(changed) == 1) != want || (want && changed[0] != protocol.EnrollmentChangeDeploy+" "+fp) {
				t.Errorf("announced %q, applied %v", changed, want)
			}
		})
	}
}

// Without an audit log no key is let deploy, and one is stopped all the same;
// a key not enrolled is refused either way.
func TestSetDeployWithoutAnAuditLogOrAKey(t *testing.T) {
	const fp = "SHA256:abc"
	registry := &fakeRegistry{deploy: map[string]bool{fp: false}, set: func(bool) (bool, error) { return true, nil }}
	svc := Service{Registry: registry, MutationLock: &recordingLock{}}
	if now, err := svc.SetDeploy(adminserver.SessionContext{}, fp, true); now || protocol.CodeForError(err) != protocol.ResultCodeAuditUnavailable {
		t.Fatalf("on without an audit log = %v, %v", now, err)
	}
	registry.deploy[fp] = true
	if now, err := svc.SetDeploy(adminserver.SessionContext{}, fp, false); now || err != nil {
		t.Fatalf("off without an audit log = %v, %v", now, err)
	}
	for _, mayDeploy := range []bool{true, false} {
		if now, err := svc.SetDeploy(adminserver.SessionContext{}, "SHA256:other", mayDeploy); now || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
			t.Fatalf("a key not enrolled = %v, %v", now, err)
		}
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
			return productruntime.Enrollment{Role: auth.RoleClient, Entry: clientregistry.Entry{Fingerprint: fp, Label: "builder"}}, true, nil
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
	if len(audit.events) != 1 || audit.events[0] != "revoked client "+fp+" 2" || audit.label != "builder" {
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
				{Role: auth.RoleClient, Entry: clientregistry.Entry{Fingerprint: "SHA256:a"}},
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
	if want := []string{"revoked client SHA256:c 0", "revoked client SHA256:a 0"}; strings.Join(audit.events, "|") != strings.Join(want, "|") {
		t.Fatalf("audit = %v, want %v", audit.events, want)
	}
}

// A rejection is audited with the role its request asked for.
func TestServiceRejectAuditsTheRequestsRole(t *testing.T) {
	audit := &auditRecorder{}
	svc := Service{
		Registry: &fakeRegistry{reject: func(fp string) (enrollqueue.Entry, bool, error) {
			return enrollqueue.Entry{Fingerprint: fp, Role: auth.RoleClient}, true, nil
		}},
		AuditLog: audit,
	}
	if err := svc.Reject(adminserver.SessionContext{}, "SHA256:a"); err != nil {
		t.Fatal(err)
	}
	if len(audit.events) != 1 || audit.events[0] != "rejected client SHA256:a" {
		t.Fatalf("audit = %v", audit.events)
	}
}

// An approval the registry refuses for its label is answered under its own
// code and with the request as it waits; the registry is passed the label
// shown and the replacement.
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
				now := enrollqueue.Entry{Fingerprint: w.client, Role: role, Label: tc.waits, RemoteAddr: "10.0.0.2:2", RequestedAt: at}
				req := adminproto.ApproveEnrollmentRequest{Fingerprint: w.client, Role: role, ShownLabel: tc.shown, Label: "mine"}
				w.registry.approve = func(_ string, _ auth.Role, shown, label string) (enrollqueue.Entry, bool, bool, error) {
					if shown != tc.shown || label != "mine" {
						t.Errorf("the registry was passed (%q, %q), want the label shown and the replacement", shown, label)
					}
					return now, false, false, productruntime.ErrLabelChanged
				}
				result, err := w.svc.Approve(adminserver.SessionContext{}, req)
				if protocol.CodeForError(err) != protocol.ResultCodeEnrollmentLabelChanged || !strings.Contains(err.Error(), tc.says) {
					t.Fatalf("Approve() = %v, want enrollment_label_changed saying %s", err, tc.says)
				}
				if want := (adminproto.WaitingEnrollment{Label: tc.waits, RemoteAddr: "10.0.0.2:2", RequestedAt: at}); result.Waiting == nil || *result.Waiting != want {
					t.Fatalf("the refusal reports %+v, want %+v", result.Waiting, want)
				}
				if len(w.audit.events) != 0 {
					t.Fatalf("a refused approval was audited: %v", w.audit.events)
				}
			})
		}
	}
}
