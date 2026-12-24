// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package productruntime

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/signerapp/clientregistry"
	"github.com/aplane-algo/aplane/internal/signerapp/enrollqueue"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

func testSSHKey(t *testing.T) ssh.PublicKey {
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

// enrollClient enrolls key as a client through the import path, reporting
// whether the registry now holds it when it did not before.
func enrollClient(ir *Runtime, key ssh.PublicKey, label string) (bool, error) {
	added, _, err := ir.ImportClientKey(key, label)
	return added, err
}

// enrolledAs reports whether role's registry holds key now.
func enrolledAs(ir *Runtime, role auth.Role, key ssh.PublicKey) bool {
	got, ok := ir.EnrolledRole(key)
	return ok && got == role
}

// A revocation whose registry write fails after the rename is reported as a
// failure, and the runtime adopts the registry on disk rather than keep
// granting the revoked key: the file no longer holds it.
func TestRevokeAuthorizedKeyFailedPublishDoesNotRetainStaleAuthority(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	if _, err := enrollClient(ir, key, "laptop"); err != nil {
		t.Fatalf("enrollClient() error = %v", err)
	}
	if err := ir.LoadRegistries(); err != nil {
		t.Fatalf("LoadRegistries() error = %v", err)
	}

	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	entry, revoked, err := ir.RevokeAuthorizedKey(ssh.FingerprintSHA256(key))
	if err == nil || !strings.Contains(err.Error(), "injected dir sync failure") {
		t.Fatalf("RevokeAuthorizedKey() error = %v, want the publish failure", err)
	}
	if !revoked || !errors.Is(err, ErrAppliedNotDurable) || entry.Label != "laptop" {
		t.Fatalf("RevokeAuthorizedKey() = (%+v, %v, %v), want the applied-not-durable outcome", entry, revoked, err)
	}
	if enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("revoked key still authorized in memory after the file dropped it")
	}
	fsutil.TestHook = nil
	if err := ir.LoadRegistries(); err != nil || enrolledAs(ir, auth.RoleClient, key) {
		t.Fatalf("after reload: err = %v, authorized = %v", err, enrolledAs(ir, auth.RoleClient, key))
	}
}

// A publish that fails before the rename leaves both the file and the
// runtime's view unchanged.
func TestEnrollAuthorizedKeyFailedStagingKeepsRegistry(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	existing := testSSHKey(t)
	if _, err := enrollClient(ir, existing, "one"); err != nil {
		t.Fatal(err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpRename {
			return errors.New("injected rename failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	added := testSSHKey(t)
	if enrolled, err := enrollClient(ir, added, "two"); err == nil || enrolled || errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("enrollClient() = (%v, %v), want a plain failure with nothing applied", enrolled, err)
	}
	if enrolledAs(ir, auth.RoleClient, added) || !enrolledAs(ir, auth.RoleClient, existing) {
		t.Fatal("runtime registry changed after a failed publish")
	}
}

// The grant to deploy follows the registry's one rule in both directions: a
// write that fails before the rename changes nothing, and one that fails after
// it applies, reported as not durable, and is written again by the next call.
func TestSetClientDeployFollowsTheRegistrysWrites(t *testing.T) {
	defer func() { fsutil.TestHook = nil }()
	fail := func(at fsutil.HookOp) {
		fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
			if op == at {
				return errors.New("injected failure")
			}
			return nil
		}
	}
	for _, want := range []bool{true, false} {
		fsutil.TestHook = nil
		ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
		key := testSSHKey(t)
		fingerprint := ssh.FingerprintSHA256(key)
		if _, err := enrollClient(ir, key, "laptop"); err != nil {
			t.Fatal(err)
		}
		if _, err := ir.SetClientDeploy(fingerprint, !want); err != nil {
			t.Fatal(err)
		}
		inView := func() bool {
			entry, ok := ir.EnrolledKey(auth.RoleClient, fingerprint)
			return ok && entry.MayDeploy
		}
		onDisk := func() bool {
			reg, err := clientregistry.Load(ir.RegistryPath(auth.RoleClient))
			if err != nil {
				t.Fatal(err)
			}
			entry, _ := reg.LookupFingerprint(fingerprint)
			return entry.MayDeploy
		}

		fail(fsutil.OpRename)
		if applied, err := ir.SetClientDeploy(fingerprint, want); applied || err == nil || errors.Is(err, ErrAppliedNotDurable) || inView() == want || onDisk() == want {
			t.Fatalf("to %v, failed before the rename = (%v, %v), may deploy %v, on disk %v", want, applied, err, inView(), onDisk())
		}
		fsutil.TestHook = nil
		if entry, err := ir.DurableClient(fingerprint); err != nil || entry.MayDeploy == want {
			t.Fatalf("to %v, once writes recover = %+v, %v", want, entry, err)
		}
		fail(fsutil.OpDirSync)
		if applied, err := ir.SetClientDeploy(fingerprint, want); !applied || !errors.Is(err, ErrAppliedNotDurable) || inView() != want || onDisk() != want {
			t.Fatalf("to %v, failed after the rename = (%v, %v), may deploy %v, on disk %v", want, applied, err, inView(), onDisk())
		}
		if applied, err := ir.SetClientDeploy(fingerprint, want); applied || err == nil || inView() != want {
			t.Fatalf("to %v, retried unsynced = (%v, %v), may deploy %v", want, applied, err, inView())
		}
		if _, err := ir.DurableClient(fingerprint); err == nil {
			t.Fatal("DurableClient answered from an unsynced registry")
		}
		fsutil.TestHook = nil
		if applied, err := ir.SetClientDeploy(fingerprint, want); applied || err != nil || inView() != want {
			t.Fatalf("to %v, retried once syncs recover = (%v, %v), may deploy %v", want, applied, err, inView())
		}
		if entry, err := ir.DurableClient(fingerprint); err != nil || entry.MayDeploy != want || entry.Label != "laptop" {
			t.Fatalf("DurableClient() = %+v, %v", entry, err)
		}
		if _, err := ir.SetClientDeploy("SHA256:nope", want); !errors.Is(err, clientregistry.ErrNotEnrolled) {
			t.Fatalf("a key not enrolled = %v", err)
		}
	}
}

// While directory syncs keep failing, retrying an enrollment keeps failing
// too, even though the file already holds the key: success is acknowledged
// only once a sync has made the registry durable. A revocation retried in
// the same state reports the durability failure, not "not enrolled".
func TestRegistryRetriesRequireSuccessfulSync(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)

	syncFails := true
	var dirSyncs int
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op != fsutil.OpDirSync {
			return nil
		}
		dirSyncs++
		if syncFails {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	// The first attempt installs the key: it is reported as enrolled, so the
	// caller audits it, together with the durability failure.
	if enrolled, err := enrollClient(ir, key, "laptop"); !enrolled || !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("first enrollClient() = (%v, %v), want enrolled with the applied-not-durable error", enrolled, err)
	}
	if !enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("the file holds the key, so the runtime should honor it")
	}
	// A retry re-publishes the unsynced file and fails before applying
	// anything, so it is not reported as a fresh enrollment.
	if enrolled, err := enrollClient(ir, key, "laptop"); err == nil || enrolled || errors.Is(err, ErrAppliedNotDurable) || !strings.Contains(err.Error(), "not durable") {
		t.Fatalf("retry = (%v, %v), want the pending-durability failure with nothing applied", enrolled, err)
	}
	if _, revoked, err := ir.RevokeAuthorizedKey(ssh.FingerprintSHA256(key)); err == nil || revoked || !strings.Contains(err.Error(), "not durable") {
		t.Fatalf("revoke during unsynced state = (%v, %v), want the pending-durability failure with nothing applied", revoked, err)
	}
	if !enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("a refused revocation must not drop the key")
	}

	syncFails = false
	before := dirSyncs
	if enrolled, err := enrollClient(ir, key, "laptop"); err != nil || enrolled {
		t.Fatalf("retry after syncs recover = (%v, %v), want success without a fresh enrollment", enrolled, err)
	}
	if dirSyncs != before+1 {
		t.Fatalf("directory syncs during the successful retry = %d, want exactly 1", dirSyncs-before)
	}
	if _, err := enrollClient(ir, key, "laptop"); err != nil || dirSyncs != before+1 {
		t.Fatalf("once durable, an unchanged enrollment must write nothing: err = %v, syncs = %d", err, dirSyncs-before)
	}
	if _, _, err := ir.RevokeAuthorizedKey(ssh.FingerprintSHA256(key)); err != nil || enrolledAs(ir, auth.RoleClient, key) {
		t.Fatalf("revoke after recovery: err = %v, authorized = %v", err, enrolledAs(ir, auth.RoleClient, key))
	}
}

// A rejection whose queue write fails after the rename is reported, and the
// runtime adopts the queue on disk, which no longer holds the request.
func TestRejectEnrollmentFailedPublishResyncsQueue(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	if pending, _, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil || !pending {
		t.Fatalf("QueueEnrollment() = %v, %v", pending, err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()
	entry, rejected, err := ir.RejectEnrollment(ssh.FingerprintSHA256(key))
	if err == nil {
		t.Fatal("RejectEnrollment() succeeded despite the publish failure")
	}
	if !rejected || !errors.Is(err, ErrAppliedNotDurable) || entry.Label != "laptop" {
		t.Fatalf("RejectEnrollment() = (%+v, %v, %v), want the applied-not-durable outcome", entry, rejected, err)
	}
	if got := ir.PendingEnrollments(); len(got) != 0 {
		t.Fatalf("pending after failed rejection = %+v; the file no longer holds the request", got)
	}
}

// The queue follows the same rule as the registry: while syncs keep failing,
// a retried request or rejection reports the durability failure, and a
// retry succeeds only once a sync has.
func TestQueueRetriesRequireSuccessfulSync(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	fingerprint := ssh.FingerprintSHA256(key)

	syncFails := true
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync && syncFails {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	// The first request is in the live queue: reported as pending and new,
	// so the caller records and announces it, with the durability failure.
	if pending, added, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); !pending || !added || !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("first QueueEnrollment() = (%v, %v, %v), want pending and added with the applied-not-durable error", pending, added, err)
	}
	if got := ir.PendingEnrollments(); len(got) != 1 {
		t.Fatalf("pending = %+v; the file holds the request", got)
	}
	if pending, _, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err == nil || pending || errors.Is(err, ErrAppliedNotDurable) || !strings.Contains(err.Error(), "not durable") {
		t.Fatalf("retried QueueEnrollment() = (%v, %v), want the pending-durability failure with nothing applied", pending, err)
	}
	if _, rejected, err := ir.RejectEnrollment(fingerprint); err == nil || rejected || !strings.Contains(err.Error(), "not durable") {
		t.Fatalf("RejectEnrollment() during unsynced state = (%v, %v), want the pending-durability failure with nothing applied", rejected, err)
	}

	syncFails = false
	if _, rejected, err := ir.RejectEnrollment(fingerprint); err != nil || !rejected {
		t.Fatalf("RejectEnrollment() after syncs recover = (%v, %v)", rejected, err)
	}
	if got := ir.PendingEnrollments(); len(got) != 0 {
		t.Fatalf("pending after rejection = %+v, want none", got)
	}
}

// An approval whose registry write fails after the rename has enrolled the
// key: it is reported as enrolled with the durability failure, and the
// request is still cleared, so the registry and the queue do not disagree
// about the key. Once syncs recover the next registry write re-publishes
// the registry first.
func TestApproveEnrollmentAppliedNotDurableReportsEnrollment(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	if pending, _, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil || !pending {
		t.Fatalf("QueueEnrollment() = %v, %v", pending, err)
	}

	syncFails := true
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync && syncFails {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	entry, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "laptop", "ops")
	if !enrolled || !cleared || !errors.Is(err, ErrAppliedNotDurable) || entry.Label != "ops" || entry.RemoteAddr != "10.0.0.1:1" {
		t.Fatalf("ApproveEnrollment() = (%+v, %v, %v, %v), want enrolled and cleared with the applied-not-durable error", entry, enrolled, cleared, err)
	}
	if !enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("the registry file holds the key, so the runtime should honor it")
	}
	if got := ir.PendingEnrollments(); len(got) != 0 {
		t.Fatalf("pending after the approval = %+v, want the request cleared alongside the enrollment", got)
	}
	if _, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "laptop", "ops"); err == nil || enrolled || cleared || errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("retry while syncs fail = (%v, %v, %v), want the pending-durability failure with nothing applied", enrolled, cleared, err)
	}
	// The client's own retry must not be told "already enrolled" on the
	// strength of the unsynced registry either.
	if pending, _, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err == nil || pending || !strings.Contains(err.Error(), "not durable") {
		t.Fatalf("QueueEnrollment() while syncs fail = (%v, %v), want the pending-durability failure", pending, err)
	}

	syncFails = false
	// The client's retry re-publishes the registry and is then answered
	// already enrolled.
	if pending, _, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil || pending {
		t.Fatalf("QueueEnrollment() after syncs recover = (%v, %v), want already enrolled", pending, err)
	}
	if _, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "laptop", "ops"); !errors.Is(err, enrollqueue.ErrNotPending) || enrolled || cleared {
		t.Fatalf("repeat approval after recovery = (%v, %v, %v), want not pending: the request was already cleared", enrolled, cleared, err)
	}
	if enrolled, err := enrollClient(ir, key, "ops"); err != nil || enrolled {
		t.Fatalf("registry write after recovery = (%v, %v), want a durable no-op", enrolled, err)
	}
	if !enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("key lost after recovery")
	}
}

// Import follows the approval rule: a registry write that landed but is not
// yet durable still clears the key's waiting request, so an imported key is
// never left listed as pending.
func TestImportClientKeyAppliedNotDurableClearsRequest(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	if pending, _, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil || !pending {
		t.Fatalf("QueueEnrollment() = %v, %v", pending, err)
	}

	syncFails := true
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync && syncFails {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	added, cleared, err := ir.ImportClientKey(key, "ops")
	if !added || !cleared || !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("ImportClientKey() = (%v, %v, %v), want added and cleared with the applied-not-durable error", added, cleared, err)
	}
	if !enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("the registry file holds the key, so the runtime should honor it")
	}
	if got := ir.PendingEnrollments(); len(got) != 0 {
		t.Fatalf("pending after the import = %+v, want the request cleared alongside the enrollment", got)
	}

	syncFails = false
	if added, cleared, err := ir.ImportClientKey(key, "ops"); err != nil || added || cleared {
		t.Fatalf("repeat import after recovery = (%v, %v, %v), want a durable no-op", added, cleared, err)
	}
	if !enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("key lost after recovery")
	}
}

// A request whose key is already enrolled (the approval enrolled it but the
// queue write failed) cannot be rejected: that would drop the request while
// the key stays usable. Approving again clears it instead.
func TestRejectEnrollmentRefusesEnrolledKey(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	if pending, _, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); err != nil || !pending {
		t.Fatalf("QueueEnrollment() = %v, %v", pending, err)
	}

	// Fail only the queue's rename so the registry write lands and the
	// request survives.
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && strings.Contains(path, enrollqueue.FileName) {
			return errors.New("injected queue rename failure")
		}
		return nil
	}
	if _, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "laptop", ""); !enrolled || cleared || err == nil || errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("ApproveEnrollment() = (%v, %v, %v), want enrolled, not cleared, with the queue failure", enrolled, cleared, err)
	}
	fsutil.TestHook = nil
	if !enrolledAs(ir, auth.RoleClient, key) || len(ir.PendingEnrollments()) != 1 {
		t.Fatalf("after the failed queue write: authorized = %v, pending = %d", enrolledAs(ir, auth.RoleClient, key), len(ir.PendingEnrollments()))
	}

	if _, rejected, err := ir.RejectEnrollment(fingerprint); !errors.Is(err, ErrAlreadyEnrolled) || rejected {
		t.Fatalf("RejectEnrollment() = (%v, %v), want ErrAlreadyEnrolled", rejected, err)
	}
	if !enrolledAs(ir, auth.RoleClient, key) || len(ir.PendingEnrollments()) != 1 {
		t.Fatal("a refused rejection must change nothing")
	}
	if _, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "laptop", ""); err != nil || enrolled || !cleared {
		t.Fatalf("repeat ApproveEnrollment() = (%v, %v, %v), want the request cleared without a second enrollment", enrolled, cleared, err)
	}
	if len(ir.PendingEnrollments()) != 0 || !enrolledAs(ir, auth.RoleClient, key) {
		t.Fatal("repeat approval did not clear the request")
	}
}

// A runtime whose registry and queue were never loaded holds neither, and
// every enrollment operation treats that as an empty registry and an empty
// queue: refusals name the missing entry, and the first change publishes
// files holding only that change.
func TestNeverLoadedRegistryAndQueueAreEmpty(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	fingerprint := ssh.FingerprintSHA256(key)

	if enrolledAs(ir, auth.RoleClient, key) || len(ir.EnrolledKeys()) != 0 || len(ir.PendingEnrollments()) != 0 {
		t.Fatal("a never-loaded runtime reports enrolled keys or waiting requests")
	}
	if _, revoked, err := ir.RevokeAuthorizedKey(fingerprint); revoked || !errors.Is(err, clientregistry.ErrNotEnrolled) {
		t.Fatalf("RevokeAuthorizedKey() = (%v, %v), want not enrolled", revoked, err)
	}
	if entries, revoked, err := ir.RevokeAllAuthorizedKeys(); len(entries) != 0 || revoked || err != nil {
		t.Fatalf("RevokeAllAuthorizedKeys() = (%v, %v, %v), want an empty no-op", entries, revoked, err)
	}
	if _, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "laptop", ""); enrolled || cleared || !errors.Is(err, enrollqueue.ErrNotPending) {
		t.Fatalf("ApproveEnrollment() = (%v, %v, %v), want not pending", enrolled, cleared, err)
	}
	if _, rejected, err := ir.RejectEnrollment(fingerprint); rejected || !errors.Is(err, enrollqueue.ErrNotPending) {
		t.Fatalf("RejectEnrollment() = (%v, %v), want not pending", rejected, err)
	}
	if _, err := os.Stat(ir.RegistryPath(auth.RoleClient)); !os.IsNotExist(err) {
		t.Fatalf("a refused operation wrote the registry: stat error = %v", err)
	}
	if _, err := os.Stat(ir.PendingEnrollmentsPath()); !os.IsNotExist(err) {
		t.Fatalf("a refused operation wrote the queue: stat error = %v", err)
	}

	if pending, added, err := ir.QueueEnrollment(key, auth.RoleClient, "laptop", "10.0.0.1:1"); !pending || !added || err != nil {
		t.Fatalf("QueueEnrollment() = (%v, %v, %v), want a new waiting request", pending, added, err)
	}
	queued, err := enrollqueue.Load(ir.PendingEnrollmentsPath(), time.Now())
	if err != nil || queued.Len() != 1 {
		t.Fatalf("queue file after the request: len = %d, err = %v", queued.Len(), err)
	}
	entry, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, auth.RoleClient, "laptop", "")
	if !enrolled || !cleared || err != nil || entry.Label != "laptop" {
		t.Fatalf("ApproveEnrollment() = (%+v, %v, %v, %v), want enrolled and cleared", entry, enrolled, cleared, err)
	}
	reg, err := clientregistry.Load(ir.RegistryPath(auth.RoleClient))
	if err != nil || len(reg.Entries()) != 1 || !reg.Has(key) {
		t.Fatalf("registry file after the approval: entries = %d, err = %v", len(reg.Entries()), err)
	}
	if queued, err := enrollqueue.Load(ir.PendingEnrollmentsPath(), time.Now()); err != nil || queued.Len() != 0 {
		t.Fatalf("queue file after the approval: len = %d, err = %v", queued.Len(), err)
	}

	other := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	if added, cleared, err := other.ImportClientKey(key, "ops"); !added || cleared || err != nil {
		t.Fatalf("ImportClientKey() on a never-loaded runtime = (%v, %v, %v), want added with no request to clear", added, cleared, err)
	}
	if !enrolledAs(other, auth.RoleClient, key) {
		t.Fatal("imported key is not enrolled")
	}
}

// anotherRole stands in for a role a later row of the role table adds: it has
// no registry of its own, so only what the client registry says of it is
// tested.
const anotherRole = auth.Role("another")

// addAs tries to enroll key in role past the enrollment queue, which admits
// no role outside the table.
func addAs(ir *Runtime, role auth.Role, key ssh.PublicKey) (bool, error) {
	ir.clientsMu.Lock()
	defer ir.clientsMu.Unlock()
	return ir.publishRegistryLocked(role, func(current *clientregistry.Registry) (*clientregistry.Registry, bool, error) {
		next, added := current.WithKey(key, "")
		return next, added, nil
	})
}

// A key holds one role at a time. A request for another role than the one
// holding it is refused, so is adding it to another role's registry, and an
// approval must name the role its request asks for. Revoking a key, or all
// of them, frees it.
func TestAKeyHoldsOneRole(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key, waiting := testSSHKey(t), testSSHKey(t)
	if _, err := enrollClient(ir, key, "laptop"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ir.QueueEnrollment(key, anotherRole, "", ""); !errors.Is(err, ErrEnrolledInOtherRole) {
		t.Fatalf("request for another role of an enrolled client = %v, want ErrEnrolledInOtherRole", err)
	}
	if added, err := addAs(ir, anotherRole, key); added || !errors.Is(err, ErrEnrolledInOtherRole) {
		t.Fatalf("adding an enrolled client to another registry = %v, %v, want ErrEnrolledInOtherRole", added, err)
	}
	if _, _, err := ir.QueueEnrollment(waiting, auth.RoleClient, "ops", ""); err != nil {
		t.Fatal(err)
	}
	if _, enrolled, cleared, err := ir.ApproveEnrollment(ssh.FingerprintSHA256(waiting), anotherRole, "ops", ""); !errors.Is(err, ErrRoleMismatch) || enrolled || cleared {
		t.Fatalf("approval as another role = (%v, %v, %v), want ErrRoleMismatch with nothing applied", enrolled, cleared, err)
	}
	removed, revoked, err := ir.RevokeAllAuthorizedKeys()
	if err != nil || !revoked || len(removed) != 1 || removed[0].Role != auth.RoleClient {
		t.Fatalf("RevokeAllAuthorizedKeys() = (%+v, %v, %v)", removed, revoked, err)
	}
	if reg, err := clientregistry.Load(ir.RegistryPath(auth.RoleClient)); err != nil || len(reg.Entries()) != 0 {
		t.Fatalf("registry file after revoking all: %d entries, err %v", len(reg.Entries()), err)
	}
	if _, _, err := ir.QueueEnrollment(key, anotherRole, "", ""); errors.Is(err, ErrEnrolledInOtherRole) {
		t.Fatalf("a revoked key is still held to its role: %v", err)
	}
}

// While a role's registry is unreadable after a failed write, the key that
// write enrolled is refused in another role: a request reads what the
// registry stands committed to, and an addition waits for it to be durable.
func TestDisjointnessReadsTheOtherRegistrysCommitment(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	failSyncAndCorrupt(t, ir.RegistryPath(auth.RoleClient))
	if added, err := enrollClient(ir, key, "laptop"); !added || !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("import whose registry could not be read back = (%v, %v), want applied and not durable", added, err)
	}
	if _, held := ir.EnrolledRole(key); held {
		t.Fatal("an unreadable registry still grants its keys")
	}
	if _, _, err := ir.QueueEnrollment(key, anotherRole, "", ""); !errors.Is(err, ErrEnrolledInOtherRole) {
		t.Fatalf("request of a key the unreadable registry is committed to = %v, want ErrEnrolledInOtherRole", err)
	}
	if added, err := addAs(ir, anotherRole, key); added || err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("addition while the other registry is unreadable = %v, %v, want refused until it is repaired", added, err)
	}
}

// An enrollment first makes every other role's registry durable: a
// revocation there that applied but did not sync could come back at a crash,
// and the restart would find the key in two registries.
func TestEnrollmentWaitsForOtherRegistriesToBeDurable(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	if _, err := enrollClient(ir, key, "laptop"); err != nil {
		t.Fatal(err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()
	if _, revoked, err := ir.RevokeAuthorizedKey(ssh.FingerprintSHA256(key)); !revoked || !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("revocation = %v, %v, want applied but not durable", revoked, err)
	}
	if added, err := addAs(ir, anotherRole, key); added || err == nil || !strings.Contains(err.Error(), "not durable") {
		t.Fatalf("addition while the other registry is unsynced = %v, %v, want refused", added, err)
	}
}

// Two registries that hold one key are found when they are loaded, whichever
// of them is read last.
func TestOverlappingRegistriesAreFound(t *testing.T) {
	key := testSSHKey(t)
	reg, err := clientregistry.Parse(ssh.MarshalAuthorizedKey(key))
	if err != nil {
		t.Fatal(err)
	}
	loaded := map[auth.Role]*roleRegistry{auth.RoleClient: {view: reg}}
	other, fingerprint, overlap := overlapping(anotherRole, reg, loaded)
	if !overlap || other != auth.RoleClient || fingerprint != ssh.FingerprintSHA256(key) {
		t.Fatalf("overlapping() = %q, %q, %v", other, fingerprint, overlap)
	}
	if _, _, overlap := overlapping(auth.RoleClient, reg, loaded); overlap {
		t.Fatal("a registry overlaps itself")
	}
}

// A retried revocation whose first attempt applied but did not sync finds no
// registry holding the key. Its "not enrolled" is an answer read from the
// registries, so it waits until they are durable: a crash could otherwise
// bring the key back after the operator was told it is gone.
func TestRevokeRetryWaitsForTheRegistryToBeDurable(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	key := testSSHKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	if _, err := enrollClient(ir, key, "laptop"); err != nil {
		t.Fatal(err)
	}

	// Only the directory sync after a write of authorized_keys fails.
	syncFails := true
	var lastRename string
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		switch op {
		case fsutil.OpRename:
			lastRename = path
		case fsutil.OpDirSync:
			if syncFails && filepath.Base(lastRename) == "authorized_keys" {
				return errors.New("injected dir sync failure")
			}
		}
		return nil
	}
	defer func() { fsutil.TestHook = nil }()

	if _, revoked, err := ir.RevokeAuthorizedKey(fingerprint); !revoked || !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("revocation = %v, %v, want applied but not durable", revoked, err)
	}
	if _, revoked, err := ir.RevokeAuthorizedKey(fingerprint); revoked || err == nil || errors.Is(err, clientregistry.ErrNotEnrolled) {
		t.Fatalf("retry while authorized_keys is unsynced = %v, %v, want refused as not durable", revoked, err)
	}
	syncFails = false
	if _, revoked, err := ir.RevokeAuthorizedKey(fingerprint); revoked || !errors.Is(err, clientregistry.ErrNotEnrolled) {
		t.Fatalf("retry once authorized_keys syncs = %v, %v, want not enrolled", revoked, err)
	}
	if clients, err := clientregistry.Load(ir.RegistryPath(auth.RoleClient)); err != nil || clients.Has(key) {
		t.Fatalf("authorized_keys after the retry: holds the key %v, err %v", err == nil && clients.Has(key), err)
	}
}

// An approval enrolls a key only under the label the operator was shown, in
// every role: a key that asked again under another label since, or was
// rejected and asked again without one, is refused with the request as it
// waits, nothing enrolled or cleared, whether or not the operator replaces
// the label. A repeat under the same label, or under none, which keeps it,
// is no change.
func TestApproveEnrollmentRefusesAnotherLabel(t *testing.T) {
	for _, role := range auth.Roles() {
		t.Run(string(role), func(t *testing.T) {
			ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
			key := testSSHKey(t)
			fingerprint := ssh.FingerprintSHA256(key)
			ask := func(label, from string) {
				t.Helper()
				if pending, _, err := ir.QueueEnrollment(key, role, label, from); err != nil || !pending {
					t.Fatalf("QueueEnrollment(%q) = %v, %v", label, pending, err)
				}
			}
			refused := func(shown, replace, now string) {
				t.Helper()
				entry, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, role, shown, replace)
				if !errors.Is(err, ErrLabelChanged) || enrolled || cleared || entry.Label != now {
					t.Fatalf("ApproveEnrollment(shown %q, label %q) = (%q, %v, %v, %v), want refused with the label now, %q", shown, replace, entry.Label, enrolled, cleared, err, now)
				}
				if _, held := ir.EnrolledRole(key); held || len(ir.PendingEnrollments()) != 1 {
					t.Fatalf("a refused approval enrolled the key (%v) or cleared its request", held)
				}
			}

			ask("laptop", "10.0.0.1:1")
			refused("", "", "laptop")
			ask("ops", "10.0.0.2:2")
			refused("laptop", "", "ops")
			refused("laptop", "mine", "ops")
			refused("laptop", "laptop", "ops")
			refused("OPS", "", "ops")
			if _, rejected, err := ir.RejectEnrollment(fingerprint); err != nil || !rejected {
				t.Fatalf("RejectEnrollment() = %v, %v, want a rejection to need no label", rejected, err)
			}
			ask("", "10.0.0.3:3")
			refused("ops", "", "")
			ask("ops", "10.0.0.4:4")
			ask("ops", "10.0.0.5:5")
			ask("", "10.0.0.6:6")
			entry, enrolled, cleared, err := ir.ApproveEnrollment(fingerprint, role, "ops", "")
			if err != nil || !enrolled || !cleared || entry.Label != "ops" || entry.RemoteAddr != "10.0.0.6:6" {
				t.Fatalf("ApproveEnrollment(unchanged) = (%+v, %v, %v, %v)", entry, enrolled, cleared, err)
			}
		})
	}
}

// A restart after a registry write whose directory sync failed syncs the
// directory before the registry counts as durable: until a sync succeeds the
// key's state is served, and asking for it again is not answered as done.
func TestLoadRegistriesSyncsBeforeItCountsAsDurable(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	if err := New(Config{KeyPaths: paths}).LoadRegistries(); err != nil {
		t.Fatalf("a store without a registry = %v", err)
	}
	ir := New(Config{KeyPaths: paths})
	key := testSSHKey(t)
	fingerprint := ssh.FingerprintSHA256(key)
	if _, err := enrollClient(ir, key, "builder"); err != nil {
		t.Fatal(err)
	}
	if _, err := ir.SetClientDeploy(fingerprint, true); err != nil {
		t.Fatal(err)
	}
	dir, failing, synced := filepath.Dir(ir.RegistryPath(auth.RoleClient)), true, 0
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op != fsutil.OpDirSync || path != dir {
			return nil
		}
		if failing {
			return errors.New("injected dir sync failure")
		}
		synced++
		return nil
	}
	defer func() { fsutil.TestHook = nil }()
	if applied, err := ir.SetClientDeploy(fingerprint, false); !applied || !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("off = %v, %v; want applied and not durable", applied, err)
	}

	restarted := New(Config{KeyPaths: paths})
	if err := restarted.LoadRegistries(); !errors.Is(err, ErrRegistriesNotSynced) || !enrolledAs(restarted, auth.RoleClient, key) {
		t.Fatalf("LoadRegistries() while the directory does not sync = %v, enrolled %v; want it served and reported", err, enrolledAs(restarted, auth.RoleClient, key))
	}
	if _, err := restarted.SetClientDeploy(fingerprint, false); err == nil {
		t.Fatal("off asked again was answered as done though a crash could bring the grant back")
	}
	if err := restarted.LoadEnrollmentQueue(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := restarted.RejectEnrollment(fingerprint); err == nil || errors.Is(err, enrollqueue.ErrNotPending) {
		t.Fatalf("a rejection answered from a queue that is not durable = %v", err)
	}
	failing = false
	if _, err := restarted.SetClientDeploy(fingerprint, false); err != nil || synced == 0 {
		t.Fatalf("off once the directory syncs = %v, %d sync(s)", err, synced)
	}
	synced = 0
	if err := New(Config{KeyPaths: paths}).LoadRegistries(); err != nil || synced != 1 {
		t.Fatalf("LoadRegistries() = %v, %d sync(s), want 1", err, synced)
	}
}
