// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package productruntime

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

var changeTime = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func fileChange(filer string) func(*changequeue.Queue) (*changequeue.Queue, error) {
	return func(q *changequeue.Queue) (*changequeue.Queue, error) {
		next, _, err := q.File(changequeue.Filing{
			ID: changequeue.NewID(), Filer: filer, Kind: changequeue.KindPolicies,
			Policies: &changequeue.PolicyChange{
				BasePolicySetSHA256: strings.Repeat("ab", 32), BaseSnapshotSHA256: strings.Repeat("cd", 32),
				Documents: []changequeue.PolicyDocument{{Key: "default", Document: "{}"}},
			},
		}, changeTime)
		return next, err
	}
}

func changeCount(t *testing.T, ir *Runtime) int {
	t.Helper()
	q, err := ir.Changes(changeTime)
	if err != nil {
		t.Fatal(err)
	}
	return len(q.Records())
}

func TestUpdateChangesPublishesAndReloads(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	ir := New(Config{KeyPaths: paths})
	if changeCount(t, ir) != 0 {
		t.Fatal("a never-loaded queue is not empty")
	}
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:a")); err != nil {
		t.Fatal(err)
	}
	if _, err := ir.UpdateChanges(changeTime, func(*changequeue.Queue) (*changequeue.Queue, error) {
		return nil, errors.New("refused")
	}); err == nil {
		t.Fatal("a refused update reported success")
	}
	restarted := New(Config{KeyPaths: paths})
	if err := restarted.LoadChangeQueue(); err != nil {
		t.Fatal(err)
	}
	if changeCount(t, restarted) != 1 {
		t.Fatal("the change did not survive a restart")
	}
	if info, err := os.Stat(ir.keyPaths.ChangeQueuePath()); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("queue file: %v %v", info, err)
	}
}

func TestUpdateChangesReportsExpiry(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:a")); err != nil {
		t.Fatal(err)
	}
	later := changeTime.Add(changequeue.TTL)
	expired, err := ir.UpdateChanges(later, func(q *changequeue.Queue) (*changequeue.Queue, error) { return q, nil })
	if err != nil || len(expired) != 1 || expired[0].State != changequeue.StateExpired {
		t.Fatalf("expired = %+v err=%v", expired, err)
	}
	q, _ := ir.Changes(later)
	if q.Records()[0].State != changequeue.StateExpired {
		t.Fatal("the expiry was not published")
	}
}

// A queue that does not load at startup leaves the node running with
// nothing to file, review or apply until it is discarded.
func TestDamagedChangeQueueRefusesEverything(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	ir := New(Config{KeyPaths: paths})
	if err := os.MkdirAll(paths.ProductDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ir.keyPaths.ChangeQueuePath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ir.LoadChangeQueue(); err == nil {
		t.Fatal("a damaged queue loaded")
	}
	if _, err := ir.Changes(changeTime); !errors.Is(err, ErrChangeQueueDamaged) {
		t.Fatalf("Changes = %v", err)
	}
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:a")); !errors.Is(err, ErrChangeQueueDamaged) {
		t.Fatalf("UpdateChanges = %v", err)
	}
	if data, _ := os.ReadFile(ir.keyPaths.ChangeQueuePath()); string(data) != "{" {
		t.Fatal("the damaged file was overwritten")
	}
}

// A publish that fails after its rename is applied but not durable, and the
// next update republishes before changing anything; one that fails before
// is not applied at all.
func TestChangeQueueRetriesRequireSuccessfulSync(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpDirSync {
			return errors.New("injected dir sync failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:a")); !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("after-rename failure = %v, want applied and not durable", err)
	}
	if changeCount(t, ir) != 1 {
		t.Fatal("the applied change is not in the view")
	}
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:b")); err == nil || errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("update while unsynced = %v, want a plain refusal", err)
	}
	if changeCount(t, ir) != 1 {
		t.Fatal("a refused update changed the view")
	}

	fsutil.TestHook = func(op fsutil.HookOp, _ string) error {
		if op == fsutil.OpRename {
			return errors.New("injected rename failure")
		}
		return nil
	}
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:b")); err == nil || errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("before-rename failure = %v, want not applied", err)
	}
	fsutil.TestHook = nil
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:b")); err != nil {
		t.Fatal(err)
	}
	if changeCount(t, ir) != 2 {
		t.Fatalf("changes = %d, want 2", changeCount(t, ir))
	}
}

// A queue the runtime cannot read back after a failed write is never written
// back from its empty view, nor read as empty: once the file reads again a
// read republishes what the failed write intended.
func TestUnreadableChangeQueueIsNeverWrittenBackEmpty(t *testing.T) {
	ir := New(Config{KeyPaths: storepaths.NewPaths(t.TempDir())})
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:a")); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(ir.keyPaths.ChangeQueuePath())
	if err != nil {
		t.Fatal(err)
	}
	failSyncAndCorrupt(t, ir.keyPaths.ChangeQueuePath())
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:b")); !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("unreadable after the write = %v", err)
	}
	if q, err := ir.Changes(changeTime); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("read of an unreadable queue = %v, %v; want it refused, not an empty queue", q, err)
	}
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:c")); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("update on an unreadable queue = %v", err)
	}
	if err := os.WriteFile(ir.keyPaths.ChangeQueuePath(), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if changeCount(t, ir) != 2 {
		t.Fatalf("changes once the file reads = %d, want the intended two", changeCount(t, ir))
	}
	if onDisk, err := changequeue.Load(ir.keyPaths.ChangeQueuePath()); err != nil || len(onDisk.Records()) != 2 {
		t.Fatalf("the read did not republish the intended queue: %v", err)
	}
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:c")); err != nil {
		t.Fatal(err)
	}
	if changeCount(t, ir) != 3 {
		t.Fatalf("changes = %d, want the intended two and the new one", changeCount(t, ir))
	}
}

// The OnChanges hook is called, with the queue's lock released, each time a
// different queue is installed: by an update, by a failed write's
// placeholder, and by the read that republishes what that write intended.
// An update that is refused or changes nothing calls it not, nor does a
// plain read.
func TestOnChangesFollowsEachInstalledQueue(t *testing.T) {
	calls := 0
	var ir *Runtime
	ir = New(Config{KeyPaths: storepaths.NewPaths(t.TempDir()), OnChanges: func() {
		calls++
		if !ir.changesMu.TryLock() {
			t.Error("the hook runs under the queue's lock")
			return
		}
		ir.changesMu.Unlock()
	}})
	step := func(name string, want int) {
		t.Helper()
		if calls != want {
			t.Fatalf("%s: hook called %d times, want %d", name, calls, want)
		}
	}
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:a")); err != nil {
		t.Fatal(err)
	}
	step("a filing", 1)
	good, err := os.ReadFile(ir.keyPaths.ChangeQueuePath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ir.UpdateChanges(changeTime, func(*changequeue.Queue) (*changequeue.Queue, error) { return nil, errors.New("refused") }); err == nil {
		t.Fatal("a refused update reported success")
	}
	if _, err := ir.UpdateChanges(changeTime, func(q *changequeue.Queue) (*changequeue.Queue, error) { return q, nil }); err != nil {
		t.Fatal(err)
	}
	changeCount(t, ir)
	step("a refusal, a no-op and a read", 1)

	failSyncAndCorrupt(t, ir.keyPaths.ChangeQueuePath())
	if _, err := ir.UpdateChanges(changeTime, fileChange("agent:b")); !errors.Is(err, ErrAppliedNotDurable) {
		t.Fatalf("unreadable after the write = %v", err)
	}
	step("the placeholder", 2)
	if _, err := ir.Changes(changeTime); err == nil {
		t.Fatal("a read of an unreadable queue succeeded")
	}
	step("a refused read", 2)
	if err := os.WriteFile(ir.keyPaths.ChangeQueuePath(), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if changeCount(t, ir) != 2 {
		t.Fatal("the read did not republish the intended queue")
	}
	step("the read's republish", 3)
}
