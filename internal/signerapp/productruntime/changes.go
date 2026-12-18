// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package productruntime

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
)

// ErrChangeQueueDamaged reports a change queue whose file did not load at
// startup. The node runs without it: nothing can be filed, reviewed or
// applied until the operator discards it with apstore changes discard and
// restarts.
var ErrChangeQueueDamaged = errors.New("the change queue could not be read at startup; discard it with apstore changes discard and restart")

// LoadChangeQueue loads the persisted change queue. It is read only at
// startup; the daemon is its only writer. A file that does not load marks
// the queue damaged and is returned for the caller to report: the node
// still starts, as signing never depends on the queue.
func (ir *Runtime) LoadChangeQueue() error {
	q, err := changequeue.Load(ir.keyPaths.ChangeQueuePath())
	ir.changesMu.Lock()
	defer ir.changesMu.Unlock()
	if err != nil {
		ir.changes = &changequeue.Queue{}
		ir.changesDamaged = true
		return err
	}
	ir.changes = q
	ir.changesDamaged = false
	return nil
}

// Changes returns the change queue as of now. While an earlier failed write
// leaves the view a placeholder, it first republishes the queue that write
// intended, and fails if it cannot: an empty placeholder read as the queue
// would answer every change "not found". Installing that queue calls the
// OnChanges hook, as an update does.
func (ir *Runtime) Changes(now time.Time) (q *changequeue.Queue, err error) {
	ir.withChangesLocked(func() { q, err = ir.changesLocked(now) })
	return q, err
}

func (ir *Runtime) changesLocked(now time.Time) (*changequeue.Queue, error) {
	if ir.changesDamaged {
		return nil, ErrChangeQueueDamaged
	}
	if ir.changesIntended != nil {
		if err := ir.ensureChangesDurableLocked(); err != nil {
			return nil, err
		}
	}
	q, _ := ir.changes.Advance(now)
	return q, nil
}

// withChangesLocked runs fn with changesMu held and then, once it is
// released, calls the OnChanges hook if fn installed a different queue.
// The hook is only told; it never runs under the queue's lock.
func (ir *Runtime) withChangesLocked(fn func()) {
	changed := false
	func() {
		ir.changesMu.Lock()
		defer ir.changesMu.Unlock()
		before := ir.changes
		fn()
		changed = ir.changes != before
	}()
	if changed && ir.onChanges != nil {
		ir.onChanges()
	}
}

// UpdateChanges runs mutate on the change queue as of now and publishes and
// installs the queue it returns. Callers hold the store mutation lock, which
// serializes every change to the queue with the commits it records; the
// queue's own lock only guards its fields for readers. expired lists the
// proposals whose time ran out in this update. A mutate error publishes
// nothing. A publish that fails after its rename installs the queue the
// file now holds and, when that is mutate's, wraps ErrAppliedNotDurable;
// the next update republishes before doing anything else. Every update that
// installs a different queue, whatever its outcome, calls the runtime's
// OnChanges hook, after releasing the queue's lock.
func (ir *Runtime) UpdateChanges(now time.Time, mutate func(*changequeue.Queue) (*changequeue.Queue, error)) (expired []changequeue.Record, err error) {
	ir.withChangesLocked(func() { expired, err = ir.updateChangesLocked(now, mutate) })
	return expired, err
}

func (ir *Runtime) updateChangesLocked(now time.Time, mutate func(*changequeue.Queue) (*changequeue.Queue, error)) (expired []changequeue.Record, err error) {
	if ir.changesDamaged {
		return nil, ErrChangeQueueDamaged
	}
	if err := ir.ensureChangesDurableLocked(); err != nil {
		return nil, err
	}
	advanced, expired := ir.changes.Advance(now)
	next, err := mutate(advanced)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(next.Marshal(), ir.changes.Marshal()) {
		return expired, nil
	}
	applied, err := ir.publishChangesFileLocked(next)
	switch {
	case err == nil:
		return expired, nil
	case applied:
		return expired, fmt.Errorf("%w: %w", ErrAppliedNotDurable, err)
	default:
		return nil, err
	}
}

// publishChangesFileLocked writes next durably and installs it, with
// changesMu held. It follows the enrollment queue's rule: on failure the
// view follows the file, whichever queue it now holds, the queue is marked
// as needing a successful sync, and applied reports whether the file holds
// next; an unreadable file installs an empty view and keeps next as the
// commitment the next update publishes.
func (ir *Runtime) publishChangesFileLocked(next *changequeue.Queue) (applied bool, err error) {
	if err := changequeue.Publish(ir.keyPaths.ChangeQueuePath(), next); err != nil {
		ir.changesUnsynced = true
		reloaded, loadErr := changequeue.Load(ir.keyPaths.ChangeQueuePath())
		if loadErr != nil {
			ir.changes = &changequeue.Queue{}
			ir.changesIntended = next
			return true, fmt.Errorf("%w (change queue unreadable after the failed publish, its changes hidden until it is repaired: %v)", err, loadErr)
		}
		ir.changes = reloaded
		ir.changesIntended = nil
		return bytes.Equal(reloaded.Marshal(), next.Marshal()), err
	}
	ir.changes = next
	ir.changesUnsynced = false
	ir.changesIntended = nil
	return true, nil
}

// ensureChangesDurableLocked republishes the queue left by an earlier failed
// write before anything else changes it. Its failure never wraps
// ErrAppliedNotDurable: the change it republishes was reported when made.
func (ir *Runtime) ensureChangesDurableLocked() error {
	if !ir.changesUnsynced {
		return nil
	}
	if ir.changesIntended != nil {
		// The empty view is a placeholder; publishing it would drop every
		// change from the file.
		if _, err := changequeue.Load(ir.keyPaths.ChangeQueuePath()); err != nil {
			return fmt.Errorf("change queue is unreadable after an earlier failed write; repair %s: %w", ir.keyPaths.ChangeQueuePath(), err)
		}
		if err := changequeue.Publish(ir.keyPaths.ChangeQueuePath(), ir.changesIntended); err != nil {
			return fmt.Errorf("change queue from an earlier failed write is still not durable: %w", err)
		}
		ir.changes = ir.changesIntended
		ir.changesUnsynced = false
		ir.changesIntended = nil
		return nil
	}
	if _, err := ir.publishChangesFileLocked(ir.changes); err != nil {
		return fmt.Errorf("change queue from an earlier failed write is still not durable: %w", err)
	}
	return nil
}
