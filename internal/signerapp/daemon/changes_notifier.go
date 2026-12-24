// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"fmt"
	"sync"

	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
)

// changesNotifier carries changes_changed from the change queue's writers
// to the admin session without either waiting on the other. A writer holds
// the store mutation lock, an enrolled client's filing among them, and the
// owner's socket can take its write timeout to accept a message, so a
// writer only marks a notification due. One worker sends it; the marks made
// while it sends are one more notification, which is all a client that
// re-reads the whole queue needs. Its zero value is ready to use.
type changesNotifier struct {
	once sync.Once
	due  chan struct{}
}

func (n *changesNotifier) pending() chan struct{} {
	n.once.Do(func() { n.due = make(chan struct{}, 1) })
	return n.due
}

// mark records that the queue changed. It never blocks.
func (n *changesNotifier) mark() {
	select {
	case n.pending() <- struct{}{}:
	default:
	}
}

// run sends a notification for each mark until ctx ends.
func (n *changesNotifier) run(ctx context.Context, send func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.pending():
			send()
		}
	}
}

// changesNotifierService runs the notifier's worker for the life of the
// daemon (workerService). A worker still in a write at the shutdown
// deadline uses neither the audit log nor key material, and the IPC
// server, which stops before it, closes the socket it writes to.
func changesNotifierService(fs *Signer) signerstartup.LifecycleService {
	return workerService("change queue notifier", func(ctx context.Context) {
		fs.changes.run(ctx, fs.notifyChangesChanged)
	})
}

// workerService runs a background worker for the life of the daemon. The
// worker stops when shutdown begins, since its context is the Start
// context, and the stop waits for it until the shutdown deadline. A worker
// still running then makes the stop incomplete, reported as
// ErrStillRunning; the worker's own service says why teardown may go on.
func workerService(name string, run func(context.Context)) signerstartup.LifecycleService {
	var cancel context.CancelFunc
	done := make(chan struct{})
	return signerstartup.LifecycleService{
		Name: name,
		Start: func(ctx context.Context, _ chan<- error) error {
			var workerCtx context.Context
			workerCtx, cancel = context.WithCancel(ctx)
			go func() {
				defer close(done)
				run(workerCtx)
			}()
			return nil
		},
		Stop: func(ctx context.Context) error {
			if cancel == nil {
				return nil
			}
			cancel()
			select {
			case <-done:
				return nil
			case <-ctx.Done():
			}
			// The deadline and the worker's exit can be ready together.
			select {
			case <-done:
				return nil
			default:
				return fmt.Errorf("%w at the shutdown deadline", signerstartup.ErrStillRunning)
			}
		},
	}
}

func (fs *Signer) notifyChangesChanged() {
	if hub := fs.adminHub(); hub != nil {
		hub.NotifyChangesChanged()
	}
}
