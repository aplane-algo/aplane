// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package scripting

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dop251/goja"

	"github.com/aplane-algo/aplane/internal/jsapi"
)

// ErrBudgetSpent is a run stopped because its script time ran out.
var ErrBudgetSpent = errors.New("the script ran out of time")

// budget meters one run's script time: every moment of the run but the
// blocking operations the bindings pause it for. Argument conversion and a
// getter that runs inside a host call count. When the time runs out it
// interrupts the VM, which stops the script at its next instruction; an
// operation in progress is not interrupted and ends on its own terms.
type budget struct {
	vm *goja.Runtime

	mu        sync.Mutex
	remaining time.Duration
	// since is when the clock last started; timer interrupts the VM when
	// remaining has passed since then. Both are unset while paused.
	since  time.Time
	timer  *time.Timer
	pauses int
	spent  bool
	ended  bool
}

var _ jsapi.Budget = (*budget)(nil)

func startBudget(vm *goja.Runtime, limit time.Duration) *budget {
	b := &budget{vm: vm, remaining: limit}
	b.mu.Lock()
	b.runLocked()
	b.mu.Unlock()
	return b
}

// Pause stops the clock until resume is called. Pauses nest: the clock
// starts again when the outermost one resumes. Resume runs once, however
// often it is called.
func (b *budget) Pause() (resume func()) {
	b.mu.Lock()
	b.pauses++
	if b.pauses == 1 {
		b.stopLocked()
	}
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.pauses--
			if b.pauses == 0 {
				b.runLocked()
			}
		})
	}
}

// Spent reports whether the time ran out.
func (b *budget) Spent() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spent
}

// end stops the clock for good: no interrupt can follow it.
func (b *budget) end() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopLocked()
	b.ended = true
}

func (b *budget) stopLocked() {
	if b.timer == nil {
		return
	}
	b.timer.Stop()
	b.timer = nil
	b.remaining -= time.Since(b.since)
}

func (b *budget) runLocked() {
	if b.ended {
		return
	}
	if b.remaining <= 0 {
		b.spendLocked()
		return
	}
	b.since = time.Now()
	var timer *time.Timer
	timer = time.AfterFunc(b.remaining, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		// A pause or the end that stopped this timer as it fired wins.
		if b.timer == timer {
			b.timer = nil
			b.remaining = 0
			b.spendLocked()
		}
	})
	b.timer = timer
}

func (b *budget) spendLocked() {
	b.spent = true
	b.vm.Interrupt(ErrBudgetSpent)
}

// spentError is the error of a run that ended once its budget of limit was
// spent. When an error of the script's own ended it first (a host call
// refused for the spent budget, say, before the interrupt reached the
// script), it wraps that error as well and keeps its text.
func spentError(limit time.Duration, scriptErr error) error {
	spent := fmt.Errorf("%w: the limit is %s of script time, not counting signer, network, plugin and prompt waits", ErrBudgetSpent, limit)
	var interrupted *goja.InterruptedError
	if scriptErr == nil || errors.As(scriptErr, &interrupted) {
		return spent
	}
	return fmt.Errorf("%w; the script ended with: %w", spent, scriptErr)
}
