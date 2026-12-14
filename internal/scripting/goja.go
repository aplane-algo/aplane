// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package scripting

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dop251/goja"

	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/jsapi"
)

// GojaRunner runs scripts in the Goja JavaScript interpreter.
type GojaRunner struct {
	vm             *goja.Runtime
	api            *jsapi.API
	mu             sync.RWMutex
	output         func(string)
	startupWarning string
	warningEmitted bool
	// limit is each run's script time, or zero for no limit.
	limit time.Duration
}

// NewGojaRunner creates a new Goja-based script runner.
// The runner is bound to the given Engine for API access.
func NewGojaRunner(eng *engine.Engine) *GojaRunner {
	r := &GojaRunner{
		output: func(s string) {}, // Default: discard output
	}

	// Create Goja runtime
	vm := goja.New()
	vm.SetFieldNameMapper(goja.TagFieldNameMapper("json", true))

	// Best-effort cache warmup for accounts(); surface failures once on output instead of silently dropping them.
	if err := eng.EnsureSignerCache(context.Background()); err != nil {
		r.startupWarning = fmt.Sprintf("Warning: failed to warm signer cache: %v", err)
	}

	// Create API with output wrapper (so SetOutput works after creation)
	api := jsapi.NewAPI(eng, func(msg string) {
		r.getOutput()(msg)
	})
	if err := api.RegisterAll(vm); err != nil {
		// Registration errors are programming bugs, not runtime errors
		panic("failed to register JS API: " + err.Error())
	}

	r.vm = vm
	r.api = api

	return r
}

// SetBudget limits each later run to d of script time, or lifts the limit
// when d is zero. The time spent in a blocking operation (a signer, algod,
// plugin or prompt wait) does not count. A run that uses it all is stopped
// with ErrBudgetSpent.
func (r *GojaRunner) SetBudget(d time.Duration) {
	r.limit = d
}

// RunWithContext executes JavaScript code and makes ctx available to host-side
// API calls made by the script. Cancelling ctx interrupts the script at its
// next instruction. A host call running at that moment is not stopped: it
// ends on its own terms, under the same cancelled context, and the API
// reports its outcome on the output. A run that ends while ctx is cancelled
// returns an error wrapping ctx.Err() whatever ended it, the interrupt or an
// error of the script's own, such as that host call's; see interruptedError.
func (r *GojaRunner) RunWithContext(ctx context.Context, code string) (result Result, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Result{}, interruptedError(err, nil)
	}
	r.emitStartupWarning()
	restoreCtx := r.api.SetContext(ctx)
	defer restoreCtx()

	state := r.modeState()
	writeMode := state.writeMode
	verbose := state.verbose
	simulate := state.simulate
	defer r.api.RestoreModeState(writeMode, verbose, simulate)

	// Deferred before the recover below, so it runs after it and also sees
	// an error made from a panic.
	defer func() {
		if ctxErr := ctx.Err(); ctxErr != nil {
			result = Result{}
			err = interruptedError(ctxErr, err)
		}
	}()
	// Likewise, and before the cancellation's check, which takes precedence:
	// a run that ends once its time ran out fails with ErrBudgetSpent,
	// whatever ended it.
	var clock *budget
	defer func() {
		if clock != nil && clock.Spent() {
			result = Result{}
			err = spentError(r.limit, err)
		}
	}()

	defer func() {
		recovered := recover()
		if recovered == nil {
			return
		}

		result = Result{}
		switch v := recovered.(type) {
		case *goja.InterruptedError:
			err = v
		case *goja.Exception:
			err = &RunnerError{Message: v.String()}
		case goja.Value:
			err = &RunnerError{Message: v.String()}
		case error:
			err = fmt.Errorf("script panic: %w", v)
		default:
			err = fmt.Errorf("script panic: %v", v)
		}
	}()

	// Deferred, so a Go panic out of a host call also ends the watcher.
	defer r.interruptOnCancel(ctx)()
	// Started after the watcher clears old interrupts, and ended before it
	// clears again, so no budget interrupt outlives the run.
	if r.limit > 0 {
		clock = startBudget(r.vm, r.limit)
		defer clock.end()
		defer r.api.SetBudget(clock)()
	}
	value, err := r.vm.RunString(code)
	if err != nil {
		// Convert Goja exceptions to regular errors with clean messages
		if jsErr, ok := err.(*goja.Exception); ok {
			// Use String() to get proper error message including stack trace info
			// Don't use Value().Export() as that returns map[] for Error objects
			return Result{}, &RunnerError{Message: jsErr.String()}
		}
		return Result{}, err
	}

	// Check for empty/void results
	if value == nil || goja.IsUndefined(value) || goja.IsNull(value) {
		return Result{IsEmpty: true}, nil
	}

	return Result{Value: value.Export()}, nil
}

// SetOutput sets the function used for print() and log() output.
func (r *GojaRunner) SetOutput(fn func(string)) {
	r.mu.Lock()
	if fn == nil {
		r.output = func(s string) {}
	} else {
		r.output = fn
	}
	warning, output := r.takeStartupWarningLocked()
	r.mu.Unlock()

	if warning != "" {
		output(warning)
	}
}

// SetPluginExecutor sets the plugin executor for the plugin() JS function.
func (r *GojaRunner) SetPluginExecutor(executor jsapi.PluginExecutor) {
	r.api.SetPluginExecutor(executor)
}

// SetSweeper sets the host's sweep implementation for the sweep() JS function.
func (r *GojaRunner) SetSweeper(sweeper jsapi.Sweeper) {
	r.api.SetSweeper(sweeper)
}

// interruptOnCancel interrupts the VM if ctx is cancelled while a run is in
// progress. It clears any interrupt left from before the run, and the stop
// function it returns waits for its watcher goroutine to exit and then clears
// again, so a cancellation that lands as a run ends never reaches the next
// one. goja clears an interrupt it acts on, but not one that arrives after
// the script finished or while a host call was ending the script with an
// exception of its own.
func (r *GojaRunner) interruptOnCancel(ctx context.Context) (stop func()) {
	r.vm.ClearInterrupt()
	if ctx.Done() == nil {
		return func() {}
	}
	runEnded := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			r.vm.Interrupt(ctx.Err())
		case <-runEnded:
		}
	}()
	return func() {
		close(runEnded)
		<-watcherDone
		r.vm.ClearInterrupt()
	}
}

// interruptedError is the error of a run that ended while its context was
// cancelled. It wraps ctxErr, so errors.Is reports the cancellation to callers
// that print "Interrupted" for it. When the script's own error ended the run
// before the interrupt did (a host call failing under the cancelled context,
// say), it wraps that error as well and keeps its text.
func interruptedError(ctxErr, scriptErr error) error {
	var interrupted *goja.InterruptedError
	if scriptErr == nil || errors.As(scriptErr, &interrupted) {
		return fmt.Errorf("script interrupted: %w", ctxErr)
	}
	return fmt.Errorf("script interrupted: %w; the script ended with: %w", ctxErr, scriptErr)
}

type runnerModeState struct {
	writeMode bool
	verbose   bool
	simulate  bool
}

func (r *GojaRunner) modeState() runnerModeState {
	eng := r.api.Engine()
	return runnerModeState{
		writeMode: eng.GetWriteMode(),
		verbose:   eng.GetVerbose(),
		simulate:  eng.GetSimulate(),
	}
}

func (r *GojaRunner) getOutput() func(string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.output
}

func (r *GojaRunner) emitStartupWarning() {
	r.mu.Lock()
	warning, output := r.takeStartupWarningLocked()
	r.mu.Unlock()

	if warning != "" {
		output(warning)
	}
}

// takeStartupWarningLocked returns the startup warning and the output to
// print it on the first time it is called, and nothing after. r.mu is held.
func (r *GojaRunner) takeStartupWarningLocked() (string, func(string)) {
	if r.startupWarning == "" || r.warningEmitted {
		return "", nil
	}
	r.warningEmitted = true
	return r.startupWarning, r.output
}
