// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package scripting

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dop251/goja"
)

// testBudget is short, so a spent budget is quick to reach, and long enough
// that a run doing almost nothing never spends it.
const testBudget = 100 * time.Millisecond

func newBudgetRunner(t *testing.T) *GojaRunner {
	t.Helper()
	runner := newRunnerForTest(t)
	runner.SetBudget(testBudget)
	return runner
}

// requireBudgetRunsNormally checks that a later run is not hit by an
// interrupt left over from an earlier one.
func requireBudgetRunsNormally(t *testing.T, runner *GojaRunner) {
	t.Helper()
	if result, err := runner.RunWithContext(context.Background(), "1 + 1"); err != nil || result.Value != int64(2) {
		t.Fatalf("next run = %#v, %v; want 2", result.Value, err)
	}
}

func requireSpent(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrBudgetSpent) {
		t.Fatalf("run error = %v, want the spent budget", err)
	}
}

// sleepingPluginExecutor stands in for a blocking operation that takes longer
// than the budget: a signer approval or a prompt.
type sleepingPluginExecutor struct {
	sleep time.Duration
	calls atomic.Int32
}

func (e *sleepingPluginExecutor) ExecutePlugin(name string, _ []string) (bool, string, interface{}, interface{}, error) {
	e.calls.Add(1)
	time.Sleep(e.sleep)
	return true, name, nil, nil, nil
}

// A loop is stopped when its time runs out, and catching cannot keep it
// going.
func TestBudgetStopsALoop(t *testing.T) {
	runner := newBudgetRunner(t)
	var output syncOutput
	runner.SetOutput(output.write)
	_, err := runner.RunWithContext(context.Background(), `try { while (true) {} } catch (e) { print("caught") }`)
	requireSpent(t, err)
	if output.String() != "" {
		t.Fatalf("output = %q, want nothing", output.String())
	}
	requireBudgetRunsNormally(t, runner)
}

// A getter that a host call runs while turning its argument into a Go
// value counts, and is stopped.
func TestBudgetStopsAGetterInsideAHostCall(t *testing.T) {
	runner := newBudgetRunner(t)
	_, err := runner.RunWithContext(context.Background(), `print({ get x() { while (true) {} } });`)
	requireSpent(t, err)
}

// Cheap host calls count, so a loop of them runs out of time.
func TestBudgetCountsCheapHostCalls(t *testing.T) {
	runner := newBudgetRunner(t)
	_, err := runner.RunWithContext(context.Background(), `while (true) { network(); }`)
	requireSpent(t, err)
}

// A blocking operation does not count: two that each take longer than the
// whole budget both finish, and the script after them runs.
func TestBudgetDoesNotCountBlockingOperations(t *testing.T) {
	runner := newBudgetRunner(t)
	executor := &sleepingPluginExecutor{sleep: 2 * testBudget}
	runner.SetPluginExecutor(executor)
	result, err := runner.RunWithContext(context.Background(), `plugin("approve"); plugin("approve"); "done"`)
	if err != nil {
		t.Fatalf("run error = %v", err)
	}
	if result.Value != "done" || executor.calls.Load() != 2 {
		t.Fatalf("result = %#v after %d calls, want done after 2", result.Value, executor.calls.Load())
	}
}

// When the time runs out during a host call that is not paused, the call
// finishes, and the script stops when control returns to it: the next call
// never runs, even inside try/catch.
func TestBudgetSpentDuringAHostCallStopsTheScriptAfterIt(t *testing.T) {
	runner := newBudgetRunner(t)
	executor := &sleepingPluginExecutor{}
	runner.SetPluginExecutor(executor)
	finished := false
	if err := runner.vm.Set("slow", func() {
		time.Sleep(2 * testBudget)
		finished = true
	}); err != nil {
		t.Fatal(err)
	}
	_, err := runner.RunWithContext(context.Background(), `try { slow(); } catch (e) {} try { plugin("next"); } catch (e) {}`)
	requireSpent(t, err)
	if !finished || executor.calls.Load() != 0 {
		t.Fatalf("slow finished: %t, plugin calls: %d; want the first call finished and the next never run", finished, executor.calls.Load())
	}
}

// A cancel still interrupts a script whose budget is paused for a blocking
// operation, and the operation's outcome is reported.
func TestBudgetLeavesCancelActiveDuringABlockingOperation(t *testing.T) {
	runner := newBudgetRunner(t)
	var output syncOutput
	runner.SetOutput(output.write)
	executor := newBlockingPluginExecutor(nil)
	runner.SetPluginExecutor(executor)
	ctx, cancel := context.WithCancel(context.Background())

	done := runAsync(runner, ctx, `plugin("swap"); while (true) {}`)
	<-executor.started
	cancel()
	close(executor.release)

	requireCancelled(t, waitForRun(t, done))
	if got := output.String(); !strings.Contains(got, "plugin() ended after the script was interrupted, returning:") {
		t.Fatalf("output = %q, want the call's outcome", got)
	}
	requireBudgetRunsNormally(t, runner)
}

// Each run has the whole budget: runs that each use most of it all finish.
func TestBudgetIsPerRun(t *testing.T) {
	runner := newBudgetRunner(t)
	for i := 0; i < 3; i++ {
		code := `(() => { const end = Date.now() + 45; while (Date.now() < end) {} return "ok"; })()`
		if result, err := runner.RunWithContext(context.Background(), code); err != nil || result.Value != "ok" {
			t.Fatalf("run %d = %#v, %v", i+1, result.Value, err)
		}
	}
}

// Without a budget a run is not limited.
func TestNoBudgetLeavesARunUnlimited(t *testing.T) {
	runner := newRunnerForTest(t)
	code := `(() => { const end = Date.now() + 250; while (Date.now() < end) {} return "ok"; })()`
	if result, err := runner.RunWithContext(context.Background(), code); err != nil || result.Value != "ok" {
		t.Fatalf("run = %#v, %v", result.Value, err)
	}
}

// Pauses nest, a resume counts once, and the clock does not run while
// paused; an ended budget never interrupts.
func TestBudgetClock(t *testing.T) {
	vm := goja.New()
	b := startBudget(vm, 50*time.Millisecond)
	outer := b.Pause()
	inner := b.Pause()
	inner()
	inner()
	time.Sleep(100 * time.Millisecond)
	if b.Spent() {
		t.Fatal("the budget ran while paused")
	}
	outer()
	deadline := time.Now().Add(2 * time.Second)
	for !b.Spent() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !b.Spent() {
		t.Fatal("the budget never ran out after the pause ended")
	}

	ended := startBudget(goja.New(), 20*time.Millisecond)
	ended.end()
	time.Sleep(60 * time.Millisecond)
	if ended.Spent() {
		t.Fatal("an ended budget ran out")
	}
}
