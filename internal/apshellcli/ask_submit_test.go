// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

// Every submission an ask makes waits for its confirmation, whatever the
// model asked for, and the ask stops on any outcome that is not a plain
// success, even when JavaScript catches the error. These tests run asks with
// a scripted provider against the submit fixture's signer and node.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// newAskSubmitFixture is a submit fixture whose shell is a person's
// interactive session, with the provider zs answering with replies. The
// person allows the ask and is asked nothing else.
func newAskSubmitFixture(t *testing.T, mode string, replies ...func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult) (*submitFixture, *askTestPlugins, *bytes.Buffer) {
	t.Helper()
	f := newSubmitFixture(t, mode)
	plugins := &askTestPlugins{Manager: newMCPDocTestManager(askProviderPlugin(t.TempDir())), t: t,
		status: jsonrpc.ProviderStatus{Model: "test-model", SettingsRevision: "1"}, replies: replies}
	f.state.App.Plugins = plugins
	f.state.AutoConfirm = false
	f.state.LineReader = askAnswers(t, "y")
	out := &bytes.Buffer{}
	f.state.SetOutput(out)
	return f, plugins, out
}

func executeCall(command string) [2]string {
	args, _ := json.Marshal(map[string]string{"command": command})
	return [2]string{"execute", string(args)}
}

func jsCall(code string) [2]string {
	args, _ := json.Marshal(map[string]string{"code": code})
	return [2]string{"js", string(args)}
}

// askTransactions is the states of the transactions an ask listed, one per
// submission.
func askTransactions(output string) []string {
	_, list, found := strings.Cut(output, "[ask] transactions:\n")
	if !found {
		return nil
	}
	var states []string
	for _, line := range strings.Split(list, "\n") {
		if !strings.HasPrefix(line, "  ") {
			break
		}
		state, _, _ := strings.Cut(strings.TrimPrefix(line, "  "), "  ")
		states = append(states, state)
	}
	return states
}

// Every path that takes a wait option waits for confirmation in an ask, even
// when the model asks it not to: each submission confirms before the model
// is asked again.
func TestAskWaitsForEverySubmission(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(f *submitFixture, t *testing.T) [2]string
	}{
		{"send", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("send 0.001 algo from %s to %s nowait", f.a.Address, f.b.Address))
		}},
		{"atomic send", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("send 0.001 algo from %s to [%s %s] atomic nowait", f.a.Address, f.b.Address, f.c.Address))
		}},
		{"sweep", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("sweep algo from [%s %s] to %s nowait", f.a.Address, f.c.Address, f.b.Address))
		}},
		{"optin", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("optin %d for %s nowait", submitTestAsset, f.a.Address))
		}},
		{"optout", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("optout %d from %s nowait", submitTestAsset, f.a.Address))
		}},
		{"close", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("close %s to %s nowait", f.c.Address, f.b.Address))
		}},
		{"rekey", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("rekey %s to %s nowait", f.a.Address, f.b.Address))
		}},
		{"unrekey", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("unrekey %s nowait", f.r))
		}},
		{"keyreg", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("keyreg %s offline nowait", f.a.Address))
		}},
		{"sign file", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall("sign " + f.signFile(t) + " nowait")
		}},
		{"app call raw", func(f *submitFixture, t *testing.T) [2]string {
			return executeCall(fmt.Sprintf("app call raw %d from %s nowait", submitTestApp, f.a.Address))
		}},
		{"app call method", func(f *submitFixture, t *testing.T) [2]string {
			abi := filepath.Join(t.TempDir(), "abi.json")
			if err := os.WriteFile(abi, []byte(`{"name":"t","methods":[{"name":"ping","args":[],"returns":{"type":"void"}}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			return executeCall(fmt.Sprintf("app call %d ping --abi %s from %s nowait", submitTestApp, abi, f.a.Address))
		}},
		{"app deploy", func(f *submitFixture, t *testing.T) [2]string {
			bin := f.approvalBin(t)
			return executeCall(fmt.Sprintf("app deploy from %s approval-bin=%s clear-bin=%s global-uint=0 global-bytes=0 local-uint=0 local-bytes=0 nowait", f.a.Address, bin, bin))
		}},
		{"js send", func(f *submitFixture, t *testing.T) [2]string {
			return jsCall(fmt.Sprintf("send(%q, %q, 1000, {wait: false})", f.a.Address, f.b.Address))
		}},
		{"js sweep", func(f *submitFixture, t *testing.T) [2]string {
			return jsCall(fmt.Sprintf("sweep([%q, %q], %q, {wait: false})", f.a.Address, f.c.Address, f.b.Address))
		}},
		{"js sign", func(f *submitFixture, t *testing.T) [2]string {
			return jsCall(fmt.Sprintf("sign(%q, {wait: false})", f.signFile(t)))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
			plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askCalls(tc.call(f, t)), askAnswer("done")}
			if err := typed(t, f.state, "ask go"); err != nil {
				t.Fatal(err)
			}
			output := out.String()
			if !strings.Contains(output, "done") || len(plugins.requests) != 2 {
				t.Fatalf("the ask did not finish after one call (%d turns):\n%s", len(plugins.requests), output)
			}
			states := askTransactions(output)
			if len(states) == 0 {
				t.Fatalf("no transactions listed:\n%s", output)
			}
			for _, state := range states {
				if state != "confirmed" {
					t.Fatalf("transactions %v, want all confirmed:\n%s", states, output)
				}
			}
			if f.waits == 0 {
				t.Fatal("the node was never asked about a pending transaction")
			}
		})
	}
}

// Outside an ask, nowait still means no wait.
func TestNowaitOutsideAnAskDoesNotWait(t *testing.T) {
	f := newSubmitFixture(t, nodeConfirms)
	cmd, err := parseShellCommand(fmt.Sprintf("send 0.001 algo from %s to %s nowait", f.a.Address, f.b.Address))
	if err != nil {
		t.Fatal(err)
	}
	if result := mcpExecuteCommand(f.state, cmd, false); result.IsError {
		t.Fatalf("send failed: %+v", result)
	}
	if f.submits != 1 || f.waits != 0 {
		t.Fatalf("submits = %d, waits = %d, want 1 and 0", f.submits, f.waits)
	}
}

// A submission that fails at or after its submit call stops the ask, with
// its IDs on record. JavaScript that catches the error cannot send again:
// the second send reaches neither the signer nor the node, and the model is
// not asked again.
func TestAskStopsOnAFailedSubmission(t *testing.T) {
	for _, tc := range []struct {
		mode, state string
	}{
		{nodeAcceptsSubmit, "submitted"},
		{nodePoolError, "submitted"},
		{nodeDropsSubmit, "unknown"},
		{nodeUnavailable, "unknown"},
		{nodeRefusesSubmit, "rejected"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f, plugins, out := newAskSubmitFixture(t, tc.mode)
			code := fmt.Sprintf("try { send(%q, %q, 1000) } catch (e) { print('caught') }\nsend(%q, %q, 1000)",
				f.a.Address, f.b.Address, f.a.Address, f.c.Address)
			plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askCalls(jsCall(code))}
			if err := typed(t, f.state, "ask go"); err != nil {
				t.Fatal(err)
			}
			output := out.String()
			if !strings.Contains(output, "Ask stopped: a submission failed") || len(plugins.requests) != 1 {
				t.Fatalf("the ask did not stop on the failed submission:\n%s", output)
			}
			if signed := f.signedIDs(); len(signed) != 1 || f.submits != 1 || f.signRequests != 1 {
				t.Fatalf("signed %d group(s) in %d request(s), %d submit(s); want one of each", len(signed), f.signRequests, f.submits)
			}
			if states := askTransactions(output); len(states) != 1 || states[0] != tc.state {
				t.Fatalf("transactions %v, want one %s:\n%s", states, tc.state, output)
			}
			if !strings.Contains(output, f.signedIDs()[0][0]) || !strings.Contains(output, "before trying again") {
				t.Fatalf("the transaction's ID is not on record:\n%s", output)
			}
		})
	}
}

// A signer denial stops the ask before anything is sent, even when
// JavaScript catches it. A refusal that decides nothing, such as a locked
// signer, is an ordinary error the model reads.
func TestAskStopsOnASignerDenial(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
		f.signRefusal = signerapi.ErrCodeForbidden
		code := fmt.Sprintf("try { send(%q, %q, 1000) } catch (e) { print('caught') }\nsend(%q, %q, 1000)",
			f.a.Address, f.b.Address, f.a.Address, f.c.Address)
		plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askCalls(jsCall(code))}
		if err := typed(t, f.state, "ask go"); err != nil {
			t.Fatal(err)
		}
		output := out.String()
		if !strings.Contains(output, "Ask stopped: the signer refused to sign") || len(plugins.requests) != 1 {
			t.Fatalf("the ask did not stop on the denial:\n%s", output)
		}
		if f.signRequests != 1 || f.submits != 0 {
			t.Fatalf("%d sign request(s) and %d submit(s), want 1 and 0", f.signRequests, f.submits)
		}
	})
	t.Run("locked", func(t *testing.T) {
		f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
		f.signRefusal = signerapi.ErrCodeLocked
		send := executeCall(fmt.Sprintf("send 0.001 algo from %s to %s", f.a.Address, f.b.Address))
		plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askCalls(send), askAnswer("the signer is locked")}
		if err := typed(t, f.state, "ask go"); err != nil {
			t.Fatal(err)
		}
		if output := out.String(); !strings.Contains(output, "the signer is locked") || len(plugins.requests) != 2 {
			t.Fatalf("the model did not read the refusal and answer:\n%s", output)
		}
	})
}

// A call that fails after something it submitted was accepted stops the
// ask: its work is partly done, and running it again would repeat it.
func TestAskStopsOnAPartialCall(t *testing.T) {
	f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
	code := fmt.Sprintf("send(%q, %q, 1000)\nthrow new Error('boom')", f.a.Address, f.b.Address)
	plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askCalls(jsCall(code))}
	if err := typed(t, f.state, "ask go"); err != nil {
		t.Fatal(err)
	}
	output := out.String()
	if !strings.Contains(output, "Ask stopped: a tool call failed after a submission it made was accepted") || len(plugins.requests) != 1 {
		t.Fatalf("the ask did not stop on the partial call:\n%s", output)
	}
	if states := askTransactions(output); len(states) != 1 || states[0] != "confirmed" {
		t.Fatalf("transactions %v, want the confirmed send:\n%s", states, output)
	}
}

// A multi-item command whose first item is confirmed and whose second fails
// before its submit call reports its outcome as a success with a failure
// count, and still stops the ask: its work is partly done.
func TestAskStopsOnAPartialMultiItemCommand(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command func(f *submitFixture) string
	}{
		{"send", func(f *submitFixture) string {
			return fmt.Sprintf("send 0.001 algo from %s to [%s %s]", f.a.Address, f.b.Address, f.c.Address)
		}},
		{"sweep", func(f *submitFixture) string {
			return fmt.Sprintf("sweep algo from [%s %s] to %s", f.a.Address, f.c.Address, f.b.Address)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
			f.signRefusal = signerapi.ErrCodeLocked
			f.signRefusalAfter = 1
			plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askCalls(executeCall(tc.command(f)))}
			if err := typed(t, f.state, "ask go"); err != nil {
				t.Fatal(err)
			}
			output := out.String()
			if !strings.Contains(output, "Ask stopped: a tool call failed after a submission it made was accepted") || len(plugins.requests) != 1 {
				t.Fatalf("the ask did not stop on the partial command:\n%s", output)
			}
			if f.signRequests != 2 || f.submits != 1 {
				t.Fatalf("%d sign request(s) and %d submit(s), want 2 and 1", f.signRequests, f.submits)
			}
			if states := askTransactions(output); len(states) != 1 || states[0] != "confirmed" {
				t.Fatalf("transactions %v, want the first item confirmed:\n%s", states, output)
			}
		})
	}
}

// A call that fails with nothing submitted is an error the model can
// correct.
func TestAskGoesOnAfterAFailureWithoutSideEffects(t *testing.T) {
	f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
	plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
		askCalls(executeCall("optin 77 for nobody")),
		askAnswer("no such account"),
	}
	if err := typed(t, f.state, "ask go"); err != nil {
		t.Fatal(err)
	}
	if output := out.String(); !strings.Contains(output, "no such account") || len(plugins.requests) != 2 {
		t.Fatalf("the model did not get to answer:\n%s", output)
	}
}

// In an ask, declining a confirmation, or a confirmation that cannot be
// asked, stops the ask; answering a question does not.
func TestAskStopsOnADeclinedConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer string
		fail   bool
		ask    func(r *REPLState) (bool, error)
		halts  bool
	}{
		{"declined", "n", false, func(r *REPLState) (bool, error) { return r.confirm("Send anyway? [y/N]: ") }, true},
		{"unreadable", "", true, func(r *REPLState) (bool, error) { return r.confirm("Send anyway? [y/N]: ") }, true},
		{"confirmed", "y", false, func(r *REPLState) (bool, error) { return r.confirm("Send anyway? [y/N]: ") }, false},
		{"question", "n", false, func(r *REPLState) (bool, error) { return r.yesNo("Request eligibility? [y/N]: ") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := newMCPToolsTestState(t)
			state.LineReader = func() (string, error) {
				if tc.fail {
					return "", fmt.Errorf("no terminal")
				}
				return tc.answer, nil
			}
			watch, ctx := apshellapp.NewAskWatch(context.Background())
			t.Cleanup(watch.End)
			state.askWatch = watch
			_, _ = tc.ask(state)
			halt := watch.EndCall(false)
			if (halt != nil) != tc.halts || (tc.halts && ctx.Err() == nil) {
				t.Fatalf("halt = %v, ask context error = %v, want a halt: %t", halt, ctx.Err(), tc.halts)
			}
		})
	}
}

// lastToolResult is the text of the last tool result the provider was sent
// in request.
func lastToolResult(t *testing.T, plugins *askTestPlugins, request int) string {
	t.Helper()
	messages := plugins.requests[request].Request.Messages
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == "tool" {
			text, _ := toolResultText(t, *messages[i].Content)
			return text
		}
	}
	t.Fatalf("request %d has no tool result", request)
	return ""
}

// shortAskBudget gives each of the test's asks a budget of d of script time.
func shortAskBudget(t *testing.T, d time.Duration) {
	t.Helper()
	saved := askScriptBudget
	askScriptBudget = d
	t.Cleanup(func() { askScriptBudget = saved })
}

// A js call that loops is stopped when its time runs out, and the model
// reads that as an ordinary error and goes on.
func TestAskStopsALoopingScript(t *testing.T) {
	shortAskBudget(t, 100*time.Millisecond)
	f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
	plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
		// Bounded, so a missing budget fails the test instead of hanging it.
		askCalls(jsCall("const end = Date.now() + 2000; while (Date.now() < end) {}")),
		askAnswer("the script ran too long"),
	}
	if err := typed(t, f.state, "ask go"); err != nil {
		t.Fatal(err)
	}
	if output := out.String(); !strings.Contains(output, "the script ran too long") || len(plugins.requests) != 2 {
		t.Fatalf("the model did not get to answer:\n%s", output)
	}
	if got := lastToolResult(t, plugins, 1); !strings.Contains(got, "the script ran out of time") {
		t.Fatalf("tool result = %s, want the spent budget", got)
	}
}

// Waiting for the signer does not count: two sends whose approvals each
// take longer than the whole budget both go through, and the script goes
// on after them.
func TestAskBudgetDoesNotCountApprovals(t *testing.T) {
	shortAskBudget(t, 100*time.Millisecond)
	f, plugins, out := newAskSubmitFixture(t, nodeConfirms)
	f.signDelay = 150 * time.Millisecond
	code := fmt.Sprintf("send(%q, %q, 1000);\nsend(%q, %q, 1000);\n\"both sent\"", f.a.Address, f.b.Address, f.a.Address, f.c.Address)
	plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{askCalls(jsCall(code)), askAnswer("done")}
	if err := typed(t, f.state, "ask go"); err != nil {
		t.Fatal(err)
	}
	output := out.String()
	if !strings.Contains(output, "done") || len(plugins.requests) != 2 {
		t.Fatalf("the ask did not finish:\n%s", output)
	}
	if got := lastToolResult(t, plugins, 1); !strings.Contains(got, "both sent") {
		t.Fatalf("tool result = %s, want the script's value", got)
	}
	if states := askTransactions(output); len(states) != 2 || states[0] != "confirmed" || states[1] != "confirmed" {
		t.Fatalf("transactions %v, want two confirmed:\n%s", states, output)
	}
}
