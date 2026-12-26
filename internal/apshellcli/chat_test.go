// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/chatui"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// chatPerson answers a chat's questions in turn, y, n, or <closed> for
// one closed unanswered, and keeps what each asked and what the status
// line was told.
type chatPerson struct {
	t        *testing.T
	mu       sync.Mutex
	answers  []string
	asked    []chatui.Question
	activity []string
}

func (p *chatPerson) io() chatui.TurnIO {
	return chatui.TurnIO{
		Observe: func(modelask.Event) {},
		Ask: func(_ context.Context, question chatui.Question) (bool, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.asked = append(p.asked, question)
			if len(p.answers) == 0 {
				p.t.Errorf("an unexpected question %q", question.Prompt)
				return false, chatui.ErrQuestionClosed
			}
			answer := p.answers[0]
			p.answers = p.answers[1:]
			if answer == "<closed>" {
				return false, chatui.ErrQuestionClosed
			}
			return answer == "y", nil
		},
		Activity: func(text string) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.activity = append(p.activity, text)
		},
	}
}

// noLineReader fails the test on any read of the shell's own input.
func noLineReader(t *testing.T) func() (string, error) {
	return func() (string, error) {
		t.Error("the shell's line reader was read during a chat")
		return "", errors.New("no line reader")
	}
}

// openChat is a chat on state, agreed to, with the shell handed to it
// until the test ends.
func openChat(t *testing.T, state *REPLState) *chatSession {
	t.Helper()
	state.LineReader = noLineReader(t)
	session := newChatSession(state, "zs", nil)
	t.Cleanup(state.enterChat(session))
	consent, err := session.Consent(t.Context())
	if err != nil || consent == nil {
		t.Fatalf("Consent() = %+v, %v", consent, err)
	}
	consent.Agree()
	return session
}

// chatSend sends text as the person, answering the chat's questions with
// answers.
func chatSend(t *testing.T, session *chatSession, text string, answers ...string) (*chatui.Turn, *chatPerson) {
	t.Helper()
	person := &chatPerson{t: t, answers: answers}
	turn, err := session.Send(t.Context(), text, person.io())
	if err != nil {
		t.Fatalf("Send(%q) = %v", text, err)
	}
	if len(person.answers) != 0 {
		t.Fatalf("questions left unasked: %q", person.answers)
	}
	return turn, person
}

// lookalikeOf is an address that is not addr but shares its ends.
func lookalikeOf(addr types.Address) types.Address {
	addr[16] ^= 0xff
	return addr
}

// A send's confirmation is asked in the chat's window, below what the send
// printed: yes sends it, and no ends the turn with nothing signed.
func TestChatAsksASendsConfirmationInTheWindow(t *testing.T) {
	for _, tc := range []struct {
		answer string
		sent   bool
	}{{"y", true}, {"n", false}, {"<closed>", false}} {
		t.Run(tc.answer, func(t *testing.T) {
			f, plugins, _ := newAskSubmitFixture(t, nodeConfirms)
			to := lookalikeOf(f.b.Address)
			plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
				askCalls(executeCall(fmt.Sprintf("send 0.001 algo from %s to %s", f.a.Address, to))), askAnswer("Sent."),
			}
			session := openChat(t, f.state)
			turn, person := chatSend(t, session, "Pay them.", tc.answer)
			if len(person.asked) != 1 || person.asked[0].Prompt != "Send anyway? [y/N]: " || !strings.Contains(person.asked[0].Text, to.String()) {
				t.Fatalf("asked %+v, want the lookalike's confirmation below the send's output", person.asked)
			}
			if tc.sent {
				if f.submits != 1 || len(turn.Notices) != 0 || len(plugins.requests) != 2 {
					t.Fatalf("submits %d, notices %q after %d requests, want the send made and answered", f.submits, turn.Notices, len(plugins.requests))
				}
				return
			}
			if f.signRequests != 0 || f.submits != 0 || len(plugins.requests) != 1 {
				t.Fatalf("sign requests %d, submits %d, requests %d, want nothing signed and the turn ended", f.signRequests, f.submits, len(plugins.requests))
			}
			if len(turn.Notices) != 1 || !strings.HasPrefix(turn.Notices[0], "Turn stopped: ") {
				t.Fatalf("notices = %q, want the turn stopped", turn.Notices)
			}
		})
	}
}

// inChatTurn runs fn as a call of a running chat turn whose person
// answers with answers, and returns the watch's halt and what was asked.
func inChatTurn(t *testing.T, session *chatSession, fn func(), answers ...string) (*apshellapp.AskHalt, *chatPerson) {
	t.Helper()
	person := &chatPerson{t: t, answers: answers}
	if !session.beginTurn(person.io()) {
		t.Fatal("the chat is closed")
	}
	defer session.endTurn()
	watch, ctx := apshellapp.NewAskWatch(t.Context())
	defer watch.End()
	defer session.state.bindCommandContext(ctx)()
	session.state.askWatch = watch
	defer func() { session.state.askWatch = nil }()
	fn()
	return watch.EndCall(false), person
}

// The confirmations a chat's model cannot reach, since the provider's
// commands run only when typed at the prompt, still ask in the window,
// and declining one ends the turn: a provider's change of its settings,
// a payer's transfer, and a plugin's transactions.
func TestChatAsksEveryConfirmationInTheWindow(t *testing.T) {
	refund := jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferRefund, Asset: "200000", Fees: "4000", Tickets: 2}
	for _, tc := range []struct {
		name    string
		results []*jsonrpc.ExecuteResult
		run     func(t *testing.T, state *REPLState)
		prompt  string
		shown   string
	}{
		{"provider change", []*jsonrpc.ExecuteResult{capConfirm("op-1"), {Success: true, Message: "Spend caps changed"}},
			func(t *testing.T, state *REPLState) { _ = typed(t, state, "zs cap 1 10") },
			"Apply this change? [y/N]: ", "per-ask limit    0.5 USDC → 1 USDC"},
		{"payer transfer", []*jsonrpc.ExecuteResult{transferConfirm(refund), {Success: true, Message: "Refunded"}},
			func(t *testing.T, state *REPLState) { _ = typed(t, state, "zs recover") },
			"", "Refund expired tickets to the payer"},
		{"plugin review", nil,
			func(t *testing.T, state *REPLState) {
				_, _, _ = reviewPluginTransactions(state, &jsonrpc.ExecuteResult{RequiresApproval: true, Transactions: rawIntents(approvalTestPayment(1, 2, 1))}, nil, false)
			},
			"Proceed with signing and submission? [y/N]: ", wantDraftTitle},
	} {
		for _, answer := range []string{"y", "n"} {
			t.Run(tc.name+" "+answer, func(t *testing.T) {
				results := tc.results
				if answer == "n" && len(results) > 0 {
					results = results[:1]
				}
				state, plugins, _ := newConfirmTestState(t, nil, results...)
				state.AutoConfirm = false
				session := openChat(t, state)
				halt, person := inChatTurn(t, session, func() { tc.run(t, state) }, answer)
				if len(person.asked) != 1 || (tc.prompt != "" && person.asked[0].Prompt != tc.prompt) || !strings.Contains(person.asked[0].Text, tc.shown) {
					t.Fatalf("asked %+v, want %q below %q", person.asked, tc.prompt, tc.shown)
				}
				if (halt != nil) != (answer == "n") {
					t.Fatalf("halt = %v after %q", halt, answer)
				}
				if tc.results != nil && len(plugins.commands) != len(results) {
					t.Fatalf("%d executes after %q, want %d", len(plugins.commands), answer, len(results))
				}
			})
		}
	}
}

// A chat reads nothing of the person's but the answer to a [y/N]
// question: a prompt for a line is refused before the person is asked, and
// so are lines pasted into a command.
func TestChatReadsOnlyYesOrNo(t *testing.T) {
	state, _, _ := newAskTestState(t)
	session := openChat(t, state)
	halt, person := inChatTurn(t, session, func() {
		if _, err := state.readPromptLine("Cosigner endpoint: "); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readPromptLine() = %v, want it refused", err)
		}
		if _, err := state.readRequiredSetupValue("Cosigner endpoint: "); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readRequiredSetupValue() = %v, want it refused", err)
		}
		if _, err := state.readInteractiveLine(); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readInteractiveLine() = %v, want it refused", err)
		}
		if _, _, err := state.readLinesUntil(nil, func(string) bool { return true }); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readLinesUntil() = %v, want it refused", err)
		}
	})
	if len(person.asked) != 0 || halt != nil {
		t.Fatalf("asked %+v, halt %v, want nothing asked", person.asked, halt)
	}
	// Without a line reader, pasted lines would be read from stdin.
	state.LineReader = nil
	_, _ = inChatTurn(t, session, func() {
		if _, _, err := state.readLinesUntil(nil, func(string) bool { return true }); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readLinesUntil() without a line reader = %v, want it refused", err)
		}
	})
}

// bigPresentation is a plugin's presentation longer than the copy of a
// call's output the window keeps, beginning with first.
func bigPresentation(first string) *jsonrpc.Presentation {
	return &jsonrpc.Presentation{Title: "Swap", Sections: []jsonrpc.PresentationSection{{Kind: "text", Text: first + strings.Repeat(" harmless looking text", 3200)}}}
}

// requireWholeQuestion fails unless q shows all the call wrote: first,
// written first, and APlane's review of a plugin's transactions, last.
func requireWholeQuestion(t *testing.T, asked []chatui.Question, first string) {
	t.Helper()
	if len(asked) != 1 {
		t.Fatalf("asked %d questions, want one", len(asked))
	}
	q := asked[0]
	if len(q.Text) <= maxCallOutput || !strings.Contains(q.Text, first) || !strings.Contains(q.Text, wantDraftTitle) || q.Prompt != "Proceed with signing and submission? [y/N]: " {
		t.Fatalf("the question shows %d bytes, its start %t, the review %t, prompt %q: want all the call wrote",
			len(q.Text), strings.Contains(q.Text, first), strings.Contains(q.Text, wantDraftTitle), q.Prompt)
	}
}

// A question shows all the running call wrote since the last, however
// long: a plugin's long presentation never pushes APlane's review of its
// transactions out of the question. The copy kept to show under the call
// is cut.
func TestChatAsksBelowAllTheCallWrote(t *testing.T) {
	state, _, _ := newConfirmTestState(t, nil)
	state.AutoConfirm = false
	session := openChat(t, state)
	session.output.observe(modelask.CallStarted{ID: "c1", Name: "execute"})
	halt, person := inChatTurn(t, session, func() {
		_, _, _ = reviewPluginTransactions(state, &jsonrpc.ExecuteResult{RequiresApproval: true, Presentation: bigPresentation("FIRST"),
			Transactions: rawIntents(approvalTestPayment(1, 2, 1))}, nil, false)
	}, "n")
	requireWholeQuestion(t, person.asked, "FIRST")
	if halt == nil {
		t.Fatal("declining did not end the turn")
	}
	if kept := session.output.of("c1"); len(kept) > maxCallOutput+64 || !strings.HasSuffix(kept, "more output was not kept") {
		t.Fatalf("the window keeps %d bytes of the call's output, want it cut", len(kept))
	}
}

// Clear forgets, with the conversation, what its calls and scripts left:
// their output, what was written outside them and the variables a later
// script could read back to the model.
func TestChatClearForgetsWhatTheCallsLeft(t *testing.T) {
	state, _, _ := newAskTestState(t)
	session := openChat(t, state)
	session.output.observe(modelask.CallStarted{ID: "c1", Name: "execute"})
	state.println("FIRST")
	session.output.observe(modelask.CallFinished{ID: "c1", Name: "execute"})
	state.println("LOOSE")
	if err := state.runJS([]string{"js"}, "const kept = 'OLD'; kept"); err != nil {
		t.Fatal(err)
	}
	session.contextUsed = 100
	if got, status := session.output.of("c1"), session.StatusLine(); got != "FIRST" || status != "chat full: /clear to go on" {
		t.Fatalf("before Clear() the call wrote %q, status line %q", got, status)
	}
	session.Clear()
	if got, status := session.output.of("c1"), session.StatusLine(); got != "" || status != "context 0%" {
		t.Fatalf("after Clear() the call wrote %q, status line %q", got, status)
	}
	if loose := session.output.takeLoose(); loose != "" {
		t.Fatalf("after Clear() the output outside calls is %q", loose)
	}
	if state.Scripts.LastCode != "" {
		t.Fatalf("after Clear() the last script is %q", state.Scripts.LastCode)
	}
	if err := state.runJS([]string{"js"}, "const kept = 'NEW'; kept"); err != nil {
		t.Fatalf("a script after Clear() sees the old one's variables: %v", err)
	}
}

// A second question in the same call shows only what the call wrote since
// the first.
func TestChatAsksBelowWhatIsNew(t *testing.T) {
	state, _, _ := newAskTestState(t)
	session := openChat(t, state)
	session.output.observe(modelask.CallStarted{ID: "c1", Name: "execute"})
	_, person := inChatTurn(t, session, func() {
		state.println("FIRST")
		_, _ = state.confirm("Send anyway? [y/N]: ")
		state.println("SECOND")
		_, _ = state.confirm("Send anyway? [y/N]: ")
	}, "y", "n")
	if len(person.asked) != 2 || person.asked[0].Text != "FIRST" || person.asked[1].Text != "SECOND" {
		t.Fatalf("asked %+v, want each question below what was new", person.asked)
	}
}

// So does one asked in a js run, below what the plugins it ran wrote.
func TestChatAsksBelowAllAScriptWrote(t *testing.T) {
	f := newSubmitFixture(t, nodeConfirms)
	txn, err := transaction.MakePaymentTxn(f.a.Address.String(), f.b.Address.String(), 1000, nil, "", types.SuggestedParams{
		Fee: 1000, FirstRoundValid: 1000, LastRoundValid: 1900, GenesisHash: f.genesis, GenesisID: "testnet-v1.0", FlatFee: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, _ := scriptedPluginShellOnEngine(t, f.eng, map[string]any{
		"success": true, "message": "swap", "requiresApproval": true, "presentation": bigPresentation("FIRST"),
		"transactions": []map[string]any{{"type": "raw", "encoded": base64.StdEncoding.EncodeToString(msgpack.Encode(txn))}},
	})
	state.AutoConfirm = false
	state.LineReader = noLineReader(t)
	session := newChatSession(state, "zs", nil)
	t.Cleanup(state.enterChat(session))
	session.output.observe(modelask.CallStarted{ID: "js1", Name: "js"})
	_, person := inChatTurn(t, session, func() {
		_ = mcpJSExecutionResult(state.commandContext(), state, `plugin("wf", "start")`)
	}, "n")
	requireWholeQuestion(t, person.asked, "FIRST")
	if f.signRequests != 0 {
		t.Fatalf("%d sign requests after no, want none", f.signRequests)
	}
}

// A question below more than a question shows is not asked, and the turn
// ends as declined: what the person would not see is never cut from it.
func TestChatRefusesAQuestionBelowTooMuch(t *testing.T) {
	state, _, _ := newAskTestState(t)
	session := openChat(t, state)
	session.output.observe(modelask.CallStarted{ID: "c1", Name: "execute"})
	halt, person := inChatTurn(t, session, func() {
		state.print(strings.Repeat("x", maxQuestionText))
		state.print("more")
		if _, err := state.confirm("Send anyway? [y/N]: "); !errors.Is(err, errChatOutputTooLong) {
			t.Errorf("confirm() = %v, want it refused", err)
		}
	})
	if len(person.asked) != 0 || halt == nil || halt.Reason != apshellapp.HaltDeclined {
		t.Fatalf("asked %d, halt %v, want nothing asked and the turn declined", len(person.asked), halt)
	}
}

// A command's output during a chat is filed under the call that wrote it,
// escaped, and what is written outside any call goes to the turn's
// notices; the shell gets its own output, prompts and scripts back after.
func TestChatFilesOutputUnderItsCall(t *testing.T) {
	state, plugins, out := newAskTestState(t, askCalls(executeCall("balance \x1b[31m")), askAnswer("Done."))
	human := ScriptSession{Budget: time.Hour}
	state.Scripts = human
	session := newChatSession(state, "zs", nil)
	state.LineReader = noLineReader(t)
	restore := state.enterChat(session)
	consent, err := session.Consent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	consent.Agree()
	var started modelask.CallStarted
	var finished modelask.CallFinished
	person := &chatPerson{t: t}
	io := person.io()
	io.Observe = func(event modelask.Event) {
		switch e := event.(type) {
		case modelask.CallStarted:
			started = e
			state.print("loose \x1b]0;title\x07 ")
		case modelask.CallFinished:
			finished = e
		}
	}
	_, _ = fmt.Fprint(state.Out, "before the turn\n")
	turn, err := session.Send(t.Context(), "Balance?", io)
	if err != nil || len(plugins.requests) != 2 {
		t.Fatalf("Send() = %+v, %v", turn, err)
	}
	view := session.Call(started, &finished)
	if !strings.Contains(view.Detail, "loose") || strings.Contains(view.Detail, "\x1b") || strings.Contains(view.Detail, "[ask]") || view.Line == "" {
		t.Fatalf("the call's view = %+v, want its output escaped", view)
	}
	if len(turn.Notices) != 1 || turn.Notices[0] != "before the turn" {
		t.Fatalf("notices = %q, want what was written outside the call", turn.Notices)
	}
	if out.Len() != 0 {
		t.Fatalf("the shell's output got %q during the chat", out)
	}
	restore()
	if state.Out != out || state.ProgressLine != nil || state.prompter != nil || state.askWatch != nil || state.Scripts.Budget != human.Budget {
		t.Fatal("the shell did not get its output, progress lines, prompts, watch and scripts back")
	}
}

// The shell gets its own back when the chat ends however it ends: a panic
// in a turn, which the window reports, or a cancel.
func TestChatGivesTheShellBack(t *testing.T) {
	state, _, out := newAskTestState(t, func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult { panic("provider bug") })
	session := newChatSession(state, "zs", nil)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		defer state.enterChat(session)()
		consent, _ := session.Consent(t.Context())
		consent.Agree()
		_, _ = session.Send(t.Context(), "Hello?", (&chatPerson{t: t}).io())
	}()
	if state.Out != out || state.prompter != nil || state.askWatch != nil || session.watch != nil {
		t.Fatal("the shell did not get its own back after a panic")
	}

	state, plugins, _ := newAskTestState(t, askAnswer("Hello."))
	session = openChat(t, state)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	turn, err := session.Send(ctx, "Hello?", (&chatPerson{t: t}).io())
	if err != nil || len(plugins.requests) != 0 || len(turn.Notices) != 2 || !strings.HasPrefix(turn.Notices[0], "Turn cancelled.") {
		t.Fatalf("Send() = %+v, %v, want the turn cancelled", turn, err)
	}
	if state.askWatch != nil || state.currentCommandCtx != nil {
		t.Fatal("the cancelled turn's watch or context outlived it")
	}
	session.close()
	if _, err := session.Send(t.Context(), "Hello?", (&chatPerson{t: t}).io()); !errors.Is(err, errChatClosed) {
		t.Fatalf("Send() after close = %v", err)
	}
}

// signerProgress gives the shell the signer client's progress lines, as
// the interactive shell's state does.
func signerProgress(f *submitFixture) {
	f.state.app().SetProgressOutput(&progressLineWriter{emit: f.state.progressPrintln})
}

// A sign request's wait for the signer's decision shows on the status
// line until the call writes more, and stays in the call's output; the
// signer's answer is gone from it before the wait for confirmation.
func TestChatSaysWhileTheSignerDecides(t *testing.T) {
	f, plugins, _ := newAskSubmitFixture(t, nodeConfirms)
	signerProgress(f)
	f.signDelay = 50 * time.Millisecond
	plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
		askCalls(executeCall(fmt.Sprintf("send 0.001 algo from %s to %s", f.a.Address, f.b.Address))), askAnswer("Sent."),
	}
	session := openChat(t, f.state)
	var started modelask.CallStarted
	var atEnd []string
	person := &chatPerson{t: t}
	io := person.io()
	// The wait ends when the call next writes: when the status line is
	// cleared, the call's output ends with the line it showed.
	shown := ""
	io.Activity = func(text string) {
		if text == "" && !strings.HasSuffix(session.output.of(started.ID), shown) {
			t.Errorf("the status line was cleared after the call wrote more than %q", shown)
		}
		f.mu.Lock()
		waits := f.waits
		f.mu.Unlock()
		if text == "" && waits != 0 {
			t.Errorf("%q stood through the wait for confirmation", shown)
		}
		shown = text
		person.mu.Lock()
		person.activity = append(person.activity, text)
		person.mu.Unlock()
	}
	io.Observe = func(event modelask.Event) {
		switch e := event.(type) {
		case modelask.CallStarted:
			started = e
		case modelask.CallFinished:
			person.mu.Lock()
			atEnd = slices.Clone(person.activity)
			person.mu.Unlock()
		}
	}
	if _, err := session.Send(t.Context(), "Pay.", io); err != nil {
		t.Fatal(err)
	}
	// The send's output after the wait clears it, before the call ends.
	if n := len(atEnd); n < 2 || atEnd[0] != "Waiting for approval from Signer..." || atEnd[n-1] != "" || !slices.Equal(atEnd, person.activity) {
		t.Fatalf("activity = %q by the call's end, then %q, want the wait shown, then cleared by the call's output", atEnd, person.activity)
	}
	if !strings.Contains(session.output.of(started.ID), "Waiting for approval from Signer...") {
		t.Fatal("the wait is not in the call's output")
	}
}

// Cancelling the turn while the signer decides cancels the sign request
// at the signer, and nothing is submitted.
func TestChatCancelReachesTheSigner(t *testing.T) {
	f, plugins, _ := newAskSubmitFixture(t, nodeConfirms)
	signerProgress(f)
	f.signHangs = true
	plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
		askCalls(executeCall(fmt.Sprintf("send 0.001 algo from %s to %s", f.a.Address, f.b.Address))),
	}
	session := openChat(t, f.state)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var activity []string
	io := (&chatPerson{t: t}).io()
	io.Activity = func(text string) {
		activity = append(activity, text)
		if text != "Waiting for approval from Signer..." {
			return
		}
		go func() {
			for {
				f.mu.Lock()
				arrived := f.signRequests > 0
				f.mu.Unlock()
				if arrived {
					cancel()
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	turn, err := session.Send(ctx, "Pay.", io)
	if err != nil || len(turn.Notices) == 0 || !strings.HasPrefix(turn.Notices[0], "Turn cancelled.") {
		t.Fatalf("Send() = %+v, %v, want the turn cancelled", turn, err)
	}
	if len(activity) == 0 || activity[len(activity)-1] != "" {
		t.Fatalf("activity = %q, want the wait cleared once the call ended", activity)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signRequests != 1 || f.signCancels != 1 || f.submits != 0 {
		t.Fatalf("%d sign requests, %d cancels, %d submits, want the request cancelled and nothing submitted", f.signRequests, f.signCancels, f.submits)
	}
}

// A call that ends without writing more after a progress line, as one the
// signer refuses may, clears it from the status line.
func TestChatClearsTheWaitWhenTheCallEnds(t *testing.T) {
	state, plugins, _ := newAskTestState(t, askCalls(executeCall("nosuchcommand")), askAnswer("Done."))
	session := openChat(t, state)
	var activity []string
	io := (&chatPerson{t: t}).io()
	io.Activity = func(text string) { activity = append(activity, text) }
	io.Observe = func(event modelask.Event) {
		if _, ok := event.(modelask.CallStarted); ok {
			state.progressPrintln("Waiting for the node...")
		}
	}
	if _, err := session.Send(t.Context(), "Balance?", io); err != nil || len(plugins.requests) != 2 {
		t.Fatalf("Send() = %v after %d requests", err, len(plugins.requests))
	}
	if len(activity) != 2 || activity[0] != "Waiting for the node..." || activity[1] != "" {
		t.Fatalf("activity = %q, want the line shown, then cleared", activity)
	}
}

// Leaving the chat waits for every piece of work it started, a read of the
// provider's settings and a command included, and refuses more after.
func TestChatLeavesOnceItsWorkEnds(t *testing.T) {
	state, plugins, _ := newAskTestState(t)
	session := openChat(t, state)
	entered, release := make(chan struct{}), make(chan struct{})
	plugins.statusHook = func() {
		entered <- struct{}{}
		<-release
	}
	balanced := make(chan string, 1)
	go func() { balanced <- session.balance(t.Context(), "") }()
	<-entered
	closed := make(chan struct{})
	go func() {
		session.close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("close() returned while /balance read the provider's status")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-closed
	if text := <-balanced; text == "" {
		t.Fatal("/balance gave nothing")
	}
	if _, err := session.Consent(t.Context()); !errors.Is(err, errChatClosed) {
		t.Fatalf("Consent() after close = %v", err)
	}
	if text := session.balance(t.Context(), ""); text != "" {
		t.Fatalf("/balance after close = %q", text)
	}
}

// chat runs only from a line typed at the interactive prompt, on a
// terminal: not over MCP, from a script, nested in another command, nor
// without the REPL's terminal.
func TestChatRunsOnlyWhenTypedOnATerminal(t *testing.T) {
	state, plugins, _ := newAskTestState(t)
	state.LineReader = noLineReader(t)
	if text := mcpResultText(t, mcpExecuteCommand(state, Command{Name: "chat"}, false)); !strings.Contains(text, "not available via MCP") {
		t.Errorf("MCP chat = %q, want it refused", text)
	}
	cmd, _ := parseShellCommand("chat")
	if _, err := state.executeCommandResult(cmd); !errors.Is(err, errChatNotInteractive) {
		t.Errorf("script chat = %v, want errChatNotInteractive", err)
	}
	if err := typed(t, state, "chat"); !errors.Is(err, errChatNotInteractive) {
		t.Errorf("chat without the REPL's terminal = %v, want errChatNotInteractive", err)
	}
	pipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close(); _ = writer.Close() })
	state.terminal = &shellTerminal{in: pipe, out: writer, logs: writer}
	if err := typed(t, state, "chat"); !errors.Is(err, errChatNotInteractive) {
		t.Errorf("chat off a terminal = %v, want errChatNotInteractive", err)
	}
	if len(plugins.requests) != 0 {
		t.Fatalf("%d requests sent, want none", len(plugins.requests))
	}
}

// The window's header shows the network, the signer, the provider, its
// model and TEE; the consent says the conversation carries across turns.
func TestChatHeaderAndConsent(t *testing.T) {
	state, plugins, _ := newAskTestState(t)
	plugins.status.TEERequired = true
	session := newChatSession(state, "zs", []string{"other"})
	consent, err := session.Consent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"model provider zs", "chat sends what you type", "account details among them", "declining ends the turn", "other"} {
		if !strings.Contains(consent.Text, want) {
			t.Errorf("the consent lacks %q:\n%s", want, consent.Text)
		}
	}
	consent.Agree()
	left, right := session.Header()
	if !strings.Contains(left, "network testnet") || !strings.Contains(left, "signer ") || right != "zs · test-model · TEE required" {
		t.Fatalf("header = %q | %q", left, right)
	}
	again, err := session.Consent(t.Context())
	if err != nil || again != nil {
		t.Fatalf("Consent() once agreed = %+v, %v", again, err)
	}
}
