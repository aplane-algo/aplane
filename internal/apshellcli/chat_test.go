// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/chatui"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// chatPerson answers a chat's questions in turn, and keeps what each
// asked and what the status line was told.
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
		Ask: func(_ context.Context, question chatui.Question) (string, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.asked = append(p.asked, question)
			if len(p.answers) == 0 {
				p.t.Errorf("an unexpected question %q", question.Prompt)
				return "", chatui.ErrQuestionClosed
			}
			answer := p.answers[0]
			p.answers = p.answers[1:]
			if answer == "<esc>" {
				return "", chatui.ErrQuestionClosed
			}
			return answer, nil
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
	}{{"y", true}, {"n", false}, {"<esc>", false}} {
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

// A chat reads no secret: a prompt that would ask for one is refused
// before the person is asked, and so is any read but a prompt's answer,
// as lines pasted into a command are.
func TestChatReadsNoSecret(t *testing.T) {
	state, _, _ := newAskTestState(t)
	session := openChat(t, state)
	for _, prompt := range []string{"Passphrase: ", "Enter the 25-word mnemonic: ", "Private key (hex): ", "Seed: "} {
		halt, person := inChatTurn(t, session, func() {
			if _, err := state.readPromptLine(prompt); !errors.Is(err, errChatSecretPrompt) {
				t.Errorf("readPromptLine(%q) = %v, want it refused", prompt, err)
			}
			if _, err := state.confirm(prompt); !errors.Is(err, errChatSecretPrompt) {
				t.Errorf("confirm(%q) = %v, want it refused", prompt, err)
			}
		})
		if len(person.asked) != 0 || halt == nil {
			t.Fatalf("%q: asked %+v, halt %v, want nothing asked and the turn ended", prompt, person.asked, halt)
		}
	}
	_, person := inChatTurn(t, session, func() {
		if _, err := state.readInteractiveLine(); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readInteractiveLine() = %v, want it refused", err)
		}
		if _, _, err := state.readLinesUntil(nil, func(string) bool { return true }); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readLinesUntil() = %v, want it refused", err)
		}
	})
	if len(person.asked) != 0 {
		t.Fatalf("asked %+v, want nothing", person.asked)
	}
	// Without a line reader, pasted lines would be read from stdin.
	state.LineReader = nil
	_, _ = inChatTurn(t, session, func() {
		if _, _, err := state.readLinesUntil(nil, func(string) bool { return true }); !errors.Is(err, errChatReadsPromptsOnly) {
			t.Errorf("readLinesUntil() without a line reader = %v, want it refused", err)
		}
	})
}

// promptFuncs are the shell's ways to ask the person a line, each with the
// indexes of the arguments its prompt is made of.
var promptFuncs = map[string][]int{"confirm": {0}, "yesNo": {0}, "readPromptLine": {0}}

// TestNoShellPromptAsksForASecret holds every prompt of the shell to
// asking for no secret, so a chat's window, which asks them all, never
// reads one. A function that passes one of its parameters to a prompt is a
// prompt too, and its callers' prompts are checked in turn.
func TestNoShellPromptAsksForASecret(t *testing.T) {
	type call struct {
		pos  token.Position
		args []ast.Expr
	}
	fset := token.NewFileSet()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var funcs []*ast.FuncDecl
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				funcs = append(funcs, fn)
			}
		}
	}
	calls := func(fn *ast.FuncDecl, visit func(name string, c call)) {
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			expr, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := ""
			switch f := expr.Fun.(type) {
			case *ast.SelectorExpr:
				name = f.Sel.Name
			case *ast.Ident:
				name = f.Name
			}
			if _, ok := promptFuncs[name]; ok {
				visit(name, call{fset.Position(expr.Pos()), expr.Args})
			}
			return true
		})
	}
	params := func(fn *ast.FuncDecl) []string {
		var names []string
		for _, field := range fn.Type.Params.List {
			for _, name := range field.Names {
				names = append(names, name.Name)
			}
		}
		return names
	}
	// promptParams are the parameters of fn its call of a prompt builds the
	// prompt from.
	promptParams := func(fn *ast.FuncDecl, name string, c call) []int {
		var used []int
		for _, i := range promptFuncs[name] {
			ast.Inspect(c.args[i], func(node ast.Node) bool {
				if ident, ok := node.(*ast.Ident); ok {
					if p := slices.Index(params(fn), ident.Name); p >= 0 && !slices.Contains(used, p) {
						used = append(used, p)
					}
				}
				return true
			})
		}
		return used
	}
	// Wrappers first, until no more are found.
	for grown := true; grown; {
		grown = false
		for _, fn := range funcs {
			if _, known := promptFuncs[fn.Name.Name]; known {
				continue
			}
			calls(fn, func(name string, c call) {
				if used := promptParams(fn, name, c); len(used) > 0 {
					promptFuncs[fn.Name.Name] = used
					grown = true
				}
			})
		}
	}
	checked := 0
	for _, fn := range funcs {
		calls(fn, func(name string, c call) {
			for _, i := range promptFuncs[name] {
				ast.Inspect(c.args[i], func(node ast.Node) bool {
					if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						text, _ := strconv.Unquote(lit.Value)
						if namesASecret(text) {
							t.Errorf("%s: %s(%s) asks for a secret, which a chat's window would read", c.pos, name, lit.Value)
						}
						checked++
					}
					return true
				})
			}
		})
	}
	// The wrappers found, and enough prompts read, show the scan saw them.
	for _, wrapper := range []string{"readRequiredSetupValue", "readSetupValueWithDefault"} {
		if _, ok := promptFuncs[wrapper]; !ok {
			t.Errorf("the wrapper %s was not found", wrapper)
		}
	}
	if checked < 10 {
		t.Fatalf("%d prompt texts read, want the shell's prompts", checked)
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
	if state.Out != out || state.prompter != nil || state.askWatch != nil || state.Scripts.Budget != human.Budget {
		t.Fatal("the shell did not get its output, prompts, watch and scripts back")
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

// A sign request's wait for the signer's decision shows on the status
// line until it ends.
func TestChatSaysWhileTheSignerDecides(t *testing.T) {
	f, plugins, _ := newAskSubmitFixture(t, nodeConfirms)
	f.signDelay = 50 * time.Millisecond
	plugins.replies = []func(jsonrpc.CompleteParams) *jsonrpc.CompleteResult{
		askCalls(executeCall(fmt.Sprintf("send 0.001 algo from %s to %s", f.a.Address, f.b.Address))), askAnswer("Sent."),
	}
	session := openChat(t, f.state)
	_, person := chatSend(t, session, "Pay.")
	if len(person.activity) != 2 || !strings.HasPrefix(person.activity[0], "waiting for the signer's decision") || person.activity[1] != "" {
		t.Fatalf("activity = %q, want the wait shown, then cleared", person.activity)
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
	state.terminal = &chatTerminal{in: pipe, out: writer, logs: writer}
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
