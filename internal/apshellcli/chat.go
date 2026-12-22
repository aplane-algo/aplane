// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/chatui"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// chatTerminal is the interactive shell's terminal: what a chat's window
// reads and draws on, and where the client's log goes again after it.
type chatTerminal struct {
	in, out *os.File
	logs    io.Writer
}

var (
	// errChatNotInteractive is a chat from anything but a line typed at
	// the interactive shell's prompt on a terminal.
	errChatNotInteractive = errors.New("chat opens a window on the terminal, so it runs only from a line typed at the interactive shell prompt")
	// errChatClosed is a turn the window started as it closed.
	errChatClosed = errors.New("the chat has closed")
)

// cmdChat opens a chat window with the enabled model provider, whose model
// uses the shell's tools as an ask's does, and keeps the conversation
// until the person leaves it.
func (r *REPLState) cmdChat(_ []string, cctx *command.Context) (command.Result, error) {
	// Deliberately layered with chat's blocked automation policy, which
	// keeps it from MCP's and the agent's execute: this keeps it from
	// scripts, from embedding hosts and from every command that dispatches
	// another.
	if !cctx.Interactive || r.terminal == nil || !term.IsTerminal(int(r.terminal.in.Fd())) || !term.IsTerminal(int(r.terminal.out.Fd())) {
		return nil, errChatNotInteractive
	}
	if strings.TrimSpace(cctx.RawArgs) != "" {
		return nil, errors.New("usage: chat")
	}
	provider, others, err := r.modelProvider()
	if err != nil {
		return nil, err
	}
	session := newChatSession(r, provider, others)
	return newTerminalCommandResult(nil), session.run(r.commandContext(), r.terminal)
}

// chatSession is a chat with the model provider through apshell's tools,
// as chatui shows it. The window reads its header, status line and calls
// while a turn runs, so those read only what mu guards.
type chatSession struct {
	state    *REPLState
	chat     *apshellapp.Chat
	provider string
	// passedOver is the warning that several providers are enabled, given
	// with the first consent.
	passedOver string
	now        func() time.Time
	output     *chatOutput
	// watch is the running turn's, which its tools report to.
	watch *apshellapp.AskWatch

	// turns counts the turns running; closed refuses more once the window
	// has closed, so none runs after the shell is given back.
	turns sync.WaitGroup

	mu          sync.Mutex
	closed      bool
	io          chatui.TurnIO
	consent     *modelask.Consent[apshellapp.AskScope]
	scope       apshellapp.AskScope
	contextUsed int
}

var _ chatui.Session = (*chatSession)(nil)

func newChatSession(r *REPLState, provider string, passedOver []string) *chatSession {
	s := &chatSession{state: r, provider: provider, now: time.Now, output: newChatOutput()}
	s.chat = r.app().NewChat(modelask.PluginProvider{Host: r.app().Plugins, Name: provider}, provider, s.tools)
	if len(passedOver) > 0 {
		s.passedOver = termsafe.Line(modelask.PassedOverText(provider, passedOver))
	}
	return s
}

// run shows the chat in its window on terminal until the person leaves,
// then gives the shell back as it was: its output, its prompts and its
// scripts, once no turn runs, whatever ended the window.
func (s *chatSession) run(parent context.Context, terminal *chatTerminal) error {
	ctx, cancel := context.WithCancel(parent)
	defer s.state.enterChat(s)()
	defer s.close()
	defer cancel()
	return chatui.RunWindow(ctx, s, terminal.in, terminal.out, terminal.logs)
}

// enterChat points the shell's output and prompts at the chat, and gives
// its tools their own scripts, as an ask's are. The returned restore gives
// back what it replaced.
func (r *REPLState) enterChat(s *chatSession) (restore func()) {
	out, scripts := r.Out, r.Scripts
	r.SetOutput(s.output)
	r.prompter = s.prompt
	r.Scripts = ScriptSession{Budget: askScriptBudget}
	return func() {
		r.SetOutput(out)
		r.prompter = nil
		r.Scripts = scripts
		r.askWatch = nil
	}
}

// close refuses turns from now on and waits for the running one to end.
func (s *chatSession) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.turns.Wait()
}

// tools are the ask's tools in scope, for the running turn's watch, with
// the chat's window showing their calls.
func (s *chatSession) tools(scope apshellapp.AskScope) (modelask.ToolExecutor, error) {
	tools, err := newAskTools(s.state, scope, s.watch)
	if err != nil {
		return nil, err
	}
	tools.window = true
	return tools, nil
}

func (s *chatSession) Consent(ctx context.Context) (*chatui.Consent, error) {
	consent, err := s.chat.Consent(ctx)
	if err != nil || consent == nil {
		return nil, err
	}
	text := chatConsentText(consent)
	if s.passedOver != "" {
		text = s.passedOver + "\n\n" + text
		s.passedOver = ""
	}
	return &chatui.Consent{Text: text, Agree: func() {
		s.chat.Agree(consent)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.consent, s.scope = consent, consent.Scope
	}}, nil
}

// beginTurn records a turn starting with io, unless the window has closed.
func (s *chatSession) beginTurn(io chatui.TurnIO) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.turns.Add(1)
	s.io = io
	return true
}

func (s *chatSession) endTurn() {
	s.mu.Lock()
	s.io = chatui.TurnIO{}
	s.mu.Unlock()
	s.turns.Done()
}

// Send runs one turn as an ask runs: every command and signer request
// under the watch's context, which a halt cancels, and which the window's
// cancel ends, a sign request's wait for approval included.
func (s *chatSession) Send(ctx context.Context, text string, io chatui.TurnIO) (*chatui.Turn, error) {
	if !s.beginTurn(io) {
		return nil, errChatClosed
	}
	defer s.endTurn()
	r := s.state
	watch, turnCtx := apshellapp.NewAskWatch(ctx)
	defer watch.End()
	turnCtx = signerclient.WithApprovalWait(turnCtx, func(waiting bool) {
		if waiting {
			io.Activity("waiting for the signer's decision, which its operator may have to approve · ctrl+c: cancel the turn and the request")
		} else {
			io.Activity("")
		}
	})
	defer r.bindCommandContext(turnCtx)()
	r.askWatch, s.watch = watch, watch
	defer func() { r.askWatch, s.watch = nil, nil }()

	turn, err := s.chat.Send(turnCtx, text, func(event modelask.Event) {
		s.output.observe(event)
		io.Observe(event)
	})
	switch {
	case errors.Is(err, modelask.ErrConsentNeeded):
		return nil, fmt.Errorf("%w: %w", chatui.ErrConsentNeeded, err)
	case errors.Is(err, modelask.ErrMessageTooLarge):
		return &chatui.Turn{Notices: []string{"Not sent: " + termsafe.Line(err.Error()) + ". Send less at a time; the chat goes on."}}, nil
	case err != nil:
		return nil, err
	}
	used, scope := s.chat.ContextUsed(), r.app().AskScope(s.provider)
	s.mu.Lock()
	s.contextUsed, s.scope = used, scope
	s.mu.Unlock()
	return s.shown(turn), nil
}

// shown is how a turn ended, for the person.
func (s *chatSession) shown(turn *modelask.Turn) *chatui.Turn {
	shown := &chatui.Turn{}
	if loose := s.output.takeLoose(); loose != "" {
		shown.Notices = append(shown.Notices, loose)
	}
	if text := askEndText("Turn", s.provider, turn.Result); text != "" {
		shown.Notices = append(shown.Notices, text)
	}
	if turn.Dropped {
		shown.Notices = append(shown.Notices, "The model never answered this message, so the conversation keeps nothing of it: send it again to ask again.")
	}
	if errors.Is(turn.Ended, modelask.ErrChatTooLarge) {
		shown.Ended = "The conversation is too large to send, so the chat ends here. Type chat at the prompt to start a new one."
	}
	return shown
}

// errChatSecretPrompt is a prompt for a secret during a chat, whose answer
// would reach the model with the call's output.
var errChatSecretPrompt = errors.New("a chat never reads a secret: run the command at the shell prompt")

// secretWords are what a prompt for a secret names.
var secretWords = []string{"passphrase", "password", "mnemonic", "seed", "secret", "private key"}

// namesASecret reports whether prompt asks for a secret.
func namesASecret(prompt string) bool {
	prompt = strings.ToLower(prompt)
	return slices.ContainsFunc(secretWords, func(word string) bool { return strings.Contains(prompt, word) })
}

// prompt asks a command's prompt in the window, below what the running
// call wrote since the last question, and waits for the answer. Outside a
// turn nothing can ask, and nothing does: only a turn's calls prompt.
func (s *chatSession) prompt(prompt string) (string, error) {
	// No shell prompt asks for a secret, which a test holds them to: this
	// keeps one added later from reading it in the window.
	if namesASecret(prompt) {
		return "", errChatSecretPrompt
	}
	s.mu.Lock()
	ask := s.io.Ask
	s.mu.Unlock()
	if ask == nil {
		return "", chatui.ErrNoQuestions
	}
	return ask(s.state.commandContext(), chatui.Question{Text: s.output.unshown(), Prompt: prompt})
}

// Header is the network and the signer connection of the scope last read,
// then the provider, its model and whether it requires TEE attestation.
func (s *chatSession) Header() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	right := termsafe.Line(s.provider)
	if s.consent == nil {
		return "", right
	}
	tee := "TEE not required"
	if s.consent.Status.TEERequired {
		tee = "TEE required"
	}
	left := "network " + termsafe.Line(s.scope.Network) + " · signer " + termsafe.Line(askSignerText(s.scope))
	return left, right + " · " + termsafe.Line(s.consent.Status.Model) + " · " + tee
}

// StatusLine is how much of a request the conversation takes.
func (s *chatSession) StatusLine() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("context %d%%", s.contextUsed)
}

func (s *chatSession) Call(started modelask.CallStarted, finished *modelask.CallFinished) chatui.CallView {
	view := chatui.CallView{Line: chatCallLine(started)}
	output := termsafe.Lines(s.output.of(started.ID))
	switch {
	case started.Unknown:
		view.Outcome = "no such tool"
	case started.Refused != nil:
		view.Outcome = "arguments refused"
	case finished == nil:
		view.Detail = output
		return view
	default:
		view.Outcome = chatCallOutcome(finished)
	}
	if finished != nil {
		text, _ := chatToolText(finished.Result)
		view.Detail = "arguments " + argsLine(started.Args) + "\n"
		if output != "" {
			view.Detail += output + "\n"
		}
		view.Detail += "result " + termsafe.Lines(text)
	}
	return view
}

// chatCallLine is a call's line in the window: the command an execute
// runs, the first line of a script, or the tool and its arguments.
func chatCallLine(started modelask.CallStarted) string {
	switch started.Name {
	case "execute":
		if command, ok := started.Args["command"].(string); ok {
			return "execute " + termsafe.Line(command)
		}
	case "js":
		if code, ok := started.Args["code"].(string); ok {
			first, _, more := strings.Cut(strings.TrimSpace(code), "\n")
			if more {
				first += " …"
			}
			return "js " + termsafe.Line(first)
		}
	}
	line := termsafe.Line(started.Name)
	if len(started.Args) > 0 {
		line += " " + argsLine(started.Args)
	}
	return line
}

// chatCallOutcome is how a finished call ended, in a few words.
func chatCallOutcome(finished *modelask.CallFinished) string {
	_, failed := chatToolText(finished.Result)
	switch {
	case finished.Stop != nil:
		return "the turn stopped here"
	case failed:
		return "failed"
	}
	return "done"
}

// chatToolText is the text of an MCP tool result, and whether it failed.
func chatToolText(result string) (string, bool) {
	var decoded struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if json.Unmarshal([]byte(result), &decoded) != nil {
		return result, false
	}
	texts := make([]string, len(decoded.Content))
	for i, content := range decoded.Content {
		texts[i] = content.Text
	}
	return strings.Join(texts, "\n"), decoded.IsError
}

// argsLine is a call's arguments as one line, escaped.
func argsLine(args map[string]any) string {
	// Arguments decoded from JSON always marshal.
	data, _ := json.Marshal(args)
	return termsafe.Line(string(data))
}

// Commands are what the person may type instead of a message. None asks
// the model, and none costs anything.
func (s *chatSession) Commands() []chatui.Command {
	return []chatui.Command{
		{Name: "/balance", Usage: "/balance  what the provider's payer holds, and its caps", Run: s.balance, AfterEnd: true},
		{Name: "/save", Usage: "/save  write the conversation to a new chats/chat-<time>.md in the data directory, mode 0600", Run: s.save, AfterEnd: true},
	}
}

func (s *chatSession) balance(ctx context.Context, _ string) string {
	payer, err := s.chat.Payer(ctx)
	if err != nil {
		return "The provider's status could not be read: " + termsafe.Line(err.Error())
	}
	return modelask.PayerText(payer)
}

func (s *chatSession) save(context.Context, string) string {
	saved, err := s.chat.SaveTranscript(s.now())
	if err != nil {
		return "Not saved: " + termsafe.Line(err.Error())
	}
	return "Saved the conversation to " + termsafe.Line(saved) + "."
}

// chatConsentText is what a person agrees to before a chat's first message
// leaves the machine, and again when it changes.
func chatConsentText(consent *modelask.Consent[apshellapp.AskScope]) string {
	return providerConsentText("chat sends what you type", "a turn", consent.Scope, &consent.Status) + `
The conversation is kept until you leave the chat, and each turn sends all of it again: what the model
read in one turn, account details among them, reaches the provider again with every later one. A
command that asks you to confirm asks here, and declining ends the turn.
`
}

// maxCallOutput bounds what the window keeps of one call's output.
const maxCallOutput = 64 << 10

// chatOutput is the shell's output during a chat: what each call writes,
// kept under the call, and what is written outside any call.
type chatOutput struct {
	mu      sync.Mutex
	running string
	calls   map[string]*callOutput
	loose   callOutput
}

// callOutput is what one call wrote, and how much of it a question has
// shown.
type callOutput struct {
	text  strings.Builder
	shown int
	cut   bool
}

func newChatOutput() *chatOutput {
	return &chatOutput{calls: map[string]*callOutput{}}
}

func (o *chatOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := &o.loose
	if o.running != "" {
		out = o.calls[o.running]
	}
	if room := maxCallOutput - out.text.Len(); len(p) > room {
		if !out.cut {
			out.text.Write(p[:max(room, 0)])
			out.text.WriteString("\n… more output was not kept\n")
			out.cut = true
		}
		return len(p), nil
	}
	out.text.Write(p)
	return len(p), nil
}

// observe follows the running call, which output is filed under.
func (o *chatOutput) observe(event modelask.Event) {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch e := event.(type) {
	case modelask.CallStarted:
		o.calls[e.ID] = &callOutput{}
		o.running = e.ID
	case modelask.CallFinished:
		o.running = ""
	}
}

// of is what call id wrote.
func (o *chatOutput) of(id string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if out := o.calls[id]; out != nil {
		return strings.TrimRight(out.text.String(), "\n")
	}
	return ""
}

// unshown is what the running call wrote since a question last showed
// its output, which a question now shows.
func (o *chatOutput) unshown() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := &o.loose
	if o.running != "" {
		out = o.calls[o.running]
	}
	text := out.text.String()[out.shown:]
	out.shown = out.text.Len()
	return strings.Trim(text, "\n")
}

// takeLoose is what was written outside any call, escaped, and forgets it.
func (o *chatOutput) takeLoose() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	text := strings.Trim(o.loose.text.String(), "\n")
	o.loose = callOutput{}
	return termsafe.Lines(text)
}
