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
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/chatui"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/submitwatch"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// shellTerminal is the interactive shell's terminal: what a chat's window or an
// editor reads and draws on, and where the client's log goes again after it.
type shellTerminal struct {
	in, out *os.File
	logs    io.Writer
}

// drawable reports whether there is a terminal to read keys from and draw on.
func (t *shellTerminal) drawable() bool {
	return t != nil && term.IsTerminal(int(t.in.Fd())) && term.IsTerminal(int(t.out.Fd()))
}

var (
	// errChatNotInteractive is a chat from anything but a line typed at
	// the interactive shell's prompt on a terminal.
	errChatNotInteractive = errors.New("chat opens a window on the terminal, so it runs only from a line typed at the interactive shell prompt")
	// errChatClosed is a turn, or a read of the settings, the window
	// started as it closed.
	errChatClosed = errors.New("the chat has closed")
	// errChatOutputTooLong is a question asked below more output than a
	// question shows, which is never cut: the question is declined.
	errChatOutputTooLong = errors.New("the command wrote more than a question can show, so it was not asked")
)

// cmdChat opens a chat window with the enabled model provider, whose model
// uses the shell's tools as an ask's does, and keeps the conversation
// until the person leaves it.
func (r *REPLState) cmdChat(_ []string, cctx *command.Context) (command.Result, error) {
	// Deliberately layered with chat's blocked automation policy, which
	// keeps it from MCP's and the agent's execute: this keeps it from
	// scripts, from embedding hosts and from every command that dispatches
	// another.
	if !cctx.Interactive || !r.terminal.drawable() {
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
	output     *chatOutput
	// watch is the running turn's, which its tools report to.
	watch *apshellapp.AskWatch

	// busy counts the turns, the reads of the settings and the commands
	// running; closed refuses more once the window has closed, so none
	// runs after the shell is given back.
	busy sync.WaitGroup

	mu          sync.Mutex
	closed      bool
	io          chatui.TurnIO
	activity    string
	consent     *modelask.Consent[apshellapp.AskScope]
	scope       apshellapp.AskScope
	contextUsed int
}

var _ chatui.Session = (*chatSession)(nil)

func newChatSession(r *REPLState, provider string, passedOver []string) *chatSession {
	s := &chatSession{state: r, provider: provider, output: newChatOutput()}
	s.chat = r.app().NewChat(modelask.PluginProvider{Host: r.app().Plugins, Name: provider}, provider, s.tools)
	if len(passedOver) > 0 {
		s.passedOver = termsafe.Line(modelask.PassedOverText(provider, passedOver))
	}
	return s
}

// run shows the chat in its window on terminal until the person leaves,
// then gives the shell back as it was: its output, its prompts and its
// scripts, once no turn runs, whatever ended the window.
func (s *chatSession) run(parent context.Context, terminal *shellTerminal) error {
	ctx, cancel := context.WithCancel(parent)
	defer s.state.enterChat(s)()
	defer s.close()
	defer cancel()
	return chatui.RunWindow(ctx, s, terminal.in, terminal.out, terminal.logs)
}

// enterChat points the shell's output, progress lines and prompts at the
// chat, and gives its tools their own scripts, as an ask's are. The
// returned restore gives back what it replaced.
func (r *REPLState) enterChat(s *chatSession) (restore func()) {
	out, progress, scripts := r.Out, r.ProgressLine, r.Scripts
	r.SetOutput(s)
	r.ProgressLine = s.progress
	r.prompter = s.prompt
	r.Scripts = ScriptSession{Budget: askScriptBudget}
	return func() {
		r.SetOutput(out)
		r.ProgressLine = progress
		r.prompter = nil
		r.Scripts = scripts
		r.askWatch = nil
	}
}

// close refuses turns, reads of the settings and commands from now on,
// and waits for those running to end.
func (s *chatSession) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.busy.Wait()
}

// hold counts one more piece of work running, unless the window has
// closed; busy.Done releases it.
func (s *chatSession) hold() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.busy.Add(1)
	return true
}

// Write is the shell's output during a chat, filed under the running call,
// which ends the wait a progress line showed.
func (s *chatSession) Write(p []byte) (int, error) {
	s.showActivity("")
	return s.output.Write(p)
}

// chatWatch is the turn's watch, which also takes the signer's progress
// line off the status line once what it signed is submitted, so it does
// not stand through the wait for confirmation. A refusal or failure needs
// nothing: the call writes it, or ends, and either clears the line.
type chatWatch struct {
	*apshellapp.AskWatch
	session *chatSession
}

func (w chatWatch) Accepted(txIDs []string) {
	w.session.showActivity("")
	w.AskWatch.Accepted(txIDs)
}

// progress is a command's progress line, as the wait for the signer's
// decision is: kept in the call's output, and shown on the status line
// until the call writes more, submits, or ends.
func (s *chatSession) progress(line string) {
	_, _ = fmt.Fprintln(s.output, line)
	s.showActivity(line)
}

// showActivity puts text on the status line of the running turn, if it
// is not there already; empty clears it.
func (s *chatSession) showActivity(text string) {
	s.mu.Lock()
	activity := s.io.Activity
	if activity == nil || s.activity == text {
		s.mu.Unlock()
		return
	}
	s.activity = text
	s.mu.Unlock()
	activity(text)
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
	if !s.hold() {
		return nil, errChatClosed
	}
	defer s.busy.Done()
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
	if !s.hold() {
		return false
	}
	s.mu.Lock()
	s.io = io
	s.mu.Unlock()
	return true
}

func (s *chatSession) endTurn() {
	s.mu.Lock()
	s.io, s.activity = chatui.TurnIO{}, ""
	s.mu.Unlock()
	s.busy.Done()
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
	turnCtx = submitwatch.With(turnCtx, chatWatch{AskWatch: watch, session: s})
	defer r.bindCommandContext(turnCtx)()
	r.askWatch, s.watch = watch, watch
	defer func() { r.askWatch, s.watch = nil, nil }()

	turn, err := s.chat.Send(turnCtx, text, func(event modelask.Event) {
		s.output.observe(event)
		if _, ok := event.(modelask.CallFinished); ok {
			s.showActivity("")
		}
		io.Observe(event)
	})
	switch {
	case errors.Is(err, modelask.ErrConsentNeeded):
		return nil, fmt.Errorf("%w: %w", chatui.ErrConsentNeeded, err)
	case errors.Is(err, modelask.ErrChatFull):
		return &chatui.Turn{Notices: []string{"Not sent. " + modelask.FullText}}, nil
	case errors.Is(err, modelask.ErrMessageTooLarge):
		return &chatui.Turn{Notices: []string{"Not sent: " + termsafe.Line(err.Error()) + ". Send less at a time, or /clear the chat."}}, nil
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
	if turn.Full {
		shown.Notices = append(shown.Notices, modelask.FullText)
	}
	return shown
}

// prompt asks a command's [y/N] question in the window, below all the
// running call wrote since the last question, and waits for the answer.
// Outside a turn nothing can ask, and nothing does: only a turn's calls
// prompt.
func (s *chatSession) prompt(prompt string) (bool, error) {
	s.mu.Lock()
	ask := s.io.Ask
	s.mu.Unlock()
	if ask == nil {
		return false, chatui.ErrNoQuestions
	}
	text, whole := s.output.unshown()
	if !whole {
		return false, errChatOutputTooLong
	}
	return ask(s.state.commandContext(), chatui.Question{Text: text, Prompt: prompt})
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
	return modelask.ContextText(s.contextUsed)
}

// Call is a call's view, made once the call has finished: the window asks
// for it each time it draws.
func (s *chatSession) Call(started modelask.CallStarted, finished *modelask.CallFinished) chatui.CallView {
	if finished == nil {
		return s.callView(started, nil)
	}
	return s.output.finishedView(started.ID, func() chatui.CallView { return s.callView(started, finished) })
}

func (s *chatSession) callView(started modelask.CallStarted, finished *modelask.CallFinished) chatui.CallView {
	view := chatui.CallView{Line: chatCallLine(started)}
	output := s.output.of(started.ID)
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

// Clear forgets the conversation, for the next message to start anew,
// and with it what its scripts left behind, which a script run later could
// read back to the model.
func (s *chatSession) Clear() {
	s.chat.Clear()
	s.state.Scripts = ScriptSession{Budget: askScriptBudget}
	s.output.clear()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.contextUsed = 0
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
	if !s.hold() {
		return ""
	}
	defer s.busy.Done()
	payer, err := s.chat.Payer(ctx)
	if err != nil {
		return "The provider's status could not be read: " + termsafe.Line(err.Error())
	}
	return modelask.PayerText(payer)
}

func (s *chatSession) save(context.Context, string) string {
	saved, err := s.chat.SaveTranscript(time.Now())
	if err != nil {
		return "Not saved: " + termsafe.Line(err.Error())
	}
	return "Saved the conversation to " + termsafe.Line(saved) + "."
}

// chatConsentText is what a person agrees to before a chat's first message
// leaves the machine, and again when it changes.
func chatConsentText(consent *modelask.Consent[apshellapp.AskScope]) string {
	return providerConsentText("chat sends what you type", "a turn", consent.Scope, &consent.Status) + `
The conversation is kept until you clear or leave the chat, and each turn sends all of it again: what the model
read in one turn, account details among them, reaches the provider again with every later one. A
command that asks you to confirm asks here, and declining ends the turn.
`
}

// maxCallOutput bounds the copy of a call's output the window keeps to
// show under the call. maxQuestionText bounds what a question shows: all
// the running call wrote since the last question, nearest the prompt last,
// which is never cut, so a question below more is not asked.
const (
	maxCallOutput   = 64 << 10
	maxQuestionText = 1 << 20
)

// chatOutput is the shell's output during a chat: what each call writes,
// kept under the call, and what is written outside any call.
type chatOutput struct {
	mu      sync.Mutex
	running string
	calls   map[string]*callOutput
	loose   callOutput
}

// callOutput is what one call wrote: the copy kept to show, escaped once
// each time it grows, and what a question has yet to show.
type callOutput struct {
	kept       strings.Builder
	cut        bool
	escaped    string
	escapedLen int
	unshown    strings.Builder
	// tooLong is output written past maxQuestionText since the last
	// question, which the next question cannot show.
	tooLong bool
	// view is the call's, once it has finished.
	view *chatui.CallView
}

func (out *callOutput) write(p []byte) {
	if room := maxCallOutput - out.kept.Len(); len(p) <= room {
		out.kept.Write(p)
	} else if !out.cut {
		out.kept.Write(p[:max(room, 0)])
		out.kept.WriteString("\n… more output was not kept\n")
		out.cut = true
	}
	if out.tooLong || out.unshown.Len()+len(p) > maxQuestionText {
		out.tooLong = true
		out.unshown.Reset()
		return
	}
	out.unshown.Write(p)
}

func newChatOutput() *chatOutput {
	return &chatOutput{calls: map[string]*callOutput{}}
}

func (o *chatOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.current().write(p)
	return len(p), nil
}

// current is the running call's output, or what is written outside any.
func (o *chatOutput) current() *callOutput {
	if o.running != "" {
		return o.calls[o.running]
	}
	return &o.loose
}

// observe follows the running call, which output is filed under. A call
// that has finished asks nothing more, so what it had yet to show goes.
func (o *chatOutput) observe(event modelask.Event) {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch e := event.(type) {
	case modelask.CallStarted:
		o.calls[e.ID] = &callOutput{}
		o.running = e.ID
	case modelask.CallFinished:
		if out := o.calls[e.ID]; out != nil {
			out.unshown, out.tooLong = strings.Builder{}, false
		}
		o.running = ""
	}
}

// of is the copy kept of what call id wrote, escaped.
func (o *chatOutput) of(id string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := o.calls[id]
	if out == nil {
		return ""
	}
	if out.escapedLen != out.kept.Len() {
		out.escaped = termsafe.Lines(strings.TrimRight(out.kept.String(), "\n"))
		out.escapedLen = out.kept.Len()
	}
	return out.escaped
}

// finishedView is the view of call id, which has finished, made by view
// the first time and kept.
func (o *chatOutput) finishedView(id string, view func() chatui.CallView) chatui.CallView {
	o.mu.Lock()
	out := o.calls[id]
	if out != nil && out.view != nil {
		defer o.mu.Unlock()
		return *out.view
	}
	o.mu.Unlock()
	made := view()
	if out != nil {
		o.mu.Lock()
		out.view = &made
		o.mu.Unlock()
	}
	return made
}

// unshown is all the running call wrote since a question last showed its
// output, which a question now shows, and whether that is all of it.
func (o *chatOutput) unshown() (string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := o.current()
	text, whole := out.unshown.String(), !out.tooLong
	out.unshown, out.tooLong = strings.Builder{}, false
	return strings.Trim(text, "\n"), whole
}

// clear forgets all that was written.
func (o *chatOutput) clear() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls, o.loose = map[string]*callOutput{}, callOutput{}
}

// takeLoose is what was written outside any call, escaped, and forgets it.
func (o *chatOutput) takeLoose() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	text := strings.Trim(o.loose.kept.String(), "\n")
	o.loose = callOutput{}
	return termsafe.Lines(text)
}
