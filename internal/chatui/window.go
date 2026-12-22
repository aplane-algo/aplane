// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/clientlog"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// windowState is what the window is doing.
type windowState int

const (
	// windowAsking reads whether the person must agree before a turn.
	windowAsking windowState = iota
	// windowConsent shows what the person agrees to.
	windowConsent
	// windowIdle waits for the person.
	windowIdle
	// windowTurn runs a turn.
	windowTurn
	// windowBusy runs a command.
	windowBusy
	// windowLeaving asks whether to leave while a turn runs.
	windowLeaving
	// windowEnded shows why the session ended, and runs only the commands
	// that still run.
	windowEnded
)

// entryKind is what a transcript entry is.
type entryKind int

const (
	entryYou entryKind = iota
	entryModel
	entryCall
	entryNotice
	entryBlock
)

// entry is one item of the transcript.
type entry struct {
	kind entryKind
	// text is the person's or the model's, unescaped, or the host's,
	// escaped.
	text string
	// For a call: the call, how it finished, and whether it is shown whole.
	call     modelask.CallStarted
	finished *modelask.CallFinished
	expanded bool
}

// Messages from the session's goroutines, all through one channel so they
// arrive in the order they happened.
type (
	consentMsg struct {
		consent *Consent
		err     error
	}
	eventMsg    struct{ event modelask.Event }
	turnDoneMsg struct {
		turn *Turn
		err  error
	}
	commandDoneMsg struct{ text string }
	noticeMsg      struct{ text string }
	// questionMsg puts a question to the person; questionGoneMsg withdraws
	// it, when the turn stopped waiting for it.
	questionMsg     struct{ question *question }
	questionGoneMsg struct{ question *question }
	activityMsg     struct{ text string }
	// channelMsg is a message read from the channel; the next is read once
	// it is handled.
	channelMsg struct{ msg tea.Msg }
)

// question is a question put to the person, and where their answer goes.
type question struct {
	Question
	answer chan reply
}

type reply struct {
	text string
	err  error
}

// window is the full-screen chat: a header, the transcript, a status line
// and the composer.
type window struct {
	ctx     context.Context
	session Session
	events  chan tea.Msg

	state   windowState
	consent *Consent
	entries []*entry
	// selected is the call entry chosen in the transcript, or -1; the
	// transcript has the keys while transcriptKeys is set.
	selected       int
	transcriptKeys bool
	viewport       viewport.Model
	composer       textarea.Model
	width, height  int

	cancel context.CancelFunc
	// cancelling is a turn the person cancelled, whose events still come.
	cancelling bool
	pending    string
	sent       []string
	recall     int
	activity   string
	// hostActivity is what the running turn's host says it does, shown
	// over the window's own activity while it is set.
	hostActivity string
	// asked is the question the running turn waits on, or nil; draft is
	// what the composer held when it came.
	asked      *question
	draft      string
	leaveAfter bool
	ended      string
	err        error
}

// composerPlaceholder is what the empty composer says.
const composerPlaceholder = "Type a message: enter sends, alt+enter or ctrl+j starts a new line, /help lists the commands"

// minWidth and minHeight are the smallest window laid out for, as
// apadmin's.
const (
	minWidth     = 80
	minHeight    = 24
	composerRows = 3
	// chrome is the rows around the transcript: the header, two rules, the
	// status line and the composer.
	chrome = 4 + composerRows
)

func newWindow(ctx context.Context, session Session) *window {
	composer := textarea.New()
	composer.Placeholder = composerPlaceholder
	composer.ShowLineNumbers = false
	composer.Prompt = "> "
	composer.CharLimit = maxLine
	composer.MaxHeight = 0
	composer.KeyMap.InsertNewline = key.NewBinding(key.WithKeys("alt+enter", "ctrl+j"))
	composer.SetHeight(composerRows)
	composer.Focus()
	return &window{
		ctx: ctx, session: session, events: make(chan tea.Msg, 256),
		selected: -1, viewport: viewport.New(minWidth, minHeight-chrome), composer: composer, activity: "starting",
	}
}

// RunWindow runs session in a full-screen window on the terminal in and
// out until the person leaves, then prints why the session ended, if it
// did and did not fail. What the client logs meanwhile shows in the
// transcript, and goes to logs after. It returns the session's failure,
// which the caller prints, or nil.
func RunWindow(ctx context.Context, session Session, in, out *os.File, logs io.Writer) error {
	w := newWindow(ctx, session)
	clientlog.SetSink(clientlog.WriterSink(noticeWriter{w.events}))
	defer clientlog.SetSink(clientlog.WriterSink(logs))
	program := tea.NewProgram(w, tea.WithAltScreen(), tea.WithMouseCellMotion(), tea.WithInput(in), tea.WithOutput(out), tea.WithContext(ctx))
	// A panic is reported; the window being killed, as its context ending
	// does, is not a failure.
	if _, err := program.Run(); err != nil && (!errors.Is(err, tea.ErrProgramKilled) || errors.Is(err, tea.ErrProgramPanic)) {
		return err
	}
	return w.finish(out)
}

// finish prints why the session ended, once the window has closed, and
// returns its failure: a failure is the caller's to print.
func (w *window) finish(out io.Writer) error {
	if w.err != nil {
		return w.err
	}
	if w.ended != "" {
		_, _ = fmt.Fprintln(out, w.ended)
	}
	return nil
}

// noticeWriter gives the window what the client logs, a line at a time. A
// line that finds the window behind is dropped rather than held, since the
// logging pipeline waits on it.
type noticeWriter struct{ events chan<- tea.Msg }

func (n noticeWriter) Write(p []byte) (int, error) {
	select {
	case n.events <- noticeMsg{text: strings.TrimRight(string(p), "\n")}:
	default:
	}
	return len(p), nil
}

func (w *window) Init() tea.Cmd {
	return tea.Batch(w.listen(), w.askConsent(), textarea.Blink)
}

func (w *window) listen() tea.Cmd {
	return func() tea.Msg { return channelMsg{msg: <-w.events} }
}

// askConsent reads whether the person must agree before the next turn.
func (w *window) askConsent() tea.Cmd {
	w.state, w.activity = windowAsking, "reading the chat's settings"
	return func() tea.Msg {
		consent, err := w.session.Consent(w.ctx)
		w.events <- consentMsg{consent: consent, err: err}
		return nil
	}
}

func (w *window) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		w.width, w.height = msg.Width, msg.Height
		w.layout()
		return w, nil
	case channelMsg:
		cmd := w.handle(msg.msg)
		return w, tea.Batch(cmd, w.listen())
	case tea.MouseMsg:
		var cmd tea.Cmd
		w.viewport, cmd = w.viewport.Update(msg)
		return w, cmd
	case tea.KeyMsg:
		return w, w.key(msg)
	}
	var cmd tea.Cmd
	w.composer, cmd = w.composer.Update(msg)
	return w, cmd
}

// handle is a message from the session's goroutines.
func (w *window) handle(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case consentMsg:
		cmd = w.consented(msg)
	case eventMsg:
		w.event(msg.event)
	case turnDoneMsg:
		cmd = w.turnDone(msg)
	case commandDoneMsg:
		w.add(&entry{kind: entryBlock, text: msg.text})
		w.cancel()
		w.idle()
	case noticeMsg:
		w.notice(termsafe.Line(msg.text))
	case questionMsg:
		w.raise(msg.question)
	case questionGoneMsg:
		if w.asked == msg.question {
			w.withdraw()
		}
	case activityMsg:
		if w.state == windowTurn || w.state == windowLeaving {
			w.hostActivity = termsafe.Line(msg.text)
		}
	}
	w.refresh()
	return cmd
}

func (w *window) consented(msg consentMsg) tea.Cmd {
	switch {
	case msg.err != nil:
		w.fail(msg.err)
	case msg.consent == nil && w.pending != "":
		return w.startTurn()
	case msg.consent == nil:
		w.state, w.activity = windowIdle, "waiting for you"
	default:
		w.consent, w.state, w.activity = msg.consent, windowConsent, "y: allow this chat · n: leave"
		w.refresh()
		w.viewport.GotoTop()
	}
	return nil
}

// fail ends the session on its failure, which RunWindow returns.
func (w *window) fail(err error) {
	w.err = err
	w.end(termsafe.Line(err.Error()))
}

// end shows why the session ended; the window stays until the person
// leaves, so they can still save it, and RunWindow prints the reason
// after it.
func (w *window) end(text string) {
	w.ended = text
	w.notice(text)
	w.idle()
}

// idle waits for the person, who once the session has ended may only run
// the commands that still run.
func (w *window) idle() {
	if w.ended != "" {
		w.state, w.activity = windowEnded, "the chat has ended · "+afterEnd(w.session.Commands())+" · ctrl+d: leave"
		return
	}
	w.state, w.activity = windowIdle, "waiting for you"
}

func (w *window) startTurn() tea.Cmd {
	ctx, cancel := context.WithCancel(w.ctx)
	text := w.pending
	w.cancel, w.cancelling, w.state, w.activity = cancel, false, windowTurn, "thinking"
	io := TurnIO{
		Observe:  func(event modelask.Event) { w.post(eventMsg{event: event}) },
		Ask:      w.ask,
		Activity: func(text string) { w.post(activityMsg{text: text}) },
	}
	return func() tea.Msg {
		turn, err := w.session.Send(ctx, text, io)
		w.post(turnDoneMsg{turn: turn, err: err})
		return nil
	}
}

// post gives the window msg from a turn's goroutine, or drops it once the
// window's context has ended, when nothing may read it again: a host that
// waits for its turn to end after the window closes is never held up.
func (w *window) post(msg tea.Msg) {
	select {
	case w.events <- msg:
	case <-w.ctx.Done():
	}
}

// ask puts q to the person and waits for their answer, on the turn's
// goroutine.
func (w *window) ask(ctx context.Context, q Question) (string, error) {
	asked := &question{Question: q, answer: make(chan reply, 1)}
	w.post(questionMsg{question: asked})
	select {
	case a := <-asked.answer:
		return a.text, a.err
	case <-ctx.Done():
		w.post(questionGoneMsg{question: asked})
		return "", ctx.Err()
	}
}

// raise shows a question in place of the composer's message, which it
// keeps for after.
func (w *window) raise(q *question) {
	if w.asked != nil {
		w.asked.answer <- reply{err: ErrQuestionClosed}
	} else {
		w.draft = w.composer.Value()
	}
	w.asked, w.transcriptKeys, w.selected = q, false, -1
	w.composer.Reset()
	w.composer.Placeholder = "Type your answer: enter answers, esc declines"
	w.refresh()
	w.viewport.GotoBottom()
}

// answer gives the person's answer to the question, or closes it with err.
func (w *window) answer(text string, err error) {
	if w.asked == nil {
		return
	}
	w.asked.answer <- reply{text: text, err: err}
	w.withdraw()
}

// withdraw takes the question down and gives the composer back its
// message.
func (w *window) withdraw() {
	w.asked = nil
	w.composer.Placeholder = composerPlaceholder
	w.composer.SetValue(w.draft)
	w.draft = ""
}

func (w *window) event(event modelask.Event) {
	switch e := event.(type) {
	case modelask.RoundStarted:
		w.turnActivity("thinking")
	case modelask.Said:
		w.add(&entry{kind: entryModel, text: e.Text})
	case modelask.CutOff:
		w.notice(cutOffText(e))
	case modelask.TooManyCalls:
		w.notice(tooManyCallsText(e))
	case modelask.CallStarted:
		w.add(&entry{kind: entryCall, call: e})
		w.turnActivity("calling " + termsafe.Line(e.Name))
	case modelask.CallFinished:
		for _, item := range w.entries {
			if item.kind == entryCall && item.call.ID == e.ID && item.finished == nil {
				item.finished = &e
			}
		}
		w.turnActivity("thinking")
	}
}

// turnActivity is what the running turn does, unless the status line asks
// the person something or says the turn is being cancelled.
func (w *window) turnActivity(text string) {
	if w.state == windowTurn && !w.cancelling {
		w.activity = text
	}
}

func (w *window) turnDone(msg turnDoneMsg) tea.Cmd {
	w.cancel()
	w.cancel = nil
	w.answer("", ErrQuestionClosed)
	w.hostActivity = ""
	if errors.Is(msg.err, ErrConsentNeeded) && !w.leaveAfter {
		return w.askConsent()
	}
	w.pending = ""
	w.idle()
	switch {
	case errors.Is(msg.err, ErrConsentNeeded):
	case msg.err != nil:
		w.fail(msg.err)
	default:
		for _, notice := range msg.turn.Notices {
			w.notice(notice)
		}
		if msg.turn.Ended != "" {
			w.end(msg.turn.Ended)
		}
	}
	if w.leaveAfter {
		return tea.Quit
	}
	return nil
}

func (w *window) add(item *entry) {
	w.entries = append(w.entries, item)
}

func (w *window) notice(text string) {
	w.add(&entry{kind: entryNotice, text: text})
}

// key is a key the person pressed.
func (w *window) key(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "ctrl+c":
		w.interrupt()
		return nil
	case "ctrl+d":
		return w.leave()
	}
	if w.tooSmall() {
		return nil
	}
	switch w.state {
	case windowConsent:
		return w.consentKey(msg)
	case windowLeaving:
		w.state, w.activity = windowTurn, "thinking"
		if w.cancelling {
			w.activity = "cancelling"
		}
		if msg.String() == "y" {
			w.leaveAfter = true
			w.interrupt()
			w.activity = "cancelling, then leaving"
		}
		return nil
	}
	if w.asked != nil {
		return w.questionKey(msg)
	}
	switch msg.String() {
	case "pgup", "pgdown":
		var cmd tea.Cmd
		w.viewport, cmd = w.viewport.Update(msg)
		return cmd
	case "tab":
		w.transcriptKeys = !w.transcriptKeys
		w.selectCall(0)
		return nil
	}
	if w.transcriptKeys {
		w.transcriptKey(msg)
		return nil
	}
	return w.composerKey(msg)
}

// questionKey is a key pressed while a question waits for its answer.
func (w *window) questionKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "enter":
		w.answer(strings.TrimSpace(w.composer.Value()), nil)
		w.refresh()
		return nil
	case "esc":
		w.answer("", ErrQuestionClosed)
		w.refresh()
		return nil
	case "pgup", "pgdown":
		var cmd tea.Cmd
		w.viewport, cmd = w.viewport.Update(msg)
		return cmd
	}
	var cmd tea.Cmd
	w.composer, cmd = w.composer.Update(msg)
	return cmd
}

// interrupt cancels the running turn or command, and closes a question
// the turn waits on.
func (w *window) interrupt() {
	switch w.state {
	case windowTurn, windowLeaving:
		w.answer("", ErrQuestionClosed)
		w.cancel()
		w.cancelling, w.state, w.activity = true, windowTurn, "cancelling"
	case windowBusy:
		w.cancel()
	}
}

func (w *window) leave() tea.Cmd {
	switch w.state {
	case windowTurn:
		w.state, w.activity = windowLeaving, "a turn is running: leave anyway? y/n"
		return nil
	case windowLeaving:
		return nil
	}
	return tea.Quit
}

func (w *window) consentKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "y", "Y":
		w.consent.Agree()
		if w.pending != "" {
			return w.startTurn()
		}
		w.idle()
		w.refresh()
		return nil
	case "n", "N", "esc":
		if w.pending != "" || len(w.sent) == 0 {
			w.ended = "Nothing was sent."
		}
		return tea.Quit
	case "pgup", "pgdown", "up", "down":
		var cmd tea.Cmd
		w.viewport, cmd = w.viewport.Update(msg)
		return cmd
	}
	return nil
}

func (w *window) transcriptKey(msg tea.KeyMsg) {
	switch msg.String() {
	case "up", "k":
		w.selectCall(-1)
	case "down", "j":
		w.selectCall(1)
	case "enter", " ":
		if w.selected >= 0 {
			w.entries[w.selected].expanded = !w.entries[w.selected].expanded
			w.refresh()
		}
	case "esc":
		w.transcriptKeys = false
		w.selectCall(0)
	}
}

// selectCall moves the selection step calls away, to the newest when none
// is selected, or clears it when the transcript does not have the keys.
func (w *window) selectCall(step int) {
	if !w.transcriptKeys {
		w.selected = -1
		w.refresh()
		return
	}
	var calls []int
	for i, item := range w.entries {
		if item.kind == entryCall {
			calls = append(calls, i)
		}
	}
	if len(calls) == 0 {
		w.selected = -1
		w.refresh()
		return
	}
	at := len(calls) - 1
	for i, index := range calls {
		if index == w.selected {
			at = min(max(i+step, 0), len(calls)-1)
		}
	}
	w.selected = calls[at]
	w.refresh()
	w.scrollTo(w.selected)
}

func (w *window) composerKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "enter":
		return w.submit()
	case "up":
		if w.recalling() && w.recall > 0 {
			w.recall--
			w.composer.SetValue(w.sent[w.recall])
			return nil
		}
	case "down":
		if w.recalling() && w.recall < len(w.sent) {
			w.recall++
			if w.recall == len(w.sent) {
				w.composer.Reset()
			} else {
				w.composer.SetValue(w.sent[w.recall])
			}
			return nil
		}
	}
	var cmd tea.Cmd
	w.composer, cmd = w.composer.Update(msg)
	return cmd
}

// recalling reports whether up and down go through the lines sent: the
// composer is empty, or holds the one they recalled.
func (w *window) recalling() bool {
	value := w.composer.Value()
	return value == "" || w.recall < len(w.sent) && value == w.sent[w.recall]
}

// submit sends the composer's text, or runs the command it is. Once the
// session has ended only the commands that still run do.
func (w *window) submit() tea.Cmd {
	text := strings.TrimSpace(w.composer.Value())
	if text == "" || w.state != windowIdle && w.state != windowEnded {
		return nil
	}
	name, arg, isCommand := parseCommand(text)
	w.sent = append(w.sent, text)
	w.recall = len(w.sent)
	w.composer.Reset()
	if w.state == windowEnded && !w.runsAfterEnd(name, isCommand) {
		w.notice("The chat has ended; the commands that still work are " + afterEnd(w.session.Commands()) + ".")
		w.refresh()
		return nil
	}
	if isCommand {
		return w.command(name, arg)
	}
	w.pending = text
	w.add(&entry{kind: entryYou, text: text})
	w.refresh()
	return w.askConsent()
}

// runsAfterEnd reports whether the command name, if the text is one, still
// runs once the session has ended.
func (w *window) runsAfterEnd(name string, isCommand bool) bool {
	if !isCommand {
		return false
	}
	switch name {
	case "/exit", "/quit", "/help":
		return true
	}
	command := findCommand(w.session.Commands(), name)
	return command != nil && command.AfterEnd
}

func (w *window) command(name, arg string) tea.Cmd {
	switch name {
	case "/exit", "/quit":
		return tea.Quit
	case "/help":
		w.add(&entry{kind: entryBlock, text: helpText(w.session.Commands())})
		w.refresh()
		return nil
	}
	command := findCommand(w.session.Commands(), name)
	if command == nil {
		w.notice("No command " + termsafe.Line(name) + ": /help lists them.")
		w.refresh()
		return nil
	}
	ctx, cancel := context.WithCancel(w.ctx)
	w.cancel, w.state, w.activity = cancel, windowBusy, "running "+termsafe.Line(name)+" · ctrl+c: cancel"
	return func() tea.Msg {
		w.events <- commandDoneMsg{text: command.Run(ctx, arg)}
		return nil
	}
}

func (w *window) tooSmall() bool {
	return w.width > 0 && w.height > 0 && (w.width < minWidth || w.height < minHeight)
}

// layout sizes the transcript and the composer to the window.
func (w *window) layout() {
	w.viewport.Width = max(w.width, minWidth)
	w.viewport.Height = max(w.height-chrome, minHeight-chrome)
	w.composer.SetWidth(max(w.width, minWidth))
	w.refresh()
}

// refresh renders the transcript, or the consent, into the viewport,
// keeping to the end when it was there.
func (w *window) refresh() {
	atEnd := w.viewport.AtBottom()
	w.viewport.SetContent(w.body())
	if atEnd && w.state != windowConsent {
		w.viewport.GotoBottom()
	}
}
