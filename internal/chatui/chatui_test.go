// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// hostile is text a node or a model might send to take over the terminal:
// it sets the title, clears the screen and moves the cursor.
const hostile = "evil\x1b]0;owned\x07\x1b[2J\x1b[H\u202edone"

// fakeSession is a host whose turns run their scripts in order.
type fakeSession struct {
	t      *testing.T
	mu     sync.Mutex
	agreed bool
	asked  int
	turns  []func(ctx context.Context, observe func(modelask.Event)) (*Turn, error)
	sent   []string
	ran    []string
	status string
	// cleared counts the calls of Clear.
	cleared int
	header  [2]string
	// io is the running turn's, for a turn that asks the person.
	io TurnIO
	// unescaped makes Call break its contract, showing a tool's name as the
	// model sent it.
	unescaped bool
}

func (f *fakeSession) Consent(context.Context) (*Consent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.agreed {
		return nil, nil
	}
	f.asked++
	return &Consent{Text: "CONSENT: what leaves the machine", Agree: func() { f.agreed = true }}, nil
}

// Send refuses, as a host does, a turn the person did not agree to.
func (f *fakeSession) Send(ctx context.Context, text string, io TurnIO) (*Turn, error) {
	f.mu.Lock()
	f.io = io
	if !f.agreed {
		f.mu.Unlock()
		f.t.Errorf("Send(%q) without consent", text)
		return nil, ErrConsentNeeded
	}
	f.sent = append(f.sent, text)
	turn := f.turns[0]
	f.turns = f.turns[1:]
	f.mu.Unlock()
	return turn(ctx, io.Observe)
}

func (f *fakeSession) Header() (string, string) { return f.header[0], f.header[1] }

func (f *fakeSession) Clear() { f.cleared++ }

func (f *fakeSession) StatusLine() string {
	return f.status
}

func (f *fakeSession) Call(started modelask.CallStarted, finished *modelask.CallFinished) CallView {
	if f.unescaped {
		return CallView{Line: started.Name, Outcome: "done", Detail: started.Name}
	}
	name := termsafe.Line(started.Name)
	view := CallView{Line: name}
	if finished != nil {
		view.Outcome, view.Detail = "done", "DETAIL of "+name
	}
	return view
}

func (f *fakeSession) Commands() []Command {
	return []Command{{Name: "/where", Usage: "/where  where it stands", Run: func(_ context.Context, arg string) string {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.ran = append(f.ran, arg)
		return "STANDS " + arg
	}}, {Name: "/keep", Usage: "/keep  keep the conversation", AfterEnd: true, Run: func(context.Context, string) string {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.ran = append(f.ran, "/keep")
		return "KEPT"
	}}}
}

// answers is a turn in which the model says text, after calling each of
// tools.
func answers(text string, tools ...string) func(context.Context, func(modelask.Event)) (*Turn, error) {
	return func(_ context.Context, observe func(modelask.Event)) (*Turn, error) {
		observe(modelask.RoundStarted{Round: 1})
		for i, tool := range tools {
			id := tool + string(rune('a'+i))
			observe(modelask.CallStarted{ID: id, Name: tool})
			observe(modelask.CallFinished{ID: id, Name: tool, Result: "{}"})
		}
		observe(modelask.Said{Text: text, Answer: true})
		return &Turn{Notices: []string{"NOTICE after the turn"}}, nil
	}
}

// pump runs the window as bubbletea would, each command on its own
// goroutine, until until holds; it fails the test after a few seconds.
type pump struct {
	t    *testing.T
	w    *window
	msgs chan tea.Msg
	quit bool
}

func newPump(t *testing.T, session Session, width, height int) *pump {
	t.Helper()
	p := &pump{t: t, w: newWindow(t.Context(), session), msgs: make(chan tea.Msg, 64)}
	p.update(tea.WindowSizeMsg{Width: width, Height: height})
	p.run(p.w.Init())
	return p
}

func (p *pump) run(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	go func() {
		select {
		case p.msgs <- cmd():
		case <-p.t.Context().Done():
		}
	}()
}

func (p *pump) update(msg tea.Msg) {
	switch msg := msg.(type) {
	case nil:
		return
	case tea.BatchMsg:
		for _, cmd := range msg {
			p.run(cmd)
		}
		return
	case tea.QuitMsg:
		p.quit = true
		return
	}
	_, cmd := p.w.Update(msg)
	p.run(cmd)
}

func (p *pump) until(what string, done func() bool) {
	p.t.Helper()
	deadline := time.After(5 * time.Second)
	for !done() {
		select {
		case msg := <-p.msgs:
			p.update(msg)
		case <-deadline:
			p.t.Fatalf("waited for %s; the screen:\n%s", what, p.w.View())
		}
	}
}

func (p *pump) keys(keys ...tea.KeyMsg) {
	for _, key := range keys {
		p.update(key)
	}
}

func (p *pump) typed(text string) {
	p.update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)})
}

var (
	enter = tea.KeyMsg{Type: tea.KeyEnter}
	tab   = tea.KeyMsg{Type: tea.KeyTab}
	up    = tea.KeyMsg{Type: tea.KeyUp}
	pgUp  = tea.KeyMsg{Type: tea.KeyPgUp}
	yes   = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")}
	no    = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("n")}
)

func (p *pump) idle() bool { return p.w.state == windowIdle }

// settle pumps until what the window asks has been shown long enough to
// take keys.
func (p *pump) settle() {
	p.t.Helper()
	p.until("the question to settle", func() bool { return p.w.settled })
}

// answer picks key's answer to the yes-or-no question the window asks,
// then gives it with enter, each once what it answers has been shown.
func (p *pump) answer(key tea.KeyMsg) {
	p.t.Helper()
	p.settle()
	p.keys(key)
	p.settle()
	p.keys(enter)
}

// agreed is a window whose consent the person gave.
func agreed(t *testing.T, session *fakeSession, width, height int) *pump {
	t.Helper()
	p := newPump(t, session, width, height)
	p.until("the consent", func() bool { return p.w.state == windowConsent })
	p.answer(yes)
	p.until("the window to wait", p.idle)
	return p
}

var sgr = regexp.MustCompile("\x1b\\[[0-9;:]*m")

// requireFits fails unless screen is height lines of at most width cells,
// with no control sequence but SGR.
func requireFits(t *testing.T, screen string, width, height int) {
	t.Helper()
	lines := strings.Split(screen, "\n")
	if len(lines) != height {
		t.Errorf("the screen has %d lines, want %d:\n%s", len(lines), height, screen)
	}
	for i, line := range lines {
		if got := lipgloss.Width(line); got > width {
			t.Errorf("line %d is %d cells wide, want at most %d: %q", i, got, width, line)
		}
	}
	if plain := sgr.ReplaceAllString(screen, ""); strings.ContainsAny(plain, "\x1b\x07\u202e") {
		t.Errorf("the screen holds a control character:\n%q", plain)
	}
}

// The consent comes first: nothing is sent until the person agrees, and
// the message they typed is sent once they do.
func TestWindowAsksForConsentFirst(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers("Hello.")}}
	p := newPump(t, session, 80, 24)
	p.until("the consent", func() bool { return p.w.state == windowConsent })
	screen := p.w.View()
	if !strings.Contains(screen, "CONSENT: what leaves the machine") || !strings.Contains(screen, "y, then enter: allow this chat") {
		t.Fatalf("the consent screen:\n%s", screen)
	}
	requireFits(t, screen, 80, 24)
	p.answer(yes)
	p.until("the window to wait", p.idle)

	p.typed("Hello?")
	p.keys(enter)
	p.until("the answer", func() bool { return p.idle() && len(session.sent) == 1 })
	screen = p.w.View()
	for _, want := range []string{"you", "Hello?", "model", "Hello.", "NOTICE after the turn"} {
		if !strings.Contains(screen, want) {
			t.Errorf("the screen lacks %q:\n%s", want, screen)
		}
	}
	if session.asked != 1 {
		t.Errorf("asked for consent %d times, want once", session.asked)
	}
}

// Declining the consent leaves, sending nothing.
func TestWindowLeavesWhenTheConsentIsDeclined(t *testing.T) {
	session := &fakeSession{t: t}
	p := newPump(t, session, 80, 24)
	p.until("the consent", func() bool { return p.w.state == windowConsent })
	p.answer(no)
	p.until("the window to close", func() bool { return p.quit })
	if p.w.ended != "Nothing was sent." || len(session.sent) != 0 {
		t.Fatalf("ended %q after sending %q", p.w.ended, session.sent)
	}
}

// The window lays out at 80x24 and larger, and below that says it is too
// small.
func TestWindowFitsItsFloor(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {120, 40}} {
		session := &fakeSession{t: t, header: [2]string{"signer ok · cosigner ok", "provider · model · TEE required"}, status: "context 3%",
			turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers(strings.Repeat("A long answer that wraps. ", 12), "reference")}}
		p := agreed(t, session, size[0], size[1])
		p.typed("Hello?")
		p.keys(enter)
		p.until("the answer", func() bool { return p.idle() && len(session.sent) == 1 })
		screen := p.w.View()
		requireFits(t, screen, size[0], size[1])
		for _, want := range []string{"signer ok", "TEE required", "context 3%", "reference"} {
			if !strings.Contains(screen, want) {
				t.Errorf("%dx%d: the screen lacks %q:\n%s", size[0], size[1], want, screen)
			}
		}
	}
	p := newPump(t, &fakeSession{t: t}, 79, 24)
	if screen := p.w.View(); !strings.Contains(screen, "Window too small") || strings.Count(screen, "\n") >= 24 {
		t.Fatalf("79x24:\n%s", screen)
	}
}

// Page up scrolls the transcript back; the window follows the end while it
// is there.
func TestWindowScrolls(t *testing.T) {
	session := &fakeSession{t: t}
	for range 6 {
		session.turns = append(session.turns, answers(strings.Repeat("line\n", 8)))
	}
	p := agreed(t, session, 80, 24)
	for i := range 6 {
		p.typed("next")
		p.keys(enter)
		p.until("the answer", func() bool { return p.idle() && len(session.sent) == i+1 })
	}
	if !p.w.viewport.AtBottom() {
		t.Fatal("the transcript did not follow its end")
	}
	bottom := p.w.viewport.YOffset
	p.keys(pgUp)
	if p.w.viewport.YOffset >= bottom {
		t.Fatalf("page up left the offset at %d, from %d", p.w.viewport.YOffset, bottom)
	}
}

// Tab gives the transcript the keys; enter shows a call whole, and again
// hides it.
func TestWindowExpandsACall(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers("Done.", "execute", "reference")}}
	p := agreed(t, session, 80, 24)
	p.typed("Plan it.")
	p.keys(enter)
	p.until("the answer", func() bool { return p.idle() && len(session.sent) == 1 })
	if strings.Contains(p.w.View(), "DETAIL") {
		t.Fatal("a call is shown whole before it is expanded")
	}
	p.keys(tab, up, enter)
	screen := p.w.View()
	if !strings.Contains(screen, "DETAIL of execute") || strings.Contains(screen, "DETAIL of reference") {
		t.Fatalf("expanding the first call:\n%s", screen)
	}
	requireFits(t, screen, 80, 24)
	p.keys(enter)
	if strings.Contains(p.w.View(), "DETAIL") {
		t.Fatal("enter again did not hide the call")
	}
	// Back in the composer, typing reaches it.
	p.keys(tab)
	p.typed("x")
	if p.w.composer.Value() != "x" {
		t.Fatalf("the composer holds %q after tab back", p.w.composer.Value())
	}
}

// Alt+enter starts a new line, enter sends, and up recalls what was sent.
func TestWindowComposer(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers("One."), answers("Two.")}}
	p := agreed(t, session, 80, 24)
	p.typed("first")
	p.keys(tea.KeyMsg{Type: tea.KeyEnter, Alt: true})
	p.typed("second")
	p.keys(enter)
	p.until("the answer", func() bool { return p.idle() && len(session.sent) == 1 })
	if session.sent[0] != "first\nsecond" || p.w.composer.Value() != "" {
		t.Fatalf("sent %q, the composer holds %q", session.sent, p.w.composer.Value())
	}
	p.keys(up)
	if p.w.composer.Value() != "first\nsecond" {
		t.Fatalf("up recalled %q", p.w.composer.Value())
	}
	p.keys(enter)
	p.until("the second answer", func() bool { return p.idle() && len(session.sent) == 2 })

	// A command is the host's, and is not sent.
	p.typed("/where pay.js")
	p.keys(enter)
	p.until("the command", func() bool { return p.idle() && len(session.ran) == 1 })
	if !strings.Contains(p.w.View(), "STANDS pay.js") || len(session.sent) != 2 {
		t.Fatalf("the command ran %q and the screen:\n%s", session.ran, p.w.View())
	}
	p.typed("/help")
	p.keys(enter)
	if screen := p.w.View(); !strings.Contains(screen, "/where  where it stands") || !strings.Contains(screen, "/exit") {
		t.Fatalf("/help:\n%s", screen)
	}
}

// Ctrl-C cancels the running turn and the session goes on; ctrl-d during a
// turn asks first.
func TestWindowCancelsATurn(t *testing.T) {
	started := make(chan struct{})
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
			close(started)
			<-ctx.Done()
			return &Turn{Notices: []string{"Turn cancelled."}}, nil
		},
	}}
	p := agreed(t, session, 80, 24)
	p.typed("Wait.")
	p.keys(enter)
	p.until("the turn to start", func() bool {
		select {
		case <-started:
			return true
		default:
			return false
		}
	})
	p.keys(tea.KeyMsg{Type: tea.KeyCtrlD})
	if p.w.state != windowLeaving {
		t.Fatalf("ctrl+d during a turn: state %d, want it to ask", p.w.state)
	}
	p.answer(no)
	p.keys(tea.KeyMsg{Type: tea.KeyCtrlC})
	p.until("the cancel", p.idle)
	if p.quit || !strings.Contains(p.w.View(), "Turn cancelled.") {
		t.Fatalf("after ctrl+c, quit %t, the screen:\n%s", p.quit, p.w.View())
	}
}

// What the model and the host's results say cannot reach the terminal as
// control sequences.
func TestWindowEscapesWhatTheModelWrote(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers(hostile, hostile)}}
	p := agreed(t, session, 80, 24)
	p.typed(hostile)
	p.keys(enter)
	p.until("the answer", func() bool { return p.idle() && len(session.sent) == 1 })
	p.keys(tab, enter)
	screen := p.w.View()
	requireFits(t, screen, 80, 24)
	if !strings.Contains(screen, `evil\x1b]0;owned\a`) {
		t.Fatalf("the hostile text is not shown escaped:\n%s", screen)
	}

	// A host that forgets to escape its text still cannot reach the
	// terminal: the screen is escaped as a whole last.
	session = &fakeSession{t: t, unescaped: true, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers("Done.", hostile)}}
	p = agreed(t, session, 80, 24)
	p.typed("Go.")
	p.keys(enter)
	p.until("the answer", func() bool { return p.idle() && len(session.sent) == 1 })
	p.keys(tab, enter)
	if plain := sgr.ReplaceAllString(p.w.View(), ""); strings.ContainsAny(plain, "\x1b\x07\u202e") {
		t.Fatalf("the screen holds a control character:\n%q", plain)
	}
}

// /clear empties the transcript and has the session forget the
// conversation, and the chat goes on with the next message. Once the
// session has failed it does not run.
func TestWindowClears(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){
		answers("FIRST ANSWER", "lookup"), answers("SECOND ANSWER"),
		func(context.Context, func(modelask.Event)) (*Turn, error) {
			return nil, errors.New("the provider failed")
		},
	}}
	p := agreed(t, session, 80, 24)
	p.typed("First.")
	p.keys(enter)
	p.until("the first answer", func() bool { return p.idle() && strings.Contains(p.w.body(), "FIRST ANSWER") })
	p.typed("/clear")
	p.keys(enter)
	if screen := p.w.View(); session.cleared != 1 || strings.Contains(screen, "First.") || strings.Contains(screen, "FIRST ANSWER") ||
		!strings.Contains(screen, "The chat was cleared") {
		t.Fatalf("after /clear the session was cleared %d times and the window shows:\n%s", session.cleared, screen)
	}
	p.typed("Second.")
	p.keys(enter)
	p.until("the second answer", func() bool { return p.idle() && strings.Contains(p.w.body(), "SECOND ANSWER") })
	p.typed("Third.")
	p.keys(enter)
	p.until("the end", func() bool { return p.w.state == windowEnded })
	p.typed("/clear")
	p.keys(enter)
	if session.cleared != 1 || !strings.Contains(p.w.body(), "SECOND ANSWER") {
		t.Fatal("/clear ran after the session failed")
	}
}

// Once the session ends, the window stays, and the person can still run
// the commands that do, to save it; nothing else runs. A failure is not
// printed twice: RunWindow returns it for the caller to print.
func TestWindowSavesAfterTheSessionEnds(t *testing.T) {
	failure := errors.New("the provider failed")
	for name, turn := range map[string]func(context.Context, func(modelask.Event)) (*Turn, error){
		"a failure": func(context.Context, func(modelask.Event)) (*Turn, error) { return nil, failure },
	} {
		t.Run(name, func(t *testing.T) {
			session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){turn}}
			p := agreed(t, session, 80, 24)
			p.typed("Go.")
			p.keys(enter)
			p.until("the end", func() bool { return p.w.state == windowEnded })
			if screen := p.w.View(); !strings.Contains(screen, "the chat has ended · /keep, /exit · ctrl+d: leave") || !strings.Contains(screen, "> ") {
				t.Fatalf("the ended screen offers no command:\n%s", screen)
			}
			p.typed("/where x")
			p.keys(enter)
			p.typed("/keep")
			p.keys(enter)
			p.until("the command", func() bool { return p.w.state == windowEnded && strings.Contains(p.w.body(), "KEPT") })
			if !slices.Equal(session.ran, []string{"/keep"}) || p.quit {
				t.Fatalf("ran %q, quit %t, want /keep alone run and the window kept", session.ran, p.quit)
			}
			p.typed("/exit")
			p.keys(enter)
			var out strings.Builder
			err := p.w.finish(&out)
			if name == "a failure" && (!errors.Is(err, failure) || out.Len() != 0) {
				t.Fatalf("finish() = %v, printed %q, want the failure returned only", err, out.String())
			}
		})
	}
}

// While the window asks whether to leave, or cancels a turn, the turn's
// events do not overwrite what the status line says.
func TestWindowKeepsTheLeavePromptWhileATurnRuns(t *testing.T) {
	release := make(chan struct{})
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
			<-release
			observe(modelask.CallStarted{ID: "1", Name: "execute"})
			observe(modelask.RoundStarted{Round: 2})
			<-ctx.Done()
			return &Turn{}, nil
		},
	}}
	p := agreed(t, session, 80, 24)
	p.typed("Wait.")
	p.keys(enter)
	p.until("the turn", func() bool { return p.w.state == windowTurn })
	p.keys(tea.KeyMsg{Type: tea.KeyCtrlD})
	close(release)
	p.until("the call", func() bool { return len(p.w.entries) > 1 && p.w.entries[len(p.w.entries)-1].kind == entryCall })
	time.Sleep(50 * time.Millisecond)
	p.until("the events", func() bool { return len(p.msgs) == 0 })
	if status := p.w.statusLine(80); p.w.state != windowLeaving || !strings.Contains(status, "leave while a turn runs?") {
		t.Fatalf("state %d, status %q, want the prompt kept", p.w.state, status)
	}
	p.answer(no)
	p.keys(tea.KeyMsg{Type: tea.KeyCtrlC})
	if p.w.activity != "cancelling" {
		t.Fatalf("status %q, want cancelling", p.w.activity)
	}
	p.until("the cancel", p.idle)
}

// A turn refused for consent asks again, and sends the message once the
// person agrees.
func TestWindowAsksAgainWhenTheSettingsChange(t *testing.T) {
	session := &fakeSession{t: t}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(context.Context, func(modelask.Event)) (*Turn, error) {
			session.mu.Lock()
			defer session.mu.Unlock()
			session.agreed = false
			return nil, ErrConsentNeeded
		},
		answers("Hello."),
	}
	p := agreed(t, session, 80, 24)
	p.typed("Hello?")
	p.keys(enter)
	p.until("the consent again", func() bool { return p.w.state == windowConsent })
	p.answer(yes)
	p.until("the answer", func() bool { return p.idle() && len(session.sent) == 2 })
	if session.sent[1] != "Hello?" || session.asked != 2 {
		t.Fatalf("sent %q after %d consents", session.sent, session.asked)
	}
}

// The window shows a reply cut off at the output limit, or asking for more
// calls than are left, as a notice.
func TestWindowSaysAReplyWasCutOff(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(_ context.Context, observe func(modelask.Event)) (*Turn, error) {
			observe(modelask.CutOff{Round: 1, Calls: 1})
			observe(modelask.TooManyCalls{Round: 2, Calls: 9, Left: 3})
			observe(modelask.Said{Text: "Done.", Answer: true})
			return &Turn{}, nil
		},
	}}
	p := agreed(t, session, 100, 30)
	p.typed("Write it.")
	p.keys(enter)
	p.until("the turn", p.idle)
	screen := strings.Join(strings.Fields(p.w.View()), " ")
	for _, want := range []string{"so it was not kept and its call did not run", "asked for 9 tool calls with 3 left in the turn"} {
		if !strings.Contains(screen, want) {
			t.Fatalf("the screen lacks %q:\n%s", want, screen)
		}
	}
}

// The model's text is escaped, its Unicode spaces shown as spaces, and a reply
// that was not kept is told with the calls of it that did not run.
func TestTextShownToThePerson(t *testing.T) {
	for got, want := range map[string]string{
		modelText(" 5\u202fALGO\x1b[2J\n"):                         `5 ALGO\x1b[2J`,
		cutOffText(modelask.CutOff{}):                              "so it was not kept. The model",
		cutOffText(modelask.CutOff{Calls: 1}):                      "and its call did not run.",
		cutOffText(modelask.CutOff{Calls: 3}):                      "and none of its 3 calls ran.",
		tooManyCallsText(modelask.TooManyCalls{Calls: 9, Left: 2}): "asked for 9 tool calls with 2 left",
	} {
		if !strings.Contains(got, want) || strings.Contains(got, "\x1b") {
			t.Errorf("%q lacks %q", got, want)
		}
	}
}
