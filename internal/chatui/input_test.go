// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/modelask"
)

// pipeTerminal is a window run by RunWindow over pipes, fed as a terminal
// feeds it: what is written in one write arrives in one read.
type pipeTerminal struct {
	t      *testing.T
	keys   *os.File
	mu     sync.Mutex
	screen strings.Builder
}

func runOverPipes(t *testing.T, session Session) *pipeTerminal {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	term := &pipeTerminal{t: t, keys: inW}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := outR.Read(buf)
			term.mu.Lock()
			term.screen.Write(buf[:n])
			term.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- RunWindow(ctx, session, inR, outW, io.Discard) }()
	t.Cleanup(func() {
		// Leave as a person does, with ctrl+d: a window killed through
		// its context closes bubbletea's input as its read loop still
		// runs, which the race detector reports.
		_, _ = inW.WriteString("\x04")
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("RunWindow() = %v", err)
			}
		case <-time.After(5 * time.Second):
			cancel()
			<-done
		}
		cancel()
		for _, f := range []*os.File{inR, inW, outR, outW} {
			_ = f.Close()
		}
	})
	return term
}

// mark is where the screen's output has got to.
func (p *pipeTerminal) mark() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.screen.Len()
}

// shown reports whether text was drawn after mark.
func (p *pipeTerminal) shown(mark int, text string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Contains(p.screen.String()[mark:], text)
}

func (p *pipeTerminal) waitFor(mark int, text string) {
	p.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !p.shown(mark, text) {
		if time.Now().After(deadline) {
			p.t.Fatalf("waited for %q to be drawn", text)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (p *pipeTerminal) write(text string) {
	p.t.Helper()
	if _, err := p.keys.WriteString(text); err != nil {
		p.t.Fatal(err)
	}
}

// typeKeys writes keys one at a time, gap apart, as a person types.
func (p *pipeTerminal) typeKeys(keys string, gap time.Duration) {
	p.t.Helper()
	for _, key := range keys {
		p.write(string(key))
		time.Sleep(gap)
	}
}

// requireUnanswered waits a quiet moment and fails if given reports the
// question answered after what was typed.
func (p *pipeTerminal) requireUnanswered(typed string, given func() bool) {
	p.t.Helper()
	time.Sleep(4 * dwell / 3)
	if given() {
		p.t.Fatalf("%q answered the question", typed)
	}
}

// answer answers yes as a person does: after a quiet moment, y alone,
// then, once the window shows it picked, enter. A y that came too soon
// is taken back, and the window waits for quiet again, so it tries again.
func (p *pipeTerminal) answer() {
	p.t.Helper()
	for range 10 {
		time.Sleep(4 * dwell / 3)
		mark := p.mark()
		p.write("y")
		deadline := time.Now().Add(2 * dwell)
		for time.Now().Before(deadline) {
			if p.shown(mark, "y · enter to answer") {
				p.write("\r")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	p.t.Fatal("the window never took y for its answer")
}

// asksAfter is a turn that, inside a call, waits delay, as a call that
// runs a moment does, then asks the person q and sends what came back on
// got, then waits for its context to end.
func asksAfter(session *fakeSession, delay time.Duration, q Question, got chan<- reply) func(context.Context, func(modelask.Event)) (*Turn, error) {
	return func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
		observe(modelask.CallStarted{ID: "1", Name: "execute"})
		time.Sleep(delay)
		session.mu.Lock()
		ask := session.io.Ask
		session.mu.Unlock()
		yes, err := ask(ctx, q)
		got <- reply{yes: yes, err: err}
		observe(modelask.CallFinished{ID: "1", Name: "execute", Result: "{}"})
		return &Turn{}, nil
	}
}

// keyGap is how far apart a person's keys come as they type.
const keyGap = 90 * time.Millisecond

// Over a real terminal's input, a key at a time, keys typed ahead of a
// yes-or-no question never answer it, the consent's and a turn's alike:
// a message typed straight through the question, with a y in it, then
// enter; y and enter together; enter held down; a paste. Only y after a
// quiet moment, then enter once it shows picked, answers.
func TestKeysTypedAheadAnswerNoQuestion(t *testing.T) {
	got := make(chan reply, 1)
	session := &fakeSession{t: t}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		asksAfter(session, dwell, Question{Prompt: "Send anyway? [y/N]: "}, got),
		asksAfter(session, dwell, Question{Prompt: "Send anyway? [y/N]: "}, got),
	}
	agreed := func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.agreed
	}
	term := runOverPipes(t, session)

	term.waitFor(0, "allow this chat?")
	term.typeKeys("you", keyGap)
	term.requireUnanswered("you", agreed)
	term.write("\r")
	term.requireUnanswered("you, then enter", agreed)
	term.write("y\r")
	term.requireUnanswered("y and enter together", agreed)
	mark := term.mark()
	term.answer()
	term.waitFor(mark, "waiting for you")
	if !agreed() {
		t.Fatal("y, then enter once it showed picked, did not agree")
	}

	answered := func() bool { return len(got) > 0 }
	for _, draft := range []string{"ok thank you", "ok send it today"} {
		mark = term.mark()
		term.write("Go.\r")
		// The question comes as the person types the next message.
		term.typeKeys(draft, keyGap)
		if !term.shown(mark, "question below") {
			t.Fatalf("the question was not raised while %q was typed", draft)
		}
		term.requireUnanswered(draft, answered)
		term.write("\r")
		term.requireUnanswered(draft+", then enter", answered)
		for _, ahead := range []string{"y\r", "\r\r\r\r", "\x1b[200~y\x1b[201~", "\x1b[200~y\x1b[201~\r"} {
			term.write(ahead)
			term.requireUnanswered(ahead, answered)
		}
		term.typeKeys("\r\r\r\r\r", 30*time.Millisecond)
		term.requireUnanswered("enter held down", answered)
		term.answer()
		select {
		case answer := <-got:
			if answer.err != nil || !answer.yes {
				t.Fatalf("the call got %+v, want yes", answer)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("y, then enter once it showed picked, did not answer")
		}
		term.waitFor(mark, "waiting for you")
	}
}

// A message typed slowly, each key longer than the dwell after the last,
// does not answer with the y it ends in, whether the question comes before
// that y or before the whole message.
func TestAMessageTypedSlowlyAnswersNoQuestion(t *testing.T) {
	const slow = 2 * dwell
	for _, tt := range []struct {
		name  string
		delay time.Duration
		// ready is what the window shows as the person starts to type.
		ready string
	}{
		{"before the message", 0, "question below"},
		{"before its y", 13 * slow / 4, "calling execute"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := make(chan reply, 1)
			session := &fakeSession{t: t, agreed: true}
			session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
				asksAfter(session, tt.delay, Question{Prompt: "Send anyway? [y/N]: "}, got),
			}
			term := runOverPipes(t, session)
			term.waitFor(0, "waiting for you")
			mark := term.mark()
			term.write("Go.\r")
			term.waitFor(mark, tt.ready)
			term.typeKeys("retry", slow)
			term.waitFor(mark, "question below")
			term.write("\r")
			term.requireUnanswered("retry, then enter", func() bool { return len(got) > 0 })
			term.answer()
			select {
			case answer := <-got:
				if answer.err != nil || !answer.yes {
					t.Fatalf("the call got %+v, want yes", answer)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("y, then enter once it showed picked, did not answer")
			}
		})
	}
}

// The leave prompt reads keys as every question does: "yes" typed a key
// at a time, then enter, does not leave; y alone, then enter, does.
func TestKeysTypedAheadDoNotLeave(t *testing.T) {
	session := &fakeSession{t: t, agreed: true}
	left := make(chan struct{})
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
			<-ctx.Done()
			close(left)
			return &Turn{}, nil
		},
	}
	cancelled := func() bool {
		select {
		case <-left:
			return true
		default:
			return false
		}
	}
	term := runOverPipes(t, session)
	term.waitFor(0, "waiting for you")
	mark := term.mark()
	term.write("Wait.\r")
	term.waitFor(mark, "thinking")
	mark = term.mark()
	term.write("\x04")
	term.waitFor(mark, "leave while a turn runs?")
	term.typeKeys("yes", keyGap)
	term.write("\r")
	term.requireUnanswered("yes, then enter", cancelled)
	term.answer()
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Fatal("y, then enter once it showed picked, did not leave")
	}
}

// Keys that come before a yes-or-no question has settled are dropped and
// start the dwell again, and so does an enter read with the pick. An older
// dwell's end settles nothing.
func TestKeysBeforeAQuestionSettlesAreDropped(t *testing.T) {
	session := &fakeSession{t: t}
	p := newPump(t, session, 80, 24)
	p.until("the consent", func() bool { return p.w.state == windowConsent })
	seq := p.w.dwellSeq
	p.keys(yes, enter)
	if p.w.picked != 0 || p.quit || session.agreed || p.w.dwellSeq != seq+2 {
		t.Fatalf("keys before the consent settled: picked %q, dwell %d, want them dropped and the dwell started again twice", p.w.picked, p.w.dwellSeq-seq)
	}
	p.answer(yes)
	p.until("the window to wait", p.idle)

	release := make(chan struct{})
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
			<-ctx.Done()
			<-release
			return &Turn{}, nil
		},
	}
	p.typed("Wait.")
	p.keys(enter)
	p.until("the turn", func() bool { return p.w.state == windowTurn })
	p.keys(tea.KeyMsg{Type: tea.KeyCtrlD}, yes)
	if p.w.state != windowLeaving || p.w.picked != 0 {
		t.Fatalf("state %d, picked %q, want y before the prompt settled dropped", p.w.state, p.w.picked)
	}
	p.update(dwellMsg{seq: p.w.dwellSeq - 1})
	if p.w.settled {
		t.Fatal("an older dwell settled the leave prompt")
	}
	p.settle()
	for _, key := range []tea.KeyMsg{{Type: tea.KeyRunes, Runes: []rune("yes")}, {Type: tea.KeyRunes, Runes: []rune("y"), Paste: true}, enter} {
		p.keys(key)
		if p.w.picked != 0 || p.w.settled {
			t.Fatalf("%q picked %q or left the prompt settled", key, p.w.picked)
		}
		p.settle()
	}
	// A key after the pick takes it back, as in "yes" typed a key at a
	// time, and so does an enter before the pick has settled.
	p.keys(yes)
	p.settle()
	p.keys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("e")})
	if p.w.picked != 0 {
		t.Fatal("a key after y kept the pick")
	}
	p.settle()
	p.keys(enter)
	if p.w.state != windowLeaving || p.w.leaveAfter {
		t.Fatal("y, another key, then enter left")
	}
	p.settle()
	p.keys(yes)
	p.settle()
	p.keys(tea.KeyMsg{Type: tea.KeyEnter, Alt: true})
	if p.w.picked != 0 || p.w.leaveAfter {
		t.Fatal("alt+enter, a new line in a message, gave the answer")
	}
	p.settle()
	p.keys(yes, enter)
	if p.w.picked != 0 || p.w.leaveAfter {
		t.Fatal("an enter read with the pick left")
	}
	p.answer(yes)
	if !p.w.leaveAfter {
		t.Fatal("y, then enter once it settled, did not leave")
	}
	close(release)
	p.until("the window to close", func() bool { return p.quit })
}
