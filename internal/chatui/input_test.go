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

// pickAhead writes y and enter together until the window shows y picked
// and settled, each time checking with given that the enter, typed ahead
// of the pick being shown, answered nothing.
func (p *pipeTerminal) pickAhead(given func() bool) {
	p.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mark := p.mark()
		p.write("y\r")
		time.Sleep(3 * dwell / 2)
		if given() {
			p.t.Fatal("y and enter read together answered yes")
		}
		if p.shown(mark, "answer y · enter: give it") {
			return
		}
		if time.Now().After(deadline) {
			p.t.Fatal("the pick was never shown")
		}
	}
}

// Over a real terminal's input, keys typed ahead of a yes-or-no question
// never answer it, the consent's and a turn's alike: y and enter read
// together, a message typed with a y in it, a message's tail, and a paste
// followed by enter. Only y, shown picked, then a separate enter, answers.
func TestKeysTypedAheadAnswerNoQuestion(t *testing.T) {
	got := make(chan reply, 1)
	session := &fakeSession{t: t}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		asking(session, Question{Prompt: "Send anyway? [y/N]: "}, got),
	}
	agreed := func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.agreed
	}
	term := runOverPipes(t, session)

	term.waitFor(0, "allow this chat?")
	term.write("y\r")
	term.pickAhead(agreed)
	mark := term.mark()
	term.write("\r")
	term.waitFor(mark, "waiting for you")
	if !agreed() {
		t.Fatal("y, shown picked, then enter did not agree")
	}

	mark = term.mark()
	term.write("Go.\r")
	term.waitFor(mark, "a question for you below")
	answered := func() bool { return len(got) > 0 }
	for _, ahead := range []string{"y\r", "yes\rsend 5 more", "es please\r", "\x1b[200~y\x1b[201~\r", "\x1b[200~y\x1b[201~", "\r"} {
		term.write(ahead)
		time.Sleep(3 * dwell / 2)
		if answered() {
			t.Fatalf("%q answered the question: %+v", ahead, <-got)
		}
	}
	term.pickAhead(answered)
	term.write("\r")
	select {
	case answer := <-got:
		if answer.err != nil || !answer.yes {
			t.Fatalf("the call got %+v, want yes", answer)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("y, shown picked, then enter did not answer")
	}
}

// Keys that come before a yes-or-no question has been shown for the dwell
// are dropped, not kept for after; so is an enter read with the pick. The
// leave prompt reads keys as every question does.
func TestKeysBeforeAQuestionSettlesAreDropped(t *testing.T) {
	session := &fakeSession{t: t}
	p := newPump(t, session, 80, 24)
	p.until("the consent", func() bool { return p.w.state == windowConsent })
	p.keys(yes, enter)
	if p.w.picked != 0 || p.quit || session.agreed {
		t.Fatalf("keys before the consent settled were kept: picked %q", p.w.picked)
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
	// The end of an older dwell does not settle a newer one.
	p.update(dwellMsg{seq: p.w.dwellSeq - 1})
	if p.w.settled {
		t.Fatal("an older dwell settled the leave prompt")
	}
	p.settle()
	for _, key := range []tea.KeyMsg{{Type: tea.KeyRunes, Runes: []rune("yes")}, {Type: tea.KeyRunes, Runes: []rune("y"), Paste: true}, enter} {
		p.keys(key)
	}
	if p.w.state != windowLeaving || p.w.picked != 0 {
		t.Fatalf("state %d, picked %q, want several runes and a paste to pick nothing", p.w.state, p.w.picked)
	}
	// A key after the pick takes it back, as in "yes" typed a key at a
	// time.
	p.keys(yes)
	p.settle()
	p.keys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("e")}, enter)
	if p.w.state != windowLeaving || p.w.picked != 0 {
		t.Fatalf("state %d, picked %q, want a key after y to take it back", p.w.state, p.w.picked)
	}
	p.keys(yes, enter)
	if p.w.state != windowLeaving || p.w.leaveAfter {
		t.Fatal("an enter read with the pick left")
	}
	p.settle()
	p.keys(enter)
	if !p.w.leaveAfter {
		t.Fatal("y, shown picked, then enter did not leave")
	}
	close(release)
	p.until("the window to close", func() bool { return p.quit })
}
