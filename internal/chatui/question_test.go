// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/modelask"
)

// asking is a turn that, inside a call, asks the person q and sends what
// came back on got, then ends.
func asking(session *fakeSession, q Question, got chan<- reply) func(context.Context, func(modelask.Event)) (*Turn, error) {
	return func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
		observe(modelask.CallStarted{ID: "1", Name: "execute"})
		session.mu.Lock()
		ask := session.io.Ask
		session.mu.Unlock()
		yes, err := ask(ctx, q)
		got <- reply{yes: yes, err: err}
		observe(modelask.CallFinished{ID: "1", Name: "execute", Result: "{}"})
		return &Turn{}, nil
	}
}

// waitForQuestion pumps until the window shows a question.
func (p *pump) waitForQuestion() {
	p.t.Helper()
	p.until("the question", func() bool { return p.w.asked != nil })
}

// A question raised during a turn shows below the transcript, escaped,
// with what it is about above its prompt, in place of the composer, which
// keeps its message for after; the answer goes back to the call that
// waits for it.
func TestWindowAsksAQuestionDuringATurn(t *testing.T) {
	got := make(chan reply, 1)
	session := &fakeSession{t: t}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		asking(session, Question{Text: "Send 1 ALGO to X\n" + hostile, Prompt: "Send anyway? [y/N]: " + hostile}, got),
	}
	p := agreed(t, session, 80, 24)
	p.typed("Send it.")
	p.keys(enter)
	p.typed("next")
	p.waitForQuestion()
	p.keys(yes, enter)
	if p.w.picked != 0 || len(got) != 0 {
		t.Fatal("keys pressed before the question settled reached it")
	}
	p.settle()
	p.typed("draft? no: ")
	screen := p.w.View()
	requireFits(t, screen, 80, 24)
	for _, want := range []string{"Send 1 ALGO to X", "Send anyway? [y/N]:", `evil\x1b]0;owned\a`, "a question for you below", "y or n, then enter", "esc: decline"} {
		if !strings.Contains(screen, want) {
			t.Errorf("the screen lacks %q:\n%s", want, screen)
		}
	}
	if strings.Contains(screen, "next") || p.w.composer.Value() != "next" {
		t.Errorf("the composer shows, or lost, its message during the question:\n%s", screen)
	}
	p.answer(yes)
	if answer := <-got; answer.err != nil || !answer.yes {
		t.Fatalf("the call got %+v, want yes", answer)
	}
	p.until("the turn to end", p.idle)
	if p.w.asked != nil || strings.Contains(p.w.View(), "Send anyway?") {
		t.Fatalf("the question stays up after its answer:\n%s", p.w.View())
	}
}

// Esc declines a question, an answer picked or not; ctrl-c closes it and
// cancels the turn. Either way the call that waits is told, and nothing is
// answered yes for the person.
func TestWindowClosesAQuestion(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  tea.KeyMsg
	}{{"esc", tea.KeyMsg{Type: tea.KeyEsc}}, {"ctrl+c", tea.KeyMsg{Type: tea.KeyCtrlC}}} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan reply, 1)
			session := &fakeSession{t: t}
			session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
				asking(session, Question{Prompt: "Proceed? [y/N]: "}, got),
			}
			p := agreed(t, session, 80, 24)
			p.typed("Go.")
			p.keys(enter)
			p.waitForQuestion()
			p.settle()
			p.keys(yes)
			p.settle()
			p.keys(tc.key)
			answer := <-got
			if tc.name == "esc" && answer.err != nil || tc.name != "esc" && !errors.Is(answer.err, ErrQuestionClosed) && !errors.Is(answer.err, context.Canceled) || answer.yes {
				t.Fatalf("the call got %+v, want the question declined, or closed", answer)
			}
			p.until("the turn to end", p.idle)
		})
	}
}

// A question withdrawn by its call, as when the call's context ends, comes
// down.
func TestWindowTakesDownAWithdrawnQuestion(t *testing.T) {
	got := make(chan reply, 1)
	session := &fakeSession{t: t}
	ctx, cancel := context.WithCancel(t.Context())
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(_ context.Context, observe func(modelask.Event)) (*Turn, error) {
			return asking(session, Question{Prompt: "Proceed? [y/N]: "}, got)(ctx, observe)
		},
	}
	p := agreed(t, session, 80, 24)
	p.typed("Go.")
	p.keys(enter)
	p.waitForQuestion()
	cancel()
	if answer := <-got; !errors.Is(answer.err, context.Canceled) {
		t.Fatalf("the call got %+v, want its context's end", answer)
	}
	p.until("the turn to end", p.idle)
	if p.w.asked != nil {
		t.Fatal("a withdrawn question stays up")
	}
}

// What the host says the turn is doing shows on the status line while it
// runs, and goes with the turn.
func TestWindowShowsTheHostsActivity(t *testing.T) {
	release := make(chan struct{})
	session := &fakeSession{t: t}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(_ context.Context, observe func(modelask.Event)) (*Turn, error) {
			observe(modelask.CallStarted{ID: "1", Name: "execute"})
			session.mu.Lock()
			activity := session.io.Activity
			session.mu.Unlock()
			activity("waiting for the signer\x1b[2J")
			<-release
			return &Turn{}, nil
		},
	}
	p := agreed(t, session, 80, 24)
	p.typed("Go.")
	p.keys(enter)
	p.until("the activity", func() bool { return strings.Contains(p.w.View(), "waiting for the signer") })
	requireFits(t, p.w.View(), 80, 24)
	close(release)
	p.until("the turn to end", p.idle)
	if strings.Contains(p.w.View(), "waiting for the signer") {
		t.Fatalf("the host's activity outlives the turn:\n%s", p.w.View())
	}
}

// A chat without the window cannot ask: a question refused there ends the
// call's wait at once.
func TestPlainRefusesQuestions(t *testing.T) {
	got := make(chan reply, 1)
	session := &fakeSession{t: t}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		asking(session, Question{Prompt: "Proceed? [y/N]: "}, got),
	}
	var out strings.Builder
	if err := RunPlain(t.Context(), session, strings.NewReader("y\nGo.\n"), &out); err != nil {
		t.Fatal(err)
	}
	if answer := <-got; !errors.Is(answer.err, ErrNoQuestions) {
		t.Fatalf("the call got %+v, want ErrNoQuestions", answer)
	}
}

// Once the window's context has ended, nothing reads its events again, so
// a turn still running, as one may after a panic, neither waits to be
// shown nor waits for an answer.
func TestATurnOutlivesItsWindow(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	w := newWindow(ctx, &fakeSession{t: t})
	cancel()
	done := make(chan error, 1)
	go func() {
		for range cap(w.events) + 1 {
			w.post(noticeMsg{text: "shown to no one"})
		}
		_, err := w.ask(ctx, Question{Prompt: "Send anyway? [y/N]: "})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ask() = %v, want the context's end", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a turn waited on a window that has gone")
	}
}
