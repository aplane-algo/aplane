// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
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
	p.keys(yes)
	if p.w.picked != 0 {
		t.Fatal("y alone, before the question settled, picked an answer")
	}
	p.keys(yes, enter)
	if p.w.picked != 0 || len(got) != 0 {
		t.Fatal("keys pressed before the question settled reached it")
	}
	p.settle()
	p.typed("draft? no: ")
	screen := p.w.View()
	requireFits(t, screen, 80, 24)
	for _, want := range []string{"Send 1 ALGO to X", "Send anyway? [y/N]:", `evil\x1b]0;owned\a`, "question below", "y or n, then enter", "esc: no"} {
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

// A question to be read in order opens at its beginning, says how much is below
// it, and once answered the window is back where the turn goes on.
func TestWindowShowsAQuestionFromItsBeginning(t *testing.T) {
	var review strings.Builder
	for i := range 60 {
		fmt.Fprintf(&review, "script line %d.\n", i+1)
	}
	for _, tc := range []struct {
		height    int
		here, not string
	}{{24, "script line 1.", "Apply? [y/N]"}, {100, "Apply? [y/N]", "pgdown"}} {
		got := make(chan reply, 1)
		session := &fakeSession{t: t}
		session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){asking(session, Question{Text: review.String(), Prompt: "Apply? [y/N] ", FromTop: true}, got)}
		p := agreed(t, session, 80, tc.height)
		p.typed("Go.")
		p.keys(enter)
		p.waitForQuestion()
		screen := p.w.View()
		requireFits(t, screen, 80, tc.height)
		if !strings.Contains(screen, "script line 1.") || !strings.Contains(screen, tc.here) || strings.Contains(screen, tc.not) {
			t.Fatalf("at %d lines the question opens as:\n%s", tc.height, screen)
		}
		if tc.height == 24 {
			if !strings.Contains(screen, "pgdown: 47 more lines · y or n, then enter") {
				t.Errorf("the status line does not say there is more:\n%s", screen)
			}
			p.keys(tea.KeyMsg{Type: tea.KeyPgDown})
			if strings.Contains(p.w.View(), "script line 1.") {
				t.Error("pgdown did not move on")
			}
		}
		p.settle()
		p.keys(yes)
		p.settle()
		p.keys(enter)
		if answer := <-got; !answer.yes {
			t.Fatalf("the call got %+v", answer)
		}
		p.until("the turn to end", p.idle)
		if !p.w.viewport.AtBottom() {
			t.Error("the answered question leaves the window scrolled up")
		}
	}
}

// Plain mode asks below what the question is about, escaped, and takes the next
// line as the answer: only y or yes agrees.
func TestPlainAsksAQuestionDuringATurn(t *testing.T) {
	for input, want := range map[string]reply{
		"y": {yes: true}, " YES ": {yes: true}, "n": {}, "": {}, "yes please": {},
	} {
		got := make(chan reply, 1)
		session := &fakeSession{t: t}
		session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
			asking(session, Question{Text: "Send 1 ALGO to X\n" + hostile + "\n", Prompt: "Proceed? [y/N] "}, got), answers("NEXT"),
		}
		out, err := runPlain(t, session, "y\nGo.\n"+input+"\nAnd then?\n")
		if err != nil {
			t.Fatal(err)
		}
		if answer := <-got; answer != want {
			t.Errorf("%q answered %+v, want %+v", input, answer, want)
		}
		if !strings.Contains(out, "Send 1 ALGO to X\n") || strings.Contains(out, hostile) || !strings.Contains(out, "\n\nProceed? [y/N] ") {
			t.Errorf("the question is shown as:\n%s", out)
		}
		if len(session.sent) != 2 || session.sent[1] != "And then?" {
			t.Errorf("sent %q", session.sent)
		}
	}
}

// The end of the input is no answer, and nor is a cancelled turn: the line typed
// after that is the next message, not an answer.
func TestPlainQuestionWithoutAnAnswer(t *testing.T) {
	got := make(chan reply, 1)
	session := &fakeSession{t: t}
	var ended error
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
		turn, err := asking(session, Question{Prompt: "Proceed? [y/N] "}, got)(ctx, observe)
		ended = ctx.Err()
		return turn, err
	}}
	if _, err := runPlain(t, session, "y\nGo.\n"); err != nil {
		t.Fatal(err)
	}
	if ended == nil {
		t.Error("the turn goes on with nobody there")
	}
	if answer := <-got; !errors.Is(answer.err, ErrQuestionClosed) {
		t.Errorf("at the end of the input the call got %+v", answer)
	}

	in, person := io.Pipe()
	p := &plain{in: bufio.NewReader(in), out: io.Discard}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if yes, err := p.ask(ctx, Question{Prompt: "Proceed? [y/N] "}); yes || !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled question = %v, %v", yes, err)
	}
	go func() { _, _ = io.WriteString(person, "The next message.\n") }()
	if line, ok := p.read(); !ok || line != "The next message." {
		t.Errorf("the next line = %q, %v", line, ok)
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

// A question taller than the transcript says, beside its prompt, how much
// of it is out of view and which key shows it, and the status line says
// all it says at 80 columns. The hint does not hold up the answer.
func TestWindowSaysAQuestionGoesOnAbove(t *testing.T) {
	got := make(chan reply, 1)
	lines := make([]string, 30)
	for i := range lines {
		lines[i] = fmt.Sprintf("review line %d", i+1)
	}
	session := &fakeSession{t: t, status: "context 12%"}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		asking(session, Question{Text: strings.Join(lines, "\n"), Prompt: "Proceed with signing and submission? [y/N]: "}, got),
	}
	p := agreed(t, session, 80, 24)
	p.typed("Go.")
	p.keys(enter)
	p.waitForQuestion()
	p.settle()
	screen := p.w.View()
	requireFits(t, screen, 80, 24)
	// 30 lines, a blank, the hint, the prompt and two borders, in a
	// transcript 17 rows high: the last 13 lines show.
	for _, want := range []string{"pgup: 17 more lines above", "review line 18", "review line 30", "Proceed with signing"} {
		if !strings.Contains(screen, want) {
			t.Errorf("the screen lacks %q:\n%s", want, screen)
		}
	}
	for _, picked := range []tea.KeyMsg{{}, yes} {
		if picked.Type == tea.KeyRunes {
			p.keys(picked)
			p.settle()
		}
		if status := p.w.statusLine(80); !strings.HasSuffix(sgr.ReplaceAllString(status, ""), "context 12%") {
			t.Errorf("the status line is cut at 80 columns: %q", status)
		}
	}
	// The hint follows the view, by key and by wheel, in view or not.
	for _, scroll := range []struct {
		msg  tea.Msg
		want string
	}{
		{tea.KeyMsg{Type: tea.KeyUp}, "pgup: 16 more lines above"},
		{tea.MouseMsg{Button: tea.MouseButtonWheelDown, Action: tea.MouseActionPress}, "pgup: 17 more lines above"},
		{tea.MouseMsg{Button: tea.MouseButtonWheelUp, Action: tea.MouseActionPress}, "pgup: 14 more lines above"},
	} {
		p.update(scroll.msg)
		if p.w.asked.hint != scroll.want {
			t.Errorf("after %v the hint is %q, want %q", scroll.msg, p.w.asked.hint, scroll.want)
		}
	}
	p.keys(tea.KeyMsg{Type: tea.KeyPgUp})
	if screen := p.w.View(); !strings.Contains(screen, "review line 1\n") && !strings.Contains(screen, "review line 1 ") {
		t.Errorf("pgup did not show the review's start:\n%s", screen)
	}
	if p.w.asked.hint != "pgdown: 19 more lines below" {
		t.Errorf("hint after pgup = %q", p.w.asked.hint)
	}
	p.keys(enter)
	if answer := <-got; answer.err != nil || !answer.yes {
		t.Fatalf("the call got %+v, want yes: the hint holds nothing up", answer)
	}
}

// The leave prompt's status line, too, says all it says at 80 columns.
func TestWindowLeavePromptFits(t *testing.T) {
	release := make(chan struct{})
	session := &fakeSession{t: t, status: "context 12%", turns: []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(ctx context.Context, observe func(modelask.Event)) (*Turn, error) {
			<-release
			return &Turn{}, nil
		},
	}}
	p := agreed(t, session, 80, 24)
	p.typed("Wait.")
	p.keys(enter)
	p.until("the turn", func() bool { return p.w.state == windowTurn })
	p.keys(tea.KeyMsg{Type: tea.KeyCtrlD})
	p.settle()
	p.keys(yes)
	p.settle()
	if status := sgr.ReplaceAllString(p.w.statusLine(80), ""); !strings.HasSuffix(status, "context 12%") || !strings.Contains(status, "y · enter to answer") {
		t.Errorf("the status line is cut at 80 columns: %q", status)
	}
	close(release)
	p.until("the turn to end", p.idle)
}
