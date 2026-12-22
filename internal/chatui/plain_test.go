// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/modelask"
)

func runPlain(t *testing.T, session Session, input string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := RunPlain(t.Context(), session, strings.NewReader(input), &out)
	return out.String(), err
}

// Plain mode asks for consent, then prints the model's text, a line for
// each call with what it asks of people, the host's notices and its status
// line, and runs commands without sending them.
func TestPlainTalksLineByLine(t *testing.T) {
	session := &fakeSession{t: t, status: "context 3%", turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers("Hello.\nTwo lines.", "node_status")}}
	out, err := runPlain(t, session, "y\nHello?\n/where deployment.yaml\n/help\n/nothing\n/exit\nnot read\n")
	if err != nil {
		t.Fatalf("RunPlain() = %v", err)
	}
	for _, want := range []string{
		"CONSENT: what leaves the machine\nAllow this chat with these settings? [y/N] > ",
		"  · node_status  done\n    STEP for the operator\n",
		"model  Hello.\n       Two lines.\n",
		"NOTICE after the turn\ncontext 3%\n",
		"STANDS deployment.yaml\n",
		"/where  where it stands\n/keep  keep the conversation\n/help",
		"No command /nothing: /help lists them.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if len(session.sent) != 1 || session.sent[0] != "Hello?" || len(session.ran) != 1 {
		t.Fatalf("sent %q and ran %q, want the message alone sent and the command run", session.sent, session.ran)
	}
}

// exit leaves, as /exit does, and so does the end of the input.
func TestPlainLeaves(t *testing.T) {
	for _, input := range []string{"y\nexit\nHello?\n", "y\n"} {
		session := &fakeSession{t: t}
		if _, err := runPlain(t, session, input); err != nil || len(session.sent) != 0 {
			t.Errorf("input %q: %v, sent %q", input, err, session.sent)
		}
	}
}

// Declining the consent, or giving no answer, sends nothing.
func TestPlainSendsNothingWithoutConsent(t *testing.T) {
	for _, input := range []string{"n\nHello?\n", "", "\n"} {
		session := &fakeSession{t: t}
		out, err := runPlain(t, session, input)
		if err != nil || !strings.Contains(out, "Nothing was sent.") || len(session.sent) != 0 {
			t.Errorf("input %q: %v, sent %q, output %q", input, err, session.sent, out)
		}
	}
}

// A turn refused for consent asks again before the next line; a turn that
// ends the session ends plain mode; a failure is returned.
func TestPlainFollowsTheSession(t *testing.T) {
	session := &fakeSession{t: t}
	session.turns = []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(context.Context, func(modelask.Event)) (*Turn, error) {
			session.agreed = false
			return nil, ErrConsentNeeded
		},
		func(context.Context, func(modelask.Event)) (*Turn, error) { return &Turn{Ended: "ENDED: the cap"}, nil },
	}
	out, err := runPlain(t, session, "y\nOne.\ny\nTwo.\nThree.\n/keep\n")
	if err != nil || session.asked != 2 || len(session.sent) != 2 || len(session.ran) != 0 ||
		!strings.HasSuffix(out, "ENDED: the cap\nThe chat has ended; the commands that still work are /keep, /exit, and anything else leaves: ") {
		t.Fatalf("RunPlain() = %v after %d consents, sent %q, output %q", err, session.asked, session.sent, out)
	}

	failure := errors.New("the provider failed")
	session = &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(context.Context, func(modelask.Event)) (*Turn, error) { return nil, failure },
	}}
	if _, err := runPlain(t, session, "y\nOne.\n"); !errors.Is(err, failure) {
		t.Fatalf("RunPlain() with a failing turn = %v", err)
	}
}

// Once the session ends, plain mode offers once the commands that still
// run, so the person can save it; no other command runs.
func TestPlainOffersToSaveOnceTheSessionEnds(t *testing.T) {
	ends := func(context.Context, func(modelask.Event)) (*Turn, error) { return &Turn{Ended: "ENDED: the cap"}, nil }
	fails := func(context.Context, func(modelask.Event)) (*Turn, error) {
		return nil, errors.New("the provider failed")
	}
	for _, tc := range []struct {
		name, input string
		turn        func(context.Context, func(modelask.Event)) (*Turn, error)
		ran         []string
	}{
		{"saved", "y\nOne.\n/keep\n/keep\n", ends, []string{"/keep"}},
		{"saved after a failure", "y\nOne.\n/keep\n", fails, []string{"/keep"}},
		{"another command", "y\nOne.\n/where x\n", ends, nil},
		{"the end of the input", "y\nOne.\n", ends, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){tc.turn}}
			out, _ := runPlain(t, session, tc.input)
			if !slices.Equal(session.ran, tc.ran) || !strings.Contains(out, "the commands that still work are /keep, /exit") {
				t.Fatalf("ran %q, output %q, want %q run", session.ran, out, tc.ran)
			}
		})
	}
}

// A line longer than a request can carry is skipped, and the session goes
// on.
func TestPlainSkipsALineTooLong(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers("Hello.")}}
	out, err := runPlain(t, session, "y\n"+strings.Repeat("x", maxLine+1)+"\nHello?\n")
	if err != nil || !strings.Contains(out, "so it was not read") || !slices.Equal(session.sent, []string{"Hello?"}) {
		t.Fatalf("RunPlain() = %v, sent %d lines, output %.200q", err, len(session.sent), out)
	}
}

// The model's text is escaped, its Unicode spaces printed as spaces.
func TestPlainEscapesWhatTheModelWrote(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers(hostile + " 5\u202fUSDC")}}
	out, err := runPlain(t, session, "y\nGo.\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out, "\x1b\x07\u202e\u202f") || !strings.Contains(out, `model  evil\x1b]0;owned\a\x1b[2J\x1b[H\u202edone 5 USDC`) {
		t.Fatalf("output %q", out)
	}
}

// A reply cut off at the output limit, or asking for more calls than the
// turn has left, is told to the person, with the calls of it that did not
// run.
func TestPlainSaysAReplyWasCutOff(t *testing.T) {
	session := &fakeSession{t: t, turns: []func(context.Context, func(modelask.Event)) (*Turn, error){
		func(_ context.Context, observe func(modelask.Event)) (*Turn, error) {
			observe(modelask.CutOff{Round: 1, Calls: 2})
			observe(modelask.CutOff{Round: 2})
			observe(modelask.TooManyCalls{Round: 3, Calls: 50, Left: 48})
			observe(modelask.Said{Text: "Done.", Answer: true})
			return &Turn{}, nil
		},
	}}
	out, err := runPlain(t, session, "y\nWrite it.\n/exit\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"The model's reply was cut off at the provider's output limit, so it was not kept and none of its 2 calls ran. The model was asked to write less in one reply.\n",
		"The model's reply was cut off at the provider's output limit, so it was not kept. The model was asked to write less in one reply.\n",
		"The model's reply asked for 50 tool calls with 48 left in the turn, so it was not kept and none of them ran. The model was asked to make fewer.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
}
