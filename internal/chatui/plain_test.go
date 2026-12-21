// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"bytes"
	"context"
	"errors"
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
	session := &fakeSession{t: t, status: "spent ", turns: []func(context.Context, func(modelask.Event)) (*Turn, error){answers("Hello.\nTwo lines.", "node_status")}}
	out, err := runPlain(t, session, "y\nHello?\n/where deployment.yaml\n/help\n/nothing\n/exit\nnot read\n")
	if err != nil {
		t.Fatalf("RunPlain() = %v", err)
	}
	for _, want := range []string{
		"CONSENT: what leaves the machine\nAllow this chat with these settings? [y/N] > ",
		"  · node_status  done\n    STEP for the operator\n",
		"model  Hello.\n       Two lines.\n",
		"NOTICE after the turn\nspent $$\n",
		"STANDS deployment.yaml\n",
		"/where  where it stands\n/help",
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
	out, err := runPlain(t, session, "y\nOne.\ny\nTwo.\nThree.\n")
	if err != nil || session.asked != 2 || len(session.sent) != 2 || !strings.HasSuffix(out, "ENDED: the cap\n") {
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
