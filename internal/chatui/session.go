// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package chatui is a chat with a model, in a terminal window or line by
// line, over a host's session. It renders the session's events and what
// the host gives it to show; what a turn does, what the person agrees to
// and what each tool call means are the host's.
package chatui

import (
	"context"
	"errors"
	"strings"

	"github.com/aplane-algo/aplane/internal/modelask"
)

// Session is a host's chat, as the window and plain mode drive it. Consent,
// Send and a command's Run each run on a goroutine of their own, one at a
// time; the window calls the rest whenever it draws, while a turn or a
// command runs too, so a host guards what they read.
type Session interface {
	// Consent is what the person must agree to before the next turn, or nil
	// when they have.
	Consent(ctx context.Context) (*Consent, error)
	// Send runs one turn with the person's text, reaching the person
	// through turn as it goes. It returns ErrConsentNeeded, sending
	// nothing, when the person must agree again first; any other error ends
	// the session as failed.
	Send(ctx context.Context, text string, turn TurnIO) (*Turn, error)
	// Header is the window's header: its left side, and its right.
	Header() (left, right string)
	// StatusLine is what the status line shows of the session beside the
	// window's own state.
	StatusLine() string
	// Call is a tool call as it is shown; finished is nil while it runs.
	Call(started modelask.CallStarted, finished *modelask.CallFinished) CallView
	// Commands are the host's commands, beside /clear, /help and /exit.
	Commands() []Command
	// Clear forgets the conversation, so the next message starts a new
	// one. It is called while neither a turn nor a command runs.
	Clear()
}

// ErrConsentNeeded is a turn that was not sent, since the person must
// agree to the session's settings again.
var ErrConsentNeeded = errors.New("agree to the chat's settings first")

// TurnIO is how a running turn reaches the person. Its functions may be
// called from the goroutine that runs the turn, and from others it starts.
type TurnIO struct {
	// Observe is told of the turn's events.
	Observe func(modelask.Event)
	// Ask puts question to the person and blocks until they answer it,
	// returning true for yes and false for no, which Esc answers too. It
	// returns ErrQuestionClosed when the question closes unanswered, as when
	// the turn is cancelled, and ctx's error when ctx ends first.
	Ask func(ctx context.Context, question Question) (bool, error)
	// Activity is what the turn does beside its events, such as waiting
	// for someone, shown on the status line while it runs; empty clears it.
	Activity func(text string)
}

// Question is a yes-or-no question a host puts to the person during a
// turn. Anyone may have written its text: chatui escapes it.
type Question struct {
	// Text is what the person is asked about, shown above the prompt.
	Text string
	// Prompt is the question itself.
	Prompt string
	// FromTop shows a question taller than the window from its beginning, for
	// text to be read in order. Any other is shown from its end.
	FromTop bool
}

var (
	// ErrQuestionClosed is a question closed without an answer: the turn
	// was cancelled or ended, or another question took its place.
	ErrQuestionClosed = errors.New("the question was closed without an answer")
	// ErrNoQuestions is a question put to the person while no turn runs.
	ErrNoQuestions = errors.New("the chat asks a question only during a turn")
)

// Consent is what the person agrees to. Text is the host's, escaped.
type Consent struct {
	Text string
	// Agree records that the person agreed.
	Agree func()
}

// Turn is how a turn ended. Its text is the host's, escaped.
type Turn struct {
	// Notices are shown after the turn: why it ended without an answer.
	Notices []string
}

// CallView is a tool call as it is shown. Its text is the host's, escaped.
type CallView struct {
	// Line names the call and what it acts on; Outcome is how it ended.
	Line, Outcome string
	// Detail is what an expanded call shows: its arguments and result.
	Detail string
	// Steps is what the call's result asks of people, highlighted.
	Steps string
}

// Command is a host's command, typed as a line starting with "/". None
// asks the model.
type Command struct {
	// Name is the command as typed, such as /status.
	Name string
	// Usage is its line in /help.
	Usage string
	// Run runs it with the rest of the line; its text is the host's,
	// escaped. ctx ends when the person cancels it.
	Run func(ctx context.Context, arg string) string
	// AfterEnd is a command that still runs once the session has ended,
	// as saving it does.
	AfterEnd bool
}

// afterEnd names the commands that still run once the session has ended,
// /exit among them.
func afterEnd(commands []Command) string {
	var names []string
	for _, command := range commands {
		if command.AfterEnd {
			names = append(names, command.Name)
		}
	}
	return strings.Join(append(names, "/exit"), ", ")
}

// builtinUsage is /help's lines for the commands chatui runs itself.
const builtinUsage = `/clear  empty the chat and start a new conversation; /save first to keep this one
/help  these commands
/exit  leave (or exit, or ctrl+d)`

// clearedText is what the person is told once /clear has run.
const clearedText = "The chat was cleared. Your next message starts a new conversation."

// helpText is what /help shows.
func helpText(commands []Command) string {
	var b strings.Builder
	for _, command := range commands {
		b.WriteString(command.Usage + "\n")
	}
	return b.String() + builtinUsage
}

// parseCommand is a line the person typed that is a command: its name and
// argument. A bare exit is /exit, as a shell's is.
func parseCommand(line string) (name, arg string, ok bool) {
	if line == "exit" {
		return "/exit", "", true
	}
	if !strings.HasPrefix(line, "/") {
		return "", "", false
	}
	name, arg, _ = strings.Cut(line, " ")
	return name, strings.TrimSpace(arg), true
}

// findCommand is the host's command name, or nil.
func findCommand(commands []Command, name string) *Command {
	for i := range commands {
		if commands[i].Name == name {
			return &commands[i]
		}
	}
	return nil
}
