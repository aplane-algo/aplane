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
	// Send runs one turn with the person's text, telling observe of it as
	// it goes. It returns ErrConsentNeeded, sending nothing, when the person
	// must agree again first; any other error ends the session as failed.
	Send(ctx context.Context, text string, observe func(modelask.Event)) (*Turn, error)
	// Header is the window's header: its left side, and its right.
	Header() (left, right string)
	// StatusLine is what the status line shows of the session beside the
	// window's own state, with turnCost the charges of the running turn so
	// far.
	StatusLine(turnCost uint64) string
	// Call is a tool call as it is shown; finished is nil while it runs.
	Call(started modelask.CallStarted, finished *modelask.CallFinished) CallView
	// Commands are the host's commands, beside /help and /exit.
	Commands() []Command
}

// ErrConsentNeeded is a turn that was not sent, since the person must
// agree to the session's settings again.
var ErrConsentNeeded = errors.New("agree to the chat's settings first")

// Consent is what the person agrees to. Text is the host's, escaped.
type Consent struct {
	Text string
	// Agree records that the person agreed.
	Agree func()
}

// Turn is how a turn ended. Its text is the host's, escaped.
type Turn struct {
	// Notices are shown after the turn: why it ended without an answer,
	// what it cost.
	Notices []string
	// Ended is why the session ended with the turn, or empty when it goes
	// on.
	Ended string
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
const builtinUsage = `/help  these commands
/exit  leave (or exit, or ctrl+d)`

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
