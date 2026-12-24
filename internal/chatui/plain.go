// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package chatui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"unicode"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// maxLine bounds one line the person types: no message longer fits in a
// request.
const maxLine = jsonrpc.MaxCompleteBytes

// plain is a chat line by line: a prompt, the model's text, and a line for
// each tool call. It serves scripts and terminals without the window.
type plain struct {
	session Session
	in      *bufio.Reader
	// line is the read that is under way, if a cancelled question left one: the
	// next line asked for is its.
	line chan typed
	// cancel ends the running turn.
	cancel context.CancelFunc
	out    io.Writer
	sent   bool
	// calls are the running turn's calls by ID.
	calls map[string]modelask.CallStarted
}

// typed is a line the person typed, or the end of their input. A line longer
// than maxLine is over, and has no text.
type typed struct {
	text     string
	over, ok bool
}

// RunPlain runs session line by line, reading the person's lines from in,
// until they leave or the session ends. Ctrl-C cancels a running turn or
// command. It returns the session's failure, or nil.
func RunPlain(ctx context.Context, session Session, in io.Reader, out io.Writer) error {
	p := &plain{session: session, in: bufio.NewReader(in), out: out}
	for {
		agreed, err := p.consented(ctx)
		if err != nil || !agreed {
			p.afterEnd(ctx)
			return err
		}
		p.write("> ")
		line, ok := p.read()
		if !ok {
			p.writeln("")
			return nil
		}
		if line == "" {
			continue
		}
		if name, arg, ok := parseCommand(line); ok {
			if !p.command(ctx, name, arg) {
				return nil
			}
			continue
		}
		if err := p.send(ctx, line); err != nil {
			p.afterEnd(ctx)
			return err
		}
	}
}

// afterEnd offers the person, once, the commands that still run once the
// session has ended, so they can save it before they leave.
func (p *plain) afterEnd(ctx context.Context) {
	if !p.sent {
		return
	}
	p.write("The chat has ended; the commands that still work are " + afterEnd(p.session.Commands()) + ", and anything else leaves: ")
	line, ok := p.read()
	if !ok {
		p.writeln("")
		return
	}
	if name, arg, ok := parseCommand(line); ok {
		if command := findCommand(p.session.Commands(), name); command != nil && command.AfterEnd {
			p.run(ctx, command, arg)
		}
	}
}

func (p *plain) write(text string)   { _, _ = io.WriteString(p.out, text) }
func (p *plain) writeln(text string) { _, _ = fmt.Fprintln(p.out, text) }

// read is the person's next line, trimmed, and false at the end of their
// input. A line longer than maxLine is skipped, and read as empty.
func (p *plain) read() (string, bool) {
	line, _ := p.readUntil(context.Background())
	return line.text, line.ok
}

// readUntil is read, and gives up with ctx's error when ctx ends first.
func (p *plain) readUntil(ctx context.Context) (typed, error) {
	if p.line == nil {
		line := make(chan typed, 1)
		p.line = line
		go func() { line <- p.scan() }()
	}
	select {
	case line := <-p.line:
		p.line = nil
		if line.over {
			p.writeln(fmt.Sprintf("That line is over the %d KiB a request may carry, so it was not read.", maxLine>>10))
		}
		return line, nil
	case <-ctx.Done():
		return typed{}, ctx.Err()
	}
}

// ask puts a question of the running turn, and only y or yes agrees. The end of
// the input ends the turn too: nobody is there to answer the next.
func (p *plain) ask(ctx context.Context, question Question) (bool, error) {
	if text := strings.TrimRight(termsafe.Lines(question.Text), "\n"); text != "" {
		p.writeln(text + "\n")
	}
	p.write(termsafe.Line(question.Prompt))
	line, err := p.readUntil(ctx)
	switch {
	case err != nil:
		p.writeln("")
		return false, err
	case !line.ok:
		p.cancel()
		return false, ErrQuestionClosed
	}
	return agrees(line.text), nil
}

func agrees(answer string) bool {
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}

func (p *plain) scan() typed {
	var line []byte
	over := false
	for {
		chunk, err := p.in.ReadSlice('\n')
		if !over {
			line = append(line, chunk...)
			if over = len(line) > maxLine; over {
				line = nil
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && len(line) == 0 && !over {
			return typed{}
		}
		break
	}
	return typed{text: strings.TrimSpace(string(line)), over: over, ok: true}
}

// consented asks the person to agree when the session needs it, and
// reports whether they have.
func (p *plain) consented(ctx context.Context) (bool, error) {
	consent, err := p.session.Consent(ctx)
	if err != nil || consent == nil {
		return err == nil, err
	}
	p.writeln(consent.Text)
	p.write("Allow this chat with these settings? [y/N] ")
	answer, ok := p.read()
	if !ok || !agrees(answer) {
		p.writeln("Nothing was sent.")
		return false, nil
	}
	consent.Agree()
	return true, nil
}

// command runs a command, and reports whether the session goes on.
func (p *plain) command(ctx context.Context, name, arg string) bool {
	switch name {
	case "/exit", "/quit":
		return false
	case "/clear":
		p.session.Clear()
		p.writeln(clearedText)
		return true
	case "/help":
		p.writeln(helpText(p.session.Commands()))
		return true
	}
	command := findCommand(p.session.Commands(), name)
	if command == nil {
		p.writeln("No command " + termsafe.Line(name) + ": /help lists them.")
		return true
	}
	p.run(ctx, command, arg)
	return true
}

// run runs a host's command, which Ctrl-C cancels.
func (p *plain) run(ctx context.Context, command *Command, arg string) {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	p.writeln(command.Run(ctx, arg))
}

// send runs one turn, and returns the failure that ends the session.
func (p *plain) send(ctx context.Context, line string) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	p.cancel = stop
	p.calls, p.sent = map[string]modelask.CallStarted{}, true
	turn, err := p.session.Send(ctx, line, TurnIO{Observe: p.observe, Activity: func(string) {}, Ask: p.ask})
	if errors.Is(err, ErrConsentNeeded) {
		p.writeln("The chat's settings changed before the message was sent. Agree to them, then type it again.")
		return nil
	}
	if err != nil {
		return err
	}
	for _, notice := range turn.Notices {
		p.writeln(notice)
	}
	if status := p.session.StatusLine(); status != "" {
		p.writeln(status)
	}
	return nil
}

func (p *plain) observe(event modelask.Event) {
	switch e := event.(type) {
	case modelask.Said:
		p.writeln("model  " + strings.ReplaceAll(modelText(e.Text), "\n", "\n       "))
	case modelask.CutOff:
		p.writeln(cutOffText(e))
	case modelask.TooManyCalls:
		p.writeln(tooManyCallsText(e))
	case modelask.CallStarted:
		p.calls[e.ID] = e
	case modelask.CallFinished:
		view := p.session.Call(p.calls[e.ID], &e)
		p.writeln("  · " + view.Line + "  " + view.Outcome)
		if view.Steps != "" {
			p.writeln("    " + strings.ReplaceAll(view.Steps, "\n", "\n    "))
		}
	}
}

// cutOffText is what the person is told of a reply cut off at the output
// limit.
func cutOffText(e modelask.CutOff) string {
	text := "The model's reply was cut off at the provider's output limit, so it was not kept"
	switch {
	case e.Calls == 1:
		text += " and its call did not run"
	case e.Calls > 1:
		text += fmt.Sprintf(" and none of its %d calls ran", e.Calls)
	}
	return text + ". The model was asked to write less in one reply."
}

// tooManyCallsText is what the person is told of a reply that asked for
// more calls than the turn had left.
func tooManyCallsText(e modelask.TooManyCalls) string {
	return fmt.Sprintf("The model's reply asked for %d tool calls with %d left in the turn, so it was not kept and none of them ran. The model was asked to make fewer.", e.Calls, e.Left)
}

// modelText is the model's text as it is shown: escaped, its Unicode
// spaces, such as the narrow no-break spaces some models put between
// numbers and units, as plain spaces, so they are not escaped too.
func modelText(text string) string {
	return termsafe.Lines(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Zs, r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(text)))
}
