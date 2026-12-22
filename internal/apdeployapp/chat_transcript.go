// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// SaveTranscript writes the conversation so far to a new file of the
// workspace, chat-<UTC time>.md, mode 0600, and returns its name. Nothing
// else keeps it: the conversation is held in memory only. Its text is
// escaped as a terminal shows it, since a node or the model wrote much of
// it. The tools list no .md file, so the model never reads it.
func (c *Chat) SaveTranscript(now time.Time) (string, error) {
	name := "chat-" + now.UTC().Format("20060102-150405") + ".md"
	c.tools.mu.Lock()
	defer c.tools.mu.Unlock()
	if err := c.tools.workspace.createFile(name, []byte(transcript(c.log))); err != nil {
		return "", err
	}
	return name, nil
}

// loggedMessage is a message of the transcript, and whether the host
// wrote it.
type loggedMessage struct {
	message jsonrpc.ChatMessage
	note    bool
}

// record adds turn, which the person's text started, to the log, after
// what the log holds of history: what the turn added to the conversation,
// or, for a turn the conversation keeps nothing of, the person's text and
// why it stopped; then what it cost.
func (c *Chat) record(text string, turn *ChatTurn) {
	result := turn.Result
	if turn.Dropped {
		why := "it ended"
		if result.Err != nil {
			why = result.Err.Error()
		}
		c.log = append(c.log, loggedMessage{message: modelask.TextMessage("user", text)},
			hostNote("Turn stopped before the model replied, so the conversation sent to the model keeps nothing of it: "+why))
	} else {
		notes := make(map[int]bool, len(result.Notes))
		for _, at := range result.Notes {
			notes[at] = true
		}
		for i := len(c.history); i < len(result.History); i++ {
			c.log = append(c.log, loggedMessage{message: result.History[i], note: notes[i]})
		}
	}
	if cost := c.costNote(result.Spent); cost != "" {
		c.log = append(c.log, hostNote(cost))
	}
}

// costNote is what a turn that cost spent cost, in the payer's units, or
// nothing for a provider without a payer or a turn that cost nothing.
func (c *Chat) costNote(spent modelask.Spend) string {
	if c.payer == nil || spent.Amount == 0 {
		return ""
	}
	units := func(n uint64) string {
		return modelask.AmountText(strconv.FormatUint(n, 10), c.payer.Decimals) + " " + c.payer.Asset
	}
	text := "The turn counts " + units(spent.Amount)
	switch {
	case spent.Estimated:
		text += ", an estimate: it failed before the provider said what it cost"
	case spent.Reserved() > 0:
		text += fmt.Sprintf(": its receipt charged %s, and the rest is reserved until its settle is seen to land", units(spent.Charged))
	}
	return text + "."
}

func hostNote(text string) loggedMessage {
	return loggedMessage{message: modelask.TextMessage("assistant", text), note: true}
}

// transcript is the log in Markdown: each message under who said it, the
// host's notes under their own heading, and each tool call with its
// arguments and result. Every text that a person, the model, a node or a
// provider wrote is fenced or a code span, so none of it can make a
// heading or render as Markdown.
func transcript(log []loggedMessage) string {
	var out strings.Builder
	out.WriteString("# apdeploy chat\n")
	for _, logged := range log {
		message := logged.message
		text := ""
		if message.Content != nil {
			text = termsafe.Lines(*message.Content)
		}
		switch {
		case logged.note:
			fmt.Fprintf(&out, "\n## Host\n\n%s\n", fenced(text))
		case message.Role == "user":
			fmt.Fprintf(&out, "\n## You\n\n%s\n", fenced(text))
		case message.Role == "assistant":
			out.WriteString("\n## Model\n")
			if text != "" {
				fmt.Fprintf(&out, "\n%s\n", fenced(text))
			}
			for _, call := range message.ToolCalls {
				fmt.Fprintf(&out, "\nCall %s of %s:\n\n%s\n", codeSpan(termsafe.Line(call.ID)), codeSpan(termsafe.Line(call.Function.Name)), fenced(termsafe.Line(call.Function.Arguments)))
			}
		case message.Role == "tool":
			fmt.Fprintf(&out, "\nResult of %s:\n\n%s\n", codeSpan(termsafe.Line(message.ToolCallID)), fenced(text))
		}
	}
	return out.String()
}

// codeSpan is one line of text as a Markdown code span, its delimiter a
// run of backticks longer than any in it, padded so text that starts or
// ends with a backtick stays inside.
func codeSpan(text string) string {
	delimiter := "`"
	for strings.Contains(text, delimiter) {
		delimiter += "`"
	}
	return delimiter + " " + text + " " + delimiter
}

// fenced is text in a fenced block that no line of it ends.
func fenced(text string) string {
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + "\n" + text + "\n" + fence
}
