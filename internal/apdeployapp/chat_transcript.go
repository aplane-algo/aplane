// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"fmt"
	"strings"
	"time"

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
	if err := c.tools.workspace.createFile(name, []byte(transcript(c.history, c.notes))); err != nil {
		return "", err
	}
	return name, nil
}

// transcript is history in Markdown: each message under who said it, the
// host's notes at the positions notes holds under their own heading, and
// each tool call with its arguments and result. Every text that a person,
// the model or a node wrote is fenced, so none of it can make a heading.
func transcript(history []jsonrpc.ChatMessage, notes map[int]bool) string {
	var out strings.Builder
	out.WriteString("# apdeploy chat\n")
	for i, message := range history {
		text := ""
		if message.Content != nil {
			text = termsafe.Lines(*message.Content)
		}
		switch {
		case notes[i]:
			fmt.Fprintf(&out, "\n## Host\n\n%s\n", fenced(text))
		case message.Role == "user":
			fmt.Fprintf(&out, "\n## You\n\n%s\n", fenced(text))
		case message.Role == "assistant":
			out.WriteString("\n## Model\n")
			if text != "" {
				fmt.Fprintf(&out, "\n%s\n", fenced(text))
			}
			for _, call := range message.ToolCalls {
				fmt.Fprintf(&out, "\nCall %s of %s:\n\n%s\n", termsafe.Line(call.ID), termsafe.Line(call.Function.Name), fenced(termsafe.Line(call.Function.Arguments)))
			}
		case message.Role == "tool":
			fmt.Fprintf(&out, "\nResult of %s:\n\n%s\n", termsafe.Line(message.ToolCallID), fenced(text))
		}
	}
	return out.String()
}

// fenced is text in a fenced block that no line of it ends.
func fenced(text string) string {
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + "\n" + text + "\n" + fence
}
