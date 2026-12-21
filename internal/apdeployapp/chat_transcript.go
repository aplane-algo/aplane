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
	if err := c.tools.workspace.createFile(name, []byte(transcript(c.history))); err != nil {
		return "", err
	}
	return name, nil
}

// transcript is history in Markdown: each message under who said it, and
// each tool call with its arguments and result.
func transcript(history []jsonrpc.ChatMessage) string {
	var out strings.Builder
	out.WriteString("# apdeploy chat\n")
	for _, message := range history {
		text := ""
		if message.Content != nil {
			text = termsafe.Lines(*message.Content)
		}
		switch message.Role {
		case "user":
			fmt.Fprintf(&out, "\n## You\n\n%s\n", text)
		case "assistant":
			fmt.Fprintf(&out, "\n## Model\n\n")
			if text != "" {
				fmt.Fprintf(&out, "%s\n", text)
			}
			for _, call := range message.ToolCalls {
				fmt.Fprintf(&out, "\n- call `%s` %s\n", termsafe.Line(call.Function.Name), fenced(termsafe.Line(call.Function.Arguments)))
			}
		case "tool":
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
