// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import "time"

// SaveTranscript writes the conversation so far to a new file of the
// workspace, chat-<UTC time>.md, mode 0600, and returns its name. Nothing
// else keeps it: the conversation is held in memory only. The tools list
// no .md file, so the model never reads it.
func (c *Chat) SaveTranscript(now time.Time) (string, error) {
	name := "chat-" + now.UTC().Format("20060102-150405") + ".md"
	c.tools.mu.Lock()
	defer c.tools.mu.Unlock()
	if err := c.tools.workspace.createFile(name, []byte(c.conv.Transcript("apdeploy chat"))); err != nil {
		return "", err
	}
	return name, nil
}
