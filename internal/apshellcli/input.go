// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bufio"
	"errors"
	"os"
	"strings"
)

func (r *REPLState) clearInputPrompt() {
	if r.SetPrompt != nil {
		r.SetPrompt("")
	}
}

func (r *REPLState) setTemporaryPrompt(prompt string) func() {
	if r.SetPrompt == nil {
		return func() {}
	}
	r.SetPrompt(prompt)
	return func() {
		if r.App != nil {
			r.SetPrompt(r.promptString())
			return
		}
		r.SetPrompt("")
	}
}

// errChatReadsPromptsOnly is a read of the person's input during a chat
// other than a [y/N] question's answer: a line typed or pasted into a
// command, which the chat's window does not take.
var errChatReadsPromptsOnly = errors.New("this reads lines typed at the shell prompt, which a chat cannot give it")

func (r *REPLState) readInteractiveLine() (string, error) {
	if r.prompter != nil {
		return "", errChatReadsPromptsOnly
	}
	if r.LineReaderContext != nil {
		return r.LineReaderContext(r.commandContext())
	}
	if r.LineReader != nil {
		return r.LineReader()
	}

	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", err
		}
		return "", nil
	}
	return scanner.Text(), nil
}

func (r *REPLState) hasInteractiveLineReader() bool {
	return r.LineReaderContext != nil || r.LineReader != nil || r.prompter != nil
}

// completesPrompts reports whether Tab reaches a running command's completer: an
// embedding host's prompts have none.
func (r *REPLState) completesPrompts() bool { return r.LineReaderContext == nil }

// confirm asks a person to confirm an action, [y/N], and reports whether
// they did. In an ask, a decline, or a prompt that cannot be read, stops
// the ask.
func (r *REPLState) confirm(prompt string) (bool, error) {
	confirmed, err := r.yesNo(prompt)
	if (err != nil || !confirmed) && r.askWatch != nil {
		r.askWatch.Declined(err)
	}
	return confirmed, err
}

// yesNo asks a [y/N] question and reports whether the answer was y or yes,
// in any case. Anything else, an empty answer included, is no. During a
// chat the chat's window asks it.
func (r *REPLState) yesNo(prompt string) (bool, error) {
	if r.prompter != nil {
		return r.prompter(prompt)
	}
	answer, err := r.readPromptLine(prompt)
	if err != nil {
		return false, err
	}
	answer = strings.ToLower(answer)
	return answer == "y" || answer == "yes", nil
}

// readPromptLine shows prompt and reads one line, trimmed.
func (r *REPLState) readPromptLine(prompt string) (string, error) {
	restorePrompt := r.setTemporaryPrompt(prompt)
	defer restorePrompt()

	if !r.hasInteractiveLineReader() {
		r.print("\n" + prompt)
	}

	line, err := r.readInteractiveLine()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
