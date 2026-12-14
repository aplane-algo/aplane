// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"strings"

	"github.com/aplane-algo/aplane/internal/shellrepl"
)

func (r *REPLState) handleShellInput(raw string) (handled bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "#") {
		return true, nil
	}
	if strings.HasPrefix(trimmed, "!") {
		return true, r.runShellCommand(trimmed[1:])
	}
	return false, nil
}

func (r *REPLState) parseInputCommand(raw string) (Command, error) {
	return parseShellCommand(raw)
}

// parseTypedLine parses a line a person typed at the top level of the
// interactive prompt, and marks it interactive. An ask line is taken whole:
// a question's apostrophes and #s are not shell syntax.
func parseTypedLine(raw string) (Command, error) {
	if question, ok := askLine(raw); ok {
		return Command{Name: "ask", RawArgs: question, Interactive: true}, nil
	}
	cmd, err := parseShellCommand(raw)
	cmd.Interactive = true
	return cmd, err
}

// askLine reports whether raw is an ask line, and its question.
func askLine(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	fields := strings.Fields(raw)
	if len(fields) == 0 || fields[0] != "ask" {
		return "", false
	}
	return strings.TrimSpace(raw[len("ask"):]), true
}

func parseShellCommand(raw string) (Command, error) {
	cmdName, cmdArgs, err := shellrepl.ParseCommand(raw)
	if err != nil {
		return Command{}, err
	}
	if cmdName == "" {
		return Command{}, nil
	}

	cmd := Command{Name: cmdName, Args: cmdArgs}
	cmd.RawArgs = commandRawArgs(cmdName, raw)
	return cmd, nil
}
