// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/neteditor"
)

// REPLState holds the global state for the REPL.
// It keeps shell-only state locally while delegating command semantics to
// apshellapp and lower-level client mechanics to engine.
type REPLState struct {
	// Output writer for human command presentation. Defaults to os.Stdout.
	// MCP execute marshals machine results and does not capture this writer.
	Out io.Writer

	// Application facade for apshell command use-cases.
	App *apshellapp.App

	// Data directory (for config file location)
	DataDir string

	// UI-specific state (not shared with Engine)
	CommandRegistry *command.Registry // Command registry for plugin-ready command system

	// Script session state for JS/AI commands.
	Scripts ScriptSession

	// askConsent is the scope and provider settings the person allowed asks
	// under in this session, or nil. An ask under any others asks them again.
	askConsent *modelask.Consent[apshellapp.AskScope]
	// askPassedOver is the warning last given that several model providers
	// are enabled, so the same one is given once.
	askPassedOver string
	// askWatch watches the running ask, or is nil: a declined confirmation
	// stops the ask.
	askWatch *apshellapp.AskWatch

	// prompter is set while a chat runs, and asks every [y/N] question a
	// command asks in the chat's window; no other read of the person's
	// input runs then.
	prompter func(prompt string) (bool, error)
	// terminal is the interactive shell's terminal, which a chat's window
	// or an editor takes over, or nil outside the interactive shell.
	terminal *shellTerminal
	// networkEditor shows an editor in an embedding host until the person
	// leaves it, or is nil where the shell has its own terminal.
	networkEditor func(context.Context, neteditor.Model) error

	// LineReader for multi-line input in REPL (set by repl.go after readline init)
	LineReader func() (string, error)
	// LineReaderContext is used by embedded hosts so a pending prompt can end
	// when the active command is canceled.
	LineReaderContext func(context.Context) (string, error)

	// SetPrompt changes the readline prompt (set by repl.go after readline init)
	SetPrompt func(string)

	// AutoConfirm skips interactive confirmation prompts (for MCP mode).
	AutoConfirm bool

	// Script is set in apshell -script mode, and ScriptHostKeys are the host
	// keys the script may trust on first contact, as -trust-host-key named
	// them.
	Script         bool
	ScriptHostKeys apshellapp.ScriptHostKeys

	// HostKeyApprovalContext overrides the default stdin-based TOFU prompt.
	// Set by embedded hosts that own stdin and route approval through their
	// UI.
	HostKeyApprovalContext func(context.Context, string, string) (bool, error)

	// ProgressLine, when non-nil, receives status lines emitted during
	// long-running commands (e.g. "Waiting for operator approval"). TUI hosts
	// set this to push live updates into their pane because the normal
	// captured-output path in ExecuteLineCaptured only flushes when the
	// command returns. When nil, callers fall back to println.
	ProgressLine func(string)
	// flushCaptured, set while an embedding host captures a command's
	// output, delivers what the command wrote so far on ProgressLine.
	flushCaptured func()

	// currentCommandCtx is set while an interruptible command is running.
	currentCommandCtx context.Context

	// runtimeMu serializes background signer-cache polling with command
	// execution and readline completion, because client caches are mutable maps.
	runtimeMu sync.Mutex
	// commandRunning is set while the interactive REPL runs a command, which
	// holds runtimeMu throughout; completion offers nothing then.
	commandRunning atomic.Bool
}

// NewREPLState creates a new REPLState with initialized runtime and app layers.
// Shared client mechanics live in Engine; shell command use-cases live in apshellapp.
func NewREPLState(network string, config *config.Config, dataDir string) (*REPLState, error) {
	eng := engine.NewInitializedEngine(network, config, dataDir)
	_ = eng.StartClientCacheWatcher()

	state := &REPLState{
		App:     apshellapp.New(eng, *config, dataDir),
		DataDir: dataDir,
	}
	state.SetOutput(os.Stdout)
	state.app().SetIdentityCreatedHandler(state.announceIdentityCreated)
	state.app().SetProgressOutput(&progressLineWriter{emit: state.progressPrintln})

	return state, nil
}

// progressLineWriter adapts an io.Writer (such as signerclient.Client.ProgressOut)
// to emit each newline-terminated line through REPLState.progressPrintln.
type progressLineWriter struct {
	mu   sync.Mutex
	buf  []byte
	emit func(string)
}

func (w *progressLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.buf = append(w.buf, p...)
	var lines []string
	for {
		idx := bytes.IndexByte(w.buf, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimSuffix(string(w.buf[:idx]), "\r")
		lines = append(lines, line)
		w.buf = w.buf[idx+1:]
	}
	w.mu.Unlock()
	for _, line := range lines {
		w.emit(line)
	}
	return len(p), nil
}

// SetOutput updates shell output so capture/redirection stays in sync.
func (r *REPLState) SetOutput(w io.Writer) {
	r.Out = w
}

// printf writes formatted output to the configured writer.
func (r *REPLState) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.Out, format, args...)
}

// println writes a line to the configured writer.
func (r *REPLState) println(args ...any) {
	_, _ = fmt.Fprintln(r.Out, args...)
}

// print writes to the configured writer.
func (r *REPLState) print(args ...any) {
	_, _ = fmt.Fprint(r.Out, args...)
}

// progressPrintln emits a live status line that bypasses the captured-output
// buffer when a TUI host has installed ProgressLine, so users see progress
// during a blocking command. Falls back to println for non-TUI consumers.
func (r *REPLState) progressPrintln(line string) {
	if r.ProgressLine != nil {
		r.ProgressLine(line)
		return
	}
	r.println(line)
}

// flushOutput delivers what the running command has written so far to an
// embedding host that otherwise receives it only when the command ends, so a
// person sees it before a prompt, and an ask's progress as it goes. The
// REPL's output is live already.
func (r *REPLState) flushOutput() {
	if r.flushCaptured != nil {
		r.flushCaptured()
	}
}

func (r *REPLState) commandContext() context.Context {
	if r.currentCommandCtx != nil {
		return r.currentCommandCtx
	}
	return context.Background()
}

func (r *REPLState) app() *apshellapp.App {
	return r.App
}

func (r *REPLState) applyClientCacheUpdates() {
	if r == nil || r.App == nil {
		return
	}
	_ = r.App.ApplyClientCacheUpdates()
}
