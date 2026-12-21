// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminipc"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/secretbuf"
	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/internal/transport"
	"golang.org/x/term"
)

type adminBatchGlobalOptions struct {
	dataDir string
	ipcPath string
	// ipcPathPassed is set when --ipc-path was given, even empty; policy
	// rescue refuses it.
	ipcPathPassed bool
}

type adminBatchStreams struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

type adminBatchPrompt struct {
	stdin  io.Reader
	stderr io.Writer
}

var openControllingTerminal = func() (*os.File, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

func newAdminBatchPrompt(stdin io.Reader, stderr io.Writer) *adminBatchPrompt {
	return &adminBatchPrompt{stdin: stdin, stderr: stderr}
}

func (p *adminBatchPrompt) passphrase() ([]byte, error) {
	return p.secret("Enter store passphrase: ", true)
}

func (p *adminBatchPrompt) secret(message string, allowEnvironment bool) ([]byte, error) {
	if allowEnvironment {
		if value := os.Getenv("APSIGNER_PASSPHRASE"); value != "" {
			return []byte(value), nil
		}
	}
	return p.hidden(message, "passphrase")
}

// token prompts for a source token the way secret prompts for a
// passphrase: without echo on a terminal, else one line of stdin.
func (p *adminBatchPrompt) token(message string) ([]byte, error) {
	return p.hidden(message, "token")
}

// hidden reads one secret, named noun in its errors: without echo when stdin
// is a terminal, else one line of stdin.
func (p *adminBatchPrompt) hidden(message, noun string) ([]byte, error) {
	var secret []byte
	if file, ok := p.stdin.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		_, _ = fmt.Fprint(p.stderr, message)
		var err error
		secret, err = term.ReadPassword(int(file.Fd()))
		_, _ = fmt.Fprintln(p.stderr)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s: %w", noun, err)
		}
	} else {
		line, err := readLine(p.stdin)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s: %w", noun, err)
		}
		secret = trimmedCopy(line)
		crypto.ZeroBytes(line)
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("%s cannot be empty", noun)
	}
	return secret, nil
}

func (p *adminBatchPrompt) confirmed(first, second string) ([]byte, error) {
	secret, err := p.secret(first, false)
	if err != nil {
		return nil, err
	}
	confirmation, err := p.secret(second, false)
	if err != nil {
		crypto.ZeroBytes(secret)
		return nil, err
	}
	defer crypto.ZeroBytes(confirmation)
	if !bytes.Equal(secret, confirmation) {
		crypto.ZeroBytes(secret)
		return nil, fmt.Errorf("passphrases do not match")
	}
	return secret, nil
}

func (p *adminBatchPrompt) confirm(message string) bool {
	_, _ = fmt.Fprint(p.stderr, message)
	line, _ := readLine(p.stdin)
	answer := strings.ToLower(strings.TrimSpace(string(line)))
	return answer == "y" || answer == "yes"
}

// maxLineBytes bounds a line the prompt reads; no passphrase or answer is
// near it.
const maxLineBytes = 4096

var errLineTooLong = fmt.Errorf("line longer than %d bytes", maxLineBytes)

// readLine reads r up to a newline, which it drops, one byte at a time, so
// nothing past the line is read ahead into a buffer no one zeroes: a later
// prompt's secret stays in r. The line is in a buffer the caller owns, and
// any it outgrew is zeroed. A last line with no newline is refused, as a
// passphrase cut short would be.
func readLine(r io.Reader) ([]byte, error) {
	var line []byte
	var b [1]byte
	defer clear(b[:])
	for {
		n, err := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return line, nil
			}
			if len(line) == maxLineBytes {
				crypto.ZeroBytes(line)
				return nil, errLineTooLong
			}
			line = append(secretbuf.Grow(line, 1), b[0])
		}
		if err != nil {
			crypto.ZeroBytes(line)
			return nil, err
		}
	}
}

// trimmedCopy is line without the space around it, in a buffer of its own.
func trimmedCopy(line []byte) []byte {
	return append([]byte(nil), bytes.TrimSpace(line)...)
}

// confirmOnTerminal shows message on the controlling terminal and reads the
// answer from it.
func confirmOnTerminal(message string) (bool, error) {
	tty, err := openControllingTerminal()
	if err != nil {
		return false, fmt.Errorf("this change is confirmed on a terminal, and there is none: %w", err)
	}
	defer func() { _ = tty.Close() }()
	return newAdminBatchPrompt(tty, tty).confirm(message), nil
}

func runCatalogCommand(command string, args []string, globals adminBatchGlobalOptions, streams adminBatchStreams) int {
	mode, err := apadminapp.CatalogAuthMode(command, args)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 2
	}

	prompt := newAdminBatchPrompt(streams.stdin, streams.stderr)
	passphrase, err := catalogPassphrase(command, args, prompt, streams.stderr)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	defer crypto.ZeroBytes(passphrase)

	session, err := selectAdminTransport(globals)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	var client *apadminapp.Client
	if apadminapp.CatalogWaitsForLogin(command, args) {
		client, err = apadminapp.OpenWaitingForLogin(session, passphrase, mode, streams.stderr, time.Sleep)
	} else {
		client, err = apadminapp.Open(session, passphrase, mode)
	}
	if err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	defer client.Close()

	err = (apadminapp.Catalog{
		Client:            client,
		Streams:           apadminapp.Streams{Stdin: streams.stdin, Stdout: streams.stdout, Stderr: streams.stderr},
		Confirm:           prompt.confirm,
		ReadSecret:        prompt.token,
		ConfirmOnTerminal: confirmOnTerminal,
		UnlockedAtLogin:   client.UnlockedAtLogin(),
	}).Run(command, args)
	if err != nil {
		printBatchError(streams.stderr, err)
		return adminBatchExitCode(err)
	}
	return 0
}

// catalogPassphrase reads the store passphrase for a catalog command. A
// command reading its input from stdin (an import from "-", a token with
// --token-stdin), with no APSIGNER_PASSPHRASE, takes the passphrase from the
// controlling terminal so stdin stays the command's.
func catalogPassphrase(command string, args []string, prompt *adminBatchPrompt, stderr io.Writer) ([]byte, error) {
	if !apadminapp.CatalogReadsStdin(command, args) || os.Getenv("APSIGNER_PASSPHRASE") != "" {
		return prompt.passphrase()
	}
	tty, err := openControllingTerminal()
	if err != nil {
		return nil, fmt.Errorf("%s reading from stdin requires APSIGNER_PASSPHRASE or a controlling terminal: %w", command, err)
	}
	defer func() { _ = tty.Close() }()
	return newAdminBatchPrompt(tty, stderr).secret("Enter store passphrase: ", false)
}

func runStoreCommand(command string, args []string, globals adminBatchGlobalOptions, streams adminBatchStreams) int {
	mode, err := apadminapp.StoreAuthMode(command, args)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 2
	}
	prompt := newAdminBatchPrompt(streams.stdin, streams.stderr)

	var current, next []byte
	if command == changePassSubcommand {
		current, err = prompt.secret("Enter current passphrase: ", false)
		if err == nil {
			next, err = prompt.confirmed("Enter new passphrase: ", "Confirm new passphrase: ")
		}
		if err == nil && bytes.Equal(current, next) {
			err = fmt.Errorf("new passphrase must be different from current passphrase")
		}
		if err == nil && !prompt.confirm("Proceed with passphrase change? [y/N]: ") {
			_, _ = fmt.Fprintln(streams.stderr, "passphrase change cancelled")
			crypto.ZeroBytes(current)
			crypto.ZeroBytes(next)
			return 0
		}
	} else {
		current, err = prompt.passphrase()
	}
	if err != nil {
		crypto.ZeroBytes(current)
		crypto.ZeroBytes(next)
		printBatchError(streams.stderr, err)
		return 1
	}
	defer crypto.ZeroBytes(current)
	defer crypto.ZeroBytes(next)

	session, err := selectAdminTransport(globals)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	client, err := apadminapp.Open(session, current, mode)
	if err != nil {
		printBatchError(streams.stderr, err)
		return 1
	}
	defer client.Close()

	store := apadminapp.Store{
		Client:  client,
		Streams: apadminapp.Streams{Stdout: streams.stdout, Stderr: streams.stderr},
		ReadSecret: func(message string) ([]byte, error) {
			return prompt.secret(message, false)
		},
		ReadConfirmed: func(first, second string) ([]byte, error) {
			return prompt.confirmed(first, second)
		},
		Confirm: prompt.confirm,
	}
	switch command {
	case backupSubcommand:
		err = store.RunBackup(args)
	case restoreSubcommand:
		err = store.RunRestore(args)
	case changePassSubcommand:
		err = store.ChangePassphrase(current, next)
	}
	if err != nil {
		printBatchError(streams.stderr, err)
		return adminBatchExitCode(err)
	}
	return 0
}

func adminBatchExitCode(err error) int {
	switch protocol.CodeForError(err) {
	case protocol.ErrCodeAuthenticationFailed,
		protocol.ErrCodeInvalidPassphrase,
		protocol.ErrCodeUnlockFailed,
		protocol.ErrCodeAuthorizationDenied,
		protocol.ErrCodeSignerLocked,
		protocol.ErrCodeNoRuntimeBound:
		return 3
	case protocol.ResultCodeRestoreRateLimited:
		return 4
	case protocol.ResultCodeKeyTypeInUse,
		protocol.ResultCodeActivationFailed,
		protocol.ResultCodeDeactivationFailed,
		protocol.ResultCodeRemoveFailed,
		protocol.ResultCodeRestoreConflict,
		protocol.ResultCodeRestoreRollbackDiverged:
		return 5
	case "verification_failed", "invalid_backup":
		return 6
	case protocol.ErrCodeInvalidMessageFormat,
		protocol.ErrCodeInvalidAuthMessage,
		protocol.ErrCodeInvalidRequest,
		protocol.ErrCodeUnknownMessageType:
		return 2
	default:
		return 1
	}
}

func selectAdminTransport(globals adminBatchGlobalOptions) (*transport.IPCClient, error) {
	ipcPath, err := resolveIPCPath(globals)
	if err != nil {
		return nil, err
	}
	return transport.NewIPC(ipcPath), nil
}

// resolveIPCPath resolves the admin socket path from the global flags and the
// environment, in the order adminipc.ResolveClientPath documents.
func resolveIPCPath(globals adminBatchGlobalOptions) (string, error) {
	return adminipc.ResolveClientPath(adminipc.ClientPathRequest{
		DataDir:         serverconfig.GetSignerDataDir(globals.dataDir),
		IPCPath:         globals.ipcPath,
		DataDirExplicit: globals.dataDir != "",
	})
}

// printBatchError prints a batch command's error on one line. Its text can
// carry what the daemon sent, such as an archive's entry names, so terminal
// controls and line breaks in it are shown escaped rather than acted on.
func printBatchError(w io.Writer, err error) {
	_, _ = fmt.Fprintf(w, "apadmin: %s\n", termsafe.Line(err.Error()))
}
