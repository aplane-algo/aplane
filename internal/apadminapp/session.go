// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package apadminapp owns noninteractive workflows executed by apadmin against
// a running apsigner. Command-line parsing and transport selection remain in
// cmd/apadmin; wire DTOs and framing remain in protocol and transport.
package apadminapp

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/aplane-algo/aplane/internal/protocol"
)

const (
	DefaultTimeout      = 30 * time.Second
	BackupCommitTimeout = 30 * time.Minute
)

// AuthMode states whether a workflow may change the runtime's locked state.
type AuthMode uint8

const (
	// AuthObserve authenticates with auth_only and does not unlock. The server
	// treats it as a non-owning observer and enforces an explicit request
	// allowlist: public reads; the start or cancel of a rotating recovery
	// grant, which lives only while the signer stays unlocked and so must not
	// run in a session whose end can lock it; and a lock, which an owning
	// login would precede by unlocking a locked signer.
	AuthObserve AuthMode = iota
	// AuthUnlock authenticates normally and unlocks only when status reports a
	// locked runtime.
	AuthUnlock
)

// Session is the transport-neutral admin session used by batch workflows.
// The local IPC transport implements it.
type Session interface {
	Dial() error
	Close()
	// Authenticate reports whether the login unlocked a locked signer.
	Authenticate([]byte, time.Duration) (bool, error)
	AuthenticateOnly([]byte, time.Duration) error
	WaitForStatus(time.Duration) (*protocol.StatusMessage, error)
	Unlock([]byte, time.Duration) (*protocol.UnlockResultMessage, error)
	SendAndReceive(interface{}, time.Duration) ([]byte, error)
}

// Client is an authenticated request client. Close must be called after a
// successful Open.
type Client struct {
	session Session
	timeout time.Duration
	// unlockedAtLogin is set when Open found the signer locked and
	// unlocked it.
	unlockedAtLogin bool
}

// UnlockedAtLogin reports whether opening the client unlocked a locked
// signer, which its owning session's end locks again under
// lock_on_disconnect.
func (c *Client) UnlockedAtLogin() bool { return c.unlockedAtLogin }

// Open dials and authenticates a batch session using the requested lock-state
// behavior. It closes the transport on every failed setup path. The caller
// zeroes passphrase.
func Open(session Session, passphrase []byte, mode AuthMode) (*Client, error) {
	if session == nil {
		return nil, fmt.Errorf("admin session is required")
	}
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("admin passphrase cannot be empty")
	}
	if err := session.Dial(); err != nil {
		return nil, fmt.Errorf("connect to apsigner admin service: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			session.Close()
		}
	}()
	var unlocked bool
	switch mode {
	case AuthObserve:
		if err := session.AuthenticateOnly(passphrase, DefaultTimeout); err != nil {
			return nil, fmt.Errorf("authenticate admin session: %w", err)
		}
	case AuthUnlock:
		// The signer unlocks a locked identity within an owning login and
		// says so in its result.
		var err error
		if unlocked, err = session.Authenticate(passphrase, DefaultTimeout); err != nil {
			return nil, fmt.Errorf("authenticate admin session: %w", err)
		}
		status, err := session.WaitForStatus(DefaultTimeout)
		if err != nil {
			return nil, fmt.Errorf("read signer status: %w", err)
		}
		if status.State == "locked" {
			result, err := session.Unlock(passphrase, DefaultTimeout)
			if err != nil {
				return nil, protocol.WithCode(protocol.ErrCodeUnlockFailed, fmt.Errorf("unlock signer: %w", err))
			}
			if !result.Success {
				code := result.Code
				if code == "" {
					code = protocol.ErrCodeUnlockFailed
				}
				detail := result.Error
				if detail == "" {
					detail = "operation failed"
				}
				return nil, protocol.WithCode(code, fmt.Errorf("unlock signer: %s", detail))
			}
			unlocked = true
		}
	default:
		return nil, fmt.Errorf("unsupported admin authentication mode %d", mode)
	}

	ok = true
	return &Client{session: session, timeout: DefaultTimeout, unlockedAtLogin: unlocked}, nil
}

// The signer has one login slot, and an apadmin at its passphrase screen
// holds it for up to two minutes. OpenWaitingForLogin waits for it at most
// loginWaitLimit, retrying first after loginRetryFirst and backing off to
// loginRetryMax between tries.
const (
	loginWaitLimit  = 30 * time.Second
	loginRetryFirst = 100 * time.Millisecond
	loginRetryMax   = 2 * time.Second
)

// OpenWaitingForLogin opens as Open does, but while another apadmin is
// logging in it waits for the login slot rather than fail, saying so on
// notice once. sleep is time.Sleep outside tests.
func OpenWaitingForLogin(session Session, passphrase []byte, mode AuthMode, notice io.Writer, sleep func(time.Duration)) (*Client, error) {
	var waited time.Duration
	delay := loginRetryFirst
	for {
		client, err := Open(session, passphrase, mode)
		if protocol.CodeForError(err) != protocol.ErrCodeLoginBusy {
			return client, err
		}
		if waited >= loginWaitLimit {
			return nil, fmt.Errorf("waited %s for another apadmin to log in: %w", loginWaitLimit, err)
		}
		if waited == 0 {
			_, _ = fmt.Fprintf(notice, "another apadmin is logging in; waiting up to %s for it\n", loginWaitLimit)
		}
		delay = min(delay, loginWaitLimit-waited)
		sleep(delay)
		waited += delay
		delay = min(2*delay, loginRetryMax)
	}
}

// Close closes the underlying session.
func (c *Client) Close() {
	if c != nil && c.session != nil {
		c.session.Close()
	}
}

// Request sends one correlated admin request with the default timeout.
func (c *Client) Request(message, result any) error {
	return c.RequestWithTimeout(message, result, c.timeout)
}

// RequestWithTimeout sends one correlated request, rejects protocol error
// envelopes while preserving their structured code, and decodes the expected
// response.
func (c *Client) RequestWithTimeout(message, result any, timeout time.Duration) error {
	if c == nil || c.session == nil {
		return fmt.Errorf("admin client is not open")
	}
	raw, err := c.session.SendAndReceive(message, timeout)
	if err != nil {
		return err
	}
	base, err := protocol.ParseAdminBaseMessage(raw)
	if err != nil {
		return fmt.Errorf("decode admin response envelope: %w", err)
	}
	if base.Type == protocol.MsgTypeError {
		var response protocol.ErrorMessage
		if err := json.Unmarshal(raw, &response); err != nil {
			return fmt.Errorf("decode admin error response: %w", err)
		}
		return protocol.WithCode(response.Code, fmt.Errorf("%s", response.Error))
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return fmt.Errorf("decode admin response: %w", err)
	}
	return nil
}
