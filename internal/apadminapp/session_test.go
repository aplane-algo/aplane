// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/protocol"
)

type fakeSession struct {
	dialErr error
	authErr error
	// unlockedAtLogin is what an owning login's result says, as the signer
	// sets it when that login unlocked a locked signer.
	unlockedAtLogin bool
	authOnlyErr     error
	status          protocol.StatusMessage
	statusErr       error
	unlock          protocol.UnlockResultMessage
	unlockErr       error
	response        []byte
	requestErr      error
	dialed          int
	closed          int
	authenticated   int
	authenticatedRO int
	statusReads     int
	unlocks         int
	requests        int
	passphrase      string
	// received keeps every passphrase slice the session was handed, uncopied.
	received [][]byte
}

func (s *fakeSession) Dial() error { s.dialed++; return s.dialErr }
func (s *fakeSession) Close()      { s.closed++ }
func (s *fakeSession) Authenticate(passphrase []byte, _ time.Duration) (bool, error) {
	s.authenticated++
	s.passphrase = string(passphrase)
	s.received = append(s.received, passphrase)
	return s.unlockedAtLogin, s.authErr
}
func (s *fakeSession) AuthenticateOnly(passphrase []byte, _ time.Duration) error {
	s.authenticatedRO++
	s.passphrase = string(passphrase)
	s.received = append(s.received, passphrase)
	return s.authOnlyErr
}
func (s *fakeSession) WaitForStatus(time.Duration) (*protocol.StatusMessage, error) {
	s.statusReads++
	return &s.status, s.statusErr
}
func (s *fakeSession) Unlock(passphrase []byte, _ time.Duration) (*protocol.UnlockResultMessage, error) {
	s.unlocks++
	s.passphrase = string(passphrase)
	s.received = append(s.received, passphrase)
	return &s.unlock, s.unlockErr
}
func (s *fakeSession) SendAndReceive(interface{}, time.Duration) ([]byte, error) {
	s.requests++
	return s.response, s.requestErr
}

func TestOpenObserveNeverReadsStatusOrUnlocks(t *testing.T) {
	session := &fakeSession{}
	client, err := Open(session, []byte("secret"), AuthObserve)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	if session.authenticatedRO != 1 || session.authenticated != 0 || session.statusReads != 0 || session.unlocks != 0 {
		t.Fatalf("observer session calls = %+v", session)
	}
	if session.closed != 1 {
		t.Fatalf("Close calls = %d, want 1", session.closed)
	}
}

func TestOpenUnlocksOnlyLockedRuntime(t *testing.T) {
	for _, state := range []string{"unlocked", "locked"} {
		t.Run(state, func(t *testing.T) {
			session := &fakeSession{
				status: protocol.StatusMessage{State: state},
				unlock: protocol.UnlockResultMessage{Success: true},
			}
			client, err := Open(session, []byte("secret"), AuthUnlock)
			if err != nil {
				t.Fatal(err)
			}
			client.Close()
			wantUnlocks := 0
			if state == "locked" {
				wantUnlocks = 1
			}
			if session.authenticated != 1 || session.authenticatedRO != 0 || session.statusReads != 1 || session.unlocks != wantUnlocks {
				t.Fatalf("session calls = %+v", session)
			}
		})
	}
}

// Open hands the session the caller's passphrase bytes and makes no copy of
// them, so the caller's zeroing clears every passphrase the login and the
// unlock were given.
func TestOpenLeavesNoPassphraseCopyBehind(t *testing.T) {
	for _, mode := range []AuthMode{AuthObserve, AuthUnlock} {
		session := &fakeSession{
			status: protocol.StatusMessage{State: "locked"},
			unlock: protocol.UnlockResultMessage{Success: true},
		}
		passphrase := []byte("secret")
		client, err := Open(session, passphrase, mode)
		if err != nil {
			t.Fatal(err)
		}
		client.Close()
		want := 1
		if mode == AuthUnlock {
			want = 2
		}
		if len(session.received) != want {
			t.Fatalf("mode %d: session got %d passphrases, want %d", mode, len(session.received), want)
		}
		clear(passphrase)
		for i, got := range session.received {
			if !bytes.Equal(got, make([]byte, len("secret"))) {
				t.Fatalf("mode %d: passphrase %d the session got is %q after the caller zeroed its own", mode, i, got)
			}
		}
	}
}

func TestOpenClosesEveryFailedSetup(t *testing.T) {
	tests := []struct {
		name    string
		session *fakeSession
		mode    AuthMode
	}{
		{name: "observer auth", session: &fakeSession{authOnlyErr: errors.New("denied")}, mode: AuthObserve},
		{name: "auth", session: &fakeSession{authErr: errors.New("denied")}, mode: AuthUnlock},
		{name: "status", session: &fakeSession{statusErr: errors.New("closed")}, mode: AuthUnlock},
		{name: "unlock", session: &fakeSession{status: protocol.StatusMessage{State: "locked"}, unlockErr: errors.New("denied")}, mode: AuthUnlock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Open(tt.session, []byte("secret"), tt.mode); err == nil {
				t.Fatal("Open() error = nil")
			}
			if tt.session.closed != 1 {
				t.Fatalf("Close calls = %d, want 1", tt.session.closed)
			}
		})
	}
}

func TestRequestPreservesProtocolErrorCode(t *testing.T) {
	raw, err := json.Marshal(protocol.ErrorMessage{
		BaseMessage: protocol.BaseMessage{Kind: protocol.MessageKindResponse, Type: protocol.MsgTypeError},
		Code:        protocol.ResultCodeStoreBusy,
		Error:       "store is busy",
	})
	if err != nil {
		t.Fatal(err)
	}
	session := &fakeSession{response: raw}
	client := &Client{session: session, timeout: time.Second}
	var result protocol.GenerationsListMessage
	err = client.Request(struct{}{}, &result)
	if got := protocol.CodeForError(err); got != protocol.ResultCodeStoreBusy {
		t.Fatalf("Request() code = %q error = %v, want store_busy", got, err)
	}
}

// busySession turns away its first busy logins as the signer does while
// another apadmin holds its one login slot.
type busySession struct {
	*fakeSession
	busy int
}

func (s *busySession) AuthenticateOnly(passphrase []byte, timeout time.Duration) error {
	if err := s.fakeSession.AuthenticateOnly(passphrase, timeout); err != nil {
		return err
	}
	if s.authenticatedRO <= s.busy {
		return protocol.WithCode(protocol.ErrCodeLoginBusy, errors.New("server rejected auth handshake: another apadmin client is currently authenticating"))
	}
	return nil
}

func TestOpenWaitingForLoginRetriesUntilTheSlotFrees(t *testing.T) {
	session := &busySession{fakeSession: &fakeSession{}, busy: 3}
	var notice bytes.Buffer
	var slept []time.Duration
	client, err := OpenWaitingForLogin(session, []byte("secret"), AuthObserve, &notice, func(d time.Duration) { slept = append(slept, d) })
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	if !slices.Equal(slept, want) || session.dialed != 4 || session.authenticatedRO != 4 || session.closed != 4 {
		t.Fatalf("slept %v, dialed %d, logins %d, closed %d", slept, session.dialed, session.authenticatedRO, session.closed)
	}
	if notice.String() != "another apadmin is logging in; waiting up to 30s for it\n" {
		t.Fatalf("notice %q", notice.String())
	}
}

func TestOpenWaitingForLoginGivesUpWithinItsLimit(t *testing.T) {
	session := &busySession{fakeSession: &fakeSession{}, busy: 1 << 20}
	var notice bytes.Buffer
	var total time.Duration
	var longest time.Duration
	_, err := OpenWaitingForLogin(session, []byte("secret"), AuthObserve, &notice, func(d time.Duration) {
		total += d
		longest = max(longest, d)
	})
	if err == nil || protocol.CodeForError(err) != protocol.ErrCodeLoginBusy ||
		!strings.HasPrefix(err.Error(), "waited 30s for another apadmin to log in: ") {
		t.Fatalf("err %v", err)
	}
	if total != loginWaitLimit || longest != loginRetryMax || session.closed != session.dialed {
		t.Fatalf("slept %s in all, %s at most; dialed %d, closed %d", total, longest, session.dialed, session.closed)
	}
	if strings.Count(notice.String(), "\n") != 1 {
		t.Fatalf("notice %q", notice.String())
	}
}

func TestOpenWaitingForLoginReturnsOtherFailuresAtOnce(t *testing.T) {
	session := &fakeSession{authOnlyErr: protocol.WithCode(protocol.ErrCodeAuthenticationFailed, errors.New("wrong passphrase"))}
	var notice bytes.Buffer
	_, err := OpenWaitingForLogin(session, []byte("secret"), AuthObserve, &notice, func(time.Duration) { t.Fatal("slept") })
	if protocol.CodeForError(err) != protocol.ErrCodeAuthenticationFailed || session.dialed != 1 || notice.Len() != 0 {
		t.Fatalf("err %v, dialed %d, notice %q", err, session.dialed, notice.String())
	}
}

// The client says whether its login unlocked the signer, as the signer's
// auth result does: the signer unlocks within an owning login, so the status
// after it reads unlocked. A status still locked, the signer locked again
// before it, is unlocked by the client, which counts too.
func TestOpenReportsAnUnlockAtLogin(t *testing.T) {
	for _, tc := range []struct {
		name            string
		mode            AuthMode
		unlockedAtLogin bool
		state           string
		want            bool
	}{
		{"unlocked by the login", AuthUnlock, true, "unlocked", true},
		{"already unlocked", AuthUnlock, false, "unlocked", false},
		{"locked again before the status", AuthUnlock, false, "locked", true},
		{"observer", AuthObserve, false, "locked", false},
	} {
		session := &fakeSession{unlockedAtLogin: tc.unlockedAtLogin, status: protocol.StatusMessage{State: tc.state},
			unlock: protocol.UnlockResultMessage{Success: true}}
		client, err := Open(session, []byte("secret"), tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		if client.UnlockedAtLogin() != tc.want {
			t.Errorf("%s: UnlockedAtLogin %v", tc.name, client.UnlockedAtLogin())
		}
		client.Close()
	}
}
