// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// serveOneSettingChange answers one owning login on a signer in state as the
// signer does, unlocking a locked one within the login and saying so in its
// result, then one update_admin_setting, then closes.
func serveOneSettingChange(t *testing.T, listener net.Listener, state string) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		reader := protocol.NewFrameReader(conn)
		write := func(v any) error {
			data, err := protocol.MarshalAdminMessage(v)
			if err != nil {
				return err
			}
			return protocol.WriteJSONLine(conn, data)
		}
		read := func() (protocol.BaseMessage, error) {
			frame, err := reader.ReadFrame()
			if err != nil {
				return protocol.BaseMessage{}, err
			}
			var base protocol.BaseMessage
			return base, json.Unmarshal(frame, &base)
		}
		if err := write(protocol.AuthRequiredMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeAuthRequired}}); err != nil {
			done <- err
			return
		}
		if _, err := read(); err != nil {
			done <- err
			return
		}
		_ = write(protocol.AuthResultMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeAuthResult},
			Success: true, UnlockedAtLogin: state == "locked"})
		_ = write(protocol.StatusMessage{BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeStatus}, State: "unlocked"})
		for {
			base, err := read()
			if err != nil {
				done <- nil
				return
			}
			switch base.Type {
			case protocol.MsgTypeUpdateAdminSetting:
				_ = write(protocol.UpdateAdminSettingResultMessage{
					BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeUpdateAdminSettingResult, ID: base.ID}, Success: true, Key: "theme", Value: "dark",
				})
			}
		}
	}()
	return done
}

// apadmin settings set says when its login had to unlock the signer, and
// says nothing of it when the signer was already unlocked.
func TestSettingsSetWarnsWhenItUnlockedTheSigner(t *testing.T) {
	t.Setenv("APSIGNER_PASSPHRASE", "")
	for _, tc := range []struct {
		state string
		warns bool
	}{{"locked", true}, {"unlocked", false}} {
		dir, err := os.MkdirTemp("", "apadm")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		socket := filepath.Join(dir, "a.sock")
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		done := serveOneSettingChange(t, listener, tc.state)

		var stderr bytes.Buffer
		code := runCatalogCommand("settings", []string{"set", "theme", "dark"}, adminBatchGlobalOptions{ipcPath: socket},
			adminBatchStreams{stdin: strings.NewReader("passphrase\n"), stdout: io.Discard, stderr: &stderr})
		if err := <-done; err != nil {
			t.Fatalf("%s: server: %v", tc.state, err)
		}
		warned := strings.Contains(stderr.String(), "warning: the signer was locked and was unlocked to make this change")
		if code != 0 || warned != tc.warns || !strings.Contains(stderr.String(), "theme set to dark") {
			t.Fatalf("%s: exit %d, stderr %q", tc.state, code, stderr.String())
		}
	}
}
