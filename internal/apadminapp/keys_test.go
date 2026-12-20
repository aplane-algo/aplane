// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func TestRotateRecoverParses(t *testing.T) {
	stage := uint64(10000)
	for _, tt := range []struct {
		args []string
		want protocol.RotatingRecoverMessage
	}{
		{[]string{"recover", "ACCT"}, protocol.RotatingRecoverMessage{Account: "ACCT", Action: "start"}},
		{[]string{"recover", "ACCT", "cancel"}, protocol.RotatingRecoverMessage{Account: "ACCT", Action: "cancel"}},
		{[]string{"recover", "ACCT", "--stage", "10000", "--window", "8", "--max-stages", "500", "--timeout", "90"},
			protocol.RotatingRecoverMessage{Account: "ACCT", Action: "start", Stage: &stage, Window: 8, MaxStages: 500, TimeoutSeconds: 90}},
	} {
		var sent protocol.RotatingRecoverMessage
		requester := &fakeRequester{handle: func(message, out any) error {
			sent = message.(protocol.RotatingRecoverMessage)
			*out.(*protocol.RotatingRecoverResultMessage) = protocol.RotatingRecoverResultMessage{Success: true, Account: "ACCT", Action: sent.Action}
			return nil
		}}
		// An observer session never unlocks the signer, and its end never
		// locks it, which would end the grant.
		mode, err := CatalogAuthMode("rotate", tt.args)
		if err != nil || mode != AuthObserve {
			t.Fatalf("CatalogAuthMode(rotate %v) = %v, %v; want observe", tt.args, mode, err)
		}
		if err := (Catalog{Client: requester}).Run("rotate", tt.args); err != nil {
			t.Fatalf("rotate %v: %v", tt.args, err)
		}
		sent.BaseMessage = protocol.BaseMessage{}
		if !reflect.DeepEqual(sent, tt.want) {
			t.Errorf("rotate %v sent %+v, want %+v", tt.args, sent, tt.want)
		}
	}
	for _, bad := range [][]string{
		nil,
		{"recover"},
		{"status", "ACCT"},
		{"recover", "--stage", "5", "ACCT"},
		{"recover", "ACCT", "cancel", "now"},
		{"recover", "ACCT", "--stage", "five"},
		{"recover", "ACCT", "--stage", "-1"},
		{"recover", "ACCT", "--stage"},
		{"recover", "ACCT", "--timeout", "-5"},
		{"recover", "ACCT", "--hint", "5"},
		{"recover", "ACCT", "extra"},
		{"recover", "ACCT", "cancel", "--stage", "5"},
		{"recover", "ACCT", "--stage", "5", "--stage", "6"},
		{"recover", "ACCT", "--stage", "5", "--window", "8", "--window=9"},
		{"recover", "ACCT", "--max-stages", "5", "--max-stages", "5"},
		{"recover", "ACCT", "--timeout", "5", "-timeout", "6"},
	} {
		if _, err := CatalogAuthMode("rotate", bad); err == nil || !strings.Contains(err.Error(), "usage: apadmin rotate recover") {
			t.Errorf("CatalogAuthMode(rotate %v) = %v, want the usage", bad, err)
		}
	}
	if _, err := CatalogAuthMode("rotate", []string{"recover", "ACCT", "--stage", "5", "--stage", "6"}); err == nil || !strings.Contains(err.Error(), "--stage given more than once") {
		t.Errorf("--stage twice = %v", err)
	}
	if _, err := CatalogAuthMode("rotate", []string{"recover", "ACCT", "--window", "8"}); err == nil || err.Error() != "--window needs --stage" {
		t.Errorf("--window alone = %v", err)
	}
}

// A started grant is reported with the account's recovery status; a cancel
// says whether a grant was running; a refusal is an error with its code.
func TestRotateRecoverReportsTheGrantAndStatus(t *testing.T) {
	hint := uint64(418)
	for _, tt := range []struct {
		args   []string
		result protocol.RotatingRecoverResultMessage
		want   string
	}{
		{[]string{"recover", "ACCT", "--stage", "418"}, protocol.RotatingRecoverResultMessage{
			Success: true, Account: "ACCT", Action: "start", GrantID: 7,
			Recovery: &signerapi.RotatingRecoveryStatus{Active: true, Kind: "operator", GrantID: 7, MaxStages: 4096, Hint: &hint, AllowanceMax: 1024},
		}, "ACCT: recovery grant 7 started; the signer searches in the background until it finds the stage, the grant runs out, or the signer locks\n" +
			"  recovery: operator grant 7 running, 0 of 4096 stages used, probing around stage 418\n" +
			"  automatic allowance: 0 of 1024 stages used this unlock\n"},
		{[]string{"recover", "ACCT", "cancel"}, protocol.RotatingRecoverResultMessage{
			Success: true, Account: "ACCT", Action: "cancel", Recovery: &signerapi.RotatingRecoveryStatus{},
		}, "ACCT: no recovery was running\n  automatic recovery: disabled\n"},
		{[]string{"recover", "ACCT", "cancel"}, protocol.RotatingRecoverResultMessage{
			Success: true, Account: "ACCT", Action: "cancel", GrantID: 7,
			Recovery: &signerapi.RotatingRecoveryStatus{Stopped: "cancelled", StoppedKind: "operator", StoppedGrantID: 7},
		}, "ACCT: recovery grant 7 cancelled\n  recovery: last operator grant 7 stopped: cancelled\n  automatic recovery: disabled\n"},
	} {
		requester := &fakeRequester{handle: func(_, out any) error {
			*out.(*protocol.RotatingRecoverResultMessage) = tt.result
			return nil
		}}
		var stderr bytes.Buffer
		if err := (Catalog{Client: requester, Streams: Streams{Stderr: &stderr}}).Run("rotate", tt.args); err != nil {
			t.Fatalf("rotate %v: %v", tt.args, err)
		}
		if stderr.String() != tt.want {
			t.Errorf("rotate %v printed:\n%s\nwant:\n%s", tt.args, stderr.String(), tt.want)
		}
	}

	requester := &fakeRequester{handle: func(_, out any) error {
		*out.(*protocol.RotatingRecoverResultMessage) = protocol.RotatingRecoverResultMessage{Code: protocol.ErrCodeSignerLocked, Error: "signer is locked"}
		return nil
	}}
	err := (Catalog{Client: requester}).Run("rotate", []string{"recover", "ACCT"})
	if err == nil || protocol.CodeForError(err) != protocol.ErrCodeSignerLocked || !strings.Contains(err.Error(), "signer is locked") {
		t.Fatalf("refusal = %v", err)
	}
}

func TestKeyDeleteParses(t *testing.T) {
	for _, args := range [][]string{{"delete", "A"}, {"delete", "--confirm", "A", "B"}} {
		if mode, err := CatalogAuthMode("key", args); err != nil || mode != AuthUnlock {
			t.Errorf("CatalogAuthMode(key %v) = %v, %v; want unlock", args, mode, err)
		}
	}
	for _, bad := range [][]string{nil, {"delete"}, {"delete", "--confirm"}, {"remove", "A"}, {"delete", "--yes", "A"}} {
		if _, err := CatalogAuthMode("key", bad); err == nil || !strings.Contains(err.Error(), "usage: apadmin key delete") {
			t.Errorf("CatalogAuthMode(key %v) = %v, want the usage", bad, err)
		}
	}
}

// Without --confirm the operator is asked once for every address; a no sends
// nothing. Deletion stops at the first refusal and says how many it deleted
// before it.
func TestKeyDeleteConfirmsOnceAndStopsAtARefusal(t *testing.T) {
	var deleted []string
	requester := &fakeRequester{handle: func(message, out any) error {
		address := message.(protocol.DeleteKeyMessage).Address
		deleted = append(deleted, address)
		result := protocol.DeleteResultMessage{Success: true}
		if address == "B" {
			result = protocol.DeleteResultMessage{Code: protocol.ErrCodeKeyNotFound, Error: "Key not found: B"}
		}
		*out.(*protocol.DeleteResultMessage) = result
		return nil
	}}
	var prompts []string
	declined := Catalog{Client: requester, Confirm: func(prompt string) bool { prompts = append(prompts, prompt); return false }}
	if err := declined.Run("key", []string{"delete", "A", "B", "C"}); err == nil || err.Error() != "key deletion cancelled" || len(deleted) != 0 {
		t.Fatalf("declined: %v, deleted %v", err, deleted)
	}
	if len(prompts) != 1 || prompts[0] != "Delete 3 key(s): A, B, C? [y/N]: " {
		t.Fatalf("prompts = %q", prompts)
	}

	var stderr bytes.Buffer
	confirmed := Catalog{Client: requester, Streams: Streams{Stderr: &stderr}, Confirm: func(string) bool {
		t.Fatal("asked despite --confirm")
		return false
	}}
	err := confirmed.Run("key", []string{"delete", "--confirm", "A", "B", "C"})
	if err == nil || protocol.CodeForError(err) != protocol.ErrCodeKeyNotFound || !strings.Contains(err.Error(), "delete B failed (1 of 3 deleted before it): Key not found: B") {
		t.Fatalf("refusal = %v", err)
	}
	if fmt.Sprint(deleted) != "[A B]" || stderr.String() != "deleted key A into the deleted archive\n" {
		t.Fatalf("deleted %v, printed %q", deleted, stderr.String())
	}
}
