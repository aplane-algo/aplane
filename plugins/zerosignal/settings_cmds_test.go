// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func settingsServer(t *testing.T) *server {
	t.Helper()
	srv := &server{stateDir: newStateDir(t)}
	if !srv.initialize().Success {
		t.Fatal("initialize failed")
	}
	return srv
}

func zsCmd(args ...string) executeParams {
	return executeParams{Command: "zs", Args: args}
}

func confirmedZS(id string, args ...string) executeParams {
	params := zsCmd(args...)
	params.Context.Confirmed = &confirmedOperation{OperationID: id}
	return params
}

// savedSettings is settings.json as a restart would read it.
func savedSettings(t *testing.T, srv *server) settings {
	t.Helper()
	var s settings
	if err := readStateJSON(filepath.Join(srv.stateDir, settingsFile), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestACapChangeIsProposedThenAppliedOnConfirmation(t *testing.T) {
	srv := settingsServer(t)
	proposed := srv.execute(zsCmd("cap", "1", "10.5"))
	c := proposed.Confirm
	if !proposed.Success || c == nil || !strings.HasPrefix(c.OperationID, "op-") {
		t.Fatalf("proposal = %+v", proposed)
	}
	if p := c.Settings.Payer; p.PerAskLimit != "1000000" || p.DailyLimit != "10500000" || c.Settings.SettingsRevision != "2" {
		t.Fatalf("proposed status = %+v %+v", c.Settings, p)
	}
	if s := savedSettings(t, srv); s.PerAskLimit != defaultPerAskLimit || s.Revision != 1 {
		t.Fatalf("a proposal changed the settings: %+v", s)
	}

	applied := srv.execute(confirmedZS(c.OperationID, "cap", "1", "10.5"))
	if !applied.Success || applied.Confirm != nil {
		t.Fatalf("follow-up = %+v", applied)
	}
	s := savedSettings(t, srv)
	if s.PerAskLimit != 1_000_000 || s.DailyLimit != 10_500_000 || s.Revision != 2 || srv.state.settings != s {
		t.Fatalf("saved %+v, in memory %+v", s, srv.state.settings)
	}

	// Single use: the same operation again proposes nothing new to apply.
	again := srv.execute(confirmedZS(c.OperationID, "cap", "1", "10.5"))
	if again.Confirm != nil || savedSettings(t, srv).Revision != 2 {
		t.Fatalf("a replayed operation = %+v", again)
	}
}

func TestAFollowUpThatNoLongerMatchesProposesAgain(t *testing.T) {
	cases := map[string]func(srv *server, id string) executeParams{
		"an unknown operation": func(*server, string) executeParams { return confirmedZS("op-unknown", "cap", "1", "10") },
		"an expired operation": func(srv *server, id string) executeParams {
			op := srv.ops[id]
			op.expires = time.Now().Add(-time.Second)
			srv.ops[id] = op
			return confirmedZS(id, "cap", "1", "10")
		},
		"other terms": func(_ *server, id string) executeParams { return confirmedZS(id, "cap", "2", "10") },
		"settings changed since": func(srv *server, id string) executeParams {
			tee := srv.execute(zsCmd("tee", "on"))
			if r := srv.execute(confirmedZS(tee.Confirm.OperationID, "tee", "on")); !r.Success {
				t.Fatalf("tee on: %+v", r)
			}
			return confirmedZS(id, "cap", "1", "10")
		},
	}
	for name, followUp := range cases {
		srv := settingsServer(t)
		first := srv.execute(zsCmd("cap", "1", "10"))
		before := savedSettings(t, srv)
		got := srv.execute(followUp(srv, first.Confirm.OperationID))
		if got.Confirm == nil || got.Confirm.OperationID == first.Confirm.OperationID {
			t.Errorf("%s: %+v, want a new proposal", name, got)
		}
		if after := savedSettings(t, srv); after.PerAskLimit != before.PerAskLimit {
			t.Errorf("%s: the caps changed without their confirmation", name)
		}
	}
}

func TestTeeOnIsProposed(t *testing.T) {
	srv := settingsServer(t)
	if savedSettings(t, srv).TEERequired {
		t.Fatal("a new payer requires TEE attestation; it should start without")
	}
	got := srv.execute(zsCmd("tee", "on"))
	if got.Confirm == nil || !got.Confirm.Settings.TEERequired {
		t.Fatalf("tee on = %+v", got)
	}
	if same := srv.execute(zsCmd("tee", "off")); same.Confirm != nil || !same.Success {
		t.Fatalf("tee off, already off = %+v", same)
	}
}

func TestSettingsCommandsRefuseWhatTheyCannotUse(t *testing.T) {
	srv := settingsServer(t)
	for _, args := range [][]string{
		{"cap", "1.1234567", "10"},
		{"cap", "-1", "10"},
		{"cap", "1e3", "10"},
		{"cap", "", "10"},
		{"cap", "0", "10"},
		{"cap", "11", "10"},
		{"cap", "1", "99999999999999.999999"},
		{"cap", "1"},
		{"tee", "maybe"},
	} {
		if got := srv.execute(zsCmd(args...)); got.Success || got.Confirm != nil {
			t.Errorf("zs %q = %+v, want a refusal", args, got)
		}
	}
}

func TestSettingsWaitForTheRunningTurn(t *testing.T) {
	srv := settingsServer(t)
	srv.running = &runningTurn{}
	if got := srv.execute(zsCmd("cap", "1", "10")); got.Success || !strings.Contains(got.Message, "turn is running") {
		t.Fatalf("zs cap during a turn = %+v", got)
	}
}

func TestParseUSDC(t *testing.T) {
	for text, want := range map[string]uint64{"0.5": 500_000, "1": 1_000_000, "10.000001": 10_000_001, "18446744073709.551615": 18446744073709551615} {
		if got, err := parseUSDC(text); err != nil || got != want {
			t.Errorf("parseUSDC(%q) = %d, %v; want %d", text, got, err, want)
		}
	}
	for _, text := range []string{"18446744073709.551616", "1.", ".5", "1,5", " 1", "1.0000000"} {
		if _, err := parseUSDC(text); err == nil {
			t.Errorf("parseUSDC(%q) accepted", text)
		}
	}
}
