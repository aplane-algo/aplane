// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
)

const testHostKey = "SHA256:Abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"

func TestSettingsAndLockAuthModes(t *testing.T) {
	for _, tc := range []struct {
		line string
		mode AuthMode
		err  string
	}{
		{"settings show", AuthObserve, ""},
		{"settings set agent_changes direct", AuthUnlock, ""},
		{"lock", AuthObserve, ""},
		{"settings", AuthUnlock, settingsUsage},
		{"settings show extra", AuthUnlock, settingsUsage},
		{"settings set agent_changes", AuthUnlock, settingsUsage},
		{"settings set a b c", AuthUnlock, settingsUsage},
		{"lock now", AuthUnlock, "usage: apadmin lock"},
	} {
		fields := strings.Fields(tc.line)
		mode, err := CatalogAuthMode(fields[0], fields[1:])
		if mode != tc.mode || (err == nil) != (tc.err == "") || (err != nil && err.Error() != tc.err) {
			t.Errorf("%q: mode %v err %v, want %v %q", tc.line, mode, err, tc.mode, tc.err)
		}
	}
}

// settingsNode answers the reads settings commands make, and records each
// update and lock.
type settingsNode struct {
	settings protocol.AdminSettingsMessage
	enrolled []protocol.EnrolledKeyInfo
	policy   protocol.PolicyMessage
	readErr  error
	result   protocol.UpdateAdminSettingResultMessage
	lock     protocol.LockIdentityResultMessage
	updates  []protocol.UpdateAdminSettingMessage
	locks    []protocol.LockIdentityMessage
}

func (n *settingsNode) requester() *fakeRequester {
	return &fakeRequester{handle: func(message, result any) error {
		switch m := message.(type) {
		case protocol.GetAdminSettingsMessage:
			*result.(*protocol.AdminSettingsMessage) = n.settings
		case protocol.ListEnrolledKeysMessage:
			if n.readErr != nil {
				return n.readErr
			}
			*result.(*protocol.EnrolledKeysListMessage) = protocol.EnrolledKeysListMessage{Keys: n.enrolled}
		case protocol.GetPolicyMessage:
			*result.(*protocol.PolicyMessage) = n.policy
		case protocol.UpdateAdminSettingMessage:
			n.updates = append(n.updates, m)
			*result.(*protocol.UpdateAdminSettingResultMessage) = n.result
		case protocol.LockIdentityMessage:
			n.locks = append(n.locks, m)
			*result.(*protocol.LockIdentityResultMessage) = n.lock
		default:
			return fmt.Errorf("unexpected request %T", message)
		}
		return nil
	}}
}

// The host key is printed as apdeploy and apshell print it when they ask
// whether to trust it, and the rows are the Settings screen's.
func TestSettingsShowPrintsTheScreensRowsAndTheHostKey(t *testing.T) {
	signer := protocol.AdminSettingsMessage{
		AgentChanges: "review", PassphraseTimeout: "0", PassphraseMethod: "none", Theme: "auto", NodeRole: "signer",
		EndpointDisplayURL: "ssh://10.0.0.5:1127", SSHFingerprint: testHostKey, SSHClients: 2, SignerPort: 11270,
		UnsavedSettings: []string{"agent_changes"},
	}
	var stdout, stderr bytes.Buffer
	node := &settingsNode{settings: signer}
	if err := (Catalog{Client: node.requester(), Streams: Streams{Stdout: &stdout, Stderr: &stderr}}).Run("settings", []string{"show"}); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"user_auto_approve     false",
		"lock_on_disconnect    false",
		"passphrase_timeout    0",
		"theme                 auto",
		"agent_changes         review",
		"require_contained     false",
		"require_cosigner      false",
		"node_role             signer",
		"passphrase_method     none",
		"endpoint              ssh://10.0.0.5:1127",
		"ssh_host_key          " + testHostKey,
		"ssh_clients           2",
		"signer_port           11270",
	}, "\n") + "\n"
	if stdout.String() != want {
		t.Fatalf("stdout:\n%s\nwant:\n%s", stdout.String(), want)
	}
	if stderr.String() != "warning: agent_changes is in effect but not saved; a restart reverts it\n" {
		t.Fatalf("stderr = %q", stderr.String())
	}

	stdout.Reset()
	node.settings = protocol.AdminSettingsMessage{NodeRole: "cosigner", SSHFingerprint: testHostKey}
	if err := (Catalog{Client: node.requester(), Streams: Streams{Stdout: &stdout}}).Run("settings", []string{"show"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "require_") || !strings.Contains(stdout.String(), "ssh_host_key          "+testHostKey+"\n") {
		t.Fatalf("cosigner settings:\n%s", stdout.String())
	}
}

// Switching agent_changes to direct shows on the terminal what the screen's
// confirmation shows, the enrolled agents and the keys following the node
// default in full, and sends nothing unless the answer there is yes.
func TestSettingsSetAgentChangesDirectConfirmsOnTheTerminal(t *testing.T) {
	agent := "SHA256:agentagentagentagentagentagentagentagentag"
	client := "SHA256:clientclientclientclientclientclientclient"
	for _, answer := range []bool{false, true} {
		node := &settingsNode{
			settings: protocol.AdminSettingsMessage{AgentChanges: "review"},
			enrolled: []protocol.EnrolledKeyInfo{
				{Fingerprint: agent, Role: "agent", Label: "ops-agent"},
				{Fingerprint: client, Role: "client"},
			},
			policy: protocol.PolicyMessage{Success: true, Keys: []protocol.PolicyKeyStatusWire{
				{Key: "DEFAULTKEY", Status: adminproto.PolicyKeyDefault},
				{Key: "OWNKEY", Status: adminproto.PolicyKeyOwn},
			}},
			result: protocol.UpdateAdminSettingResultMessage{Success: true},
		}
		var shown []string
		var stderr bytes.Buffer
		err := (Catalog{Client: node.requester(), Streams: Streams{Stderr: &stderr},
			ConfirmOnTerminal: func(message string) (bool, error) { shown = append(shown, message); return answer, nil },
		}).Run("settings", []string{"set", "agent_changes", "direct"})
		if len(shown) != 1 {
			t.Fatalf("answer %v: %d confirmations", answer, len(shown))
		}
		for _, want := range []string{
			"SWITCH AGENT CHANGES TO DIRECT\n", AgentChangesDirectLead + "\n", AgentChangesDirectEffects + "\n",
			"Enrolled agents: 1\n  " + agent + `  "ops-agent"` + "\n",
			"Keys following the node default: 1\n  DEFAULTKEY\n",
		} {
			if !strings.Contains(shown[0], want) {
				t.Errorf("confirmation lacks %q:\n%s", want, shown[0])
			}
		}
		if strings.Contains(shown[0], client) || strings.Contains(shown[0], "OWNKEY") {
			t.Errorf("confirmation lists a client or a key with its own policy:\n%s", shown[0])
		}
		if !strings.HasSuffix(shown[0], "Switch agent changes to direct? [y/N]: ") {
			t.Errorf("confirmation does not end in its question:\n%s", shown[0])
		}
		if !answer {
			if err == nil || len(node.updates) != 0 {
				t.Fatalf("declined: err %v, updates %v", err, node.updates)
			}
			continue
		}
		if err != nil || len(node.updates) != 1 || node.updates[0].Key != "agent_changes" || node.updates[0].Value != "direct" {
			t.Fatalf("confirmed: err %v, updates %+v", err, node.updates)
		}
		if stderr.String() != "agent_changes set to direct\n" {
			t.Fatalf("stderr = %q", stderr.String())
		}
	}
}

// Turning User Auto-Approve on is confirmed on the terminal; turning it off,
// or setting anything else, is sent as the screen sends it.
func TestSettingsSetConfirmsOnlyWhatHandsApprovalAway(t *testing.T) {
	for _, tc := range []struct {
		key, value string
		confirmed  bool
	}{
		{"user_auto_approve", "true", true},
		{"user_auto_approve", "false", false},
		{"agent_changes", "review", false},
		{"require_cosigner", "false", false},
		{"theme", "dark", false},
	} {
		node := &settingsNode{result: protocol.UpdateAdminSettingResultMessage{Success: true}}
		var shown []string
		err := (Catalog{Client: node.requester(),
			ConfirmOnTerminal: func(message string) (bool, error) { shown = append(shown, message); return true, nil },
		}).Run("settings", []string{"set", tc.key, tc.value})
		if err != nil || len(node.updates) != 1 || node.updates[0].Key != tc.key || node.updates[0].Value != tc.value {
			t.Fatalf("%s %s: err %v, updates %+v", tc.key, tc.value, err, node.updates)
		}
		if (len(shown) == 1) != tc.confirmed {
			t.Fatalf("%s %s: confirmations %q", tc.key, tc.value, shown)
		}
		if tc.confirmed && shown[0] != "TURN ON USER AUTO-APPROVE\n"+UserAutoApproveEffect+"\nTurn on User Auto-Approve? [y/N]: " {
			t.Fatalf("confirmation = %q", shown[0])
		}
	}
}

// A value already in effect asks nothing and sends nothing; a read that
// fails, no terminal, or a signer's refusal is an error.
func TestSettingsSetRefusals(t *testing.T) {
	never := func(string) (bool, error) { return false, errors.New("asked") }
	for _, tc := range []struct {
		name, key, value string
		node             settingsNode
		confirm          func(string) (bool, error)
		wantErr          string
		updates          int
	}{
		{name: "direct already", key: "agent_changes", value: "direct", confirm: never,
			node: settingsNode{settings: protocol.AdminSettingsMessage{AgentChanges: "direct"}}},
		{name: "auto-approve already", key: "user_auto_approve", value: "true", confirm: never,
			node: settingsNode{settings: protocol.AdminSettingsMessage{UserAutoApprove: true}}},
		{name: "agents unread", key: "agent_changes", value: "direct", confirm: never, wantErr: "read the enrolled agents",
			node: settingsNode{readErr: errors.New("gone")}},
		{name: "policy unread", key: "agent_changes", value: "direct", confirm: never, wantErr: "read the policy summary",
			node: settingsNode{policy: protocol.PolicyMessage{Code: "store_busy", Error: "busy"}}},
		{name: "no terminal", key: "user_auto_approve", value: "true", wantErr: "no terminal to confirm on"},
		{name: "refused", key: "theme", value: "pink", wantErr: "setting theme not changed: invalid theme", updates: 1,
			node: settingsNode{result: protocol.UpdateAdminSettingResultMessage{Code: "invalid_request", Error: "invalid theme"}}},
	} {
		node := tc.node
		err := (Catalog{Client: node.requester(), ConfirmOnTerminal: tc.confirm}).Run("settings", []string{"set", tc.key, tc.value})
		if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) || len(node.updates) != tc.updates {
			t.Errorf("%s: err %v, updates %d", tc.name, err, len(node.updates))
		}
	}
}

func TestLockSendsTheScreensLock(t *testing.T) {
	node := &settingsNode{lock: protocol.LockIdentityResultMessage{Success: true}}
	var stderr bytes.Buffer
	if err := (Catalog{Client: node.requester(), Streams: Streams{Stderr: &stderr}}).Run("lock", nil); err != nil {
		t.Fatal(err)
	}
	if len(node.locks) != 1 || node.locks[0].Type != protocol.MsgTypeLockIdentity || node.locks[0].Reason != lockReason ||
		stderr.String() != "signer locked\n" {
		t.Fatalf("locks %+v, stderr %q", node.locks, stderr.String())
	}
	node.lock = protocol.LockIdentityResultMessage{Code: protocol.ErrCodeAuthorizationDenied, Error: "authorization denied"}
	err := (Catalog{Client: node.requester()}).Run("lock", nil)
	if err == nil || err.Error() != "lock failed: authorization denied" {
		t.Fatalf("refused lock: %v", err)
	}
}

// A restrictive value the signer could not save holds now; the command says
// so, with the signer's reason, instead of calling it not changed.
func TestSettingsSetAppliedNotSaved(t *testing.T) {
	for _, tc := range []struct{ serverError, want string }{
		{"lock_on_disconnect is set to true and in effect now, but it was not saved: disk full",
			"lock_on_disconnect is set to true and in effect now, but it was not saved: disk full"},
		{"", "lock_on_disconnect is in effect but not saved"},
	} {
		node := &settingsNode{result: protocol.UpdateAdminSettingResultMessage{
			Key: "lock_on_disconnect", Code: protocol.ResultCodeAppliedNotSaved, Error: tc.serverError,
		}}
		var stderr bytes.Buffer
		err := (Catalog{Client: node.requester(), Streams: Streams{Stderr: &stderr}}).Run("settings", []string{"set", "lock_on_disconnect", "true"})
		if err == nil || err.Error() != tc.want || protocol.CodeForError(err) != protocol.ResultCodeAppliedNotSaved ||
			stderr.Len() != 0 || len(node.updates) != 1 {
			t.Errorf("server error %q: err %v (code %s), stderr %q, updates %d",
				tc.serverError, err, protocol.CodeForError(err), stderr.String(), len(node.updates))
		}
	}
}

func TestOnlyLockWaitsForLogin(t *testing.T) {
	if !CatalogWaitsForLogin("lock", nil) {
		t.Fatal("lock does not wait for the login slot")
	}
	for _, args := range [][]string{{"show"}, {"set", "theme", "dark"}} {
		if CatalogWaitsForLogin("settings", args) {
			t.Fatalf("settings %v waits for the login slot", args)
		}
	}
	if CatalogWaitsForLogin("lock", []string{"now"}) {
		t.Fatal("a malformed lock waits for the login slot")
	}
}

// A change whose login unlocked a locked signer says so first, whatever
// becomes of the change, and says what apadmin's exit does; one made on an
// unlocked signer says nothing of it.
func TestSettingsSetWarnsWhenItsLoginUnlocked(t *testing.T) {
	const warning = "warning: the signer was locked and was unlocked to make this change; " +
		"it locks again when apadmin exits unless lock_on_disconnect is false\n"
	decline := func(string) (bool, error) { return false, nil }
	for _, tc := range []struct {
		name            string
		unlockedAtLogin bool
		key, value      string
		wantStderr      string
		wantErr         bool
	}{
		{"made", true, "theme", "dark", warning + "theme set to dark\n", false},
		{"declined", true, "user_auto_approve", "true", warning, true},
		{"already unlocked", false, "theme", "dark", "theme set to dark\n", false},
	} {
		node := &settingsNode{result: protocol.UpdateAdminSettingResultMessage{Success: true}}
		var stderr bytes.Buffer
		err := (Catalog{Client: node.requester(), Streams: Streams{Stderr: &stderr}, ConfirmOnTerminal: decline,
			UnlockedAtLogin: tc.unlockedAtLogin}).Run("settings", []string{"set", tc.key, tc.value})
		if (err != nil) != tc.wantErr || stderr.String() != tc.wantStderr {
			t.Errorf("%s: err %v, stderr %q", tc.name, err, stderr.String())
		}
	}
}
