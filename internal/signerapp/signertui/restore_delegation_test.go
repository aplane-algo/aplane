// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// A preview flags each key the restore gives to an enrolled agent, names
// the agent for the highlighted one, and counts the selected ones with the
// mode beside the Restore button; Restore sends the digest of exactly the
// selected ones.
func TestRestorePreviewConfirmsTheKeysGivenToAgents(t *testing.T) {
	const given, other, plain = "GIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGI", "OTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTH", "PLAINPLAINPLAINPLAINPLAINPLAINPLAINPLAINPLAINPLAINPLAINPL"
	const agent = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	client, written := wireClient(t)
	m := Model{viewState: ViewRestorePreview, width: 80, height: 24, adminClient: client}
	m.restore.archivePath = "backup.tar.gz"
	m.restore.passphrase = []byte("export-passphrase")
	m.restore.agentChanges = "review"
	m.restore.previewKeys = []RestoreKeyInfo{
		{Address: given, KeyType: "native.ed25519", DelegatesTo: agent},
		{Address: other, KeyType: "native.ed25519", DelegatesTo: agent},
		{Address: plain, KeyType: "native.ed25519"},
	}
	m.restore.selected = map[string]bool{given: true, plain: true}

	view := requireFits(t, m, 80, 24)
	if !strings.Contains(view, "agent") || !strings.Contains(view, "Given to agent "+agent) ||
		!strings.Contains(view, "Gives 1 selected key(s) to enrolled agents; agent_changes: review") {
		t.Fatalf("preview does not show the key given to an agent:\n%s", view)
	}
	m.restore.selectedKey = 2
	if view := requireFits(t, m, 80, 24); strings.Contains(view, "Given to agent") {
		t.Fatalf("a key given to no agent names one:\n%s", view)
	}

	m.restore.previewFocus = restoreFocusAction
	next, cmd := m.handleRestorePreviewKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if next.(Model).viewState != ViewRestoring || cmd == nil {
		t.Fatal("Restore did not start the restore")
	}
	var sent protocol.RestoreBackupMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil {
		t.Fatal(err)
	}
	want := adminproto.RestoreDelegationDigest("review", []adminproto.RestoreDelegation{{Selector: given, Fingerprint: agent}})
	if sent.DelegationDigest != want {
		t.Fatalf("delegation_digest = %q, want %q, the digest of the one selected key given to an agent", sent.DelegationDigest, want)
	}
}

// A restore the node refuses because what it gives to agents changed since
// the preview goes back to the passphrase screen, which previews again.
func TestRestoreDelegationMismatchPreviewsAgain(t *testing.T) {
	m := Model{viewState: ViewRestoring, restore: restoreState{archivePath: "backup.tar.gz", replaceExisting: true}}
	got, _ := updateForTest(t, m, RestoreBackupResultMsg{Result: RestoreBackupResultMessage{
		Code:      protocol.ResultCodeRestoreDelegationMismatch,
		Delegated: []protocol.RestoreDelegation{{Selector: "ADDR", Fingerprint: "SHA256:x"}},
	}})
	if got.viewState != ViewRestorePassphrase || got.restore.replaceExisting || !strings.Contains(got.restore.passphraseError, "preview it again") {
		t.Fatalf("mismatch left view %v, replace %v, message %q", got.viewState, got.restore.replaceExisting, got.restore.passphraseError)
	}
	got.restore.passphrase = []byte("export-passphrase")
	next, _ := got.handleRestorePassphraseKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if !next.(Model).restore.previewing {
		t.Fatal("Enter after the mismatch did not preview again")
	}
}

// An undo the signer refuses for the keys it gives to agents asks the
// operator to confirm them, with the mode; confirming sends the undo again
// with the digest the refusal reported, and cancelling returns to where the
// undo was asked for.
func TestUndoThatGivesKeysToAgentsAsksToConfirmThem(t *testing.T) {
	const key = "GIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGI"
	const agent = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	refusal := RollbackRestoreResultMsg{Result: protocol.RollbackRestoreResultMessage{
		Code: protocol.ResultCodeRestoreDelegationMismatch, Error: "rollback refused",
		Delegated: []protocol.RestoreDelegation{{Selector: key, Fingerprint: agent}}, DelegatedOmitted: 5,
		AgentChanges: "direct", DelegationDigest: "DIGEST",
	}}
	client, written := wireClient(t)
	m := Model{viewState: ViewRestoring, width: 80, height: 24, adminClient: client}
	m.backups.undoPending = true
	got, _ := updateForTest(t, m, refusal)
	if got.viewState != ViewRollbackDelegationConfirm || !got.backups.undoPending {
		t.Fatalf("refusal left view %v, undo pending %v", got.viewState, got.backups.undoPending)
	}
	view := requireFits(t, got, 80, 24)
	for _, want := range []string{"gives 6 key(s) to enrolled agents, under", "agent_changes direct:", key, "agent " + agent, "and 5 more not listed", "UNDO"} {
		if !strings.Contains(view, want) {
			t.Fatalf("confirmation does not show %q:\n%s", want, view)
		}
	}

	next, cmd := got.handleRollbackDelegationConfirmKeys(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	if next.(Model).viewState != ViewRestoring || cmd == nil {
		t.Fatal("y did not send the undo again")
	}
	var sent protocol.RollbackRestoreMessage
	if err := json.Unmarshal([]byte(written(cmd)), &sent); err != nil || sent.DelegationDigest != "DIGEST" {
		t.Fatalf("undo sent %+v (%v), want the reported digest", sent, err)
	}

	back, _ := got.handleRollbackDelegationConfirmKeys(tea.KeyMsg{Type: tea.KeyEsc})
	if back.(Model).viewState != ViewBackups || back.(Model).backups.undoPending {
		t.Fatalf("cancel from the Backups page left view %v, undo pending %v", back.(Model).viewState, back.(Model).backups.undoPending)
	}
	recovery := Model{viewState: ViewRestoring, signerState: signerRuntimeRecovery, adminClient: client}
	fromRecovery, _ := updateForTest(t, recovery, refusal)
	back, _ = fromRecovery.handleRollbackDelegationConfirmKeys(tea.KeyMsg{Type: tea.KeyEsc})
	if back.(Model).viewState != ViewStoreRecovery {
		t.Fatalf("cancel from the recovery screen left view %v", back.(Model).viewState)
	}
}

// The undo confirmation shows every key the reply lists, a page at a time,
// and counts those the reply left out.
func TestUndoConfirmationScrollsThroughEveryListedKey(t *testing.T) {
	var delegated []protocol.RestoreDelegation
	for i := range 6 {
		delegated = append(delegated, protocol.RestoreDelegation{Selector: fmt.Sprintf("KEY%dKEY", i), Fingerprint: "SHA256:agent"})
	}
	m := Model{viewState: ViewRestoring, width: 80, height: 24}.openRollbackDelegationConfirm(protocol.RollbackRestoreResultMessage{
		Code: protocol.ResultCodeRestoreDelegationMismatch, Delegated: delegated, DelegatedOmitted: 3,
		AgentChanges: "review", DelegationDigest: "DIGEST",
	})
	press := func(m Model, key tea.KeyType) Model {
		next, _ := m.handleRollbackDelegationConfirmKeys(tea.KeyMsg{Type: key})
		return next.(Model)
	}
	view := requireFits(t, m, 80, 24)
	for _, want := range []string{"gives 9 key(s)", "KEY0KEY", "KEY3KEY", "keys 1-4 of 6 listed; up/down to scroll", "and 3 more not listed"} {
		if !strings.Contains(view, want) {
			t.Fatalf("first page does not show %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "KEY4KEY") {
		t.Fatalf("first page shows a fifth key:\n%s", view)
	}
	for range 5 {
		m = press(m, tea.KeyDown)
	}
	if view := requireFits(t, m, 80, 24); !strings.Contains(view, "KEY5KEY") || strings.Contains(view, "KEY1KEY") || !strings.Contains(view, "keys 3-6 of 6 listed") {
		t.Fatalf("scrolling past the end does not stop at the last page:\n%s", view)
	}
	if view := requireFits(t, press(m, tea.KeyUp), 80, 24); !strings.Contains(view, "KEY1KEY") || !strings.Contains(view, "keys 2-5 of 6 listed") {
		t.Fatalf("up does not scroll back:\n%s", view)
	}
}

// A lock while the undo confirmation is open ends the undo, since no
// request is in flight to report back to the Backups page: a later refused
// rollback lands where any refused rollback does. An undo in flight keeps
// the page for its late reply.
func TestLockDuringUndoConfirmationEndsTheUndo(t *testing.T) {
	m := Model{viewState: ViewRestoring, signerStatusKnown: true, signerState: signerRuntimeUnlocked}
	m.backups.undoPending = true
	m = m.openRollbackDelegationConfirm(protocol.RollbackRestoreResultMessage{
		Code:      protocol.ResultCodeRestoreDelegationMismatch,
		Delegated: []protocol.RestoreDelegation{{Selector: "KEY", Fingerprint: "SHA256:agent"}}, DelegationDigest: "DIGEST",
	})
	m.applySignerLockedState()
	if m.backups.undoPending || m.restore.rollbackConfirm.digest != "" {
		t.Fatalf("the lock left undo pending %v, confirmation %+v", m.backups.undoPending, m.restore.rollbackConfirm)
	}
	m.applySignerUnlockedState(1)
	got, _ := updateForTest(t, m, RollbackRestoreResultMsg{Result: protocol.RollbackRestoreResultMessage{
		Code: protocol.ResultCodeRestoreRollbackRefused, Error: "there is no restore to undo",
	}})
	if got.viewState != ViewKeyList || got.lastError == "" {
		t.Fatalf("a refused rollback after the lock left view %v, error %q", got.viewState, got.lastError)
	}

	inFlight := Model{viewState: ViewRestoring}
	inFlight.backups.undoPending = true
	inFlight.applySignerLockedState()
	if !inFlight.backups.undoPending {
		t.Fatal("a lock dropped the undo in flight, whose late reply reports to the Backups page")
	}
}

// With nothing selected, the preview counts no key given to an agent: the
// restore would send nothing.
func TestRestorePreviewWithNothingSelectedGivesNothing(t *testing.T) {
	m := Model{viewState: ViewRestorePreview, width: 80, height: 24}
	m.restore.agentChanges = "review"
	m.restore.previewKeys = []RestoreKeyInfo{
		{Address: "GIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGI", KeyType: "native.ed25519", DelegatesTo: "SHA256:agent"},
	}
	if view := requireFits(t, m, 80, 24); strings.Contains(view, "Gives") {
		t.Fatalf("a preview with nothing selected counts keys given:\n%s", view)
	}
}
