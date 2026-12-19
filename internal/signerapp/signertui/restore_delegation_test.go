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
	want := adminproto.DelegationDigest("review", []adminproto.Delegation{{Selector: given, Fingerprint: agent}})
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

// While agent_changes is not saved, the restore preview and the undo
// confirmation say so beside the mode, within 80x24, since the signer
// refuses a restore or undo that gives keys to agents until it is saved.
func TestRestoreAndUndoConfirmationsSayAgentChangesIsUnsaved(t *testing.T) {
	const key = "GIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGI"
	const agent = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const unsaved = "not saved; save it in Settings first"
	text := unwrappedView
	preview := Model{viewState: ViewRestorePreview, width: 80, height: 24}
	preview.restore.archivePath = "backup.tar.gz"
	preview.restore.agentChanges = "review"
	preview.restore.previewKeys = []RestoreKeyInfo{{Address: key, KeyType: "native.ed25519", DelegatesTo: agent}}
	preview.restore.selected = map[string]bool{key: true}
	if view := requireFits(t, preview, 80, 24); strings.Contains(view, "not saved") {
		t.Fatalf("a saved mode is shown unsaved:\n%s", view)
	}
	preview.restore.agentChangesUnsaved = true
	if view := requireFits(t, preview, 80, 24); !strings.Contains(text(view), "agent_changes: review, "+unsaved) {
		t.Fatalf("the preview does not say the mode is not saved:\n%s", view)
	}

	var delegated []protocol.RestoreDelegation
	for i := range 6 {
		delegated = append(delegated, protocol.RestoreDelegation{Selector: fmt.Sprintf("KEY%dKEY", i), Fingerprint: agent})
	}
	undo := Model{viewState: ViewRestoring, width: 80, height: 24}.openRollbackDelegationConfirm(protocol.RollbackRestoreResultMessage{
		Code: protocol.ResultCodeRestoreDelegationMismatch, Delegated: delegated, DelegatedOmitted: 3,
		AgentChanges: "review", AgentChangesUnsaved: true, DelegationDigest: "DIGEST",
	})
	if view := requireFits(t, undo, 80, 24); !strings.Contains(text(view), "agent_changes review, "+unsaved) {
		t.Fatalf("the undo confirmation does not say the mode is not saved:\n%s", view)
	}
}

// unwrappedView is the text of view read across its wrapped lines, without
// the popup's border.
func unwrappedView(view string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("║", " ", "│", " ").Replace(view)), " ")
}

// In recovery, which opens no Settings, the restore preview and the undo
// confirmation say to restart the daemon instead, the preview also that the
// keys can be left out, within 80x24 with a long list, and with a preview
// error, which may then need the panel scrolled.
func TestRecoveryConfirmationsSayToRestartForAnUnsavedMode(t *testing.T) {
	const agent = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const restart = "not saved; restart the daemon to load the saved mode"
	for _, keys := range []int{1, 40} {
		for _, previewError := range []string{"", "Export passphrase no longer available; press Esc and re-enter it"} {
			m := Model{viewState: ViewRestorePreview, signerStatusKnown: true, signerState: signerRuntimeRecovery, width: 80, height: 24}
			m.restore.archivePath = "backup.tar.gz"
			m.restore.agentChanges, m.restore.agentChangesUnsaved = "review", true
			m.restore.previewError = previewError
			m.restore.selected = map[string]bool{}
			for i := range keys {
				address := fmt.Sprintf("GIVEN%02dGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENG", i)
				m.restore.previewKeys = append(m.restore.previewKeys, RestoreKeyInfo{Address: address, KeyType: "native.ed25519", DelegatesTo: agent, Label: strings.Repeat("label ", 10)})
				m.restore.selected[address] = true
			}
			view := requireFits(t, m, 80, 24)
			if got := unwrappedView(view); !strings.Contains(got, "agent_changes: review, "+restart+", or leave these keys out") ||
				!strings.Contains(got, "RESTORE") || strings.Contains(got, "Settings") {
				t.Fatalf("preview of %d keys in recovery, error %q:\n%s", keys, previewError, view)
			}
		}
	}

	var delegated []protocol.RestoreDelegation
	for i := range 64 {
		delegated = append(delegated, protocol.RestoreDelegation{Selector: fmt.Sprintf("KEY%dKEY", i), Fingerprint: agent})
	}
	undo := Model{viewState: ViewRestoring, signerStatusKnown: true, signerState: signerRuntimeRecovery, width: 80, height: 24}.openRollbackDelegationConfirm(
		protocol.RollbackRestoreResultMessage{Code: protocol.ResultCodeRestoreDelegationMismatch, Delegated: delegated, DelegatedOmitted: 3,
			AgentChanges: "review", AgentChangesUnsaved: true, DelegationDigest: "DIGEST"})
	view := requireFits(t, undo, 80, 24)
	if got := unwrappedView(view); !strings.Contains(got, "agent_changes review, "+restart+":") || !strings.Contains(got, "UNDO") || strings.Contains(got, "Settings") {
		t.Fatalf("undo confirmation in recovery:\n%s", view)
	}

	// The signer's own refusals, the rollback's on the recovery screen and
	// the restore's on its result.
	refused := Model{viewState: ViewRestoring, signerStatusKnown: true, signerState: signerRuntimeRecovery, width: 80, height: 24}
	refusal := "rollback refused: it gives 64 key(s) to enrolled agents, and the node's agent_changes mode (review) is in effect but not saved, so a restart would put them under the saved mode instead; in recovery, restart the daemon, which starts under the saved mode, then rollback again"
	refused, _ = updateForTest(t, refused, RollbackRestoreResultMsg{Result: protocol.RollbackRestoreResultMessage{Code: protocol.ResultCodeAgentChangesUnsaved, Error: refusal}})
	if view := requireFits(t, refused, 80, 24); refused.viewState != ViewStoreRecovery || !strings.Contains(unwrappedView(view), refusal) {
		t.Fatalf("the refused rollback in recovery, view %v:\n%s", refused.viewState, view)
	}
	restoring := Model{viewState: ViewRestoring, signerStatusKnown: true, signerState: signerRuntimeRecovery, width: 80, height: 24}
	restoring.restore.archivePath = "backup.tar.gz"
	refusal = strings.Replace(refusal, "rollback refused", "restore refused", 1)
	refusal = strings.Replace(refusal, "then rollback again", "then restore again, or leave these keys out of the selection if the repair does not need them", 1)
	restoring, _ = updateForTest(t, restoring, RestoreBackupResultMsg{Result: RestoreBackupResultMessage{Code: protocol.ResultCodeAgentChangesUnsaved, Error: refusal,
		Delegated: []protocol.RestoreDelegation{{Selector: "KEY", Fingerprint: agent}}}})
	if view := requireFits(t, restoring, 80, 24); restoring.viewState != ViewRestoreDisplay || !strings.Contains(unwrappedView(view), refusal) {
		t.Fatalf("the refused restore in recovery, view %v:\n%s", restoring.viewState, view)
	}
}

// The preview's reply carries the unsaved mode from the wire to the screen,
// and a later preview that reports it saved clears it.
func TestAPreviewReplyShowsTheUnsavedMode(t *testing.T) {
	const key = "GIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGIVENGI"
	m := Model{width: 80, height: 24}
	for _, unsaved := range []bool{true, false} {
		raw, err := json.Marshal(protocol.RestorePreviewMessage{
			BaseMessage: protocol.BaseMessage{Type: MsgTypeRestorePreview, ID: "preview-1"}, ArchivePath: "backup.tar.gz",
			Keys:         []protocol.RestoreKeyInfo{{Address: key, KeyType: "native.ed25519", DelegatesTo: "SHA256:agent"}},
			AgentChanges: "review", AgentChangesUnsaved: unsaved,
		})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := signerMessageDecoders[MsgTypeRestorePreview](raw)
		if err != nil {
			t.Fatal(err)
		}
		m.viewState, m.restore.previewing, m.restore.pendingID = ViewRestorePassphrase, true, "preview-1"
		m, _ = updateForTest(t, m, msg)
		m.restore.selected = map[string]bool{key: true}
		if view := requireFits(t, m, 80, 24); m.viewState != ViewRestorePreview ||
			strings.Contains(unwrappedView(view), "agent_changes: review, not saved; save it in Settings first") != unsaved {
			t.Fatalf("a preview reporting the mode unsaved %v, view %v:\n%s", unsaved, m.viewState, view)
		}
	}
}
