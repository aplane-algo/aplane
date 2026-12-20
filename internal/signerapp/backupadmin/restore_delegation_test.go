// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backupadmin

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkcrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"golang.org/x/crypto/ssh"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/backup"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// enrollAgent enrolls a fresh SSH key as an agent on ir and returns its
// fingerprint.
func enrollAgent(t *testing.T, ir *productruntime.Runtime) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ir.QueueEnrollment(key, auth.RoleAgent, "builder", ""); err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if _, _, _, err := ir.ApproveEnrollment(fingerprint, auth.RoleAgent, "builder", ""); err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

// writeArchiveOfKeyBy writes a managed archive holding one new Ed25519
// credential that records generatedBy, and returns its path and address.
func writeArchiveOfKeyBy(t *testing.T, paths storepaths.Paths, generatedBy string) (string, string) {
	t.Helper()
	account := sdkcrypto.GenerateAccount()
	return writeArchiveOfAccountBy(t, paths, account, generatedBy, "delegation"), account.Address.String()
}

// writeArchiveOfAccountBy writes a managed archive named name holding
// account's Ed25519 credential, recording generatedBy, and returns its path.
func writeArchiveOfAccountBy(t *testing.T, paths storepaths.Paths, account sdkcrypto.Account, generatedBy, name string) string {
	t.Helper()
	root := t.TempDir()
	apbDir := filepath.Join(root, "apb")
	if err := os.MkdirAll(apbDir, 0o750); err != nil {
		t.Fatal(err)
	}
	payload := keys.NewEd25519Payload(account.PrivateKey[32:], account.PrivateKey)
	payload.GeneratedBy = generatedBy
	keyJSON, err := keys.MarshalPayload(payload)
	payload.ZeroSecrets()
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(keyJSON)
	selector := account.Address.String()
	encrypted, err := crypto.EncryptStandalone(keyJSON, []byte("export-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(apbDir, selector+".apb"), encrypted, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := backup.WriteSealedManifest(root, noderole.RoleSigner, time.Unix(1_700_000_000, 0), []byte("export-passphrase"), nil); err != nil {
		t.Fatal(err)
	}
	archivePath := backup.BuildManagedArchivePath(paths, name)
	if err := backup.CreateTarGzArchive(root, archivePath); err != nil {
		t.Fatal(err)
	}
	return archivePath
}

// A restore that gives a key to an enrolled agent applies only with the
// delegation digest of its preview: an omitted digest, or one from before
// agent_changes changed, is refused before anything is written.
func TestRestoreThatGivesAKeyToAnAgentNeedsItsDigest(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var reloads atomic.Int64
	ir := testUnlockedBackupIdentityRuntime(t, paths, &reloads)
	service := directRestoreTestService(paths, ir)
	fingerprint := enrollAgent(t, ir)
	archivePath, selector := writeArchiveOfKeyBy(t, paths, auth.RoleAgent.PrincipalID(fingerprint))
	request := func(digest string) adminproto.RestoreBackupRequest {
		return adminproto.RestoreBackupRequest{
			OperationID: "restore-" + digest, ArchivePath: archivePath,
			ExportPassphrase: []byte("export-passphrase"), DelegationDigest: digest,
		}
	}
	written := func() bool {
		_, err := os.Stat(filepath.Join(resolveAtomicTestGeneration(t, paths).KeysDir(), selector+".key"))
		return err == nil
	}

	preview := service.PreviewRestore(adminproto.PreviewRestoreRequest{ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase")})
	if preview.Error != "" || len(preview.Keys) != 1 || preview.Keys[0].DelegatesTo != fingerprint || preview.AgentChanges != "review" {
		t.Fatalf("PreviewRestore() = %+v, want the key marked as given to %s under review", preview, fingerprint)
	}
	want := []adminproto.Delegation{{Selector: selector, Fingerprint: fingerprint}}
	digest := adminproto.DelegationDigest(preview.AgentChanges, want)

	omitted := service.RestoreBackup(request(""))
	if omitted.Success || omitted.Code != protocol.ResultCodeRestoreDelegationMismatch || len(omitted.Delegated) != 1 || omitted.Delegated[0] != want[0] || written() {
		t.Fatalf("RestoreBackup(no digest) = %+v, want restore_delegation_mismatch naming the key, nothing written", omitted)
	}

	ir.Config().SetAgentChanges(productruntime.AgentChangesDirect)
	stale := service.RestoreBackup(request(digest))
	if stale.Success || stale.Code != protocol.ResultCodeRestoreDelegationMismatch || written() {
		t.Fatalf("RestoreBackup(digest from before direct) = %+v, want restore_delegation_mismatch, nothing written", stale)
	}
	ir.Config().SetAgentChanges(productruntime.AgentChangesReview)

	restored := service.RestoreBackup(request(digest))
	if !restored.Success || len(restored.Delegated) != 1 || restored.Delegated[0] != want[0] || !written() {
		t.Fatalf("RestoreBackup(preview's digest) = %+v, want the key restored and given to %s", restored, fingerprint)
	}
}

// A key whose generator is no agent enrolled here gives nothing, so its
// restore needs no digest, and a digest it was not shown is refused.
func TestRestoreThatGivesNoKeyToAnAgentNeedsNoDigest(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var reloads atomic.Int64
	ir := testUnlockedBackupIdentityRuntime(t, paths, &reloads)
	service := directRestoreTestService(paths, ir)
	archivePath, _ := writeArchiveOfKeyBy(t, paths, auth.RoleAgent.PrincipalID("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))

	preview := service.PreviewRestore(adminproto.PreviewRestoreRequest{ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase")})
	if preview.Error != "" || len(preview.Keys) != 1 || preview.Keys[0].DelegatesTo != "" {
		t.Fatalf("PreviewRestore() = %+v, want no key given to an agent", preview)
	}
	unshown := service.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore-unshown", ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"),
		DelegationDigest: adminproto.DelegationDigest("review", []adminproto.Delegation{{Selector: "X", Fingerprint: "Y"}}),
	})
	if unshown.Success || unshown.Code != protocol.ResultCodeRestoreDelegationMismatch {
		t.Fatalf("RestoreBackup(a digest it was not shown) = %+v, want restore_delegation_mismatch", unshown)
	}
	restored := service.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore-plain", ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"),
	})
	if !restored.Success || len(restored.Delegated) != 0 {
		t.Fatalf("RestoreBackup(no digest) = %+v, want restored, nothing given", restored)
	}
}

// Undoing a restore that took a key from an agent gives the key back, so the
// rollback needs the operator's confirmation as a restore does: refused
// without a digest, refused with one from before agent_changes changed, each
// refusal reporting the keys, the mode and their digest, and done with it.
func TestRollbackThatGivesAKeyBackToAnAgentNeedsItsDigest(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var reloads atomic.Int64
	ir := testUnlockedBackupIdentityRuntime(t, paths, &reloads)
	service := directRestoreTestService(paths, ir)
	fingerprint := enrollAgent(t, ir)
	account := sdkcrypto.GenerateAccount()
	selector := account.Address.String()
	agents := writeArchiveOfAccountBy(t, paths, account, auth.RoleAgent.PrincipalID(fingerprint), "agents-copy")
	admins := writeArchiveOfAccountBy(t, paths, account, auth.SystemProductAdminPrincipalID, "admins-copy")
	given := []adminproto.Delegation{{Selector: selector, Fingerprint: fingerprint}}
	restore := func(archivePath, digest string) adminproto.RestoreBackupResult {
		return service.RestoreBackup(adminproto.RestoreBackupRequest{
			OperationID: "restore-" + filepath.Base(archivePath), ArchivePath: archivePath,
			ExportPassphrase: []byte("export-passphrase"), ReplaceExisting: true, DelegationDigest: digest,
		})
	}
	// heldByAgent reads, by the rule itself, whether the node's copy of the
	// key records the agent: restoring the agent's copy then gives nothing.
	heldByAgent := func() bool {
		preview := service.PreviewRestore(adminproto.PreviewRestoreRequest{ArchivePath: agents, ExportPassphrase: []byte("export-passphrase")})
		if preview.Error != "" || len(preview.Keys) != 1 {
			t.Fatalf("PreviewRestore(agent's copy) = %+v", preview)
		}
		return preview.Keys[0].DelegatesTo == ""
	}

	if result := restore(agents, adminproto.DelegationDigest("review", given)); !result.Success || !heldByAgent() {
		t.Fatalf("restore of the agent's copy = %+v", result)
	}
	if result := restore(admins, ""); !result.Success || heldByAgent() {
		t.Fatalf("restore of the admin's copy over it = %+v, want it taken from the agent with no digest", result)
	}
	rollback := func(id, digest string) adminproto.RollbackRestoreResult {
		return service.RollbackRestore(adminproto.RollbackRestoreRequest{OperationID: id, DelegationDigest: digest})
	}

	omitted := rollback("rollback-1", "")
	reviewDigest := adminproto.DelegationDigest("review", given)
	if omitted.Success || omitted.Code != protocol.ResultCodeRestoreDelegationMismatch || len(omitted.Delegated) != 1 || omitted.Delegated[0] != given[0] ||
		omitted.AgentChanges != "review" || omitted.DelegationDigest != reviewDigest || heldByAgent() {
		t.Fatalf("RollbackRestore(no digest) = %+v, want restore_delegation_mismatch reporting the key, review and its digest, nothing changed", omitted)
	}

	ir.Config().SetAgentChanges(productruntime.AgentChangesDirect)
	stale := rollback("rollback-2", reviewDigest)
	if stale.Success || stale.Code != protocol.ResultCodeRestoreDelegationMismatch || stale.AgentChanges != "direct" ||
		stale.DelegationDigest != adminproto.DelegationDigest("direct", given) || heldByAgent() {
		t.Fatalf("RollbackRestore(digest from before direct) = %+v, want restore_delegation_mismatch reporting direct, nothing changed", stale)
	}
	ir.Config().SetAgentChanges(productruntime.AgentChangesReview)

	confirmed := rollback("rollback-3", omitted.DelegationDigest)
	if !confirmed.Success || len(confirmed.Delegated) != 1 || confirmed.Delegated[0] != given[0] || confirmed.DelegationDigest != "" || !heldByAgent() {
		t.Fatalf("RollbackRestore(reported digest) = %+v, want the key back with the agent", confirmed)
	}
}

// While agent_changes is in effect but not saved, a restore that gives a
// key to an enrolled agent is refused whatever digest it sends, its preview
// saying why, as an agent's enrollment approval is: a restart would load
// the saved mode, not the one the operator confirmed. A restore that gives
// none is not, and once the mode is saved the same digest restores the key.
func TestRestoreThatGivesAKeyToAnAgentIsRefusedWhileAgentChangesIsUnsaved(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var reloads atomic.Int64
	ir := testUnlockedBackupIdentityRuntime(t, paths, &reloads)
	service := directRestoreTestService(paths, ir)
	fingerprint := enrollAgent(t, ir)
	archivePath, selector := writeArchiveOfKeyBy(t, paths, auth.RoleAgent.PrincipalID(fingerprint))
	plainAccount := sdkcrypto.GenerateAccount()
	plainArchive := writeArchiveOfAccountBy(t, paths, plainAccount, auth.SystemProductAdminPrincipalID, "plain")
	plainSelector := plainAccount.Address.String()
	written := func(selector string) bool {
		_, err := os.Stat(filepath.Join(resolveAtomicTestGeneration(t, paths).KeysDir(), selector+".key"))
		return err == nil
	}
	digest := adminproto.DelegationDigest("review", []adminproto.Delegation{{Selector: selector, Fingerprint: fingerprint}})
	restore := func(id, archivePath, digest string) adminproto.RestoreBackupResult {
		return service.RestoreBackup(adminproto.RestoreBackupRequest{
			OperationID: id, ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"), DelegationDigest: digest,
		})
	}
	ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, true)

	preview := service.PreviewRestore(adminproto.PreviewRestoreRequest{ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase")})
	if preview.Error != "" || preview.AgentChanges != "review" || !preview.AgentChangesUnsaved {
		t.Fatalf("PreviewRestore() = %+v, want review reported unsaved", preview)
	}
	refused := restore("restore-unsaved", archivePath, digest)
	if refused.Success || refused.Code != protocol.ResultCodeAgentChangesUnsaved || len(refused.Delegated) != 1 || written(selector) {
		t.Fatalf("RestoreBackup(preview's digest, mode unsaved) = %+v, want agent_changes_unsaved naming the key, nothing written", refused)
	}
	if !strings.Contains(refused.Error, "save it by setting agent_changes again in Settings, then restore again") || strings.Contains(refused.Error, "recovery") {
		t.Fatalf("the refusal does not say to save the mode in Settings: %s", refused.Error)
	}
	// The digest is judged first, so an operator who confirmed nothing, or
	// something else, is told that rather than to save the mode.
	for id, unconfirmed := range map[string]string{"restore-unsaved-omitted": "", "restore-unsaved-other": adminproto.DelegationDigest("direct", nil)} {
		if result := restore(id, archivePath, unconfirmed); result.Success || result.Code != protocol.ResultCodeRestoreDelegationMismatch || written(selector) {
			t.Fatalf("RestoreBackup(digest %q, mode unsaved) = %+v, want restore_delegation_mismatch", unconfirmed, result)
		}
	}
	if plain := restore("restore-plain", plainArchive, ""); !plain.Success || !written(plainSelector) {
		t.Fatalf("RestoreBackup(a key given to no agent, mode unsaved) = %+v, want it restored", plain)
	}

	ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, false)
	if restored := restore("restore-saved", archivePath, digest); !restored.Success || !written(selector) {
		t.Fatalf("RestoreBackup(preview's digest, mode saved) = %+v, want the key restored", restored)
	}
}

// A rollback that gives a key back to an agent is refused while
// agent_changes is not saved, whatever digest it sends: its refusals
// report the mode unsaved, and once it is saved the reported digest rolls
// back.
func TestRollbackThatGivesAKeyBackToAnAgentIsRefusedWhileAgentChangesIsUnsaved(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var reloads atomic.Int64
	ir := testUnlockedBackupIdentityRuntime(t, paths, &reloads)
	service := directRestoreTestService(paths, ir)
	fingerprint := enrollAgent(t, ir)
	account := sdkcrypto.GenerateAccount()
	given := []adminproto.Delegation{{Selector: account.Address.String(), Fingerprint: fingerprint}}
	agents := writeArchiveOfAccountBy(t, paths, account, auth.RoleAgent.PrincipalID(fingerprint), "agents-copy")
	admins := writeArchiveOfAccountBy(t, paths, account, auth.SystemProductAdminPrincipalID, "admins-copy")
	for _, archive := range []struct{ path, digest string }{{agents, adminproto.DelegationDigest("review", given)}, {admins, ""}} {
		if result := service.RestoreBackup(adminproto.RestoreBackupRequest{
			OperationID: "restore-" + filepath.Base(archive.path), ArchivePath: archive.path,
			ExportPassphrase: []byte("export-passphrase"), ReplaceExisting: true, DelegationDigest: archive.digest,
		}); !result.Success {
			t.Fatalf("restore of %s = %+v", archive.path, result)
		}
	}
	generation := func() string { return resolveAtomicTestGeneration(t, paths).GenerationID() }
	before := generation()
	rollback := func(id, digest string) adminproto.RollbackRestoreResult {
		return service.RollbackRestore(adminproto.RollbackRestoreRequest{OperationID: id, DelegationDigest: digest})
	}
	ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, true)

	omitted := rollback("rollback-1", "")
	if omitted.Success || omitted.Code != protocol.ResultCodeRestoreDelegationMismatch || omitted.AgentChanges != "review" ||
		!omitted.AgentChangesUnsaved || omitted.DelegationDigest == "" || generation() != before {
		t.Fatalf("RollbackRestore(no digest, mode unsaved) = %+v, want restore_delegation_mismatch reporting review unsaved", omitted)
	}
	refused := rollback("rollback-2", omitted.DelegationDigest)
	if refused.Success || refused.Code != protocol.ResultCodeAgentChangesUnsaved || refused.AgentChanges != "review" ||
		!refused.AgentChangesUnsaved || len(refused.Delegated) != 1 || generation() != before {
		t.Fatalf("RollbackRestore(reported digest, mode unsaved) = %+v, want agent_changes_unsaved naming the key, nothing changed", refused)
	}

	ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, false)
	if confirmed := rollback("rollback-3", omitted.DelegationDigest); !confirmed.Success || confirmed.AgentChangesUnsaved || generation() == before {
		t.Fatalf("RollbackRestore(reported digest, mode saved) = %+v, want it rolled back", confirmed)
	}
}

// A rollback that gives no key to an agent is not refused while
// agent_changes is not saved, and reports nothing unsaved.
func TestRollbackThatGivesNoKeyToAnAgentIsNotRefusedWhileAgentChangesIsUnsaved(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var reloads atomic.Int64
	ir := testUnlockedBackupIdentityRuntime(t, paths, &reloads)
	service := directRestoreTestService(paths, ir)
	enrollAgent(t, ir)
	archivePath, _ := writeArchiveOfKeyBy(t, paths, auth.SystemProductAdminPrincipalID)
	if result := service.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore-plain", ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"),
	}); !result.Success {
		t.Fatalf("restore = %+v", result)
	}
	before := resolveAtomicTestGeneration(t, paths).GenerationID()
	ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, true)
	result := service.RollbackRestore(adminproto.RollbackRestoreRequest{OperationID: "rollback-plain"})
	if !result.Success || result.AgentChangesUnsaved || resolveAtomicTestGeneration(t, paths).GenerationID() == before {
		t.Fatalf("RollbackRestore(no key given, mode unsaved) = %+v, want it rolled back", result)
	}
}

// In recovery, where apadmin opens no Settings, the refusals of a restore
// and a rollback while agent_changes is not saved say to restart the
// daemon, and a restore's that the keys may be left out instead; a restore
// that leaves them out is not refused for the mode.
func TestRecoveryRefusalsWhileAgentChangesIsUnsavedSayWhatWorks(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	var reloads atomic.Int64
	ir := testUnlockedBackupIdentityRuntime(t, paths, &reloads)
	service := directRestoreTestService(paths, ir)
	fingerprint := enrollAgent(t, ir)
	account := sdkcrypto.GenerateAccount()
	digest := adminproto.DelegationDigest("review", []adminproto.Delegation{{Selector: account.Address.String(), Fingerprint: fingerprint}})
	agents := writeArchiveOfAccountBy(t, paths, account, auth.RoleAgent.PrincipalID(fingerprint), "agents-copy")
	admins := writeArchiveOfAccountBy(t, paths, account, auth.SystemProductAdminPrincipalID, "admins-copy")
	restore := func(archivePath, digest string) adminproto.RestoreBackupResult {
		return service.RestoreBackup(adminproto.RestoreBackupRequest{
			OperationID: "restore-" + filepath.Base(archivePath), ArchivePath: archivePath,
			ExportPassphrase: []byte("export-passphrase"), ReplaceExisting: true, DelegationDigest: digest,
		})
	}
	if result := restore(agents, digest); !result.Success {
		t.Fatalf("restore of the agent's copy = %+v", result)
	}
	if result := restore(admins, ""); !result.Success {
		t.Fatalf("restore of the admin's copy = %+v", result)
	}
	ir.EnterRecovery(nil)
	ir.Config().SetUnsaved(adminproto.AdminSettingAgentChanges, true)

	const restart = "in recovery, restart the daemon, which starts under the saved mode, then "
	rolled := service.RollbackRestore(adminproto.RollbackRestoreRequest{OperationID: "rollback-1", DelegationDigest: digest})
	if rolled.Code != protocol.ResultCodeAgentChangesUnsaved || !strings.HasSuffix(rolled.Error, restart+"rollback again") || strings.Contains(rolled.Error, "Settings") {
		t.Fatalf("RollbackRestore(in recovery, mode unsaved) = %+v", rolled)
	}
	refused := restore(agents, digest)
	if refused.Code != protocol.ResultCodeAgentChangesUnsaved || strings.Contains(refused.Error, "Settings") ||
		!strings.HasSuffix(refused.Error, restart+"restore again, or leave these keys out of the selection if the repair does not need them") {
		t.Fatalf("RestoreBackup(in recovery, mode unsaved) = %+v", refused)
	}
	plain, _ := writeArchiveOfKeyBy(t, paths, auth.SystemProductAdminPrincipalID)
	if result := restore(plain, ""); !result.Success {
		t.Fatalf("RestoreBackup(in recovery, no key given, mode unsaved) = %+v, want it restored", result)
	}
}
