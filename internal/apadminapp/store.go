// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apadminapp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/backup"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/protocol"
)

const (
	backupImportUsage    = "usage: apadmin backup import <archive-path>"
	restorePreviewUsage  = "usage: apadmin restore preview <backup-id|name> [--address ADDRESS ...]"
	restoreApplyUsage    = "usage: apadmin restore apply <backup-id|name> [--address ADDRESS ...] [--replace-existing] [--delegation-digest HEX]"
	restoreRollbackUsage = "usage: apadmin restore rollback [--delegation-digest HEX]"
)

// Store runs daemon-owned backup, restore, and passphrase workflows. Secret
// collection belongs to the command adapter so terminal input rules are
// shared across command families.
type Store struct {
	Client        Requester
	Streams       Streams
	ReadSecret    func(prompt string) ([]byte, error)
	ReadConfirmed func(prompt, confirmation string) ([]byte, error)
	Confirm       func(prompt string) bool
	Now           func() time.Time
}

func (s Store) normalized() Store {
	s.Streams = s.Streams.normalized()
	if s.ReadSecret == nil {
		s.ReadSecret = func(string) ([]byte, error) { return nil, fmt.Errorf("secret reader is required") }
	}
	if s.ReadConfirmed == nil {
		s.ReadConfirmed = func(string, string) ([]byte, error) { return nil, fmt.Errorf("confirmed secret reader is required") }
	}
	if s.Confirm == nil {
		s.Confirm = func(string) bool { return false }
	}
	if s.Now == nil {
		s.Now = time.Now
	}
	return s
}

// StoreAuthMode validates the store command grammar before authentication.
func StoreAuthMode(command string, args []string) (AuthMode, error) {
	switch command {
	case "backup":
		if err := validateBackupArgs(args); err != nil {
			return AuthUnlock, err
		}
	case "restore":
		if err := validateRestoreArgs(args); err != nil {
			return AuthUnlock, err
		}
	case "changepass":
		if len(args) != 0 {
			return AuthUnlock, fmt.Errorf("usage: apadmin changepass")
		}
	default:
		return AuthUnlock, fmt.Errorf("unknown live store command %q", command)
	}
	return AuthUnlock, nil
}

func validateBackupArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: apadmin backup <create|import|list|export|delete>")
	}
	switch args[0] {
	case "create":
		if len(args) == 2 && args[1] == "all" {
			return nil
		}
		if len(args) == 3 && args[1] == "address" {
			return nil
		}
		return fmt.Errorf("usage: apadmin backup create <all|address ADDRESS>")
	case "import":
		if len(args) != 2 {
			return errors.New(backupImportUsage)
		}
	case "list":
		if len(args) != 1 {
			return fmt.Errorf("usage: apadmin backup list")
		}
	case "export":
		if len(args) != 3 {
			return fmt.Errorf("usage: apadmin backup export <backup-name|checksum> <destination-dir>")
		}
	case "delete":
		if len(args) != 2 {
			return fmt.Errorf("usage: apadmin backup delete <backup-id|name>")
		}
	default:
		return fmt.Errorf("usage: apadmin backup <create|import|list|export|delete>")
	}
	return nil
}

func validateRestoreArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: apadmin restore <preview|apply|rollback|reconcile>")
	}
	switch args[0] {
	case "preview":
		_, err := parseRestorePreview(args)
		return err
	case "apply":
		_, err := parseRestoreApply(args)
		return err
	case "rollback":
		_, err := parseRestoreRollback(args)
		return err
	case "reconcile":
		if len(args) != 1 {
			return fmt.Errorf("usage: apadmin restore reconcile")
		}
	default:
		return fmt.Errorf("usage: apadmin restore <preview|apply|rollback|reconcile>")
	}
	return nil
}

// restorePreview is a restore preview command line: the backup and the
// addresses a restore of it would select, none meaning every key.
type restorePreview struct {
	name      string
	addresses []string
}

// parseRestorePreview parses "preview <backup-id|name> [--address ADDRESS
// ...]".
func parseRestorePreview(args []string) (restorePreview, error) {
	if len(args) < 2 {
		return restorePreview{}, errors.New(restorePreviewUsage)
	}
	preview := restorePreview{name: args[1]}
	for i := 2; i < len(args); i++ {
		if args[i] != "--address" {
			return restorePreview{}, fmt.Errorf("unknown restore preview option: %s", args[i])
		}
		if i+1 >= len(args) {
			return restorePreview{}, errors.New(restorePreviewUsage)
		}
		preview.addresses = append(preview.addresses, args[i+1])
		i++
	}
	return preview, nil
}

// restoreApply is a restore apply command line: the backup and the options.
type restoreApply struct {
	name             string
	addresses        []string
	replaceExisting  bool
	delegationDigest string
}

// parseRestoreApply parses "apply <backup-id|name> [--address ADDRESS ...]
// [--replace-existing] [--delegation-digest HEX]".
func parseRestoreApply(args []string) (restoreApply, error) {
	if len(args) < 2 {
		return restoreApply{}, errors.New(restoreApplyUsage)
	}
	apply := restoreApply{name: args[1]}
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--replace-existing":
			apply.replaceExisting = true
		case "--address", "--delegation-digest":
			if i+1 >= len(args) {
				return restoreApply{}, errors.New(restoreApplyUsage)
			}
			if args[i] == "--address" {
				apply.addresses = append(apply.addresses, args[i+1])
			} else {
				apply.delegationDigest = args[i+1]
			}
			i++
		default:
			return restoreApply{}, fmt.Errorf("unknown restore apply option: %s", args[i])
		}
	}
	return apply, nil
}

// parseRestoreRollback returns the delegation digest a rollback command
// line confirms, empty when it gives none.
func parseRestoreRollback(args []string) (string, error) {
	switch {
	case len(args) == 1:
		return "", nil
	case len(args) == 3 && args[1] == "--delegation-digest":
		return args[2], nil
	default:
		return "", errors.New(restoreRollbackUsage)
	}
}

// RunBackup executes one validated managed-backup command.
func (s Store) RunBackup(args []string) error {
	s = s.normalized()
	if s.Client == nil {
		return fmt.Errorf("admin requester is required")
	}
	if err := validateBackupArgs(args); err != nil {
		return err
	}
	switch args[0] {
	case "create":
		return s.backupCreate(args[1:])
	case "import":
		return s.backupImport(args[1])
	case "list":
		return s.backupList()
	case "export":
		return s.backupExport(args[1], args[2])
	case "delete":
		return s.backupDelete(args[1])
	default:
		panic("validated backup verb")
	}
}

func (s Store) backupCreate(args []string) error {
	var addresses []string
	if args[0] == "address" {
		addresses = []string{args[1]}
	}
	exportPassphrase, err := s.ReadConfirmed("Enter export passphrase (for backup encryption): ", "Confirm export passphrase: ")
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(exportPassphrase)
	var result protocol.BackupResultMessage
	if err := s.Client.Request(protocol.BackupMessage{
		BaseMessage:      protocol.BaseMessage{Type: protocol.MsgTypeBackup, ID: s.requestID("backup-create")},
		ExportPassphrase: protocol.SensitiveBytes(exportPassphrase), Addresses: addresses,
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("backup failed", result.Code, result.Error)
	}
	s.info("managed backup created: %s", result.ArchivePath)
	if result.ArchiveChecksum != "" {
		s.info("checksum: %s", result.ArchiveChecksum)
	}
	if result.ArchiveSize > 0 {
		s.info("size: %s", backup.FormatFileSize(result.ArchiveSize))
	}
	if result.KeyCount > 0 {
		s.info("keys: %d", result.KeyCount)
	}
	if result.Verified {
		s.info("verified: yes")
	}
	if result.Warning != "" {
		s.warn("backup warning: %s", result.Warning)
	}
	return nil
}

// backupList prints each backup as name, size, checksum, creation time, and
// where that time came from, newest first.
func (s Store) backupList() error {
	var result protocol.BackupsListMessage
	if err := s.Client.Request(protocol.ListBackupsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListBackups, ID: s.requestID("backup-list")},
	}, &result); err != nil {
		return err
	}
	if result.Error != "" {
		return resultError("list backups failed", result.Code, result.Error)
	}
	if len(result.Backups) == 0 {
		s.info("no managed backups found")
		return nil
	}
	for _, item := range result.Backups {
		created, source := BackupCreatedTime(item)
		_, _ = fmt.Fprintf(s.Streams.Stdout, "%s  %s  %s  %s  %s\n", escaped([]any{
			item.FileName, backup.FormatFileSize(item.Size), item.Checksum,
			created.Format(time.RFC3339), source.Label(),
		})...)
	}
	return nil
}

func (s Store) backupImport(sourcePath string) error {
	source, err := PrepareBackupImportSource(sourcePath)
	if err != nil {
		return err
	}
	exportPassphrase, err := s.ReadSecret("Enter export passphrase for daemon validation: ")
	if err != nil {
		return fmt.Errorf("failed to read backup export passphrase: %w", err)
	}
	defer crypto.ZeroBytes(exportPassphrase)
	name, checksum, size := source.Name, source.Checksum, source.Size
	var begin protocol.BeginBackupImportResultMessage
	if err := s.Client.Request(protocol.BeginBackupImportMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeBeginBackupImport, ID: s.requestID("backup-import-begin")}, FileName: name,
	}, &begin); err != nil {
		return err
	}
	if !begin.Success {
		return resultError("backup import failed", begin.Code, begin.Error)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		var ignored protocol.AbortBackupImportResultMessage
		_ = s.Client.Request(protocol.AbortBackupImportMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeAbortBackupImport, ID: s.requestID("backup-import-abort")}, UploadID: begin.UploadID,
		}, &ignored)
	}()
	file, err := os.Open(source.Path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	buffer := make([]byte, adminproto.BackupTransferChunkBytes)
	var offset int64
	for {
		n, readErr := file.Read(buffer)
		if n > 0 {
			var appended protocol.AppendBackupImportResultMessage
			if err := s.Client.Request(protocol.AppendBackupImportMessage{
				BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeAppendBackupImport, ID: s.requestID("backup-import-append")},
				UploadID:    begin.UploadID, Offset: offset, Data: append([]byte(nil), buffer[:n]...),
			}, &appended); err != nil {
				return err
			}
			if !appended.Success {
				return resultError("backup import failed", appended.Code, appended.Error)
			}
			offset = appended.NextOffset
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	var commit protocol.CommitBackupImportResultMessage
	if err := s.Client.RequestWithTimeout(protocol.CommitBackupImportMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeCommitBackupImport, ID: s.requestID("backup-import-commit")},
		UploadID:    begin.UploadID, FileName: name, ExpectedSize: size, ExpectedSHA256: checksum,
		ExportPassphrase: protocol.SensitiveBytes(exportPassphrase),
	}, &commit, BackupCommitTimeout); err != nil {
		return err
	}
	if !commit.Success {
		return resultError("backup import failed", commit.Code, commit.Error)
	}
	committed = true
	if commit.Warning != "" {
		s.warn("backup import warning: %s", commit.Warning)
	}
	s.info("backup imported: %s", name)
	if heading := ImportSkipHeading(commit); heading != "" {
		s.warn("%s", heading)
	}
	for _, skipped := range commit.Skipped {
		s.warn("  %s: %s", skipped.Selector, skipped.Reason)
	}
	if commit.SkippedOmitted > 0 {
		s.warn("  and %d more not listed", commit.SkippedOmitted)
	}
	s.info("size: %s", backup.FormatFileSize(size))
	s.info("checksum: %s", checksum)
	return nil
}

func (s Store) backupDelete(name string) error {
	info, err := s.findBackup(name)
	if err != nil {
		return err
	}
	if !s.Confirm(fmt.Sprintf("Delete managed backup %s? [y/N]: ", info.FileName)) {
		return fmt.Errorf("delete cancelled")
	}
	var result protocol.DeleteBackupResultMessage
	if err := s.Client.Request(protocol.DeleteBackupMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeDeleteBackup, ID: s.requestID("backup-delete")}, ArchivePath: info.FileName,
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("delete backup failed", result.Code, result.Error)
	}
	s.info("managed backup deleted: %s", info.FileName)
	return nil
}

func (s Store) findBackup(name string) (protocol.BackupInfo, error) {
	var result protocol.BackupsListMessage
	if err := s.Client.Request(protocol.ListBackupsMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeListBackups, ID: s.requestID("backup-find")},
	}, &result); err != nil {
		return protocol.BackupInfo{}, err
	}
	if result.Error != "" {
		return protocol.BackupInfo{}, resultError("list backups failed", result.Code, result.Error)
	}
	var checksumMatch *protocol.BackupInfo
	for _, item := range result.Backups {
		if item.FileName == name {
			return item, nil
		}
		if item.Checksum != "" && item.Checksum == name {
			if checksumMatch != nil {
				return protocol.BackupInfo{}, fmt.Errorf("managed backup checksum matches multiple archives: %s", name)
			}
			matched := item
			checksumMatch = &matched
		}
	}
	if checksumMatch != nil {
		return *checksumMatch, nil
	}
	return protocol.BackupInfo{}, fmt.Errorf("managed backup not found: %s", name)
}

func (s Store) backupExport(name, destinationDir string) error {
	if err := CheckBackupExportDestination(destinationDir); err != nil {
		return err
	}
	info, err := s.findBackup(name)
	if err != nil {
		return err
	}
	writer, err := BeginBackupExport(destinationDir, info)
	if err != nil {
		return err
	}
	defer writer.Abort()
	for {
		var chunk protocol.BackupChunkMessage
		if err := s.Client.Request(protocol.ReadBackupChunkMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeReadBackupChunk, ID: s.requestID("backup-export-chunk")},
			FileName:    info.FileName, Offset: writer.Written(),
		}, &chunk); err != nil {
			return err
		}
		done, err := writer.Write(chunk)
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	checksum, warnings, err := writer.Finish()
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		s.warn("backup export warning: %s", warning)
	}
	s.info("backup exported: %s", writer.Destination())
	s.info("checksum: %s", checksum)
	return nil
}

// RunRestore executes one validated managed-restore command.
func (s Store) RunRestore(args []string) error {
	s = s.normalized()
	if s.Client == nil {
		return fmt.Errorf("admin requester is required")
	}
	if err := validateRestoreArgs(args); err != nil {
		return err
	}
	switch args[0] {
	case "preview":
		preview, err := parseRestorePreview(args)
		if err != nil {
			return err
		}
		secret, err := s.ReadSecret("Enter export passphrase (to decrypt backup files): ")
		if err != nil {
			return err
		}
		defer crypto.ZeroBytes(secret)
		return s.restorePreview(preview, secret)
	case "apply":
		apply, err := parseRestoreApply(args)
		if err != nil {
			return err
		}
		return s.restoreApplyBackup(apply)
	case "rollback":
		digest, err := parseRestoreRollback(args)
		if err != nil {
			return err
		}
		return s.restoreRollback(digest)
	case "reconcile":
		return s.restoreReconcile()
	default:
		panic("validated restore verb")
	}
}

func (s Store) restorePreview(preview restorePreview, secret []byte) error {
	var result protocol.RestorePreviewMessage
	if err := s.Client.Request(protocol.PreviewRestoreMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypePreviewRestore, ID: s.requestID("restore-preview")},
		ArchivePath: preview.name, ExportPassphrase: protocol.SensitiveBytes(secret),
	}, &result); err != nil {
		return err
	}
	s.renderRestorePreview(result)
	if result.Error != "" {
		return resultError("restore preview failed", result.Code, result.Error)
	}
	if len(result.Keys) == 0 {
		return fmt.Errorf("nothing to restore: every key in the backup would be skipped")
	}
	delegations := RestoreDelegations(result.Keys, preview.addresses)
	if len(delegations) > 0 {
		s.warn("restoring %s gives %d key(s) to enrolled agents, under agent_changes %s", restoreSelection(preview.addresses), len(delegations), result.AgentChanges)
		if result.AgentChangesUnsaved {
			s.warn("agent_changes is not saved: the signer refuses the restore until it is")
			s.warn("in recovery, restart the daemon instead, which starts under the saved mode, and preview again, or select other keys with --address")
		}
		s.info("to restore the same selection, add --delegation-digest %s", adminproto.DelegationDigest(result.AgentChanges, delegations))
	}
	return nil
}

// RestoreDelegations lists the keys of a preview, of those addresses when
// any are named, that a restore gives to enrolled agents: what a restore of
// that selection confirms with its delegation digest.
func RestoreDelegations(keys []protocol.RestoreKeyInfo, addresses []string) []adminproto.Delegation {
	var out []adminproto.Delegation
	for _, key := range keys {
		if key.DelegatesTo == "" || (len(addresses) > 0 && !slices.Contains(addresses, key.Address)) {
			continue
		}
		out = append(out, adminproto.Delegation{Selector: key.Address, Fingerprint: key.DelegatesTo})
	}
	return out
}

func restoreSelection(addresses []string) string {
	if len(addresses) == 0 {
		return "every key"
	}
	return fmt.Sprintf("the %d selected address(es)", len(addresses))
}

func (s Store) restoreApplyBackup(apply restoreApply) error {
	secret, err := s.ReadSecret("Enter export passphrase (to decrypt backup files): ")
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(secret)
	s.info("restored credentials use the destination's configuration; cosigner keys bring their archived policy and source tokens")
	var result protocol.RestoreBackupResultMessage
	if err := s.Client.Request(protocol.RestoreBackupMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRestoreBackup, ID: s.requestID("restore")},
		ArchivePath: apply.name, Addresses: apply.addresses, ExportPassphrase: protocol.SensitiveBytes(secret), ReplaceExisting: apply.replaceExisting,
		DelegationDigest: apply.delegationDigest,
	}, &result); err != nil {
		return err
	}
	for _, skipped := range result.Skipped {
		s.warn("skipped %s: %s", skipped.Selector, skipped.Reason)
	}
	if result.SkippedOmitted > 0 {
		s.warn("and %d more skipped key(s) not listed", result.SkippedOmitted)
	}
	if !result.Success {
		for _, conflict := range result.Conflicts {
			s.warn("credential conflict: %s (%s, %s): %s", conflict.Selector, conflict.Category, conflict.KeyType, conflict.Reason)
		}
		if result.ConflictsOmitted > 0 {
			s.warn("and %d more credential conflict(s) not listed", result.ConflictsOmitted)
		}
		s.renderDelegated(delegationVerb(false, result.Code), result.Delegated, result.DelegatedOmitted)
		return resultError("credential restore failed", result.Code, result.Error)
	}
	s.renderDelegated(delegationVerb(true, result.Code), result.Delegated, result.DelegatedOmitted)
	s.info("restored %d credential(s); %d already identical; %d skipped",
		len(result.Restored)+result.RestoredOmitted, len(result.Identical)+result.IdenticalOmitted, len(result.Skipped)+result.SkippedOmitted)
	if len(result.PoliciesRestored) > 0 {
		s.info("installed archived policy for %d cosigner key(s): %s", len(result.PoliciesRestored), strings.Join(result.PoliciesRestored, ", "))
	}
	if len(result.SourceTokensRestored) > 0 {
		s.info("installed archived source tokens for %d cosigner key(s): %s", len(result.SourceTokensRestored), strings.Join(result.SourceTokensRestored, ", "))
	}
	if result.GenerationID != "" {
		s.info("generation: %s", result.GenerationID)
	}
	return nil
}

// delegationVerb says what a restore or rollback outcome did with the keys
// it gives to enrolled agents. recovery_blocked comes after a commit that
// left the signer in recovery, so the keys were given;
// restore_rollback_failed comes after the commit, or when its outcome is
// unknown, so they may have been.
func delegationVerb(success bool, code string) string {
	switch {
	case success, code == protocol.ResultCodeRecoveryBlocked:
		return "gave"
	case code == protocol.ResultCodeRestoreRollbackFailed:
		return "may have given"
	default:
		return "would give"
	}
}

// renderDelegated names the keys a restore or rollback gives to enrolled
// agents.
func (s Store) renderDelegated(verb string, delegated []protocol.RestoreDelegation, omitted int) {
	for _, delegation := range delegated {
		s.warn("%s %s to agent %s", verb, delegation.Selector, delegation.Fingerprint)
	}
	if omitted > 0 {
		s.warn("and %d more key(s) given to agents not listed", omitted)
	}
}

func (s Store) restoreRollback(delegationDigest string) error {
	if !s.Confirm("Roll back the latest clean credential restore? [y/N]: ") {
		return fmt.Errorf("rollback cancelled")
	}
	var result protocol.RollbackRestoreResultMessage
	if err := s.Client.Request(protocol.RollbackRestoreMessage{
		BaseMessage:      protocol.BaseMessage{Type: protocol.MsgTypeRollbackRestore, ID: s.requestID("restore-rollback")},
		DelegationDigest: delegationDigest,
	}, &result); err != nil {
		return err
	}
	s.renderDelegated(delegationVerb(result.Success, result.Code), result.Delegated, result.DelegatedOmitted)
	if !result.Success {
		if result.Code == protocol.ResultCodeRestoreDelegationMismatch && result.DelegationDigest != "" {
			s.warn("the rollback gives %d key(s) to enrolled agents, under agent_changes %s",
				len(result.Delegated)+result.DelegatedOmitted, result.AgentChanges)
			if result.AgentChangesUnsaved {
				s.warn("agent_changes is not saved: the signer refuses the rollback until it is")
				s.warn("in recovery, restart the daemon instead, which starts under the saved mode, and roll back again")
			}
			s.info("to roll back giving them, add --delegation-digest %s", result.DelegationDigest)
		}
		return resultError("credential restore rollback failed", result.Code, result.Error)
	}
	s.info("rolled back latest credential restore into generation %s", result.GenerationID)
	return nil
}

func (s Store) restoreReconcile() error {
	var result protocol.ReconcileStoreResultMessage
	if err := s.Client.Request(protocol.ReconcileStoreMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeReconcileStore, ID: s.requestID("store-reconcile")},
	}, &result); err != nil {
		return err
	}
	if !result.Success {
		return resultError("store reconciliation failed", result.Code, result.Error)
	}
	s.info("store reconciled: generation %s, state %s", result.GenerationID, result.State)
	return nil
}

func (s Store) renderRestorePreview(result protocol.RestorePreviewMessage) {
	if result.ArchivePath != "" {
		s.info("restore preview: %s", result.ArchivePath)
	}
	labelsHeld := 0
	for _, key := range result.Keys {
		status := "new"
		if key.AlreadyExists {
			status = "exists"
		}
		if key.LabelHeldBy != "" {
			labelsHeld++
		}
		_, _ = fmt.Fprintf(s.Streams.Stdout, "  %s  %s  %s%s%s%s\n", escaped([]any{key.Address, key.KeyType, status, restorePreviewLabel(key), restorePreviewTokens(key), restorePreviewDelegation(key)})...)
	}
	for _, skipped := range result.Skipped {
		_, _ = fmt.Fprintf(s.Streams.Stdout, "  %s  skipped: %s\n", escaped([]any{skipped.Selector, skipped.Reason})...)
	}
	if result.SkippedOmitted > 0 {
		_, _ = fmt.Fprintf(s.Streams.Stdout, "  and %d more skipped key(s) not listed\n", result.SkippedOmitted)
	}
	if len(result.Skipped) > 0 {
		s.warn("%d key(s) cannot be restored on this node and would be skipped", len(result.Skipped)+result.SkippedOmitted)
	}
	if labelsHeld > 0 {
		s.warn("%d key(s) carry a label another key holds; a restore that leaves a label on two keys is refused", labelsHeld)
	}
}

// restorePreviewLabel gives an archived key's label and, when another key
// holds it, on this node or in the archive, names the first such key.
func restorePreviewLabel(key protocol.RestoreKeyInfo) string {
	switch {
	case key.Label == "":
		return ""
	case key.LabelHeldBy == "":
		return "  label: " + key.Label
	case key.LabelHeldByOmitted > 0:
		return fmt.Sprintf("  label: %s, also held by %s and %d more", key.Label, key.LabelHeldBy, key.LabelHeldByOmitted)
	default:
		return fmt.Sprintf("  label: %s, also held by %s", key.Label, key.LabelHeldBy)
	}
}

// restorePreviewDelegation names the enrolled agent a restore gives the key
// to.
func restorePreviewDelegation(key protocol.RestoreKeyInfo) string {
	if key.DelegatesTo == "" {
		return ""
	}
	return "  given to agent " + key.DelegatesTo
}

// restorePreviewTokens names the sources an archived cosigner key carries a
// token for, never a token, or says how many names the preview left out.
func restorePreviewTokens(key protocol.RestoreKeyInfo) string {
	switch {
	case key.SourceTokensOmitted > 0:
		return fmt.Sprintf("  source tokens: %d (names not listed)", key.SourceTokensOmitted)
	case len(key.SourceTokens) > 0:
		return "  source tokens: " + strings.Join(key.SourceTokens, ", ")
	default:
		return ""
	}
}

// ChangePassphrase sends an already-confirmed passphrase transition. The
// caller must authenticate this Store's Client with current first.
func (s Store) ChangePassphrase(current, next []byte) error {
	s = s.normalized()
	if s.Client == nil {
		return fmt.Errorf("admin requester is required")
	}
	if len(current) == 0 || len(next) == 0 {
		return fmt.Errorf("current and new passphrases are required")
	}
	message := protocol.ChangeStorePassphraseMessage{
		BaseMessage:       protocol.BaseMessage{Type: protocol.MsgTypeChangeStorePass, ID: s.requestID("changepass")},
		CurrentPassphrase: protocol.SensitiveBytes(append([]byte(nil), current...)),
		NewPassphrase:     protocol.SensitiveBytes(append([]byte(nil), next...)),
	}
	defer message.CurrentPassphrase.Zero()
	defer message.NewPassphrase.Zero()
	var result protocol.ChangeStorePassphraseResultMessage
	if err := s.Client.Request(message, &result); err != nil {
		return err
	}
	if !result.Success {
		if result.HelperWarning != "" {
			s.warn("%s", result.HelperWarning)
		}
		if result.RootCommitted {
			s.warn("the new passphrase and generation are authoritative; reconcile the store before signing")
		}
		return resultError("passphrase change failed", result.Code, result.Error)
	}
	s.info("passphrase change complete")
	if result.KeysMigrated > 0 {
		s.info("  - %d key file(s) migrated", result.KeysMigrated)
	}
	if result.TemplatesMigrated > 0 {
		s.info("  - %d template file(s) migrated", result.TemplatesMigrated)
	}
	if result.PolicySidecarsMigrated > 0 {
		s.info("  - %d policy sidecar(s) re-signed", result.PolicySidecarsMigrated)
	}
	if result.SourceTokenFilesMigrated > 0 {
		s.info("  - %d source token file(s) re-encrypted", result.SourceTokenFilesMigrated)
	}
	s.info("  - keystore metadata updated")
	if result.HelperWarning != "" {
		s.warn("%s", result.HelperWarning)
	}
	if result.PriorGenerations > 0 {
		s.warn("%d prior generation(s) remain readable under historical key terms", result.PriorGenerations)
		s.warn("run 'apstore generations prune --all-priors' when rollback retention is no longer required")
	}
	return nil
}

func (s Store) requestID(prefix string) string {
	return fmt.Sprintf("apadmin-%s-%d", prefix, s.Now().UnixNano())
}

func (s Store) info(format string, args ...any) {
	_, _ = fmt.Fprintf(s.Streams.Stderr, format+"\n", escaped(args)...)
}

func (s Store) warn(format string, args ...any) {
	_, _ = fmt.Fprintf(s.Streams.Stderr, "warning: "+format+"\n", escaped(args)...)
}

type backupExportPublication struct{ Warnings []string }

func publishBackupExportNoReplace(tmpPath, destination string) (backupExportPublication, error) {
	return publishBackupExportNoReplaceWith(tmpPath, destination, renameBackupExportNoReplace, os.Link, os.Remove)
}

func publishBackupExportNoReplaceWith(
	tmpPath, destination string,
	renameNoReplace func(string, string) error,
	link func(string, string) error,
	remove func(string) error,
) (backupExportPublication, error) {
	err := renameNoReplace(tmpPath, destination)
	if err == nil {
		return backupExportPublication{}, nil
	}
	if errors.Is(err, os.ErrExist) {
		return backupExportPublication{}, fmt.Errorf("backup export destination already exists: %s", destination)
	}
	if !backupExportNoReplaceUnsupported(err) {
		return backupExportPublication{}, fmt.Errorf("publish backup export: %w", err)
	}
	if linkErr := link(tmpPath, destination); linkErr != nil {
		if errors.Is(linkErr, os.ErrExist) {
			return backupExportPublication{}, fmt.Errorf("backup export destination already exists: %s", destination)
		}
		return backupExportPublication{}, fmt.Errorf("publish backup export: destination filesystem supports neither no-replace rename nor hard-link publication: %w", linkErr)
	}
	publication := backupExportPublication{}
	if removeErr := remove(tmpPath); removeErr != nil {
		publication.Warnings = append(publication.Warnings, fmt.Sprintf("export is committed, but staging file %s could not be removed: %v", tmpPath, removeErr))
	}
	return publication, nil
}
