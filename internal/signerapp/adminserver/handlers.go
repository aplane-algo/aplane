// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"errors"
	"fmt"

	"github.com/aplane-algo/aplane/internal/adminproto"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	signerapproval "github.com/aplane-algo/aplane/internal/signerapp/approval"
)

// SendStatus writes the current signer status for the bound identity.
func (s *Session) SendStatus() error {
	ir := s.productOrBoundRuntime()
	return s.WriteJSON(ProtocolStatusMessage(ir.GetState().String(), ir.KeyCount(), ir.StatusAlerts()))
}

// SendError writes a protocol error message.
func (s *Session) SendError(requestID, code, errMsg string) error {
	return s.WriteJSON(ProtocolErrorMessage(requestID, code, errMsg))
}

func (s *Session) HandleListEnrolledKeys(msg *protocol.ListEnrolledKeysMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsView, auth.Resource{Type: "clients"}) {
		return
	}
	_ = s.WriteJSON(ProtocolEnrolledKeysListMessage(msg.ID, s.productServices.EnrolledKeys()))
}

func (s *Session) HandleListPendingEnrollments(msg *protocol.ListPendingEnrollmentsMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsView, auth.Resource{Type: "client_enrollment"}) {
		return
	}
	_ = s.WriteJSON(ProtocolPendingEnrollmentsListMessage(msg.ID, s.productServices.PendingEnrollments()))
}

func (s *Session) HandleApproveEnrollment(msg *protocol.ApproveEnrollmentMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsEnroll, auth.Resource{Type: "client_enrollment", ID: msg.Fingerprint}) {
		return
	}
	if msg.Fingerprint == "" {
		_ = s.WriteJSON(ProtocolApproveEnrollmentResultMessage(msg.ID, "", adminproto.ApproveEnrollmentResult{}, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("fingerprint is required"))))
		return
	}
	result, err := s.productServices.ApproveEnrollment(s.SessionContext(), adminproto.ApproveEnrollmentRequest{
		Fingerprint: msg.Fingerprint, Role: auth.Role(msg.Role), ShownLabel: msg.ShownLabel, Label: msg.Label,
	})
	_ = s.WriteJSON(ProtocolApproveEnrollmentResultMessage(msg.ID, msg.Fingerprint, result, err))
}

func (s *Session) HandleRejectEnrollment(msg *protocol.RejectEnrollmentMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsEnroll, auth.Resource{Type: "client_enrollment", ID: msg.Fingerprint}) {
		return
	}
	if msg.Fingerprint == "" {
		_ = s.WriteJSON(ProtocolRejectEnrollmentResultMessage(msg.ID, "", protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("fingerprint is required"))))
		return
	}
	_ = s.WriteJSON(ProtocolRejectEnrollmentResultMessage(msg.ID, msg.Fingerprint, s.productServices.RejectEnrollment(s.SessionContext(), msg.Fingerprint)))
}

func (s *Session) HandleImportClientKey(msg *protocol.ImportClientKeyMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsEnroll, auth.Resource{Type: "client"}) {
		return
	}
	imported, err := s.productServices.ImportClientKey(s.SessionContext(), msg.PublicKey, msg.Label)
	_ = s.WriteJSON(ProtocolImportClientKeyResultMessage(msg.ID, imported, err))
}

func (s *Session) HandleRevokeEnrolledKey(msg *protocol.RevokeEnrolledKeyMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsRevoke, auth.Resource{Type: "client", ID: msg.Fingerprint}) {
		return
	}
	if msg.Fingerprint == "" {
		_ = s.WriteJSON(ProtocolRevokeEnrolledKeyResultMessage(msg.ID, 0, protocol.WithCode(protocol.ErrCodeInvalidRequest, fmt.Errorf("fingerprint is required"))))
		return
	}
	closed, err := s.productServices.RevokeEnrolledKey(s.SessionContext(), msg.Fingerprint)
	_ = s.WriteJSON(ProtocolRevokeEnrolledKeyResultMessage(msg.ID, closed, err))
}

func (s *Session) HandleSetClientDeploy(msg *protocol.SetClientDeployMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsDeploy, auth.Resource{Type: "client", ID: msg.Fingerprint}) {
		return
	}
	mayDeploy, err := s.productServices.SetClientDeploy(s.SessionContext(), msg.Fingerprint, msg.MayDeploy)
	_ = s.WriteJSON(ProtocolSetClientDeployResultMessage(msg.ID, msg.Fingerprint, mayDeploy, err))
}

func (s *Session) HandleRevokeAllEnrolledKeys(msg *protocol.RevokeAllEnrolledKeysMessage) {
	if !s.authorize(msg.ID, auth.ActionClientsRevoke, auth.Resource{Type: "clients"}) {
		return
	}
	revoked, closed, err := s.productServices.RevokeAllEnrolledKeys(s.SessionContext())
	_ = s.WriteJSON(ProtocolRevokeAllEnrolledKeysResultMessage(msg.ID, revoked, closed, err))
}

func (s *Session) HandleGetAdminSettings(requestID string) {
	if !s.authorize(requestID, auth.ActionSettingsView, auth.Resource{Type: "settings"}) {
		return
	}
	settings := s.settingsServices.BuildAdminSettings()
	_ = s.WriteJSON(ProtocolAdminSettingsMessage(requestID, settings))
}

func (s *Session) HandleUpdateAdminSetting(msg *protocol.UpdateAdminSettingMessage) {
	if !s.authorize(msg.ID, auth.ActionSettingsUpdate, auth.Resource{Type: "settings"}) {
		return
	}
	request := adminproto.UpdateAdminSettingRequest{OperationID: msg.ID, Key: msg.Key, Value: msg.Value}
	err := s.settingsServices.UpdateAdminSetting(s.auditContext(), request)
	// Every failed save is audited, a value left in effect without one (which
	// a restart reverts, and which nothing else durable records) included. A
	// request refused before any save is not a save error.
	var saveErr *adminproto.SettingSaveError
	if errors.As(err, &saveErr) {
		s.audit.LogSettingSaveErrorContext(s.SessionContext(), saveErr.Key, saveErr.Value, saveErr.InEffect, saveErr.Err.Error())
	}
	_ = s.WriteJSON(ProtocolUpdateAdminSettingResultMessage(msg.ID, request, err))
}

func (s *Session) HandleGetPolicy(msg *protocol.GetPolicyMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "policy"}) {
		return
	}
	_ = s.WriteJSON(s.settingsServices.GetPolicy().Wire(msg.ID))
}

func (s *Session) HandleGetPolicyDocument(msg *protocol.GetPolicyDocumentMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "policy"}) {
		return
	}
	_ = s.WriteJSON(ProtocolPolicyDocumentMessage(msg.ID, s.settingsServices.GetPolicyDocumentAt(adminproto.GetPolicyDocumentRequest{
		Key: msg.Key, ExpectedSnapshotSHA256: msg.ExpectedSnapshotSHA256,
	})))
}

func (s *Session) HandleGetPolicyContext(msg *protocol.GetPolicyContextMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "policy"}) {
		return
	}
	_ = s.WriteJSON(ProtocolPolicyContextMessage(msg.ID, s.settingsServices.GetPolicyContext()))
}

func (s *Session) HandleCheckPolicy(msg *protocol.CheckPolicyMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyView, auth.Resource{Type: "policy"}) {
		return
	}
	result := s.settingsServices.CheckPolicy(adminproto.CheckPolicyRequest{
		Documents:            AdminPolicyDocuments(msg.Documents),
		Remove:               msg.Remove,
		SourceTokensReadable: s.mayReadSourceTokenNames(),
	})
	_ = s.WriteJSON(ProtocolCheckPolicyResultMessage(msg.ID, result))
}

func (s *Session) HandleApplyPolicy(msg *protocol.ApplyPolicyMessage) {
	if !s.authorize(msg.ID, auth.ActionPolicyUpdate, auth.Resource{Type: "policy"}) {
		return
	}
	req := adminproto.ApplyPolicyRequest{
		Documents:               AdminPolicyDocuments(msg.Documents),
		Remove:                  msg.Remove,
		ExpectedPolicySetSHA256: msg.ExpectedPolicySetSHA256,
		ExpectedSnapshotSHA256:  msg.ExpectedSnapshotSHA256,
	}
	intent := s.audit.LogPolicyApplyIntentDurableContext(s.SessionContext(), msg.ID, req)
	if code, refusal := mutationIntentRefusal("policy apply", intent, true); code != "" {
		_ = s.WriteJSON(ProtocolApplyPolicyResultMessage(msg.ID, adminproto.ApplyPolicyResult{Code: code, Error: refusal}))
		return
	}
	result := s.settingsServices.ApplyPolicy(req)
	s.audit.LogPolicyApplyResultContext(s.SessionContext(), msg.ID, result)
	_ = s.WriteJSON(ProtocolApplyPolicyResultMessage(msg.ID, result))
}

func (s *Session) HandleListCosignerReferences(requestID string) {
	if !s.authorize(requestID, auth.ActionCosignersView, auth.Resource{Type: "cosigner_references"}) {
		return
	}
	_ = s.WriteJSON(ProtocolCosignerReferencesListMessage(requestID, s.settingsServices.ListCosignerReferences()))
}

func (s *Session) HandleGetCosignerReference(msg *protocol.GetCosignerReferenceMessage) {
	if !s.authorize(msg.ID, auth.ActionCosignersView, auth.Resource{Type: "cosigner_reference", ID: msg.Name}) {
		return
	}
	result := s.settingsServices.GetCosignerReference(adminproto.GetCosignerReferenceRequest{Name: msg.Name})
	_ = s.WriteJSON(ProtocolCosignerReferenceMessage(msg.ID, protocol.MsgTypeCosignerReference, result))
}

func (s *Session) HandleImportCosignerReference(msg *protocol.ImportCosignerReferenceMessage) {
	// Reference aliases select the witness public key embedded during cosigned
	// key generation, so mutation shares key generation's unlocked interlock.
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionCosignersManage, auth.Resource{Type: "cosigner_reference", ID: msg.Name}) {
		return
	}
	result := s.settingsServices.ImportCosignerReference(adminproto.ImportCosignerReferenceRequest{Name: msg.Name, EnvelopeJSON: msg.EnvelopeJSON})
	s.audit.LogCosignerReferenceChangedContext(s.SessionContext(), "import", msg.Name, result.Reference.ComponentKey, result.Success)
	_ = s.WriteJSON(ProtocolCosignerReferenceMessage(
		msg.ID,
		protocol.MsgTypeImportCosignerReferenceResult,
		adminproto.GetCosignerReferenceResult(result),
	))
}

func (s *Session) HandleRemoveCosignerReference(msg *protocol.RemoveCosignerReferenceMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionCosignersManage, auth.Resource{Type: "cosigner_reference", ID: msg.Name}) {
		return
	}
	result := s.settingsServices.RemoveCosignerReference(adminproto.RemoveCosignerReferenceRequest{Name: msg.Name})
	s.audit.LogCosignerReferenceChangedContext(s.SessionContext(), "remove", msg.Name, result.ComponentKey, result.Success)
	_ = s.WriteJSON(ProtocolRemoveCosignerReferenceResultMessage(msg.ID, result))
}

func (s *Session) HandleExportCosignerPublic(msg *protocol.ExportCosignerPublicMessage) {
	if !s.authorize(msg.ID, auth.ActionCosignersView, auth.Resource{Type: "cosigner_public", ID: msg.WitnessKeyID}) {
		return
	}
	result := s.inspectionServices.ExportCosignerPublic(adminproto.ExportCosignerPublicRequest{WitnessKeyID: msg.WitnessKeyID})
	_ = s.WriteJSON(ProtocolExportCosignerPublicResultMessage(msg.ID, result))
}

func (s *Session) HandleListGenerations(requestID string) {
	if !s.authorize(requestID, auth.ActionGenerationsView, auth.Resource{Type: "generations"}) {
		return
	}
	_ = s.WriteJSON(ProtocolGenerationsListMessage(requestID, s.inspectionServices.ListGenerations()))
}

func (s *Session) HandlePruneGenerationQuarantine(
	msg *protocol.PruneGenerationQuarantineMessage,
) {
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	resource := auth.Resource{Type: "generation_quarantine"}
	if !s.authorize(msg.ID, auth.ActionGenerationQuarantinePrune, resource) {
		return
	}
	if !msg.Confirm {
		_ = s.WriteJSON(ProtocolPruneGenerationQuarantineResultMessage(
			msg.ID,
			adminproto.PruneGenerationQuarantineResult{
				Code:  protocol.ResultCodeConfirmationRequired,
				Error: "quarantine prune requires explicit confirmation",
			},
		))
		return
	}
	generationIDs := append([]string(nil), msg.GenerationIDs...)
	if err := s.audit.LogGenerationQuarantinePruneIntentDurableContext(
		s.SessionContext(), msg.ID, generationIDs,
	); err != nil {
		_ = s.WriteJSON(ProtocolPruneGenerationQuarantineResultMessage(
			msg.ID,
			adminproto.PruneGenerationQuarantineResult{
				Code:  protocol.ResultCodeQuarantineAuditFailed,
				Error: auditRefusalText("quarantine prune aborted", err),
			},
		))
		return
	}
	result := s.inspectionServices.PruneGenerationQuarantine(
		adminproto.PruneGenerationQuarantineRequest{GenerationIDs: generationIDs},
	)
	s.audit.LogGenerationQuarantinePruneContext(s.SessionContext(), msg.ID, result)
	_ = s.WriteJSON(ProtocolPruneGenerationQuarantineResultMessage(msg.ID, result))
}

func (s *Session) HandleDiscardAbandonedGenerations(
	msg *protocol.DiscardAbandonedGenerationsMessage,
) {
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionGenerationAbandonedDiscard, auth.Resource{Type: "generation_abandoned"}) {
		return
	}
	respond := func(result adminproto.DiscardAbandonedGenerationsResult) {
		_ = s.WriteJSON(ProtocolDiscardAbandonedGenerationsResultMessage(msg.ID, result))
	}
	if !msg.Confirm {
		respond(adminproto.DiscardAbandonedGenerationsResult{
			Code:  protocol.ResultCodeConfirmationRequired,
			Error: "abandoned generation discard requires explicit confirmation",
		})
		return
	}
	ids := append([]string(nil), msg.GenerationIDs...)
	if err := s.audit.LogGenerationAbandonedDiscardIntentDurableContext(s.SessionContext(), msg.ID, ids); err != nil {
		respond(adminproto.DiscardAbandonedGenerationsResult{
			Code:  protocol.ResultCodeAbandonedAuditFailed,
			Error: auditRefusalText("abandoned generation discard aborted", err),
		})
		return
	}
	result := s.inspectionServices.DiscardAbandonedGenerations(
		adminproto.DiscardAbandonedGenerationsRequest{GenerationIDs: ids},
	)
	s.audit.LogGenerationAbandonedDiscardContext(s.SessionContext(), msg.ID, result)
	respond(result)
}

func (s *Session) HandleListDeletedArchive(requestID string) {
	if s.requireRecoveryAdminRuntime(requestID) == nil {
		return
	}
	if !s.authorize(requestID, auth.ActionGenerationsView, auth.Resource{Type: "deleted_archive"}) {
		return
	}
	_ = s.WriteJSON(ProtocolDeletedArchiveListMessage(requestID, s.inspectionServices.ListDeletedArchive()))
}

func (s *Session) HandlePruneDeletedArchive(msg *protocol.PruneDeletedArchiveMessage) {
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionArchivePrune, auth.Resource{Type: "deleted_archive"}) {
		return
	}
	if !msg.Confirm {
		_ = s.WriteJSON(ProtocolPruneDeletedArchiveResultMessage(msg.ID, adminproto.PruneDeletedArchiveResult{
			Code: protocol.ResultCodeConfirmationRequired, Error: "archive prune requires explicit confirmation",
		}))
		return
	}
	entries := append([]string(nil), msg.Entries...)
	if err := s.audit.LogDeletedArchivePruneIntentDurableContext(s.SessionContext(), msg.ID, entries); err != nil {
		_ = s.WriteJSON(ProtocolPruneDeletedArchiveResultMessage(msg.ID, adminproto.PruneDeletedArchiveResult{
			Code:  protocol.ResultCodeArchiveAuditFailed,
			Error: auditRefusalText("archive prune aborted", err),
		}))
		return
	}
	result := s.inspectionServices.PruneDeletedArchive(adminproto.PruneDeletedArchiveRequest{Entries: entries})
	s.audit.LogDeletedArchivePruneContext(s.SessionContext(), msg.ID, result)
	_ = s.WriteJSON(ProtocolPruneDeletedArchiveResultMessage(msg.ID, result))
}

func (s *Session) HandleUnlock(msg *protocol.UnlockMessage) {
	defer msg.Passphrase.Zero()
	if !s.authorize(msg.ID, auth.ActionIdentityUnlock, auth.Resource{Type: "identity"}) {
		return
	}

	passphraseBytes := msg.Passphrase.Clone()
	defer zeroBytes(passphraseBytes)

	success, keyCount, errStr, code := s.productServices.UnlockIdentity(s.auditContext(), passphraseBytes)
	_ = s.WriteJSON(ProtocolUnlockResultMessage(msg.ID, success, keyCount, errStr, code))
}

func (s *Session) HandleLockIdentity(msg *protocol.LockIdentityMessage) {
	// Kept beside authorizationRefusal's bound-runtime check: a session being
	// displaced, or closed, still holds its bound runtime, and only an
	// authenticated session may lock it.
	if s.State() != StateAuthenticated {
		_ = s.WriteJSON(ProtocolLockIdentityResultMessage(
			msg.ID,
			protocol.WithCode(protocol.ErrCodeNoRuntimeBound, fmt.Errorf("no product runtime bound to session")),
		))
		return
	}
	if err := s.authorizationRefusal(auth.ActionIdentityLock, auth.Resource{Type: "identity"}); err != nil {
		_ = s.WriteJSON(ProtocolLockIdentityResultMessage(msg.ID, err))
		return
	}
	ir := s.BoundRuntime()

	// The lock withdraws every signing request in flight, the one on screen
	// and those queued behind it, as having outlived its session.
	ir.Lock()
	s.audit.LogIdentityLockedContext(s.SessionContext(), msg.Reason)
	_ = s.WriteJSON(ProtocolLockIdentityResultMessage(msg.ID, nil))
}

func (s *Session) HandleBackup(msg *protocol.BackupMessage) {
	defer msg.ExportPassphrase.Zero()
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityBackup, auth.Resource{Type: "identity"}) {
		return
	}
	exportPassphrase := msg.ExportPassphrase.Clone()
	defer zeroBytes(exportPassphrase)
	result := s.backupServices.BackupIdentity(adminproto.BackupIdentityRequest{
		ExportPassphrase: exportPassphrase,
		Addresses:        append([]string(nil), msg.Addresses...),
	})
	if result.Success {
		s.audit.LogBackupCreatedContext(s.SessionContext(), result.ArchivePath)
	} else {
		s.audit.LogBackupFailedContext(s.SessionContext(), result.Error)
	}
	_ = s.WriteJSON(ProtocolBackupResultMessage(msg.ID, result))
}

func (s *Session) HandleListBackups(requestID string) {
	if s.requireRecoveryAdminRuntime(requestID) == nil {
		return
	}
	if !s.authorize(requestID, auth.ActionIdentityRestore, auth.Resource{Type: "identity"}) {
		return
	}
	result := s.backupServices.ListBackups()
	_ = s.WriteJSON(ProtocolBackupsListMessage(requestID, result))
}

func (s *Session) HandleDeleteBackup(msg *protocol.DeleteBackupMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityBackup, auth.Resource{Type: "identity"}) {
		return
	}
	result := s.backupServices.DeleteBackup(adminproto.DeleteBackupRequest{ArchivePath: msg.ArchivePath})
	s.audit.LogBackupDeletedContext(s.SessionContext(), msg.ArchivePath, result)
	_ = s.WriteJSON(ProtocolDeleteBackupResultMessage(msg.ID, result))
}

func (s *Session) HandleBeginBackupImport(msg *protocol.BeginBackupImportMessage) {
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityRestore, auth.Resource{Type: "backup", ID: msg.FileName}) {
		return
	}
	result := s.backupServices.BeginBackupImport(adminproto.BeginBackupImportRequest{
		FileName: msg.FileName,
	})
	_ = s.WriteJSON(ProtocolBeginBackupImportResultMessage(msg.ID, result))
}

func (s *Session) HandleAppendBackupImport(msg *protocol.AppendBackupImportMessage) {
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityRestore, auth.Resource{Type: "backup_upload", ID: msg.UploadID}) {
		return
	}
	result := s.backupServices.AppendBackupImport(adminproto.AppendBackupImportRequest{UploadID: msg.UploadID, Offset: msg.Offset, Data: msg.Data})
	_ = s.WriteJSON(ProtocolAppendBackupImportResultMessage(msg.ID, result))
}

func (s *Session) HandleCommitBackupImport(msg *protocol.CommitBackupImportMessage) {
	defer msg.ExportPassphrase.Zero()
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityRestore, auth.Resource{Type: "backup", ID: msg.FileName}) {
		return
	}
	result := s.backupServices.CommitBackupImport(adminproto.CommitBackupImportRequest{
		UploadID: msg.UploadID, FileName: msg.FileName,
		ExpectedSize: msg.ExpectedSize, ExpectedSHA256: msg.ExpectedSHA256,
		ExportPassphrase: msg.ExportPassphrase.Clone(),
	})
	if result.Success {
		s.audit.LogBackupImportedContext(s.SessionContext(), result)
	} else {
		s.audit.LogBackupFailedContext(s.SessionContext(), "backup import failed: "+result.Error)
	}
	_ = s.WriteJSON(ProtocolCommitBackupImportResultMessage(msg.ID, result))
}

func (s *Session) HandleAbortBackupImport(msg *protocol.AbortBackupImportMessage) {
	// Abort removes only an unpublished, path-confined .part upload. Keep this
	// authorized cleanup available while the bound identity is locked so a
	// failed import does not require unlocking merely to discard residue.
	if !s.authorize(msg.ID, auth.ActionIdentityRestore, auth.Resource{Type: "backup_upload", ID: msg.UploadID}) {
		return
	}
	result := s.backupServices.AbortBackupImport(adminproto.AbortBackupImportRequest{UploadID: msg.UploadID})
	_ = s.WriteJSON(ProtocolAbortBackupImportResultMessage(msg.ID, result))
}

func (s *Session) HandleReadBackupChunk(msg *protocol.ReadBackupChunkMessage) {
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityBackup, auth.Resource{Type: "backup", ID: msg.FileName}) {
		return
	}
	result := s.backupServices.ReadBackupChunk(adminproto.ReadBackupChunkRequest{FileName: msg.FileName, Offset: msg.Offset})
	if result.Success {
		if s.markBackupExportChunk(result.FileName, result.Offset, result.EOF) {
			s.audit.LogBackupExportStartedContext(s.SessionContext(), result.FileName)
		}
	} else {
		s.audit.LogBackupFailedContext(s.SessionContext(), "backup export failed: "+result.Error)
	}
	_ = s.WriteJSON(ProtocolBackupChunkMessage(msg.ID, result))
}

func (s *Session) HandleChangeStorePassphrase(msg *protocol.ChangeStorePassphraseMessage) {
	defer msg.CurrentPassphrase.Zero()
	defer msg.NewPassphrase.Zero()
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityPassphrase, auth.Resource{Type: "identity"}) {
		return
	}
	currentPassphrase := msg.CurrentPassphrase.Clone()
	newPassphrase := msg.NewPassphrase.Clone()
	defer zeroBytes(currentPassphrase)
	defer zeroBytes(newPassphrase)
	result := s.productServices.ChangeStorePassphrase(s.auditContext(), adminproto.ChangeStorePassphraseRequest{
		CurrentPassphrase: currentPassphrase,
		NewPassphrase:     newPassphrase,
	})
	_ = s.WriteJSON(ProtocolChangeStorePassphraseResultMessage(msg.ID, result))
}

func (s *Session) HandlePreviewRestore(msg *protocol.PreviewRestoreMessage) {
	defer msg.ExportPassphrase.Zero()
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityRestore, auth.Resource{Type: "identity"}) {
		return
	}
	exportPassphrase := msg.ExportPassphrase.Clone()
	defer zeroBytes(exportPassphrase)
	result := s.backupServices.PreviewRestore(adminproto.PreviewRestoreRequest{
		ArchivePath:      msg.ArchivePath,
		ExportPassphrase: exportPassphrase,
	})
	if result.Error != "" {
		s.audit.LogBackupRestorePreviewFailedContext(s.SessionContext(), result.Error)
	} else {
		s.audit.LogBackupRestorePreviewedContext(s.SessionContext(), result)
	}
	_ = s.WriteJSON(ProtocolRestorePreviewMessage(msg.ID, result))
}

func (s *Session) HandleRestoreBackup(msg *protocol.RestoreBackupMessage) {
	defer msg.ExportPassphrase.Zero()
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityRestore, auth.Resource{Type: "identity"}) {
		return
	}
	if err := s.audit.LogCredentialRestoreIntentDurableContext(
		s.SessionContext(), msg.ID, msg.ArchivePath, msg.ReplaceExisting,
	); err != nil {
		_ = s.WriteJSON(ProtocolRestoreBackupResultMessage(msg.ID, adminproto.RestoreBackupResult{
			OperationID: msg.ID,
			Code:        protocol.ResultCodeRestoreAuditFailed,
			Error:       auditRefusalText("restore aborted", err),
		}))
		return
	}
	exportPassphrase := msg.ExportPassphrase.Clone()
	defer zeroBytes(exportPassphrase)
	result := s.backupServices.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID:      msg.ID,
		ArchivePath:      msg.ArchivePath,
		Addresses:        append([]string(nil), msg.Addresses...),
		ExportPassphrase: exportPassphrase,
		ReplaceExisting:  msg.ReplaceExisting,
	})
	s.audit.LogCredentialRestoreContext(s.SessionContext(), result)
	_ = s.WriteJSON(ProtocolRestoreBackupResultMessage(msg.ID, result))
}

func (s *Session) HandleRollbackRestore(msg *protocol.RollbackRestoreMessage) {
	if s.requireRecoveryAdminRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionIdentityRestore, auth.Resource{Type: "identity"}) {
		return
	}
	result := s.backupServices.RollbackRestore(adminproto.RollbackRestoreRequest{
		OperationID: msg.ID,
	})
	s.audit.LogCredentialRestoreRollbackContext(s.SessionContext(), result)
	_ = s.WriteJSON(ProtocolRollbackRestoreResultMessage(msg.ID, result))
}

func (s *Session) HandleReconcileStore(requestID string) {
	if s.requireRecoveryAdminRuntime(requestID) == nil {
		return
	}
	if !s.authorize(requestID, auth.ActionIdentityRestore, auth.Resource{Type: "identity"}) {
		return
	}
	result := s.backupServices.ReconcileStore()
	s.audit.LogStoreReconciledContext(s.SessionContext(), result)
	_ = s.WriteJSON(ProtocolReconcileStoreResultMessage(requestID, result))
}

func (s *Session) HandleListKeys(requestID string) {
	if s.requireUnlockedRuntime(requestID) == nil {
		return
	}
	if !s.authorize(requestID, auth.ActionKeysView, auth.Resource{Type: "keys"}) {
		return
	}

	keys, err := s.keyServices.ListKeys()
	if err != nil {
		_ = s.SendError(requestID, "", err.Error())
		return
	}

	_ = s.WriteJSON(ProtocolKeysListMessage(requestID, keys))
}

func (s *Session) HandleGetKeyDetails(msg *protocol.GetKeyDetailsMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionKeysView, auth.Resource{Type: "key", ID: msg.Address}) {
		return
	}

	details := s.keyServices.GetKeyDetails(adminproto.GetKeyDetailsRequest{Address: msg.Address})
	_ = s.WriteJSON(ProtocolKeyDetailsMessage(msg.ID, details))
}

func (s *Session) HandleListLibraryTemplates(requestID string) {
	if s.requireUnlockedRuntime(requestID) == nil {
		return
	}
	if !s.authorize(requestID, auth.ActionTemplatesView, auth.Resource{Type: "templates"}) {
		return
	}
	result := s.templateServices.ListLibraryTemplates()
	_ = s.WriteJSON(ProtocolLibraryTemplatesMessage(requestID, result))
}

func (s *Session) HandleInstallLibraryTemplate(msg *protocol.InstallLibraryTemplateMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionTemplatesInstall, auth.Resource{Type: "template", ID: msg.KeyType}) {
		return
	}
	result := s.templateServices.InstallLibraryTemplate(adminproto.InstallLibraryTemplateRequest{
		KeyType:      msg.KeyType,
		TemplateType: msg.TemplateType,
	})
	s.logKeyTypeAdded("install", result.KeyType, result.Success, result.AlreadyExists, result.Code, result.Error)
	_ = s.WriteJSON(ProtocolInstallLibraryTemplateResultMessage(msg.ID, result))
}

func (s *Session) HandleListInstalledTemplates(requestID string) {
	if s.requireUnlockedRuntime(requestID) == nil {
		return
	}
	if !s.authorize(requestID, auth.ActionTemplatesView, auth.Resource{Type: "templates"}) {
		return
	}
	result := s.templateServices.ListInstalledTemplates()
	_ = s.WriteJSON(ProtocolInstalledTemplatesMessage(requestID, result))
}

func (s *Session) HandleShowInstalledTemplate(msg *protocol.ShowInstalledTemplateMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionTemplatesView, auth.Resource{Type: "template", ID: msg.KeyType}) {
		return
	}
	result := s.templateServices.ShowInstalledTemplate(adminproto.ShowInstalledTemplateRequest{
		KeyType: msg.KeyType,
	})
	_ = s.WriteJSON(ProtocolShowInstalledTemplateResultMessage(msg.ID, result))
}

func (s *Session) HandleShowLibraryTemplate(msg *protocol.ShowLibraryTemplateMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionTemplatesView, auth.Resource{Type: "template", ID: msg.KeyType}) {
		return
	}
	result := s.templateServices.ShowLibraryTemplate(adminproto.ShowLibraryTemplateRequest{
		KeyType:      msg.KeyType,
		TemplateType: msg.TemplateType,
	})
	_ = s.WriteJSON(ProtocolShowLibraryTemplateResultMessage(msg.ID, result))
}

func (s *Session) HandleImportInstalledTemplate(msg *protocol.ImportInstalledTemplateMessage) {
	defer msg.TemplateYAML.Zero()
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionTemplatesInstall, auth.Resource{Type: "template"}) {
		return
	}
	result := s.templateServices.ImportInstalledTemplate(adminproto.ImportInstalledTemplateRequest{
		TemplateYAML: []byte(msg.TemplateYAML),
	})
	s.logKeyTypeAdded("import", result.KeyType, result.Success, result.AlreadyExists, result.Code, result.Error)
	_ = s.WriteJSON(ProtocolImportInstalledTemplateResultMessage(msg.ID, result))
}

func (s *Session) HandleRemoveInstalledTemplate(msg *protocol.RemoveInstalledTemplateMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionTemplatesRemove, auth.Resource{Type: "template", ID: msg.KeyType}) {
		return
	}
	result := s.templateServices.RemoveInstalledTemplate(adminproto.RemoveInstalledTemplateRequest{
		KeyType: msg.KeyType,
	})
	s.logKeyTypeRemoved("remove", result.KeyType, result.Success, result.Removed, result.Code, result.Error)
	_ = s.WriteJSON(ProtocolRemoveInstalledTemplateResultMessage(msg.ID, result))
}

func (s *Session) HandleActivateKeyType(msg *protocol.ActivateKeyTypeMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionKeyTypesActivate, auth.Resource{Type: "keytype", ID: msg.KeyType}) {
		return
	}
	result := s.templateServices.ActivateKeyType(adminproto.ActivateKeyTypeRequest{
		KeyType: msg.KeyType,
	})
	s.logKeyTypeAdded("activate", result.KeyType, result.Success, result.AlreadyExists, result.Code, result.Error)
	_ = s.WriteJSON(ProtocolActivateKeyTypeResultMessage(msg.ID, result))
}

func (s *Session) HandleDeactivateKeyType(msg *protocol.DeactivateKeyTypeMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionKeyTypesDeactivate, auth.Resource{Type: "keytype", ID: msg.KeyType}) {
		return
	}
	result := s.templateServices.DeactivateKeyType(adminproto.DeactivateKeyTypeRequest{
		KeyType: msg.KeyType,
	})
	s.logKeyTypeRemoved("deactivate", result.KeyType, result.Success, result.Removed, result.Code, result.Error)
	_ = s.WriteJSON(ProtocolDeactivateKeyTypeResultMessage(msg.ID, result))
}

// logKeyTypeAdded records a command that adds a key type. The answer of a
// failed one does not say whether the store changed: most are rolled back, and
// a rollback can fail.
func (s *Session) logKeyTypeAdded(action, keyType string, success, alreadyExists bool, code, errText string) {
	change := KeyTypeChange{Action: action, KeyType: keyType, Success: success, Code: code, Error: errText}
	if success {
		changed := !alreadyExists
		change.Changed = &changed
	}
	s.audit.LogKeyTypeChangedContext(s.SessionContext(), change)
}

// logKeyTypeRemoved records a command that removes a key type. removed is set
// on a failure too, when the reload after the removal is what failed.
func (s *Session) logKeyTypeRemoved(action, keyType string, success, removed bool, code, errText string) {
	change := KeyTypeChange{Action: action, KeyType: keyType, Success: success, Code: code, Error: errText}
	if success || removed {
		change.Changed = &removed
	}
	s.audit.LogKeyTypeChangedContext(s.SessionContext(), change)
}

func (s *Session) HandleListKeyTypes(requestID string) {
	if !s.authorize(requestID, auth.ActionKeyTypesView, auth.Resource{Type: "keytypes"}) {
		return
	}
	result := s.templateServices.ListKeyTypes()
	_ = s.WriteJSON(ProtocolKeyTypesMessage(requestID, result))
}

func (s *Session) HandleSignResponse(msg *protocol.SignResponseMessage) {
	if ir := s.BoundRuntime(); ir != nil {
		if !s.authorize(msg.ID, auth.ActionSignApprove, auth.Resource{Type: "sign_request", ID: msg.ID}) {
			return
		}
		ctx := s.SessionContext()
		approver := ctx.ApproverPrincipal.ID
		if approver == "" {
			approver = ctx.AdminPrincipal.ID
		}
		ir.HandleSignApprovalResponse(&signerapproval.SignResponse{
			ID:                msg.ID,
			Approved:          msg.Approved,
			Reason:            msg.Reason,
			ApproverPrincipal: approver,
		})
	}
}

// HandlePrepareGenerateKey reports what a generation request would create, for
// apadmin's review screen.
func (s *Session) HandlePrepareGenerateKey(msg *protocol.PrepareGenerateKeyMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	resource := auth.Resource{Type: "key"}
	if !s.authorize(msg.ID, auth.ActionKeysGenerate, resource) {
		return
	}
	if !s.requireLocal(msg.ID, auth.ActionKeysGenerate, resource, "generation preparation is only available on local AP Admin") {
		return
	}
	result := s.keyServices.PrepareGenerateKey(adminproto.PrepareGenerateKeyRequest{
		KeyType:    msg.KeyType,
		Parameters: msg.Parameters,
		Label:      msg.Label,
	})
	_ = s.WriteJSON(ProtocolPrepareGenerateResultMessage(msg.ID, result))
}

func (s *Session) HandleGenerateKey(msg *protocol.GenerateKeyMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	resource := auth.Resource{Type: "key"}
	if !s.authorize(msg.ID, auth.ActionKeysGenerate, resource) {
		return
	}
	gen := s.keyServices.GenerateKey(s.auditContext(), adminproto.GenerateKeyRequest{
		KeyType:                msg.KeyType,
		Label:                  msg.Label,
		Principal:              s.SessionContext().AdminPrincipal.ID,
		Parameters:             msg.Parameters,
		ExpectedFingerprint:    msg.ExpectedFingerprint,
		ExpectedBoundaryDigest: msg.ExpectedBoundaryDigest,
	})
	_ = s.WriteJSON(ProtocolGenerateResultMessage(msg.ID, gen))
}

func (s *Session) HandleDeleteKey(msg *protocol.DeleteKeyMessage) {
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	if !s.authorize(msg.ID, auth.ActionKeysDelete, auth.Resource{Type: "key", ID: msg.Address}) {
		return
	}
	del := s.keyServices.DeleteKey(s.auditContext(), adminproto.DeleteKeyRequest{Address: msg.Address})
	_ = s.WriteJSON(ProtocolDeleteResultMessage(msg.ID, del))
}

// HandleRotatingRecover starts or cancels an operator's recovery grant for a
// rotating account. The service refuses a start while the signer is locked;
// a cancel runs either way. It is open to auth_only sessions
// (authOnlyDispatchTypes).
func (s *Session) HandleRotatingRecover(msg *protocol.RotatingRecoverMessage) {
	if !s.authorize(msg.ID, auth.ActionKeysRecover, auth.Resource{Type: "key", ID: msg.Account}) {
		return
	}
	result := s.productServices.RecoverRotating(s.auditContext(), adminproto.RotatingRecoverRequest{
		Account: msg.Account, Action: msg.Action, Stage: msg.Stage, Window: msg.Window,
		MaxStages: msg.MaxStages, TimeoutSeconds: msg.TimeoutSeconds,
	})
	_ = s.WriteJSON(ProtocolRotatingRecoverResultMessage(msg.ID, result))
}

func (s *Session) HandleExportKey(msg *protocol.ExportKeyMessage) {
	defer msg.Passphrase.Zero()
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	resource := auth.Resource{Type: "key", ID: msg.Address}
	if !s.authorize(msg.ID, auth.ActionKeysExport, resource) {
		return
	}
	if !s.requireLocal(msg.ID, auth.ActionKeysExport, resource, "key export is only available on local AP Admin") {
		return
	}
	// The service delivers a successful phrase itself, while it still holds
	// the key for use, so its audit outcome reflects what reached the client.
	deliver := func(result adminproto.ExportKeyResult) error {
		return s.WriteJSON(protocolExportResult(msg.ID, result))
	}
	result := s.keyServices.ExportKey(s.auditContext(), adminproto.ExportKeyRequest{Address: msg.Address, Passphrase: msg.Passphrase}, deliver)
	if !result.Success {
		_ = s.WriteJSON(protocolExportResult(msg.ID, result))
	}
}

func protocolExportResult(id string, result adminproto.ExportKeyResult) *protocol.ExportResultMessage {
	return &protocol.ExportResultMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeExportResult, ID: id},
		Success:     result.Success, Address: result.Address, KeyType: result.KeyType,
		Mnemonic: result.Mnemonic, WordCount: result.WordCount, Code: result.Code, Error: result.Error,
	}
}

// HandleImportKey imports a key from the recovery phrase in msg, and zeroes the
// phrase whether or not the import runs.
func (s *Session) HandleImportKey(msg *protocol.ImportKeyMessage) {
	defer msg.Mnemonic.Zero()
	if s.requireUnlockedRuntime(msg.ID) == nil {
		return
	}
	resource := auth.Resource{Type: "key"}
	if !s.authorize(msg.ID, auth.ActionKeysImport, resource) {
		return
	}
	if !s.requireLocal(msg.ID, auth.ActionKeysImport, resource, "key import is only available on local AP Admin") {
		return
	}
	imp := s.keyServices.ImportKey(s.auditContext(), adminproto.ImportKeyRequest{
		KeyType:    msg.KeyType,
		Mnemonic:   msg.Mnemonic,
		Parameters: msg.Parameters,
		Label:      msg.Label,
		Principal:  s.SessionContext().AdminPrincipal.ID,
	})
	_ = s.WriteJSON(ProtocolImportResultMessage(msg.ID, imp))
}

// requireLocal refuses an operation that moves recovery material or bootstraps
// a store unless the session is on the local IPC socket. Allowing one remotely
// must be a deliberate change here, not a default of a new transport.
func (s *Session) requireLocal(requestID string, action auth.Action, resource auth.Resource, reason string) bool {
	if s.isLocal() {
		return true
	}
	s.logAuthorizationDenied(s.Identity(), action, resource, reason)
	_ = s.SendError(requestID, protocol.ErrCodeAuthorizationDenied, reason)
	return false
}
