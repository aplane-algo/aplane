// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/aplane-algo/aplane/internal/protocol"
)

// dispatchFunc decodes and handles one already-validated request message.
type dispatchFunc func(s *Session, raw []byte, id string)

// typed builds a dispatchFunc that unmarshals the raw message into T and
// invokes handle, reporting "invalid <label> message" on decode failure.
func typed[T any](label string, handle func(*Session, *T)) dispatchFunc {
	return func(s *Session, raw []byte, id string) {
		msg, err := decodeRequest[T](raw)
		if err != nil {
			_ = s.SendError(id, protocol.ErrCodeInvalidRequest, "invalid "+label+" message")
			return
		}
		handle(s, &msg)
	}
}

// decodeRequest decodes raw into a T, rejecting unknown fields and any
// trailing data after the JSON value. The trailing-data check is deliberately
// layered behind protocol.ParseAdminBaseMessage (which currently rejects
// trailing data first on every production caller) so decodeRequest stays
// strict on its own. A decode can fail after it has filled some fields (a
// later field of the wrong type, an unknown field, or trailing tokens), so on
// error every SensitiveBytes value already decoded is zeroed before msg, which
// then holds only that partial and zeroed decode, is returned.
func decodeRequest[T any](raw []byte) (msg T, err error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&msg); err != nil {
		protocol.ZeroSensitive(&msg)
		return msg, err
	}
	if _, err = decoder.Token(); err != io.EOF {
		protocol.ZeroSensitive(&msg)
		if err == nil {
			err = errors.New("unexpected trailing data after JSON value")
		}
		return msg, err
	}
	return msg, nil
}

// dispatchTable routes request messages handled entirely within the
// transport-neutral admin protocol/session layer.
var dispatchTable = map[string]dispatchFunc{
	protocol.MsgTypeUnlock:       typed("unlock", (*Session).HandleUnlock),
	protocol.MsgTypeLockIdentity: typed("lock identity", (*Session).HandleLockIdentity),

	protocol.MsgTypeBackup:             typed("backup", (*Session).HandleBackup),
	protocol.MsgTypeListBackups:        typed("list backups", func(s *Session, m *protocol.ListBackupsMessage) { s.HandleListBackups(m.ID) }),
	protocol.MsgTypeDeleteBackup:       typed("delete backup", (*Session).HandleDeleteBackup),
	protocol.MsgTypeBeginBackupImport:  typed("begin backup import", (*Session).HandleBeginBackupImport),
	protocol.MsgTypeAppendBackupImport: typed("append backup import", (*Session).HandleAppendBackupImport),
	protocol.MsgTypeCommitBackupImport: typed("commit backup import", (*Session).HandleCommitBackupImport),
	protocol.MsgTypeAbortBackupImport:  typed("abort backup import", (*Session).HandleAbortBackupImport),
	protocol.MsgTypeReadBackupChunk:    typed("read backup chunk", (*Session).HandleReadBackupChunk),
	protocol.MsgTypeChangeStorePass:    typed("change store passphrase", (*Session).HandleChangeStorePassphrase),
	protocol.MsgTypePreviewRestore:     typed("preview restore", (*Session).HandlePreviewRestore),
	protocol.MsgTypeRestoreBackup:      typed("restore backup", (*Session).HandleRestoreBackup),
	protocol.MsgTypeRollbackRestore:    typed("rollback restore", (*Session).HandleRollbackRestore),
	protocol.MsgTypeReconcileStore: typed("reconcile store", func(s *Session, m *protocol.ReconcileStoreMessage) {
		s.HandleReconcileStore(m.ID)
	}),

	protocol.MsgTypeListEnrolledKeys:       typed("list enrolled keys", (*Session).HandleListEnrolledKeys),
	protocol.MsgTypeRevokeEnrolledKey:      typed("revoke enrolled key", (*Session).HandleRevokeEnrolledKey),
	protocol.MsgTypeSetClientDeploy:        typed("set client deploy", (*Session).HandleSetClientDeploy),
	protocol.MsgTypeRevokeAllEnrolledKeys:  typed("revoke all enrolled keys", (*Session).HandleRevokeAllEnrolledKeys),
	protocol.MsgTypeListPendingEnrollments: typed("list pending enrollments", (*Session).HandleListPendingEnrollments),
	protocol.MsgTypeApproveEnrollment:      typed("approve enrollment", (*Session).HandleApproveEnrollment),
	protocol.MsgTypeRejectEnrollment:       typed("reject enrollment", (*Session).HandleRejectEnrollment),
	protocol.MsgTypeImportClientKey:        typed("import client key", (*Session).HandleImportClientKey),
	protocol.MsgTypeGetAdminSettings:       typed("get admin settings", func(s *Session, m *protocol.GetAdminSettingsMessage) { s.HandleGetAdminSettings(m.ID) }),
	protocol.MsgTypeUpdateAdminSetting:     typed("update admin setting", (*Session).HandleUpdateAdminSetting),

	protocol.MsgTypeGetPolicy:          typed("get policy", (*Session).HandleGetPolicy),
	protocol.MsgTypeGetPolicyDocument:  typed("get policy document", (*Session).HandleGetPolicyDocument),
	protocol.MsgTypeGetPolicyContext:   typed("get policy context", (*Session).HandleGetPolicyContext),
	protocol.MsgTypeCheckPolicy:        typed("check policy", (*Session).HandleCheckPolicy),
	protocol.MsgTypeApplyPolicy:        typed("apply policy", (*Session).HandleApplyPolicy),
	protocol.MsgTypeListASASet:         typed("list asa set", (*Session).HandleListASASet),
	protocol.MsgTypeLookupASA:          typed("lookup asa", (*Session).HandleLookupASA),
	protocol.MsgTypeAddASA:             typed("add asa", (*Session).HandleAddASA),
	protocol.MsgTypeRemoveASA:          typed("remove asa", (*Session).HandleRemoveASA),
	protocol.MsgTypeListPolicyPresets:  typed("list policy presets", (*Session).HandleListPolicyPresets),
	protocol.MsgTypeGetPolicyPreset:    typed("get policy preset", (*Session).HandleGetPolicyPreset),
	protocol.MsgTypeSavePolicyPreset:   typed("save policy preset", (*Session).HandleSavePolicyPreset),
	protocol.MsgTypeDeletePolicyPreset: typed("delete policy preset", (*Session).HandleDeletePolicyPreset),
	protocol.MsgTypeListChanges:        typed("list changes", (*Session).HandleListChanges),
	protocol.MsgTypeGetChangeReview:    typed("get change review", (*Session).HandleGetChangeReview),
	protocol.MsgTypeGetChangeDocument:  typed("get change document", (*Session).HandleGetChangeDocument),
	protocol.MsgTypeApproveChange:      typed("approve change", (*Session).HandleApproveChange),
	protocol.MsgTypeRejectChange:       typed("reject change", (*Session).HandleRejectChange),

	protocol.MsgTypeListDeploymentClients: typed("list deployment clients", func(s *Session, m *protocol.ListDeploymentClientsMessage) {
		s.HandleListDeploymentClients(m.ID)
	}),
	protocol.MsgTypeInspectDeployment: typed("inspect deployment", (*Session).HandleInspectDeployment),

	protocol.MsgTypeSourceTokenSet:    typed("source token set", (*Session).HandleSetSourceToken),
	protocol.MsgTypeSourceTokenRemove: typed("source token remove", (*Session).HandleRemoveSourceToken),
	protocol.MsgTypeSourceTokenList:   typed("source token list", (*Session).HandleListSourceTokens),

	protocol.MsgTypeListCosignerReferences: typed("list cosigner references", func(s *Session, m *protocol.ListCosignerReferencesMessage) {
		s.HandleListCosignerReferences(m.ID)
	}),
	protocol.MsgTypeGetCosignerReference:    typed("get cosigner reference", (*Session).HandleGetCosignerReference),
	protocol.MsgTypeImportCosignerReference: typed("import cosigner reference", (*Session).HandleImportCosignerReference),
	protocol.MsgTypeRemoveCosignerReference: typed("remove cosigner reference", (*Session).HandleRemoveCosignerReference),
	protocol.MsgTypeExportCosignerPublic:    typed("export cosigner public metadata", (*Session).HandleExportCosignerPublic),
	protocol.MsgTypeListGenerations: typed("list generations", func(s *Session, m *protocol.ListGenerationsMessage) {
		s.HandleListGenerations(m.ID)
	}),
	protocol.MsgTypePruneGenerationQuarantine: typed(
		"prune generation quarantine",
		(*Session).HandlePruneGenerationQuarantine,
	),
	protocol.MsgTypeDiscardAbandonedGenerations: typed(
		"discard abandoned generations",
		(*Session).HandleDiscardAbandonedGenerations,
	),
	protocol.MsgTypeListDeletedArchive: typed("list deleted archive", func(s *Session, m *protocol.ListDeletedArchiveMessage) {
		s.HandleListDeletedArchive(m.ID)
	}),
	protocol.MsgTypePruneDeletedArchive: typed("prune deleted archive", (*Session).HandlePruneDeletedArchive),

	protocol.MsgTypeListKeys:           typed("list keys", func(s *Session, m *protocol.ListKeysMessage) { s.HandleListKeys(m.ID) }),
	protocol.MsgTypeGetKeyDetails:      typed("get key details", (*Session).HandleGetKeyDetails),
	protocol.MsgTypePrepareGenerateKey: typed("prepare generate key", (*Session).HandlePrepareGenerateKey),
	protocol.MsgTypeGenerateKey:        typed("generate key", (*Session).HandleGenerateKey),
	protocol.MsgTypeDeleteKey:          typed("delete key", (*Session).HandleDeleteKey),
	protocol.MsgTypeRotatingRecover:    typed("rotating recover", (*Session).HandleRotatingRecover),
	protocol.MsgTypeExportKey:          typed("export key", (*Session).HandleExportKey),
	protocol.MsgTypeImportKey:          typed("import key", (*Session).HandleImportKey),

	protocol.MsgTypeListLibraryTemplates:    typed("list library templates", func(s *Session, m *protocol.ListLibraryTemplatesMessage) { s.HandleListLibraryTemplates(m.ID) }),
	protocol.MsgTypeInstallLibraryTemplate:  typed("install library template", (*Session).HandleInstallLibraryTemplate),
	protocol.MsgTypeListInstalledTemplates:  typed("list installed templates", func(s *Session, m *protocol.ListInstalledTemplatesMessage) { s.HandleListInstalledTemplates(m.ID) }),
	protocol.MsgTypeShowInstalledTemplate:   typed("show installed template", (*Session).HandleShowInstalledTemplate),
	protocol.MsgTypeShowLibraryTemplate:     typed("show library template", (*Session).HandleShowLibraryTemplate),
	protocol.MsgTypeImportInstalledTemplate: typed("import installed template", (*Session).HandleImportInstalledTemplate),
	protocol.MsgTypeRemoveInstalledTemplate: typed("remove installed template", (*Session).HandleRemoveInstalledTemplate),

	protocol.MsgTypeActivateKeyType:   typed("activate key type", (*Session).HandleActivateKeyType),
	protocol.MsgTypeDeactivateKeyType: typed("deactivate key type", (*Session).HandleDeactivateKeyType),
	protocol.MsgTypeListKeyTypes:      typed("list key types", func(s *Session, m *protocol.ListKeyTypesMessage) { s.HandleListKeyTypes(m.ID) }),

	protocol.MsgTypeSignResponse: typed("sign response", (*Session).HandleSignResponse),
}

// authOnlyDispatchTypes is the complete server-enforced capability granted to
// sessions authenticated with auth_only. Keep this list explicit: adding a
// normal admin request to dispatchTable must not silently make it available to
// a non-owning observer session.
//
// rotating_recover and lock_identity are the changes on it. A recovery grant
// lives only while the signer stays unlocked, so it belongs in a session whose
// end never locks the signer; it changes neither ownership nor lock state, and
// still needs keys.recover. A lock only takes away: from an observer it locks
// the signer without the owning login, which would unlock a locked one, and
// it still needs identity.lock.
var authOnlyDispatchTypes = map[string]bool{
	protocol.MsgTypeLockIdentity:           true,
	protocol.MsgTypeGetAdminSettings:       true,
	protocol.MsgTypeListCosignerReferences: true,
	protocol.MsgTypeGetCosignerReference:   true,
	protocol.MsgTypeExportCosignerPublic:   true,
	protocol.MsgTypeListGenerations:        true,
	protocol.MsgTypeListEnrolledKeys:       true,
	protocol.MsgTypeListPendingEnrollments: true,
	protocol.MsgTypeRotatingRecover:        true,
}

// Dispatch answers one admin frame read after login. A frame that is not an
// admin request, or names a request type the table does not hold, is answered
// with an error.
func (s *Session) Dispatch(raw []byte) {
	base, err := protocol.ParseAdminBaseMessage(raw)
	if err != nil {
		_ = s.SendError("", protocol.ErrCodeInvalidMessageFormat, "invalid message format")
		return
	}
	if base.Kind != protocol.MessageKindRequest {
		_ = s.SendError(base.ID, protocol.ErrCodeInvalidRequest, "expected request message")
		return
	}

	handle, ok := dispatchTable[base.Type]
	if !ok {
		_ = s.SendError(base.ID, protocol.ErrCodeUnknownMessageType, "unknown message type: "+base.Type)
		return
	}
	if s.nodeFailure != nil && s.nodeFailure() != nil {
		_ = s.SendError(base.ID, protocol.ErrCodeNodeFailClosed, "signer node is fail-closed; restart required")
		return
	}
	if s.AuthenticatedOnly() && !authOnlyDispatchTypes[base.Type] {
		_ = s.SendError(base.ID, protocol.ErrCodeAuthorizationDenied, "request is not permitted for an auth_only session")
		return
	}
	handle(s, raw, base.ID)
}
