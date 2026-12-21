// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package protocol defines the line-delimited JSON admin protocol message
// types shared between apsigner (server) and apadmin/TUI (client) over local
// IPC.
// This is the single source of truth for the wire protocol.
package protocol

import "github.com/aplane-algo/aplane/pkg/signerapi"

type MessageKind string

const (
	MessageKindRequest      MessageKind = "request"
	MessageKindResponse     MessageKind = "response"
	MessageKindNotification MessageKind = "notification"
)

// AdminProtocolVersion is the admin IPC protocol version. A client sends it
// in auth.protocol_version and the server accepts only this exact value:
// apadmin, apapprover and apsigner ship together, so there is no skew to
// tolerate. docs/ARCH_ADMIN.md ("Transport notes") says which changes bump it.
const AdminProtocolVersion = 18

// Admin protocol message type constants
const (
	// Authentication message types (sent before any other messages)
	MsgTypeAuthRequired = "auth_required"
	MsgTypeAuth         = "auth"
	MsgTypeAuthOnly     = "auth_only"
	MsgTypeAuthResult   = "auth_result"

	// Signer state message types
	MsgTypeUnlock                   = "unlock"
	MsgTypeUnlockResult             = "unlock_result"
	MsgTypeLockIdentity             = "lock_identity"
	MsgTypeLockIdentityResult       = "lock_identity_result"
	MsgTypeChangeStorePass          = "change_store_passphrase"
	MsgTypeChangeStorePassResult    = "change_store_passphrase_result"
	MsgTypeBackup                   = "backup"
	MsgTypeBackupResult             = "backup_result"
	MsgTypeListBackups              = "list_backups"
	MsgTypeBackupsList              = "backups_list"
	MsgTypeDeleteBackup             = "delete_backup"
	MsgTypeDeleteBackupResult       = "delete_backup_result"
	MsgTypeBeginBackupImport        = "begin_backup_import"
	MsgTypeBeginBackupImportResult  = "begin_backup_import_result"
	MsgTypeAppendBackupImport       = "append_backup_import"
	MsgTypeAppendBackupImportResult = "append_backup_import_result"
	MsgTypeCommitBackupImport       = "commit_backup_import"
	MsgTypeCommitBackupImportResult = "commit_backup_import_result"
	MsgTypeAbortBackupImport        = "abort_backup_import"
	MsgTypeAbortBackupImportResult  = "abort_backup_import_result"
	MsgTypeReadBackupChunk          = "read_backup_chunk"
	MsgTypeBackupChunk              = "backup_chunk"
	MsgTypePreviewRestore           = "preview_restore"
	MsgTypeRestorePreview           = "restore_preview"
	MsgTypeRestoreBackup            = "restore_backup"
	MsgTypeRestoreBackupResult      = "restore_backup_result"
	MsgTypeRollbackRestore          = "rollback_restore"
	MsgTypeRollbackRestoreResult    = "rollback_restore_result"
	MsgTypeReconcileStore           = "reconcile_store"
	MsgTypeReconcileStoreResult     = "reconcile_store_result"
	MsgTypeSignRequest              = "sign_request"
	MsgTypeSignRequestCanceled      = "sign_request_canceled"
	MsgTypeSignResponse             = "sign_response"
	MsgTypeStatus                   = "status"
	MsgTypeError                    = "error"

	// Client enrollment: an enroll session over SSH queues a request
	// (notified as client_enrollment_request) that the operator approves,
	// rejects, or lists later; import_client_key pre-enrolls a key.
	MsgTypeClientEnrollmentRequest = "client_enrollment_request"
	MsgTypeListPendingEnrollments  = "list_pending_enrollments"
	MsgTypePendingEnrollmentsList  = "pending_enrollments_list"
	MsgTypeApproveEnrollment       = "approve_enrollment"
	MsgTypeApproveEnrollmentResult = "approve_enrollment_result"
	MsgTypeRejectEnrollment        = "reject_enrollment"
	MsgTypeRejectEnrollmentResult  = "reject_enrollment_result"
	MsgTypeImportClientKey         = "import_client_key"
	MsgTypeImportClientKeyResult   = "import_client_key_result"

	// Enrolled client key management
	MsgTypeListEnrolledKeys            = "list_enrolled_keys"
	MsgTypeEnrolledKeysList            = "enrolled_keys_list"
	MsgTypeRevokeEnrolledKey           = "revoke_enrolled_key"
	MsgTypeRevokeEnrolledKeyResult     = "revoke_enrolled_key_result"
	MsgTypeRevokeAllEnrolledKeys       = "revoke_all_enrolled_keys"
	MsgTypeRevokeAllEnrolledKeysResult = "revoke_all_enrolled_keys_result"

	// Key management message types
	MsgTypeListKeys              = "list_keys"
	MsgTypeKeysList              = "keys_list"
	MsgTypePrepareGenerateKey    = "prepare_generate_key"
	MsgTypePrepareGenerateResult = "prepare_generate_result"
	MsgTypeGenerateKey           = "generate_key"
	MsgTypeGenerateResult        = "generate_result"
	MsgTypeDeleteKey             = "delete_key"
	MsgTypeDeleteResult          = "delete_result"
	MsgTypeExportKey             = "export_key"
	MsgTypeExportResult          = "export_result"
	MsgTypeImportKey             = "import_key"
	MsgTypeImportResult          = "import_result"
	MsgTypeGetKeyDetails         = "get_key_details"
	MsgTypeKeyDetails            = "key_details"
	MsgTypeRotatingRecover       = "rotating_recover"        // Client → server: start or cancel a rotating account's stage recovery
	MsgTypeRotatingRecoverResult = "rotating_recover_result" // Server → client: the grant and the account's recovery status

	// Template library and key type metadata message types
	MsgTypeListLibraryTemplates          = "list_library_templates"
	MsgTypeLibraryTemplates              = "library_templates"
	MsgTypeInstallLibraryTemplate        = "install_library_template"
	MsgTypeInstallLibraryTemplateResult  = "install_library_template_result"
	MsgTypeListInstalledTemplates        = "list_installed_templates"
	MsgTypeInstalledTemplates            = "installed_templates"
	MsgTypeShowInstalledTemplate         = "show_installed_template"
	MsgTypeShowInstalledTemplateResult   = "show_installed_template_result"
	MsgTypeShowLibraryTemplate           = "show_library_template"
	MsgTypeShowLibraryTemplateResult     = "show_library_template_result"
	MsgTypeImportInstalledTemplate       = "import_installed_template"
	MsgTypeImportInstalledTemplateResult = "import_installed_template_result"
	MsgTypeRemoveInstalledTemplate       = "remove_installed_template"
	MsgTypeRemoveInstalledTemplateResult = "remove_installed_template_result"
	MsgTypeActivateKeyType               = "activate_key_type"
	MsgTypeActivateKeyTypeResult         = "activate_key_type_result"
	MsgTypeDeactivateKeyType             = "deactivate_key_type"
	MsgTypeDeactivateKeyTypeResult       = "deactivate_key_type_result"
	MsgTypeListKeyTypes                  = "list_key_types"
	MsgTypeKeyTypes                      = "key_types"

	// Server-initiated notification message types
	MsgTypeKeysChanged       = "keys_changed"       // Sent when keys are reloaded
	MsgTypeSignerLocked      = "signer_locked"      // Sent when signer locks
	MsgTypeEnrollmentChanged = "enrollment_changed" // Sent when the enrollment queue or client registry changes
	MsgTypeChangesChanged    = "changes_changed"    // Sent when the agent change queue changes

	// Admin settings message types
	MsgTypeGetAdminSettings         = "get_admin_settings"          // Client → server: request current settings
	MsgTypeAdminSettings            = "admin_settings"              // Server → client: current settings
	MsgTypeUpdateAdminSetting       = "update_admin_setting"        // Client → server: change a setting
	MsgTypeUpdateAdminSettingResult = "update_admin_setting_result" // Server → client: result
	MsgTypeGetPolicy                = "get_policy"                  // Client → server: request the node's policy documents
	MsgTypePolicy                   = "policy"                      // Server → client: the node's policy summary and key status
	MsgTypeGetPolicyDocument        = "get_policy_document"         // Client → server: request one policy document
	MsgTypePolicyDocument           = "policy_document"             // Server → client: one policy document's exact bytes
	MsgTypeCheckPolicy              = "check_policy"                // Client → server: validate policy documents without writing
	MsgTypeCheckPolicyResult        = "check_policy_result"         // Server → client: validation problems
	MsgTypeApplyPolicy              = "apply_policy"                // Client → server: replace policy documents in one generation commit
	MsgTypeApplyPolicyResult        = "apply_policy_result"         // Server → client: apply result and new policy
	MsgTypeGetPolicyContext         = "get_policy_context"          // Client → server: request the node's policy context and digests
	MsgTypePolicyContext            = "policy_context"              // Server → client: the node's policy context and digests

	// ASA set message types: the assets the operator confirmed, beside the
	// built-in table.
	MsgTypeListASASet      = "list_asa_set"      // Client → server: request the node's effective ASA set
	MsgTypeASASet          = "asa_set"           // Server → client: built-ins and confirmations
	MsgTypeLookupASA       = "lookup_asa"        // Client → server: read an asset from the node's algod for confirmation
	MsgTypeLookupASAResult = "lookup_asa_result" // Server → client: what the node's algod reported
	MsgTypeAddASA          = "add_asa"           // Client → server: add a confirmed asset
	MsgTypeAddASAResult    = "add_asa_result"    // Server → client: add result
	MsgTypeRemoveASA       = "remove_asa"        // Client → server: remove an operator confirmation
	MsgTypeRemoveASAResult = "remove_asa_result" // Server → client: remove result, or the references blocking it

	// Policy preset message types: the node's own presets, starting text
	// saved beside the presets apadmin is built with.
	MsgTypeListPolicyPresets        = "list_policy_presets"         // Client → server: request the node's own presets
	MsgTypePolicyPresets            = "policy_presets"              // Server → client: the presets, without their documents
	MsgTypeGetPolicyPreset          = "get_policy_preset"           // Client → server: request one preset's document
	MsgTypePolicyPreset             = "policy_preset"               // Server → client: one preset and its document
	MsgTypeSavePolicyPreset         = "save_policy_preset"          // Client → server: save a document as a preset
	MsgTypeSavePolicyPresetResult   = "save_policy_preset_result"   // Server → client: save result, or why the document was refused
	MsgTypeDeletePolicyPreset       = "delete_policy_preset"        // Client → server: delete a preset
	MsgTypeDeletePolicyPresetResult = "delete_policy_preset_result" // Server → client: delete result

	// Source token message types: a cosigner node's tokens for the external
	// sources its policy documents name. No message carries a token back.
	MsgTypeSourceTokenSet          = "source_token_set"           // Client → server: set one source's token for a selector
	MsgTypeSourceTokenSetResult    = "source_token_set_result"    // Server → client: set result and the selector's tokens
	MsgTypeSourceTokenRemove       = "source_token_remove"        // Client → server: remove one source's token from a selector
	MsgTypeSourceTokenRemoveResult = "source_token_remove_result" // Server → client: remove result and the selector's tokens
	MsgTypeSourceTokenList         = "source_token_list"          // Client → server: list token names, optionally for one selector
	MsgTypeSourceTokenListResult   = "source_token_list_result"   // Server → client: token names, set times and states

	// Signer-owned cosigner reference and generation inventory messages.
	MsgTypeListCosignerReferences            = "list_cosigner_references"
	MsgTypeCosignerReferencesList            = "cosigner_references_list"
	MsgTypeGetCosignerReference              = "get_cosigner_reference"
	MsgTypeCosignerReference                 = "cosigner_reference"
	MsgTypeImportCosignerReference           = "import_cosigner_reference"
	MsgTypeImportCosignerReferenceResult     = "import_cosigner_reference_result"
	MsgTypeRemoveCosignerReference           = "remove_cosigner_reference"
	MsgTypeRemoveCosignerReferenceResult     = "remove_cosigner_reference_result"
	MsgTypeExportCosignerPublic              = "export_cosigner_public"
	MsgTypeExportCosignerPublicResult        = "export_cosigner_public_result"
	MsgTypeListGenerations                   = "list_generations"
	MsgTypeGenerationsList                   = "generations_list"
	MsgTypePruneGenerationQuarantine         = "prune_generation_quarantine"
	MsgTypePruneGenerationQuarantineResult   = "prune_generation_quarantine_result"
	MsgTypeDiscardAbandonedGenerations       = "discard_abandoned_generations"
	MsgTypeDiscardAbandonedGenerationsResult = "discard_abandoned_generations_result"
	MsgTypeListDeletedArchive                = "list_deleted_archive"
	MsgTypeDeletedArchiveList                = "deleted_archive_list"
	MsgTypePruneDeletedArchive               = "prune_deleted_archive"
	MsgTypePruneDeletedArchiveResult         = "prune_deleted_archive_result"

	// Client displacement message types (for single-client IPC enforcement)
	MsgTypeClientExists    = "client_exists"    // Server → new client: another client is connected
	MsgTypeDisplaceConfirm = "displace_confirm" // New client → server: proceed with displacement
	MsgTypeDisplaced       = "displaced"        // Server → old client: you've been displaced
)

// BaseMessage is the base structure for all admin protocol messages.
type BaseMessage struct {
	Kind MessageKind `json:"kind,omitempty"`
	Type string      `json:"type"`
	ID   string      `json:"id"` // Unique request ID for correlation
}

// MessageID returns the correlation ID. Every message embeds BaseMessage, so
// a sender can read the ID without encoding the message.
func (b BaseMessage) MessageID() string {
	return b.ID
}

// AuthRequiredMessage is sent by signer when a client connects
// Client must respond with AuthMessage before any other operations
type AuthRequiredMessage struct {
	BaseMessage
}

// AuthMessage is sent by an admin client to authenticate the IPC session.
// ProtocolVersion must be AdminProtocolVersion.
type AuthMessage struct {
	BaseMessage
	Passphrase      SensitiveBytes `json:"passphrase"`
	ProtocolVersion int            `json:"protocol_version"`
}

// Sign-request cancellation reasons carried on SignRequestCanceled
// notifications. These are wire values: admin clients display them and the
// approval coordinator produces them.
const (
	// SignRequestCancelReasonClientCanceled means the original signing
	// requester disconnected or canceled its request before approval
	// completed.
	SignRequestCancelReasonClientCanceled = "client_canceled"

	// SignRequestCancelReasonTimeout means apsigner's approval wait expired.
	SignRequestCancelReasonTimeout = "timeout"

	// SignRequestCancelReasonSessionEnded means the signer's session ended
	// while the request waited: it locked, entered recovery, or began store
	// maintenance. A request from the ended session can no longer sign.
	SignRequestCancelReasonSessionEnded = "session_ended"

	// SignRequestCancelReasonApproverDisconnected means the apadmin session
	// the request was shown to disconnected before answering it.
	SignRequestCancelReasonApproverDisconnected = "approver_disconnected"

	// SignRequestCancelReasonApproverDisplaced means another apadmin session
	// replaced the one the request was shown to before it answered.
	SignRequestCancelReasonApproverDisplaced = "approver_displaced"
)

// AuthResultMessage is sent back after an authentication attempt.
// UnlockedAtLogin is set on a successful owning login that unlocked a
// locked signer, which the session's end locks again under
// lock_on_disconnect; an auth_only login never unlocks.
type AuthResultMessage struct {
	BaseMessage
	Success         bool   `json:"success"`
	UnlockedAtLogin bool   `json:"unlocked_at_login,omitempty"`
	Code            string `json:"code,omitempty"`
	Error           string `json:"error,omitempty"`
}

// UnlockMessage is sent by apadmin to unlock the signer
type UnlockMessage struct {
	BaseMessage
	Passphrase SensitiveBytes `json:"passphrase"`
}

// UnlockResultMessage is sent back after an unlock attempt
type UnlockResultMessage struct {
	BaseMessage
	Success  bool   `json:"success"`
	KeyCount int    `json:"key_count,omitempty"`
	Code     string `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
}

// LockIdentityMessage requests an explicit lock of the currently bound identity.
type LockIdentityMessage struct {
	BaseMessage
	Reason string `json:"reason,omitempty"`
}

// LockIdentityResultMessage is the result of an explicit identity lock request.
type LockIdentityResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

type ChangeStorePassphraseMessage struct {
	BaseMessage
	CurrentPassphrase SensitiveBytes `json:"current_passphrase"`
	NewPassphrase     SensitiveBytes `json:"new_passphrase"`
}

type ChangeStorePassphraseResultMessage struct {
	BaseMessage
	Success                  bool   `json:"success"`
	KeysMigrated             int    `json:"keys_migrated,omitempty"`
	TemplatesMigrated        int    `json:"templates_migrated,omitempty"`
	PolicySidecarsMigrated   int    `json:"policy_sidecars_migrated,omitempty"`
	SourceTokenFilesMigrated int    `json:"source_token_files_migrated,omitempty"`
	PriorGenerations         int    `json:"prior_generations,omitempty"`
	HelperWarning            string `json:"helper_warning,omitempty"`
	RootCommitted            bool   `json:"root_committed,omitempty"`
	Code                     string `json:"code,omitempty"`
	Error                    string `json:"error,omitempty"`
}

// BackupMessage requests signer-managed creation of a portable key backup for
// the currently bound identity. The export passphrase protects the resulting
// .apb payloads inside the archive.
type BackupMessage struct {
	BaseMessage
	ExportPassphrase SensitiveBytes `json:"export_passphrase"`
	Addresses        []string       `json:"addresses,omitempty"`
}

// BackupResultMessage is the result of a signer-managed backup request.
type BackupResultMessage struct {
	BaseMessage
	Success         bool     `json:"success"`
	ArchivePath     string   `json:"archive_path,omitempty"`
	ArchiveChecksum string   `json:"archive_checksum,omitempty"`
	ArchiveSize     int64    `json:"archive_size,omitempty"`
	KeyCount        int      `json:"key_count,omitempty"`
	Addresses       []string `json:"addresses,omitempty"`
	Verified        bool     `json:"verified,omitempty"`
	Warning         string   `json:"warning,omitempty"`
	Code            string   `json:"code,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// ListBackupsMessage requests managed backup archives for the bound identity.
type ListBackupsMessage struct {
	BaseMessage
}

type BackupInfo struct {
	FileName  string `json:"file_name"`
	CreatedAt int64  `json:"created_at,omitempty"`
	Size      int64  `json:"size,omitempty"`
	Checksum  string `json:"checksum,omitempty"`
}

type BackupsListMessage struct {
	BaseMessage
	Backups []BackupInfo `json:"backups,omitempty"`
	Code    string       `json:"code,omitempty"`
	Error   string       `json:"error,omitempty"`
}

type DeleteBackupMessage struct {
	BaseMessage
	ArchivePath string `json:"archive_path"`
}

type DeleteBackupResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

type BeginBackupImportMessage struct {
	BaseMessage
	FileName string `json:"file_name"`
}

type BeginBackupImportResultMessage struct {
	BaseMessage
	Success  bool   `json:"success"`
	UploadID string `json:"upload_id,omitempty"`
	Code     string `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
}

type AppendBackupImportMessage struct {
	BaseMessage
	UploadID string `json:"upload_id"`
	Offset   int64  `json:"offset"`
	Data     []byte `json:"data"`
}

type AppendBackupImportResultMessage struct {
	BaseMessage
	Success    bool   `json:"success"`
	NextOffset int64  `json:"next_offset,omitempty"`
	Code       string `json:"code,omitempty"`
	Error      string `json:"error,omitempty"`
}

type CommitBackupImportMessage struct {
	BaseMessage
	UploadID         string         `json:"upload_id"`
	FileName         string         `json:"file_name"`
	ExpectedSize     int64          `json:"expected_size"`
	ExpectedSHA256   string         `json:"expected_sha256"`
	ExportPassphrase SensitiveBytes `json:"export_passphrase"`
}

type CommitBackupImportResultMessage struct {
	BaseMessage
	Success bool       `json:"success"`
	Backup  BackupInfo `json:"backup,omitempty"`
	Warning string     `json:"warning,omitempty"`
	// Skipped lists the archived credentials a restore of the imported
	// archive would skip, with the reason; they do not block the import.
	Skipped        []RestoreSkipped `json:"skipped,omitempty"`
	SkippedOmitted int              `json:"skipped_omitted,omitempty"`
	Code           string           `json:"code,omitempty"`
	Error          string           `json:"error,omitempty"`
}

type AbortBackupImportMessage struct {
	BaseMessage
	UploadID string `json:"upload_id"`
}

type AbortBackupImportResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

type ReadBackupChunkMessage struct {
	BaseMessage
	FileName string `json:"file_name"`
	Offset   int64  `json:"offset"`
}

type BackupChunkMessage struct {
	BaseMessage
	Success  bool   `json:"success"`
	FileName string `json:"file_name,omitempty"`
	Offset   int64  `json:"offset,omitempty"`
	Data     []byte `json:"data,omitempty"`
	EOF      bool   `json:"eof,omitempty"`
	Code     string `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
}

type PreviewRestoreMessage struct {
	BaseMessage
	ArchivePath      string         `json:"archive_path"`
	ExportPassphrase SensitiveBytes `json:"export_passphrase"`
}

// RestoreKeyInfo is an archived credential the restore would admit.
type RestoreKeyInfo struct {
	StageHint      *uint64 `json:"stage_hint,omitempty"`
	StageHintRound *uint64 `json:"stage_hint_round,omitempty"`
	Address        string  `json:"address"`
	KeyType        string  `json:"key_type,omitempty"`
	AlreadyExists  bool    `json:"already_exists,omitempty"`
	HasPolicy      bool    `json:"has_policy,omitempty"`
	// SourceTokens names the sources the archive carries a token for under
	// this cosigner key, never a token. A preview lists the names of at
	// most 4,096 tokens across its keys; source_tokens_omitted counts this
	// key's names it left out.
	SourceTokens        []string `json:"source_tokens,omitempty"`
	SourceTokensOmitted int      `json:"source_tokens_omitted,omitempty"`
	// Label is the archived key's label. label_held_by names another key
	// that holds it, on the node or in the archive, the first in address
	// order, and label_held_by_omitted counts the rest. A preview with no
	// label_held_by is followed by no label_in_use for any selection unless
	// the node's keys change in between.
	Label              string `json:"label,omitempty"`
	LabelHeldBy        string `json:"label_held_by,omitempty"`
	LabelHeldByOmitted int    `json:"label_held_by_omitted,omitempty"`
	// DelegatesTo is the fingerprint of the agent enrolled on the node that
	// restoring this key gives management of it to.
	DelegatesTo string `json:"delegates_to,omitempty"`
}

// RestoreSkipped is an archived credential the restore skips because the
// node cannot admit it, with the reason; its archived policy is skipped
// with it. A message lists at most 64, with selector and reason bounded,
// and counts the rest in skipped_omitted.
type RestoreSkipped struct {
	Selector string `json:"selector"`
	Reason   string `json:"reason"`
}

type RestorePreviewMessage struct {
	BaseMessage
	ArchivePath string `json:"archive_path,omitempty"`
	// ArchiveCreatedAt is the creation time from the authenticated manifest.
	ArchiveCreatedAt int64 `json:"archive_created_at,omitempty"`
	// AgentChanges is the node's agent_changes mode, part of what a restore
	// that gives keys to agents confirms. agent_changes_unsaved says it is
	// in effect but not saved, so such a restore is refused
	// (agent_changes_unsaved) until it is.
	AgentChanges        string           `json:"agent_changes,omitempty"`
	AgentChangesUnsaved bool             `json:"agent_changes_unsaved,omitempty"`
	Keys                []RestoreKeyInfo `json:"keys,omitempty"`
	Skipped             []RestoreSkipped `json:"skipped,omitempty"`
	SkippedOmitted      int              `json:"skipped_omitted,omitempty"`
	Code                string           `json:"code,omitempty"`
	Error               string           `json:"error,omitempty"`
}

type RestoreCredential struct {
	Selector string `json:"selector"`
	Category string `json:"category"`
	KeyType  string `json:"key_type"`
}

type RestoreConflict struct {
	Selector       string `json:"selector"`
	Category       string `json:"category"`
	KeyType        string `json:"key_type"`
	ExistingSHA256 string `json:"existing_sha256,omitempty"`
	Reason         string `json:"reason"`
}

// RestoreBackupMessage validates and commits credentials directly into one
// generation. Destination policy and configuration are never archive input.
type RestoreBackupMessage struct {
	BaseMessage
	ArchivePath      string         `json:"archive_path"`
	Addresses        []string       `json:"addresses,omitempty"`
	ExportPassphrase SensitiveBytes `json:"export_passphrase"`
	ReplaceExisting  bool           `json:"replace_existing,omitempty"`
	// DelegationDigest confirms the keys the restore gives to enrolled
	// agents and the agent_changes mode, as the preview of the same
	// selection showed them; omitted when it gives none.
	DelegationDigest string `json:"delegation_digest,omitempty"`
}

// RestoreDelegation is a key a restore gives to an enrolled agent.
type RestoreDelegation struct {
	Selector    string `json:"selector"`
	Fingerprint string `json:"fingerprint"`
}

type RestoreBackupResultMessage struct {
	BaseMessage
	Success       bool   `json:"success"`
	OperationID   string `json:"operation_id,omitempty"`
	ArchiveSHA256 string `json:"archive_sha256,omitempty"`
	GenerationID  string `json:"generation_id,omitempty"`
	// Restored, Identical and Conflicts each list at most 64, and the
	// matching omitted count says how many more there are.
	Restored         []RestoreCredential `json:"restored,omitempty"`
	RestoredOmitted  int                 `json:"restored_omitted,omitempty"`
	Identical        []RestoreCredential `json:"identical,omitempty"`
	IdenticalOmitted int                 `json:"identical_omitted,omitempty"`
	Conflicts        []RestoreConflict   `json:"conflicts,omitempty"`
	ConflictsOmitted int                 `json:"conflicts_omitted,omitempty"`
	// Skipped lists the archived credentials the restore left out, or, on a
	// refusal for what it would skip, the ones it would have.
	Skipped        []RestoreSkipped `json:"skipped,omitempty"`
	SkippedOmitted int              `json:"skipped_omitted,omitempty"`
	// PoliciesRestored lists the keys whose archived policy document was
	// installed, and SourceTokensRestored those whose archived source
	// tokens were.
	PoliciesRestored     []string `json:"policies_restored,omitempty"`
	SourceTokensRestored []string `json:"source_tokens_restored,omitempty"`
	// Delegated lists the keys the restore gives to enrolled agents: given
	// on success and on recovery_blocked, perhaps given on
	// restore_rollback_failed, and not given on any other refusal. At most
	// 64; delegated_omitted counts the rest.
	Delegated        []RestoreDelegation `json:"delegated,omitempty"`
	DelegatedOmitted int                 `json:"delegated_omitted,omitempty"`
	KeyCount         int                 `json:"key_count,omitempty"`
	Code             string              `json:"code,omitempty"`
	Error            string              `json:"error,omitempty"`
}

type RollbackRestoreMessage struct {
	BaseMessage
	// DelegationDigest confirms the keys the rollback gives to enrolled
	// agents and the agent_changes mode, as a restore_delegation_mismatch
	// refusal reported them.
	DelegationDigest string `json:"delegation_digest,omitempty"`
}

type RollbackRestoreResultMessage struct {
	BaseMessage
	Success      bool   `json:"success"`
	OperationID  string `json:"operation_id,omitempty"`
	GenerationID string `json:"generation_id,omitempty"`
	KeyCount     int    `json:"key_count,omitempty"`
	// Delegated lists the keys the rollback gives to enrolled agents, as a
	// restore's result does. A restore_delegation_mismatch refusal adds the
	// agent_changes mode in force and the delegation_digest confirming both;
	// it and an agent_changes_unsaved refusal add agent_changes_unsaved
	// while the mode is in effect but not saved.
	Delegated           []RestoreDelegation `json:"delegated,omitempty"`
	DelegatedOmitted    int                 `json:"delegated_omitted,omitempty"`
	AgentChanges        string              `json:"agent_changes,omitempty"`
	AgentChangesUnsaved bool                `json:"agent_changes_unsaved,omitempty"`
	DelegationDigest    string              `json:"delegation_digest,omitempty"`
	Code                string              `json:"code,omitempty"`
	Error               string              `json:"error,omitempty"`
}

type ReconcileStoreMessage struct {
	BaseMessage
}

type ReconcileStoreResultMessage struct {
	BaseMessage
	Success      bool   `json:"success"`
	GenerationID string `json:"generation_id,omitempty"`
	KeyCount     int    `json:"key_count,omitempty"`
	State        string `json:"state,omitempty"`
	Code         string `json:"code,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Policy violation severities. A notice is a finding shown without alarm,
// such as a rekey to an account the signer holds a valid aplane key for;
// whatever counts warnings counts it too.
const (
	ViolationSeverityCritical = "critical"
	ViolationSeverityWarning  = "warning"
	ViolationSeverityNotice   = "notice"
)

// PolicyViolation represents a dangerous transaction field detected by the policy engine
type PolicyViolation struct {
	Field    string `json:"field"`    // Field name (e.g., "RekeyTo", "CloseRemainderTo")
	Value    string `json:"value"`    // The problematic value
	Severity string `json:"severity"` // ViolationSeverityCritical, ViolationSeverityWarning or ViolationSeverityNotice
	Message  string `json:"message"`  // Human-readable explanation
}

// SignRequestMessage is sent to apadmin for approval
type SignRequestMessage struct {
	BaseMessage
	Address     string            `json:"address"`              // Auth address (which key to use)
	TxnSender   string            `json:"txn_sender"`           // Actual transaction sender
	Description string            `json:"description"`          // Human-readable transaction description
	Timestamp   int64             `json:"timestamp"`            // Unix timestamp of request
	FirstValid  uint64            `json:"first_valid"`          // First valid round (0 if unknown)
	LastValid   uint64            `json:"last_valid"`           // Last valid round (0 if unknown)
	Violations  []PolicyViolation `json:"violations,omitempty"` // Policy violations detected
	// Review is the request as data. The description is printed from it.
	Review *Review `json:"review,omitempty"`
}

// SignRequestCanceledMessage is sent to apadmin when a pending signing request
// is no longer actionable, for example because the HTTP requester disconnected
// or apsigner's approval wait timed out.
type SignRequestCanceledMessage struct {
	BaseMessage
	Reason string `json:"reason,omitempty"`
}

// SignResponseMessage is sent by apadmin with approval/rejection
type SignResponseMessage struct {
	BaseMessage
	Approved bool   `json:"approved"`
	Reason   string `json:"reason,omitempty"` // Optional rejection reason
}

// ClientEnrollmentRequestMessage tells apadmin that a key's enrollment
// request is waiting. It is sent when a key queues a request and, for every
// request still waiting, when an admin session authenticates. The operator
// answers with approve_enrollment, naming the role, or reject_enrollment by
// fingerprint; its ID is derived from the fingerprint.
type ClientEnrollmentRequestMessage struct {
	BaseMessage
	SSHFingerprint string `json:"ssh_fingerprint"` // SSH key fingerprint of requester
	Role           string `json:"role"`            // Role the key asks for: "client" or "agent"
	Label          string `json:"label,omitempty"` // Display label the client asked for
	RemoteAddr     string `json:"remote_addr"`     // Remote address of requester
	Timestamp      int64  `json:"timestamp"`       // Unix timestamp of request
	// GeneratedKeys is PendingEnrollmentInfo's count, absent while the
	// signer is locked.
	GeneratedKeys *int `json:"generated_keys,omitempty"`
	// EnrollmentDelegation is PendingEnrollmentInfo's.
	EnrollmentDelegation
}

// PendingEnrollmentInfo describes one enrollment request waiting for the
// operator.
type PendingEnrollmentInfo struct {
	Fingerprint string `json:"fingerprint"`
	Role        string `json:"role"` // Role the key asks for: "client" or "agent"
	Label       string `json:"label,omitempty"`
	KeyType     string `json:"key_type"`
	RemoteAddr  string `json:"remote_addr,omitempty"`
	RequestedAt int64  `json:"requested_at"` // Unix timestamp
	// GeneratedKeys counts the aplane keys on the node whose generated_by is
	// the principal the approval would create: enrolling the same SSH key
	// again restores its management of them. Absent while the signer is
	// locked, when the keys can't be counted.
	GeneratedKeys *int `json:"generated_keys,omitempty"`
	// EnrollmentDelegation is what approving an agent's request gives it,
	// read from the published key index: the mode and its digest for every
	// agent's request, with the keys that record it, if any; absent for a
	// client's request and while the signer is locked.
	EnrollmentDelegation
}

// EnrollmentKey is an aplane key an agent's enrollment gives it management
// of: a key on the node whose generated_by records the agent.
type EnrollmentKey struct {
	Selector string `json:"selector"`
	KeyType  string `json:"key_type"`
	Label    string `json:"label,omitempty"`
}

// EnrollmentDelegation is what approving an agent's enrollment request
// gives it: the aplane keys it will manage (delegated, at most 64 in
// selector order, with delegated_omitted counting the rest), the node's
// agent_changes mode, under which the agent is enrolled, and
// delegation_digest, the digest of both, which the approval sends back to
// confirm them. An agent's carries the mode and the digest whether or not
// any key records it, the digest then being over the mode and no key.
// agent_changes_unsaved, in a request's listing, says the mode is in effect
// but not saved, so the approval is refused (agent_changes_unsaved) until
// it is saved. Every field is absent for a client, whose approval gives
// nothing.
type EnrollmentDelegation struct {
	Delegated           []EnrollmentKey `json:"delegated,omitempty"`
	DelegatedOmitted    int             `json:"delegated_omitted,omitempty"`
	AgentChanges        string          `json:"agent_changes,omitempty"`
	AgentChangesUnsaved bool            `json:"agent_changes_unsaved,omitempty"`
	DelegationDigest    string          `json:"delegation_digest,omitempty"`
}

// ListPendingEnrollmentsMessage asks for the enrollment requests waiting for
// the operator.
type ListPendingEnrollmentsMessage struct {
	BaseMessage
}

// PendingEnrollmentsListMessage lists the waiting enrollment requests,
// oldest first.
type PendingEnrollmentsListMessage struct {
	BaseMessage
	Requests []PendingEnrollmentInfo `json:"requests"`
}

// ApproveEnrollmentMessage enrolls the key of a waiting request. Role is
// the role the operator approved, and must be the role the request asks
// for, or the approval is refused. ShownLabel is the request's label as the
// operator was shown it, omitted when it had none, and must be the label
// the request carries now, or the approval is refused
// (enrollment_label_changed). Label, when set, replaces the label the key
// asked for. DelegationDigest confirms what the approval gives, as the
// request's listing or a refusal reported it: required for every agent,
// one given no key included, and omitted for a client.
type ApproveEnrollmentMessage struct {
	BaseMessage
	Fingerprint      string `json:"fingerprint"`
	Role             string `json:"role"`
	ShownLabel       string `json:"shown_label,omitempty"`
	Label            string `json:"label,omitempty"`
	DelegationDigest string `json:"delegation_digest,omitempty"`
}

// ApproveEnrollmentResultMessage is the response to an approval. Its
// delegation lists the keys the approval gives; an
// enrollment_delegation_mismatch refusal lists what it would give, with the
// mode and the digest that confirms both, for the operator to send back. An
// enrollment_label_changed refusal carries the request as it waits now.
type ApproveEnrollmentResultMessage struct {
	BaseMessage
	Success     bool   `json:"success"`
	Code        string `json:"code,omitempty"`
	Error       string `json:"error,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Label       string `json:"label,omitempty"`
	// Waiting is set only with enrollment_label_changed.
	Waiting *WaitingEnrollment `json:"waiting,omitempty"`
	EnrollmentDelegation
}

// WaitingEnrollment is what the key itself sent with its waiting request,
// as it stands now, for the operator to decide on again.
type WaitingEnrollment struct {
	Label       string `json:"label,omitempty"`
	RemoteAddr  string `json:"remote_addr,omitempty"`
	RequestedAt int64  `json:"requested_at"` // Unix timestamp
}

// RejectEnrollmentMessage drops a waiting request without enrolling its key.
type RejectEnrollmentMessage struct {
	BaseMessage
	Fingerprint string `json:"fingerprint"`
}

// RejectEnrollmentResultMessage is the response to a rejection.
type RejectEnrollmentResultMessage struct {
	BaseMessage
	Success     bool   `json:"success"`
	Code        string `json:"code,omitempty"`
	Error       string `json:"error,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// ImportClientKeyMessage enrolls a public key the operator supplies
// directly (pre-enrollment). PublicKey is one OpenSSH public-key line; its
// comment is the label unless Label is set.
type ImportClientKeyMessage struct {
	BaseMessage
	PublicKey string `json:"public_key"`
	Label     string `json:"label,omitempty"`
}

// ImportClientKeyResultMessage is the response to a key import. Added is
// false when the key was already enrolled.
type ImportClientKeyResultMessage struct {
	BaseMessage
	Success     bool   `json:"success"`
	Code        string `json:"code,omitempty"`
	Error       string `json:"error,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Label       string `json:"label,omitempty"`
	Added       bool   `json:"added"`
	// CommentRefused reports that the key line's comment, taken for the
	// label when none was given, is not a label the registry admits, so
	// the key was enrolled without one.
	CommentRefused bool `json:"comment_refused,omitempty"`
}

// ListEnrolledKeysMessage asks for the enrolled client keys.
type ListEnrolledKeysMessage struct {
	BaseMessage
}

// EnrolledKeyInfo describes one enrolled key.
type EnrolledKeyInfo struct {
	Fingerprint string `json:"fingerprint"`
	Role        string `json:"role"` // The registry that holds the key: "client" or "agent"
	Label       string `json:"label,omitempty"`
	KeyType     string `json:"key_type"`
	Connected   bool   `json:"connected"` // The key has at least one live SSH connection
}

// EnrolledKeysListMessage lists the enrolled client keys.
type EnrolledKeysListMessage struct {
	BaseMessage
	Keys []EnrolledKeyInfo `json:"keys"`
}

// RevokeEnrolledKeyMessage removes one enrolled client key and closes its
// connections.
type RevokeEnrolledKeyMessage struct {
	BaseMessage
	Fingerprint string `json:"fingerprint"`
}

// RevokeEnrolledKeyResultMessage is the response to a key revocation.
type RevokeEnrolledKeyResultMessage struct {
	BaseMessage
	Success           bool   `json:"success"`
	Code              string `json:"code,omitempty"`
	Error             string `json:"error,omitempty"`
	ClosedConnections int    `json:"closed_connections"`
}

// RevokeAllEnrolledKeysMessage removes every enrolled client key and closes
// every client connection: the emergency lever.
type RevokeAllEnrolledKeysMessage struct {
	BaseMessage
}

// RevokeAllEnrolledKeysResultMessage is the response to revoking every key.
type RevokeAllEnrolledKeysResultMessage struct {
	BaseMessage
	Success           bool   `json:"success"`
	Code              string `json:"code,omitempty"`
	Error             string `json:"error,omitempty"`
	RevokedCount      int    `json:"revoked_count"`
	ClosedConnections int    `json:"closed_connections"`
}

// StatusMessage is sent to communicate signer status
type StatusMessage struct {
	BaseMessage
	State    string `json:"state"`
	KeyCount int    `json:"key_count"`
	// Warnings are operator alerts the signer raised on its own, such as a
	// rotating account whose revealed keys still control it.
	Warnings []string `json:"warnings,omitempty"`
}

// ErrorMessage is sent for error conditions
type ErrorMessage struct {
	BaseMessage
	Code  string `json:"code,omitempty"`
	Error string `json:"error"`
}

// ListKeysMessage requests the list of keys from signer
type ListKeysMessage struct {
	BaseMessage
}

// AdminKeyInfo is the thin per-key entry in the admin transport wire protocol.
// It is intentionally NOT pkg/signerapi.KeyInfo (the richer HTTP inventory shape
// carrying signing_flow, logic_sig_resources, signing_args, and flags): the admin TUI only
// needs address, key type, provenance, and template provenance. Do not add HTTP-only
// fields here; extend the HTTP KeyInfo instead. See docs/ARCH_ADMIN.md.
type AdminKeyInfo struct {
	Address                  string `json:"address"`
	KeyType                  string `json:"key_type"` // Full versioned type: "native.ed25519", "aplane.falcon1024.v1", etc.
	Label                    string `json:"label,omitempty"`
	GeneratedBy              string `json:"generated_by,omitempty"`
	TemplateProvenanceStatus string `json:"template_provenance_status,omitempty"`
	TemplateProvenanceNote   string `json:"template_provenance_note,omitempty"`
}

// KeysListMessage contains the list of keys from signer
type KeysListMessage struct {
	BaseMessage
	Keys []AdminKeyInfo `json:"keys"`
}

// PrepareGenerateKeyMessage asks what a generation request would create. It
// creates nothing, and is available only on local IPC.
type PrepareGenerateKeyMessage struct {
	BaseMessage
	KeyType    string            `json:"key_type"`
	Parameters map[string]string `json:"parameters,omitempty"`
	// Label is as for GenerateKeyMessage, so the label generation would
	// refuse is refused before the review.
	Label string `json:"label,omitempty"`
}

// PreparedHostBounds is what a prepared bounded host enforces on a spend.
type PreparedHostBounds struct {
	SpendEffects []string `json:"spend_effects"`
	// MaxFee is nil for a bounded3 account with no transfer ceiling.
	MaxFee *uint64 `json:"max_fee,omitempty"`
	// KeyregMaxFee is a bounded3 account's key registration ceiling, nil
	// for none.
	KeyregMaxFee *uint64 `json:"keyreg_max_fee,omitempty"`
	Layer3Policy string  `json:"layer3_policy"`
	// RecipientsParameter names the creation parameter holding the recipient
	// list Layer3Policy enforces. A policy with a list and no name here is
	// one whose list can't be told from the account's other parameters.
	RecipientsParameter string `json:"recipients_parameter,omitempty"`
}

// PreparedHostProfile is the signing contract of a host account, one
// prepared for review or one the node holds.
type PreparedHostProfile struct {
	Rekey string `json:"rekey"`
	// RekeyList is set when the account has a rekey-to list, which the request's
	// rekey_to parameter holds: "only these" under rekey refused, "plus cosigned"
	// under a spending-key rekey on a cosigned account.
	RekeyList        bool `json:"rekey_list,omitempty"`
	CosignerRequired bool `json:"cosigner_required,omitempty"`
	// CosignerKeyType is the cosigner's key type, when the account has one.
	CosignerKeyType string `json:"cosigner_key_type,omitempty"`
	// CosignerRequiredOn lists the host paths guarded by the cosigner
	// (e.g. ["spend"], ["spend", "spending_rekey"], or ["spending_rekey"]).
	CosignerRequiredOn []string `json:"cosigner_required_on,omitempty"`
	// Bounds is absent for a plain host.
	Bounds *PreparedHostBounds `json:"bounds,omitempty"`
}

// PrepareGenerateResultMessage describes the account a request would create. It
// has no address, because the spending key does not exist yet.
type PrepareGenerateResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	KeyType string `json:"key_type,omitempty"`
	// BaseKeyType is the signature base of the spending key, when the key type
	// composes over one (a plain host is its own base, a composed template
	// names one), so a review can say whether that key is post-quantum.
	BaseKeyType string            `json:"base_key_type,omitempty"`
	Parameters  map[string]string `json:"parameters,omitempty"`
	// Fingerprint is the provenance the account would record.
	Fingerprint string `json:"fingerprint,omitempty"`
	// ReviewFingerprint goes back as generate_key.expected_fingerprint.
	ReviewFingerprint string `json:"review_fingerprint,omitempty"`
	// BoundaryDigest goes back as generate_key.expected_boundary_digest.
	BoundaryDigest string               `json:"boundary_digest,omitempty"`
	Host           *PreparedHostProfile `json:"host,omitempty"`
	CosignerKeyID  string               `json:"cosigner_key_id,omitempty"`
	// Warnings are notes for the reviewer, such as a fee limit below what the
	// account's own transactions cost. They refuse nothing.
	Warnings []string `json:"warnings,omitempty"`
	Code     string   `json:"code,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// GenerateKeyMessage requests generation of a new key
type GenerateKeyMessage struct {
	BaseMessage
	KeyType string `json:"key_type"` // Versioned key type: "native.ed25519", "aplane.falcon1024.v1", "aplane.htlc.v1", etc.
	// Label, when set, is the new key's label (keylabel.Valid); no other
	// key on the node may hold it.
	Label string `json:"label,omitempty"`
	// The Expected fields come from prepare_generate_result. Generation rejects
	// the request if the definition has changed since it was reviewed.
	ExpectedFingerprint    string            `json:"expected_fingerprint,omitempty"`
	ExpectedBoundaryDigest string            `json:"expected_boundary_digest,omitempty"`
	Parameters             map[string]string `json:"parameters,omitempty"` // Template parameters (for generic LogicSigs such as aplane.htlc.v1)
}

// GenerateResultMessage contains the result of key generation
type GenerateResultMessage struct {
	BaseMessage
	Success    bool              `json:"success"`
	Address    string            `json:"address,omitempty"`
	KeyType    string            `json:"key_type,omitempty"`   // Full versioned type: "native.ed25519", "aplane.falcon1024.v1", etc.
	Parameters map[string]string `json:"parameters,omitempty"` // Creation parameters needed for address re-derivation
	// Warnings are the signer's notes about the account it created. They are
	// the review's unless the signer's keys changed in between.
	Warnings []string `json:"warnings,omitempty"`
	Code     string   `json:"code,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// DeleteKeyMessage requests deletion of a key
type DeleteKeyMessage struct {
	BaseMessage
	Address string `json:"address"`
}

// DeleteResultMessage contains the result of key deletion
type DeleteResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

// RotatingRecoverMessage starts or cancels an operator's search for a
// rotating account's live stage. Action is "start" or "cancel"; the other
// fields shape a start, with the defaults and limits of
// adminproto.RotatingRecoverRequest.
type RotatingRecoverMessage struct {
	BaseMessage
	Account        string  `json:"account"`
	Action         string  `json:"action"`
	Stage          *uint64 `json:"stage,omitempty"`
	Window         uint64  `json:"window,omitempty"`
	MaxStages      uint64  `json:"max_stages,omitempty"`
	TimeoutSeconds int64   `json:"timeout_seconds,omitempty"`
}

// RotatingRecoverResultMessage reports the grant started or cancelled
// (GrantID 0 for a cancel that found nothing running) and the account's
// recovery status after the request. A refusal carries Code and Error and no
// status.
type RotatingRecoverResultMessage struct {
	BaseMessage
	Success  bool                              `json:"success"`
	Account  string                            `json:"account,omitempty"`
	Action   string                            `json:"action,omitempty"`
	GrantID  uint64                            `json:"grant_id,omitempty"`
	Recovery *signerapi.RotatingRecoveryStatus `json:"recovery,omitempty"`
	Code     string                            `json:"code,omitempty"`
	Error    string                            `json:"error,omitempty"`
}

// ExportKeyMessage requests native-key mnemonic export over local IPC.
type ExportKeyMessage struct {
	BaseMessage
	Address    string         `json:"address"`
	Passphrase SensitiveBytes `json:"passphrase"` // Required to verify user identity before export
}

// ExportResultMessage carries native recovery material. Zero Mnemonic after use.
type ExportResultMessage struct {
	BaseMessage
	Success    bool              `json:"success"`
	Address    string            `json:"address,omitempty"`
	KeyType    string            `json:"key_type,omitempty"` // Full versioned type: "native.ed25519", "aplane.falcon1024.v1", etc.
	Mnemonic   SensitiveBytes    `json:"mnemonic,omitempty"`
	WordCount  int               `json:"word_count,omitempty"`
	Parameters map[string]string `json:"parameters,omitempty"` // Creation parameters needed for address re-derivation
	Code       string            `json:"code,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// ImportKeyMessage requests import of a key from mnemonic. Zero Mnemonic after
// use.
type ImportKeyMessage struct {
	BaseMessage
	KeyType    string            `json:"key_type"` // Versioned key type: "native.ed25519", "aplane.falcon1024.v1", etc.
	Mnemonic   SensitiveBytes    `json:"mnemonic"` // The recovery phrase
	Parameters map[string]string `json:"parameters,omitempty"`
	// Label is as for GenerateKeyMessage.
	Label string `json:"label,omitempty"`
}

// ImportResultMessage contains the result of key import
type ImportResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	Address string `json:"address,omitempty"`
	KeyType string `json:"key_type,omitempty"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

// GetKeyDetailsMessage requests detailed information about a key
type GetKeyDetailsMessage struct {
	BaseMessage
	Address string `json:"address"`
}

// KeyDetailsMessage contains detailed information about a key
type KeyDetailsMessage struct {
	BaseMessage
	Success                  bool              `json:"success"`
	Address                  string            `json:"address,omitempty"`
	KeyType                  string            `json:"key_type,omitempty"`
	PublicKeyHex             string            `json:"public_key_hex,omitempty"`
	Parameters               map[string]string `json:"parameters,omitempty"`   // For generic LogicSigs: recipients, unlock_round, etc.
	DisplayTEAL              string            `json:"display_teal,omitempty"` // TEAL source for generic LogicSigs (actual compiled source)
	TemplateProvenanceStatus string            `json:"template_provenance_status,omitempty"`
	TemplateProvenanceNote   string            `json:"template_provenance_note,omitempty"`
	PolicyLabel              string            `json:"policy_label,omitempty"`
	// RecipientsParameter names the parameter holding the recipient list the
	// program enforces, when it has one that can be told.
	RecipientsParameter string `json:"recipients_parameter,omitempty"`
	Code                string `json:"code,omitempty"`
	Error               string `json:"error,omitempty"`
}

type TemplateParamInfo struct {
	Name        string          `json:"name"`
	Label       string          `json:"label"`
	Description string          `json:"description,omitempty"`
	Type        string          `json:"type"`
	Required    bool            `json:"required"`
	MaxLength   int             `json:"max_length,omitempty"`
	InputModes  []InputModeInfo `json:"input_modes,omitempty"`
	Options     []string        `json:"options,omitempty"`
	MinItems    int             `json:"min_items,omitempty"`
	MaxItems    int             `json:"max_items,omitempty"`
	Example     string          `json:"example,omitempty"`
	Placeholder string          `json:"placeholder,omitempty"`
	Min         *uint64         `json:"min,omitempty"`
	Max         *uint64         `json:"max,omitempty"`
	Default     string          `json:"default,omitempty"`
}

type InputModeInfo struct {
	Name       string `json:"name"`
	Label      string `json:"label,omitempty"`
	Transform  string `json:"transform,omitempty"`
	ByteLength int    `json:"byte_length,omitempty"`
	InputType  string `json:"input_type,omitempty"`
}

type TemplateArgInfo struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
	ByteLength  int    `json:"byte_length,omitempty"`
	MaxSize     int    `json:"max_size,omitempty"`
}

// TemplateType fields use stable wire values: "generic", "composed", or
// "compiled_provider". These are projections of internal key type state
// sources, not on-disk record source literals.
type LibraryTemplateInfo struct {
	KeyType      string              `json:"key_type,omitempty"`
	TemplateType string              `json:"template_type,omitempty"`
	DisplayName  string              `json:"display_name,omitempty"`
	Description  string              `json:"description,omitempty"`
	SourcePath   string              `json:"source_path,omitempty"`
	FileName     string              `json:"file_name,omitempty"`
	Parameters   []TemplateParamInfo `json:"parameters,omitempty"`
	RuntimeArgs  []TemplateArgInfo   `json:"runtime_args,omitempty"`
	Installed    bool                `json:"installed"`
	Enabled      bool                `json:"enabled,omitempty"`
	Conflict     string              `json:"conflict,omitempty"`
	Invalid      string              `json:"invalid,omitempty"`
	// Deprecated marks a key type new accounts should not use; the entry
	// still signs and can still be enabled.
	Deprecated bool `json:"deprecated,omitempty"`
}

type ListLibraryTemplatesMessage struct {
	BaseMessage
}

type LibraryTemplatesMessage struct {
	BaseMessage
	Templates []LibraryTemplateInfo `json:"templates"`
	Code      string                `json:"code,omitempty"`
	Error     string                `json:"error,omitempty"`
}

type InstallLibraryTemplateMessage struct {
	BaseMessage
	KeyType      string `json:"key_type"`
	TemplateType string `json:"template_type"`
}

type InstallLibraryTemplateResultMessage struct {
	BaseMessage
	Success       bool   `json:"success"`
	KeyType       string `json:"key_type,omitempty"`
	TemplateType  string `json:"template_type,omitempty"`
	AlreadyExists bool   `json:"already_exists,omitempty"`
	Code          string `json:"code,omitempty"`
	Error         string `json:"error,omitempty"`
}

type InstalledTemplateInfo struct {
	KeyType      string `json:"key_type"`
	TemplateType string `json:"template_type"`
	Size         int64  `json:"size,omitempty"`
	Enabled      bool   `json:"enabled"`
}

type ListInstalledTemplatesMessage struct {
	BaseMessage
}

type InstalledTemplatesMessage struct {
	BaseMessage
	Templates []InstalledTemplateInfo `json:"templates"`
	Code      string                  `json:"code,omitempty"`
	Error     string                  `json:"error,omitempty"`
}

type ShowInstalledTemplateMessage struct {
	BaseMessage
	KeyType string `json:"key_type"`
}

type ShowInstalledTemplateResultMessage struct {
	BaseMessage
	Success      bool           `json:"success"`
	KeyType      string         `json:"key_type,omitempty"`
	TemplateType string         `json:"template_type,omitempty"`
	TemplateYAML SensitiveBytes `json:"template_yaml,omitempty"`
	Code         string         `json:"code,omitempty"`
	Error        string         `json:"error,omitempty"`
}

// ShowLibraryTemplateMessage requests the plaintext YAML for a library entry.
// Library YAMLs are unencrypted on disk; no keyring is required.
type ShowLibraryTemplateMessage struct {
	BaseMessage
	KeyType      string `json:"key_type"`
	TemplateType string `json:"template_type"`
}

type ShowLibraryTemplateResultMessage struct {
	BaseMessage
	Success       bool           `json:"success"`
	KeyType       string         `json:"key_type,omitempty"`
	TemplateType  string         `json:"template_type,omitempty"`
	SourcePath    string         `json:"source_path,omitempty"`
	SourceSHA256  string         `json:"source_sha256,omitempty"`
	SourceModTime int64          `json:"source_mtime,omitempty"`
	TemplateYAML  SensitiveBytes `json:"template_yaml,omitempty"`
	Code          string         `json:"code,omitempty"`
	Error         string         `json:"error,omitempty"`
}

type ImportInstalledTemplateMessage struct {
	BaseMessage
	TemplateYAML SensitiveBytes `json:"template_yaml"`
}

type ImportInstalledTemplateResultMessage struct {
	BaseMessage
	Success       bool   `json:"success"`
	KeyType       string `json:"key_type,omitempty"`
	TemplateType  string `json:"template_type,omitempty"`
	AlreadyExists bool   `json:"already_exists,omitempty"`
	Code          string `json:"code,omitempty"`
	Error         string `json:"error,omitempty"`
}

type RemoveInstalledTemplateMessage struct {
	BaseMessage
	KeyType string `json:"key_type"`
}

type RemoveInstalledTemplateResultMessage struct {
	BaseMessage
	Success      bool   `json:"success"`
	KeyType      string `json:"key_type,omitempty"`
	TemplateType string `json:"template_type,omitempty"`
	Removed      bool   `json:"removed,omitempty"`
	Code         string `json:"code,omitempty"`
	Error        string `json:"error,omitempty"`
}

type ActivateKeyTypeMessage struct {
	BaseMessage
	KeyType string `json:"key_type"`
}

type ActivateKeyTypeResultMessage struct {
	BaseMessage
	Success       bool   `json:"success"`
	KeyType       string `json:"key_type,omitempty"`
	AlreadyExists bool   `json:"already_exists,omitempty"`
	Code          string `json:"code,omitempty"`
	Error         string `json:"error,omitempty"`
}

type DeactivateKeyTypeMessage struct {
	BaseMessage
	KeyType string `json:"key_type"`
}

type DeactivateKeyTypeResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	KeyType string `json:"key_type,omitempty"`
	Removed bool   `json:"removed,omitempty"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

type KeyTypeInfo struct {
	KeyType                   string   `json:"key_type"`
	Family                    string   `json:"family"`
	DisplayName               string   `json:"display_name"`
	Description               string   `json:"description"`
	AuthorizationKind         string   `json:"authorization_kind,omitempty"`
	MnemonicWordCount         int      `json:"mnemonic_word_count"`
	MnemonicImport            bool     `json:"mnemonic_import"`
	MnemonicScheme            string   `json:"mnemonic_scheme"`
	CosignerComponentKeyTypes []string `json:"cosigner_component_key_types,omitempty"`
	PerKeyContract            bool     `json:"per_key_contract,omitempty"`
	BoundarySchema            string   `json:"boundary_schema,omitempty"`
	// Deprecated marks a key type new accounts should not use; apadmin labels
	// the type deprecated.
	Deprecated     bool                `json:"deprecated,omitempty"`
	CreationParams []TemplateParamInfo `json:"creation_params"`
	RuntimeArgs    []TemplateArgInfo   `json:"runtime_args"`
}

type ListKeyTypesMessage struct {
	BaseMessage
}

type KeyTypesMessage struct {
	BaseMessage
	KeyTypes []KeyTypeInfo `json:"key_types"`
	Code     string        `json:"code,omitempty"`
	Error    string        `json:"error,omitempty"`
}

// KeysChangedMessage is sent by the server to notify clients that the key list has changed
type KeysChangedMessage struct {
	BaseMessage
	KeyCount int `json:"key_count"` // Number of keys after reload
}

// Reasons carried by EnrollmentChangedMessage: what changed in the
// enrollment queue or the client registry.
const (
	EnrollmentChangeRequested    = "requested"    // a new request joined the queue
	EnrollmentChangeApproved     = "approved"     // a request was approved and its key enrolled
	EnrollmentChangeRejected     = "rejected"     // a request was dropped without enrolling
	EnrollmentChangeImported     = "imported"     // a key was enrolled directly by import
	EnrollmentChangeRevoked      = "revoked"      // one enrolled key was removed
	EnrollmentChangeRevokedAll   = "revoked_all"  // every enrolled key was removed
	EnrollmentChangeConnected    = "connected"    // an enrolled key opened a client connection
	EnrollmentChangeDisconnected = "disconnected" // an enrolled key's client connection closed
)

// EnrollmentChangedMessage is sent by the server whenever what
// list_pending_enrollments or list_enrolled_keys would return changes: the
// enrollment queue, the enrolled-client registry, or an enrolled key's
// connection state, whatever the origin of the change. Admin clients
// showing either list re-fetch it on receipt.
type EnrollmentChangedMessage struct {
	BaseMessage
	Reason      string `json:"reason"`                // One of the EnrollmentChange* values
	Fingerprint string `json:"fingerprint,omitempty"` // The key concerned; empty for revoked_all
}

// ChangesChangedMessage is sent by the server whenever the change queue
// list_changes reads changes: a filing, a withdrawal, an approval's
// reservation, release or outcome, a rejection, a change marked stale or
// retired with its agent, or an outcome resolved at unlock. A change whose
// time runs out is ended lazily and sends nothing. Admin clients showing
// the queue re-fetch it on receipt.
type ChangesChangedMessage struct {
	BaseMessage
}

// SignerLockedMessage is sent by the server to notify clients that the signer
// has locked. Client should transition to the unlock screen.
type SignerLockedMessage struct {
	BaseMessage
	Reason string `json:"reason"` // Why the signer locked.
}

// GetAdminSettingsMessage requests the current admin settings from the server.
type GetAdminSettingsMessage struct {
	BaseMessage
}

// AdminSettingsMessage contains the current admin settings.
type AdminSettingsMessage struct {
	BaseMessage
	UserAutoApprove bool `json:"user_auto_approve"`
	// These restrict new accounts of the per-key types, the plain hosts
	// (aplane.falcon1024.v1, aplane.ed25519.v1, aplane.slhdsa128s.v1,
	// aplane.leansphincs-beta.v1), only.
	RequireContained bool `json:"require_contained,omitempty"`
	RequireCosigner  bool `json:"require_cosigner,omitempty"`
	// AgentChanges is how an enrolled agent's policy changes take effect:
	// review or direct.
	AgentChanges         string `json:"agent_changes"`
	LockOnDisconnect     bool   `json:"lock_on_disconnect"`
	PassphraseTimeout    string `json:"passphrase_timeout"`
	PassphraseMethod     string `json:"passphrase_method"`
	NodeRole             string `json:"node_role,omitempty"`
	SSHListenAddress     string `json:"ssh_listen_address,omitempty"`
	SSHPort              int    `json:"ssh_port,omitempty"`
	SSHFingerprint       string `json:"ssh_fingerprint,omitempty"`
	SSHClients           int    `json:"ssh_clients"`
	SignerPort           int    `json:"signer_port"`
	TEALCompileNet       string `json:"teal_compile_network"`
	EndpointAdvertiseURL string `json:"endpoint_advertise_url,omitempty"`
	EndpointDisplayURL   string `json:"endpoint_display_url,omitempty"`
	Theme                string `json:"theme"`
	// UnsavedSettings are the settings in effect but not saved: a restrictive
	// value whose save did not complete, which a restart reverts.
	UnsavedSettings []string `json:"unsaved_settings,omitempty"`
}

// UpdateAdminSettingMessage requests a change to a single admin setting.
type UpdateAdminSettingMessage struct {
	BaseMessage
	Key   string `json:"key"`   // Setting name (e.g. "user_auto_approve")
	Value string `json:"value"` // New value (e.g. "true", "30m")
}

// UpdateAdminSettingResultMessage is the response to an admin setting change.
type UpdateAdminSettingResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	Key     string `json:"key"`
	Value   string `json:"value,omitempty"`
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

// PolicyDocumentWire is one policy document in a check or apply request.
// Document carries the exact bytes, so the stored bytes are exactly what was
// sent. Key is "default" for the node default, or the selector of the key the
// document governs.
type PolicyDocumentWire struct {
	Key      string `json:"key,omitempty"`
	Document string `json:"document"`
}

// PolicyDocumentInfoWire describes one stored policy document without its
// bytes; get_policy_document returns the bytes.
type PolicyDocumentInfoWire struct {
	Key          string `json:"key,omitempty"`
	SHA256       string `json:"sha256"`
	Size         int    `json:"size"`
	SignedAtUnix int64  `json:"signed_at_unix,omitempty"`
}

// PolicyKeyStatusWire reports one key's policy coverage. Status is "own"
// (key held, document of its own), "default" (key held, follows the node
// default), or "key_not_held" (document for a key the node does not hold).
type PolicyKeyStatusWire struct {
	Key    string `json:"key"`
	Status string `json:"status"`
}

// PolicyProblemWire is one validation problem. Key names the document it
// concerns; Pointer is a JSON Pointer into that document.
type PolicyProblemWire struct {
	Key     string `json:"key,omitempty"`
	Pointer string `json:"pointer,omitempty"`
	Message string `json:"message"`
}

// GetPolicyMessage requests the node's active policy documents.
type GetPolicyMessage struct {
	BaseMessage
}

// PolicyMessage summarizes the node's active policy: one entry per stored
// document (the default and each key file, without their bytes) and each held
// key's status (own, default, key_not_held). Its size is bounded by the key
// and document caps. PolicySetSHA256 is the concurrency base for apply_policy.
type PolicyMessage struct {
	BaseMessage
	Success         bool                     `json:"success"`
	NodeRole        string                   `json:"node_role,omitempty"`
	Documents       []PolicyDocumentInfoWire `json:"documents,omitempty"`
	Keys            []PolicyKeyStatusWire    `json:"keys,omitempty"`
	PolicySetSHA256 string                   `json:"policy_set_sha256,omitempty"`
	GenerationID    string                   `json:"generation_id,omitempty"`
	Code            string                   `json:"code,omitempty"`
	Error           string                   `json:"error,omitempty"`
}

// GetPolicyDocumentMessage requests one active policy document. Key is
// "default" for the node default, or a key selector.
type GetPolicyDocumentMessage struct {
	BaseMessage
	Key string `json:"key,omitempty"`
	// ExpectedSnapshotSHA256, when set, refuses the read if the node's
	// policy or context changed since that snapshot.
	ExpectedSnapshotSHA256 string `json:"expected_snapshot_sha256,omitempty"`
}

// GetPolicyContextMessage requests the node's policy context and digests.
type GetPolicyContextMessage struct{ BaseMessage }

// PolicyNetwork is one network token and the chain it names.
type PolicyNetwork struct {
	Network     string `json:"network"`
	GenesisHash string `json:"genesis_hash"`
}

// PolicyContextMessage is the node's policy context: its role, network
// mapping, effective ASA table (built-ins included) and admission rules
// version, with the context, policy set and composite snapshot digests.
type PolicyContextMessage struct {
	BaseMessage
	Success         bool            `json:"success"`
	NodeRole        string          `json:"node_role,omitempty"`
	RulesVersion    int             `json:"rules_version,omitempty"`
	Networks        []PolicyNetwork `json:"networks,omitempty"`
	Assets          []ASAInfo       `json:"assets,omitempty"`
	ContextSHA256   string          `json:"context_sha256,omitempty"`
	PolicySetSHA256 string          `json:"policy_set_sha256,omitempty"`
	SnapshotSHA256  string          `json:"snapshot_sha256,omitempty"`
	Code            string          `json:"code,omitempty"`
	Error           string          `json:"error,omitempty"`
}

// PolicyDocumentMessage returns one active policy document's exact bytes.
type PolicyDocumentMessage struct {
	BaseMessage
	Success      bool   `json:"success"`
	Key          string `json:"key,omitempty"`
	Document     string `json:"document,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	SignedAtUnix int64  `json:"signed_at_unix,omitempty"`
	Code         string `json:"code,omitempty"`
	Error        string `json:"error,omitempty"`
}

// CheckPolicyMessage validates candidate documents for the node's role
// without writing. Remove names cosigner keys whose documents the candidate
// change would delete, so warnings describe the resulting state.
type CheckPolicyMessage struct {
	BaseMessage
	Documents []PolicyDocumentWire `json:"documents"`
	Remove    []string             `json:"remove,omitempty"`
}

// CheckPolicyResultMessage reports validation problems. Valid is true when
// Errors is empty. Warnings never block an apply.
type CheckPolicyResultMessage struct {
	BaseMessage
	Success  bool                `json:"success"`
	Valid    bool                `json:"valid"`
	Errors   []PolicyProblemWire `json:"errors,omitempty"`
	Warnings []PolicyProblemWire `json:"warnings,omitempty"`
	Code     string              `json:"code,omitempty"`
	Error    string              `json:"error,omitempty"`
}

// ApplyPolicyMessage replaces policy documents in one generation commit on
// either node role: it adds or replaces each listed document (the default, or
// a key's own) and deletes each key in Remove; unlisted documents are kept and
// the default cannot be removed. ExpectedPolicySetSHA256 must equal the
// active policy_set_sha256.
type ApplyPolicyMessage struct {
	BaseMessage
	Documents               []PolicyDocumentWire `json:"documents,omitempty"`
	Remove                  []string             `json:"remove,omitempty"`
	ExpectedPolicySetSHA256 string               `json:"expected_policy_set_sha256"`
	// ExpectedSnapshotSHA256 is the composite snapshot the change was
	// reviewed against. Required since admin protocol 7.
	ExpectedSnapshotSHA256 string `json:"expected_snapshot_sha256"`
}

// ApplyPolicyResultMessage reports an apply. On success Policy is the new
// active policy. CommitUncertain means the commit may have landed but could
// not be confirmed; signing is blocked pending reconciliation.
type ApplyPolicyResultMessage struct {
	BaseMessage
	Success         bool                `json:"success"`
	Errors          []PolicyProblemWire `json:"errors,omitempty"`
	Policy          *PolicyMessage      `json:"policy,omitempty"`
	CommitUncertain bool                `json:"commit_uncertain,omitempty"`
	Code            string              `json:"code,omitempty"`
	Error           string              `json:"error,omitempty"`
}

type CosignerReferenceInfo struct {
	Schema       string `json:"schema"`
	Name         string `json:"name"`
	ComponentKey string `json:"component_key"`
	KeyType      string `json:"key_type"`
	PublicKeyHex string `json:"public_key_hex"`
	ImportedAt   string `json:"imported_at,omitempty"`
}

type ListCosignerReferencesMessage struct{ BaseMessage }

// InvalidCosignerReferenceInfo is a file in the reference directory that is
// not a valid reference. Name is the file name without ".json"; when
// Removable, removing that reference clears it, and otherwise the file has to
// be deleted by hand.
type InvalidCosignerReferenceInfo struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
	Removable bool   `json:"removable"`
}

type CosignerReferencesListMessage struct {
	BaseMessage
	References []CosignerReferenceInfo        `json:"references"`
	Invalid    []InvalidCosignerReferenceInfo `json:"invalid,omitempty"`
	Code       string                         `json:"code,omitempty"`
	Error      string                         `json:"error,omitempty"`
}

type GetCosignerReferenceMessage struct {
	BaseMessage
	Name string `json:"name"`
}

type CosignerReferenceMessage struct {
	BaseMessage
	Success   bool                  `json:"success"`
	Reference CosignerReferenceInfo `json:"reference,omitempty"`
	Code      string                `json:"code,omitempty"`
	Error     string                `json:"error,omitempty"`
}

type ImportCosignerReferenceMessage struct {
	BaseMessage
	Name         string `json:"name"`
	EnvelopeJSON string `json:"envelope_json"`
}

type ImportCosignerReferenceResultMessage = CosignerReferenceMessage

type RemoveCosignerReferenceMessage struct {
	BaseMessage
	Name string `json:"name"`
}

type RemoveCosignerReferenceResultMessage struct {
	BaseMessage
	Success bool   `json:"success"`
	Name    string `json:"name,omitempty"`
	Removed bool   `json:"removed,omitempty"`
	Path    string `json:"path,omitempty"` // the file removed
	Code    string `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
}

type ExportCosignerPublicMessage struct {
	BaseMessage
	WitnessKeyID string `json:"witness_key_id"`
}

type ExportCosignerPublicResultMessage struct {
	BaseMessage
	Success      bool   `json:"success"`
	WitnessKeyID string `json:"witness_key_id,omitempty"`
	EnvelopeJSON string `json:"envelope_json,omitempty"`
	Code         string `json:"code,omitempty"`
	Error        string `json:"error,omitempty"`
}

type ListGenerationsMessage struct{ BaseMessage }

type QuarantinedGenerationInfo struct {
	GenerationID         string `json:"generation_id"`
	ParentID             string `json:"parent_id,omitempty"`
	ManifestSHA256       string `json:"manifest_sha256"`
	LiveInventorySHA256  string `json:"live_inventory_sha256"`
	AtMintInventoryMatch bool   `json:"at_mint_inventory_match"`
	EntryCount           int    `json:"entry_count"`
	EncodedBytes         int64  `json:"encoded_bytes"`
	TermVerified         int    `json:"term_verified"`
	TermUnavailable      int    `json:"term_unavailable"`
	TermFailed           int    `json:"term_failed"`
}

type GenerationsListMessage struct {
	BaseMessage
	Current                string                      `json:"current,omitempty"`
	SealedPriors           []string                    `json:"sealed_priors"`
	Quarantined            []QuarantinedGenerationInfo `json:"quarantined"`
	PendingStaging         []string                    `json:"pending_staging"`
	RetainedUnsealedParent string                      `json:"retained_unsealed_parent,omitempty"`
	Code                   string                      `json:"code,omitempty"`
	Error                  string                      `json:"error,omitempty"`
}

type PruneGenerationQuarantineMessage struct {
	BaseMessage
	GenerationIDs []string `json:"generation_ids"`
	Confirm       bool     `json:"confirm"`
}

type PrunedQuarantinedGeneration struct {
	GenerationID  string `json:"generation_id"`
	EncodedBytes  int64  `json:"encoded_bytes"`
	AlreadyAbsent bool   `json:"already_absent,omitempty"`
}

type PruneGenerationQuarantineResultMessage struct {
	BaseMessage
	Success bool                          `json:"success"`
	Pruned  []PrunedQuarantinedGeneration `json:"pruned"`
	Code    string                        `json:"code,omitempty"`
	Error   string                        `json:"error,omitempty"`
}

type DiscardAbandonedGenerationsMessage struct {
	BaseMessage
	GenerationIDs []string `json:"generation_ids"`
	Confirm       bool     `json:"confirm"`
}

type DiscardAbandonedGenerationsResultMessage struct {
	BaseMessage
	Success   bool                          `json:"success"`
	Discarded []PrunedQuarantinedGeneration `json:"discarded"`
	Code      string                        `json:"code,omitempty"`
	Error     string                        `json:"error,omitempty"`
}

type ListDeletedArchiveMessage struct{ BaseMessage }

type DeletedArchiveEntry struct {
	Path         string `json:"path"`
	EncodedBytes int64  `json:"encoded_bytes"`
}

type DeletedArchiveListMessage struct {
	BaseMessage
	Entries      []DeletedArchiveEntry `json:"entries"`
	EntryCount   int                   `json:"entry_count"`
	EncodedBytes int64                 `json:"encoded_bytes"`
	Warning      bool                  `json:"warning"`
	Code         string                `json:"code,omitempty"`
	Error        string                `json:"error,omitempty"`
}

type PruneDeletedArchiveMessage struct {
	BaseMessage
	Entries []string `json:"entries"`
	Confirm bool     `json:"confirm"`
}

type PrunedDeletedArchiveEntry struct {
	Path          string `json:"path"`
	EncodedBytes  int64  `json:"encoded_bytes"`
	AlreadyAbsent bool   `json:"already_absent,omitempty"`
}

type PruneDeletedArchiveResultMessage struct {
	BaseMessage
	Success bool                        `json:"success"`
	Pruned  []PrunedDeletedArchiveEntry `json:"pruned"`
	Code    string                      `json:"code,omitempty"`
	Error   string                      `json:"error,omitempty"`
}

// ClientExistsMessage is sent by the server to a new client when another apadmin is already connected.
// The new client should show a confirmation prompt before proceeding.
type ClientExistsMessage struct {
	BaseMessage
}

// DisplaceConfirmMessage is sent by the new client to confirm displacement of the existing client.
type DisplaceConfirmMessage struct {
	BaseMessage
}

// DisplacedMessage is sent by the server to the old client when it is being displaced by a new client.
type DisplacedMessage struct {
	BaseMessage
	Reason string `json:"reason"`
}

// ASAInfo is one asset of a node's effective ASA set.
type ASAInfo struct {
	Network               string `json:"network,omitempty"`
	GenesisHash           string `json:"genesis_hash"`
	AssetID               uint64 `json:"asset_id"`
	Name                  string `json:"name"`
	UnitName              string `json:"unit_name"`
	Decimals              uint64 `json:"decimals"`
	Origin                string `json:"origin"`
	Shadowed              bool   `json:"shadowed,omitempty"`
	Creator               string `json:"creator,omitempty"`
	ConfirmedAt           string `json:"confirmed_at,omitempty"`
	NetworkAtConfirmation string `json:"network_at_confirmation,omitempty"`
}

type ListASASetMessage struct{ BaseMessage }

type ASASetMessage struct {
	BaseMessage
	Assets []ASAInfo `json:"assets"`
	Code   string    `json:"code,omitempty"`
	Error  string    `json:"error,omitempty"`
}

// ASAObservation is what the node's algod reported for an asset.
type ASAObservation struct {
	Network       string `json:"network"`
	GenesisHash   string `json:"genesis_hash"`
	AssetID       uint64 `json:"asset_id"`
	Name          string `json:"name"`
	UnitName      string `json:"unit_name"`
	Decimals      uint64 `json:"decimals"`
	Total         uint64 `json:"total"`
	DefaultFrozen bool   `json:"default_frozen"`
	URL           string `json:"url,omitempty"`
	Creator       string `json:"creator"`
	Manager       string `json:"manager,omitempty"`
	Reserve       string `json:"reserve,omitempty"`
	Freeze        string `json:"freeze,omitempty"`
	Clawback      string `json:"clawback,omitempty"`
}

type LookupASAMessage struct {
	BaseMessage
	Network string `json:"network"`
	AssetID uint64 `json:"asset_id"`
}

type LookupASAResultMessage struct {
	BaseMessage
	Success bool           `json:"success"`
	Asset   ASAObservation `json:"asset"`
	Code    string         `json:"code,omitempty"`
	Error   string         `json:"error,omitempty"`
}

type AddASAMessage struct {
	BaseMessage
	Confirmed ASAObservation `json:"confirmed"`
}

type AddASAResultMessage struct {
	BaseMessage
	Success         bool    `json:"success"`
	Asset           ASAInfo `json:"asset"`
	GenerationID    string  `json:"generation_id,omitempty"`
	CommitUncertain bool    `json:"commit_uncertain,omitempty"`
	Code            string  `json:"code,omitempty"`
	Error           string  `json:"error,omitempty"`
}

type RemoveASAMessage struct {
	BaseMessage
	Network     string `json:"network,omitempty"`
	GenesisHash string `json:"genesis_hash,omitempty"`
	AssetID     uint64 `json:"asset_id"`
}

// ASAReference is a stored document's explicit reference to an asset.
type ASAReference struct {
	Document string `json:"document"`
	Pointer  string `json:"pointer"`
}

type RemoveASAResultMessage struct {
	BaseMessage
	Success         bool           `json:"success"`
	GenerationID    string         `json:"generation_id,omitempty"`
	CommitUncertain bool           `json:"commit_uncertain,omitempty"`
	Blocking        []ASAReference `json:"blocking,omitempty"`
	BlockingOmitted int            `json:"blocking_omitted,omitempty"`
	Code            string         `json:"code,omitempty"`
	Error           string         `json:"error,omitempty"`
}

// PolicyPresetInfo describes one of a node's own presets: its name, its
// document's description as the summary, its document's digest and size,
// and whether it still decodes for the node, with why not.
type PolicyPresetInfo struct {
	Name    string `json:"name"`
	Summary string `json:"summary,omitempty"`
	SHA256  string `json:"sha256"`
	Size    int    `json:"size"`
	Valid   bool   `json:"valid"`
	Problem string `json:"problem,omitempty"`
}

type ListPolicyPresetsMessage struct{ BaseMessage }

type PolicyPresetsMessage struct {
	BaseMessage
	Success bool               `json:"success"`
	Presets []PolicyPresetInfo `json:"presets"`
	Code    string             `json:"code,omitempty"`
	Error   string             `json:"error,omitempty"`
}

type GetPolicyPresetMessage struct {
	BaseMessage
	Name string `json:"name"`
}

type PolicyPresetMessage struct {
	BaseMessage
	Success  bool             `json:"success"`
	Preset   PolicyPresetInfo `json:"preset"`
	Document string           `json:"document,omitempty"`
	Code     string           `json:"code,omitempty"`
	Error    string           `json:"error,omitempty"`
}

// SavePolicyPresetMessage saves document as the preset name: a new preset
// when expected_sha256 is empty, or a replacement for the one whose
// document it names.
type SavePolicyPresetMessage struct {
	BaseMessage
	Name           string `json:"name"`
	Document       string `json:"document"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}

type SavePolicyPresetResultMessage struct {
	BaseMessage
	Success         bool                `json:"success"`
	Preset          PolicyPresetInfo    `json:"preset"`
	Errors          []PolicyProblemWire `json:"errors,omitempty"`
	Warnings        []PolicyProblemWire `json:"warnings,omitempty"`
	GenerationID    string              `json:"generation_id,omitempty"`
	CommitUncertain bool                `json:"commit_uncertain,omitempty"`
	Code            string              `json:"code,omitempty"`
	Error           string              `json:"error,omitempty"`
}

// DeletePolicyPresetMessage deletes the preset name, or with all (and no
// name) every preset, without reading them.
type DeletePolicyPresetMessage struct {
	BaseMessage
	Name           string `json:"name,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	All            bool   `json:"all,omitempty"`
}

type DeletePolicyPresetResultMessage struct {
	BaseMessage
	Success         bool   `json:"success"`
	GenerationID    string `json:"generation_id,omitempty"`
	CommitUncertain bool   `json:"commit_uncertain,omitempty"`
	Code            string `json:"code,omitempty"`
	Error           string `json:"error,omitempty"`
}

// Source token states, as the source token results report them.
const (
	// SourceTokenInUse: a source of the selector's document takes a token,
	// and one is set for its destination.
	SourceTokenInUse = "in_use"
	// SourceTokenBoundElsewhere: a source of the selector's document takes
	// a token, and the one set was set for another destination (base URL,
	// TLS pins, header or prefix). It is never sent there: every lookup to
	// the source refuses until a token is set for where it now points.
	SourceTokenBoundElsewhere = "bound_elsewhere"
	// SourceTokenUnused: a token is set that no source of the selector's
	// document takes.
	SourceTokenUnused = "unused"
	// SourceTokenNeeded: a source of the selector's document takes a token,
	// and none is set. Every lookup to it refuses.
	SourceTokenNeeded = "needed"
)

// Source token selector policies: whose document the selector's tokens
// serve.
const (
	// SourceTokenPolicyOwn: the node has a policy document keyed by the
	// selector, which is always so for "default". Its sources use the
	// selector's tokens.
	SourceTokenPolicyOwn = "own"
	// SourceTokenPolicyDefault: the selector is a key that follows the node
	// default. Its checks use the tokens of "default", and none of its own.
	SourceTokenPolicyDefault = "default"
)

// SourceTokenSetMessage sets source's token for a cosigner policy selector
// (a Witness Key ID, or "default"), replacing any it had. Binding is the
// destination the operator confirmed, the binding of a listing row's
// Destination: the server refuses the set, with
// source_token_destination_changed, unless the selector's active document
// still sends the source's token there. Zero Token after use: no message
// returns it.
type SourceTokenSetMessage struct {
	BaseMessage
	Selector string         `json:"selector"`
	Source   string         `json:"source"`
	Binding  string         `json:"binding"`
	Token    SensitiveBytes `json:"token"`
}

// SourceTokenRemoveMessage removes source's token from a selector.
type SourceTokenRemoveMessage struct {
	BaseMessage
	Selector string `json:"selector"`
	Source   string `json:"source"`
}

// SourceTokenChangeResultMessage answers source_token_set (as
// source_token_set_result) and source_token_remove (as
// source_token_remove_result). Tokens is the selector's listing after the
// change, without values.
type SourceTokenChangeResultMessage struct {
	BaseMessage
	Success  bool              `json:"success"`
	Selector string            `json:"selector,omitempty"`
	Source   string            `json:"source,omitempty"`
	Tokens   []SourceTokenInfo `json:"tokens,omitempty"`
	Code     string            `json:"code,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// SourceTokenListMessage lists token names for one selector, or for every
// selector that has a token or needs one when Selector is empty. After, with
// no Selector, pages that listing: it starts after the selector named, in
// the listing's order ("default" first, then the keys in order).
type SourceTokenListMessage struct {
	BaseMessage
	Selector string `json:"selector,omitempty"`
	After    string `json:"after,omitempty"`
}

// SourceTokenListResultMessage answers source_token_list. Omitted counts the
// selectors left out of a listing of every selector, which lists at most a
// bounded number; list one selector to see any of them.
type SourceTokenListResultMessage struct {
	BaseMessage
	Success   bool                  `json:"success"`
	Selectors []SourceTokenSelector `json:"selectors"`
	Omitted   int                   `json:"omitted,omitempty"`
	Code      string                `json:"code,omitempty"`
	Error     string                `json:"error,omitempty"`
}

// SourceTokenSelector is one selector's listing. Policy is "own" or
// "default" (SourceTokenPolicyOwn, SourceTokenPolicyDefault). Sources names
// every source of the selector's own document, sorted; it is empty when the
// selector follows the node default.
type SourceTokenSelector struct {
	Selector string            `json:"selector"`
	Policy   string            `json:"policy"`
	Sources  []string          `json:"sources,omitempty"`
	Tokens   []SourceTokenInfo `json:"tokens"`
}

// SourceTokenInfo describes one token, or one a source needs, without its
// value. SetAt is the RFC 3339 UTC time it was set, and Binding the
// destination it was set for, both empty for a needed one. Destination is
// where the selector's document sends the source's token, absent when no
// source of it takes one by this name.
type SourceTokenInfo struct {
	Source      string                  `json:"source"`
	SetAt       string                  `json:"set_at,omitempty"`
	Binding     string                  `json:"binding,omitempty"`
	State       string                  `json:"state"`
	Destination *SourceTokenDestination `json:"destination,omitempty"`
}

// SourceTokenDestination is where a source sends its token, the four fields
// its binding covers, as the document writes them: the base URL, path
// included; the TLS pins, sorted, each the padded standard base64 of a
// SHA-256; the header; and the prefix, trailing spaces kept. Binding is
// their digest (aplane.source-token-binding.v1), lowercase hex: what a
// source_token_set for the source carries.
type SourceTokenDestination struct {
	BaseURL string   `json:"base_url"`
	TLSPins []string `json:"tls_pins,omitempty"`
	Header  string   `json:"header"`
	Prefix  string   `json:"prefix"`
	Binding string   `json:"binding"`
}
