// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
)

// AuditEventType represents the type of audit event
type AuditEventType string

const maxAuditLogSize = 10 * 1024 * 1024 // 10 MB

// Entries a caller can generate without bound are rate limited: retention is a
// few rotated files, so an unbounded stream of them would rotate every earlier
// entry out of the log within minutes. Each stream is limited separately:
// those that need no authentication (unauthenticated AUTH_FAILED entries, admin
// login failures and enroll connections; the enrollment queue bounds enrollment
// requests itself), and cosigner component rejections (which an authenticated
// but compromised signer side can provoke at will; cosigner signatures
// themselves are never limited). A burst is logged individually; beyond it, one
// entry is logged per refill interval and the rest are counted in a
// *_SUPPRESSED summary written within one summary interval. This limits the
// rate, not the total: a flood kept up for days still rotates the log.
const (
	authFailureBurst           = 20
	authFailureRefillInterval  = 6 * time.Second
	authFailureSummaryInterval = time.Minute
)

const (
	AuditSignRequest                      AuditEventType = "SIGN_REQUEST"
	AuditPlanRequest                      AuditEventType = "PLAN_REQUEST"
	AuditSignApproved                     AuditEventType = "SIGN_APPROVED"
	AuditSignRejected                     AuditEventType = "SIGN_REJECTED"
	AuditSignFailed                       AuditEventType = "SIGN_FAILED"
	AuditRotatingRelease                  AuditEventType = "ROTATING_RELEASE"
	AuditRotatingRecovery                 AuditEventType = "ROTATING_RECOVERY"
	AuditAuthFailed                       AuditEventType = "AUTH_FAILED"
	AuditAuthFailuresSuppressed           AuditEventType = "AUTH_FAILURES_SUPPRESSED"
	AuditCosignerRejectionsSuppressed     AuditEventType = "COSIGNER_REJECTIONS_SUPPRESSED"
	AuditAuthorizationDenied              AuditEventType = "AUTHORIZATION_DENIED"
	AuditServerStart                      AuditEventType = "SERVER_START"
	AuditServerStop                       AuditEventType = "SERVER_STOP"
	AuditServerStopIncomplete             AuditEventType = "SERVER_STOP_INCOMPLETE"
	AuditKeyReload                        AuditEventType = "KEY_RELOAD"
	AuditSessionConnected                 AuditEventType = "SESSION_CONNECTED"
	AuditSessionDisconnected              AuditEventType = "SESSION_DISCONNECTED"
	AuditIdentityLocked                   AuditEventType = "IDENTITY_LOCKED"
	AuditIdentityUnlocked                 AuditEventType = "IDENTITY_UNLOCKED"
	AuditAdminLoginFailed                 AuditEventType = "ADMIN_LOGIN_FAILED"
	AuditAdminLoginFailuresSuppressed     AuditEventType = "ADMIN_LOGIN_FAILURES_SUPPRESSED"
	AuditEnrollSessionsSuppressed         AuditEventType = "ENROLL_SESSIONS_SUPPRESSED"
	AuditSettingChangeIntent              AuditEventType = "SETTING_CHANGE_INTENT"
	AuditSettingChanged                   AuditEventType = "SETTING_CHANGED"
	AuditSettingSaveError                 AuditEventType = "SETTING_SAVE_ERROR"
	AuditClientEnrollmentRequested        AuditEventType = "CLIENT_ENROLLMENT_REQUESTED"
	AuditClientEnrolled                   AuditEventType = "CLIENT_ENROLLED"
	AuditClientEnrollmentRejected         AuditEventType = "CLIENT_ENROLLMENT_REJECTED"
	AuditClientKeyRevoked                 AuditEventType = "CLIENT_KEY_REVOKED"
	AuditKeyGenerated                     AuditEventType = "KEY_GENERATED"
	AuditKeyDeleted                       AuditEventType = "KEY_DELETED"
	AuditKeyImported                      AuditEventType = "KEY_IMPORTED"
	AuditKeyExported                      AuditEventType = "KEY_EXPORTED"
	AuditKeyRejected                      AuditEventType = "KEY_REJECTED"
	AuditBackupCreated                    AuditEventType = "BACKUP_CREATED"
	AuditBackupFailed                     AuditEventType = "BACKUP_FAILED"
	AuditBackupDeleted                    AuditEventType = "BACKUP_DELETED"
	AuditBackupRestorePreviewed           AuditEventType = "BACKUP_RESTORE_PREVIEWED"
	AuditBackupRestorePreviewFailed       AuditEventType = "BACKUP_RESTORE_PREVIEW_FAILED"
	AuditCredentialRestoreIntent          AuditEventType = "CREDENTIAL_RESTORE_INTENT"
	AuditCredentialRestoreSuccess         AuditEventType = "CREDENTIAL_RESTORE_SUCCEEDED"
	AuditCredentialRestoreFailed          AuditEventType = "CREDENTIAL_RESTORE_FAILED"
	AuditCredentialRestoreUncertain       AuditEventType = "CREDENTIAL_RESTORE_COMMIT_UNCERTAIN"
	AuditCredentialRestoreRollback        AuditEventType = "CREDENTIAL_RESTORE_ROLLBACK"
	AuditStoreReconciled                  AuditEventType = "STORE_RECONCILED"
	AuditPassphraseChanged                AuditEventType = "PASSPHRASE_CHANGED"
	AuditPassphraseChangeFailed           AuditEventType = "PASSPHRASE_CHANGE_FAILED"
	AuditCosignerReferenceChanged         AuditEventType = "COSIGNER_REFERENCE_CHANGED"
	AuditKeyTypeChanged                   AuditEventType = "KEY_TYPE_CHANGED"
	AuditBackupImported                   AuditEventType = "BACKUP_IMPORTED"
	AuditBackupExportStarted              AuditEventType = "BACKUP_EXPORT_STARTED"
	AuditGenerationQuarantineIntent       AuditEventType = "GENERATION_QUARANTINE_INTENT"
	AuditGenerationQuarantined            AuditEventType = "GENERATION_QUARANTINED"
	AuditGenerationQuarantinePruneIntent  AuditEventType = "GENERATION_QUARANTINE_PRUNE_INTENT"
	AuditGenerationQuarantinePruned       AuditEventType = "GENERATION_QUARANTINE_PRUNED"
	AuditGenerationAbandonedDiscardIntent AuditEventType = "GENERATION_ABANDONED_DISCARD_INTENT"
	AuditGenerationAbandonedDiscarded     AuditEventType = "GENERATION_ABANDONED_DISCARDED"
	AuditDeletedArchivePruneIntent        AuditEventType = "DELETED_ARCHIVE_PRUNE_INTENT"
	AuditDeletedArchivePruned             AuditEventType = "DELETED_ARCHIVE_PRUNED"
	AuditPolicyApplyIntent                AuditEventType = "POLICY_APPLY_INTENT"
	AuditPolicyApplySucceeded             AuditEventType = "POLICY_APPLY_SUCCEEDED"
	AuditPolicyApplyFailed                AuditEventType = "POLICY_APPLY_FAILED"
	AuditPolicyApplyUncertain             AuditEventType = "POLICY_APPLY_COMMIT_UNCERTAIN"
	AuditASASetUpdateIntent               AuditEventType = "ASA_SET_UPDATE_INTENT"
	AuditASASetUpdateSucceeded            AuditEventType = "ASA_SET_UPDATE_SUCCEEDED"
	AuditASASetUpdateFailed               AuditEventType = "ASA_SET_UPDATE_FAILED"
	AuditASASetUpdateUncertain            AuditEventType = "ASA_SET_UPDATE_COMMIT_UNCERTAIN"
	AuditPolicyPresetUpdateIntent         AuditEventType = "POLICY_PRESET_UPDATE_INTENT"
	AuditPolicyPresetUpdateSucceeded      AuditEventType = "POLICY_PRESET_UPDATE_SUCCEEDED"
	AuditPolicyPresetUpdateFailed         AuditEventType = "POLICY_PRESET_UPDATE_FAILED"
	AuditPolicyPresetUpdateUncertain      AuditEventType = "POLICY_PRESET_UPDATE_COMMIT_UNCERTAIN"
	AuditSourceTokenChangeIntent          AuditEventType = "SOURCE_TOKEN_CHANGE_INTENT"
	AuditSourceTokenSet                   AuditEventType = "SOURCE_TOKEN_SET"
	AuditSourceTokenRemoved               AuditEventType = "SOURCE_TOKEN_REMOVED"
	AuditSourceTokenChangeFailed          AuditEventType = "SOURCE_TOKEN_CHANGE_FAILED"
	AuditChangeFiled                      AuditEventType = "CHANGE_FILED"
	AuditChangeWithdrawn                  AuditEventType = "CHANGE_WITHDRAWN"
	AuditChangeRejected                   AuditEventType = "CHANGE_REJECTED"
	AuditChangeExpired                    AuditEventType = "CHANGE_EXPIRED"
	AuditChangeStale                      AuditEventType = "CHANGE_STALE"
	AuditChangeRevoked                    AuditEventType = "CHANGE_REVOKED"
	AuditChangeApplyIntent                AuditEventType = "CHANGE_APPLY_INTENT"
	AuditChangeApplied                    AuditEventType = "CHANGE_APPLIED"
	AuditChangeApplyFailed                AuditEventType = "CHANGE_APPLY_FAILED"
	AuditChangeApplyUnknown               AuditEventType = "CHANGE_APPLY_UNKNOWN"
	AuditChangeReleased                   AuditEventType = "CHANGE_RELEASED"
)

// AuditEntry represents a single audit log entry
type AuditEntry struct {
	Timestamp            time.Time      `json:"timestamp"`
	Event                AuditEventType `json:"event"`
	Principal            string         `json:"principal,omitempty"`           // General principal attribution
	RequesterPrincipal   string         `json:"requester_principal,omitempty"` // Principal requesting the action
	ApproverPrincipal    string         `json:"approver_principal,omitempty"`  // Principal approving or rejecting the action
	AdminSessionID       string         `json:"admin_session_id,omitempty"`    // Admin protocol session ID
	Transport            string         `json:"transport,omitempty"`           // ipc, ssh, http, or empty for process-level events
	Outcome              string         `json:"outcome,omitempty"`             // requested, approved, rejected, failed, etc.
	TxnAuth              string         `json:"txn_auth,omitempty"`            // Signing key address (auth addr)
	TxnSender            string         `json:"txn_sender,omitempty"`          // Transaction sender (if different)
	TxnType              string         `json:"txn_type,omitempty"`            // Transaction type (pay, axfer, etc)
	TxnDetails           string         `json:"txn_details,omitempty"`         // Human-readable transaction summary
	TxID                 string         `json:"txid,omitempty"`                // ID of the transaction as signed, after planning; on a SIGN_REJECTED, of the transaction the refusal names, as planned
	RemoteAddr           string         `json:"remote_addr,omitempty"`         // Client IP (for auth failures)
	Reason               string         `json:"reason,omitempty"`              // Rejection/failure reason
	PolicyRuleID         string         `json:"policy_rule_id,omitempty"`      // Matched policy rule for a rejection, forced review, or explicit auto-approval
	ApprovalSource       string         `json:"approval_source,omitempty"`     // SIGN_APPROVED client signing authorization path: human, user_auto_approve, or always_approve
	WitnessKeyID         string         `json:"witness_key_id,omitempty"`      // Public witness authority affected by a cosigner-reference mutation
	KeyCount             int            `json:"key_count,omitempty"`           // For key reload events
	ArchiveSHA256        string         `json:"archive_sha256,omitempty"`
	ReplaceExisting      bool           `json:"replace_existing,omitempty"`
	OperationID          string         `json:"operation_id,omitempty"`
	GenerationIDs        []string       `json:"generation_ids,omitempty"`
	ByteCount            int64          `json:"byte_count,omitempty"`
	GenerationID         string         `json:"generation_id,omitempty"`
	ParentGenerationID   string         `json:"parent_generation_id,omitempty"`
	ManifestSHA256       string         `json:"manifest_sha256,omitempty"`
	LiveInventorySHA256  string         `json:"live_inventory_sha256,omitempty"`
	AtMintInventoryMatch *bool          `json:"at_mint_inventory_match,omitempty"`
	QuarantineEntryCount int            `json:"quarantine_entry_count,omitempty"`
	TermVerified         int            `json:"term_verified,omitempty"`
	TermUnavailable      int            `json:"term_unavailable,omitempty"`
	TermFailed           int            `json:"term_failed,omitempty"`
	ArchiveEntries       []string       `json:"archive_entries,omitempty"`
	// SkippedKeys names the archived credentials a restore or its preview
	// skips because the node cannot admit them.
	SkippedKeys []string `json:"skipped_keys,omitempty"`
	// DelegatedKeys names each key a restore or rollback gives to an agent
	// enrolled on the node, as "<selector> agent:<fingerprint>": given on
	// success and on result_code recovery_blocked, perhaps given on
	// restore_rollback_failed, and not given on any other refusal. On
	// CLIENT_ENROLLED it names each key the enrollment gives the agent.
	DelegatedKeys []string `json:"delegated_keys,omitempty"`
	// AgentChanges is, on an agent's CLIENT_ENROLLED, the agent_changes
	// mode the approval's delegation digest confirmed and the agent was
	// enrolled under; on an entry of a decided agent change, the mode it
	// was decided under, as the queue records it: direct for a change
	// filed under direct, review for one the operator decided.
	AgentChanges string `json:"agent_changes,omitempty"`
	// GenerationIDsOmitted, ArchiveEntriesOmitted and SkippedKeysOmitted
	// count the members left out of a list longer than an entry holds: the
	// list is then a sample, and the omitted names are not recorded anywhere.
	GenerationIDsOmitted  int    `json:"generation_ids_omitted,omitempty"`
	ArchiveEntriesOmitted int    `json:"archive_entries_omitted,omitempty"`
	SkippedKeysOmitted    int    `json:"skipped_keys_omitted,omitempty"`
	DelegatedKeysOmitted  int    `json:"delegated_keys_omitted,omitempty"`
	GroupTxIDsOmitted     int    `json:"group_txids_omitted,omitempty"`
	SuppressedCount       int    `json:"suppressed_count,omitempty"` // *_SUPPRESSED: what was not logged individually
	ClientLabel           string `json:"client_label,omitempty"`     // CLIENT_ENROLLED / CLIENT_KEY_REVOKED: display label of the key
	ClosedConnections     int    `json:"closed_connections,omitempty"`
	// SESSION_CONNECTED / SESSION_DISCONNECTED for an SSH client connection:
	// the SHA256 fingerprint of the client key that opened it (an enrolled
	// key, or the key an enroll connection asks to have enrolled). CLIENT_*:
	// the client key enrolled, asked for, rejected or revoked.
	SSHFingerprint string `json:"ssh_fingerprint,omitempty"`
	// SESSION_* for an enrolled key's SSH connection, and CLIENT_*: the role
	// the key holds or asks for ("client", "agent").
	Role string `json:"role,omitempty"`
	// SIGN_APPROVED: the signed transaction's final fee in microAlgos (0 is
	// written), and, when it was signed in a group, the final group ID
	// (base64), every transaction ID of that group in order, and how many of
	// them are trailing dummies this request added and signed. A SIGN_REJECTED
	// that names a transaction (TxnRecord) carries the same fields for it as
	// planned, in the group the signer was asked to sign.
	Fee        *uint64  `json:"fee,omitempty"`
	GroupID    string   `json:"group_id,omitempty"`
	GroupTxIDs []string `json:"group_txids,omitempty"`
	DummyCount int      `json:"dummy_count,omitempty"`
	// ROTATING_RELEASE: the stage whose program the signature revealed and
	// the last round at which the released transaction can confirm. The
	// signer rebuilds its release memory from these entries at unlock.
	RotatingStage     *uint64 `json:"rotating_stage,omitempty"`
	RotatingLastValid uint64  `json:"rotating_last_valid,omitempty"`
	// RotatingTree and RotatingIndex name the one-time leaf the stage signed
	// with. Zero values are omitted: WOTS+C always has tree 0, and leaf 0 is
	// valid. A stateless family allocates no leaf and leaves both fields 0;
	// omitted fields alone therefore do not identify a stateless family.
	RotatingTree  uint64 `json:"rotating_tree,omitempty"`
	RotatingIndex uint32 `json:"rotating_index,omitempty"`
	// POLICY_APPLY_* and ASA_SET_UPDATE_*: see policy_audit.go.
	ResultCode string `json:"result_code,omitempty"`
	// Changed is set on a success entry, false included, so a no-op is told
	// apart from an entry that does not say. A failed KEY_TYPE_CHANGED sets it
	// when the change it made stayed.
	Changed                 *bool    `json:"changed,omitempty"`
	PolicyUpdates           []string `json:"policy_updates,omitempty"`
	PolicyUpdatesOmitted    int      `json:"policy_updates_omitted,omitempty"`
	PolicyRemovals          []string `json:"policy_removals,omitempty"`
	PolicyRemovalsOmitted   int      `json:"policy_removals_omitted,omitempty"`
	ExpectedPolicySetSHA256 string   `json:"expected_policy_set_sha256,omitempty"`
	ExpectedSnapshotSHA256  string   `json:"expected_snapshot_sha256,omitempty"`
	BasePolicySetSHA256     string   `json:"base_policy_set_sha256,omitempty"`
	PolicySetSHA256         string   `json:"policy_set_sha256,omitempty"`
	ASAAction               string   `json:"asa_action,omitempty"`
	Network                 string   `json:"network,omitempty"`
	GenesisHash             string   `json:"genesis_hash,omitempty"`
	AssetID                 uint64   `json:"asset_id,omitempty"`
	// POLICY_PRESET_UPDATE_*: see policy_audit.go. Never a document.
	PolicyPresetAction         string `json:"policy_preset_action,omitempty"`
	PolicyPreset               string `json:"policy_preset,omitempty"`
	ExpectedPolicyPresetSHA256 string `json:"expected_policy_preset_sha256,omitempty"`
	PolicyPresetSHA256         string `json:"policy_preset_sha256,omitempty"`
	// CHANGE_*: see change_audit.go. Never a document.
	ChangeID      string `json:"change_id,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	// SOURCE_TOKEN_*: see source_token_audit.go. Never a token value.
	SourceTokenAction string `json:"source_token_action,omitempty"`
	PolicySelector    string `json:"policy_selector,omitempty"`
	ExternalSource    string `json:"external_source,omitempty"`
	TokenBinding      string `json:"token_binding,omitempty"`
	ExternalBaseURL   string `json:"external_base_url,omitempty"`
	// KEY_TYPE_CHANGED: install, import, remove, activate or deactivate, and
	// the key type. KEY_GENERATED, KEY_IMPORTED and KEY_EXPORTED: the key's
	// type.
	KeyTypeAction string `json:"key_type_action,omitempty"`
	KeyType       string `json:"key_type,omitempty"`
	// SETTING_*: the setting, the value it had and the one it was given;
	// SETTING_SAVE_ERROR says whether that one is in effect anyway.
	Setting  string `json:"setting,omitempty"`
	OldValue string `json:"old_value,omitempty"`
	NewValue string `json:"new_value,omitempty"`
	InEffect *bool  `json:"in_effect,omitempty"`
	// Archive names the backup an entry is about: created, imported,
	// exported, deleted, previewed or restored.
	Archive string `json:"archive,omitempty"`
	// KEY_REJECTED and KEY_DELETED: the key file's name.
	KeyFile string `json:"key_file,omitempty"`
	// AUTHORIZATION_DENIED: what was refused, on what.
	AuthorizationAction string `json:"authorization_action,omitempty"`
	ResourceType        string `json:"resource_type,omitempty"`
	ResourceID          string `json:"resource_id,omitempty"`
	// COSIGNER_REFERENCE_CHANGED: the change asked for, which a failure's
	// outcome does not say, and the reference's name.
	CosignerAction string `json:"cosigner_action,omitempty"`
	CosignerName   string `json:"cosigner_name,omitempty"`
	// ROTATING_RECOVERY: the recovery grant.
	GrantID uint64 `json:"grant_id,omitempty"`
	// PASSPHRASE_CHANGED: what the change rewrapped. The entry's one nested
	// object: it holds counts, so a zero is written, and nothing in it is a
	// string, which normalizeEntry bounds only at the top level.
	Migrated *PassphraseMigration `json:"migrated,omitempty"`
}

// PassphraseMigration counts what a passphrase change rewrapped.
type PassphraseMigration struct {
	Keys             int `json:"keys"`
	Templates        int `json:"templates"`
	PolicySidecars   int `json:"policy_sidecars"`
	SourceTokenFiles int `json:"source_token_files"`
}

// auditFile is the audit log's open file. *os.File is the only one in
// production; tests replace openAuditFile to inject write, sync and close
// failures.
type auditFile interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
	Stat() (os.FileInfo, error)
}

var (
	openAuditFile = func(path string) (auditFile, error) {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		return file, nil
	}
	// renameAuditFile moves a log file during rotation; tests replace it.
	renameAuditFile = os.Rename
)

// AuditLogger handles append-only audit logging
type AuditLogger struct {
	file    auditFile
	mu      sync.Mutex
	path    string
	written uint64
	// partial records that the file ends partway through an entry (a write
	// that stopped short, or a line an earlier run left torn), leaving a
	// fragment with no newline: the next entry starts with one, so it is
	// not merged into the fragment and lost with it.
	partial bool
	// closed is set by Close; nothing is written, or reopened, after it.
	closed bool
	// releasesCarried records that the current file holds every account's
	// carried release history (carryReleases), until a rotation replaces it.
	releasesCarried bool

	authFailures       entryLimiter
	adminLoginFailures entryLimiter
	cosignerRejections entryLimiter
	enrollSessions     entryLimiter

	// enrollSessionsLogged holds the remote address of each open enroll
	// connection whose connect was logged, so that its disconnect is too, and
	// no other's.
	enrollSessionsLogged sync.Map
}

// limiters is every stream of entries that is rate limited.
func (a *AuditLogger) limiters() []*entryLimiter {
	return []*entryLimiter{
		&a.authFailures, &a.adminLoginFailures, &a.cosignerRejections, &a.enrollSessions,
	}
}

// entryLimiter is a token bucket over one stream of audit entries, with a
// pending count of the entries it suppressed.
type entryLimiter struct {
	summaryEvent    AuditEventType
	subject         string // "authentication failures", used in the summary reason
	mu              sync.Mutex
	now             func() time.Time // tests may replace the clock
	summaryAfter    time.Duration    // tests may shorten authFailureSummaryInterval
	beforeSummary   func()           // test hook: runs after the count is taken, before it is written
	tokens          int
	refilledAt      time.Time
	suppressed      int
	suppressedSince time.Time
	summary         *time.Timer
	closed          bool
}

// NewAuditLogger creates a new audit logger
// Log file is opened in append-only mode
func NewAuditLogger(path string) (*AuditLogger, error) {
	// Open file in append-only mode, create if not exists
	// Permissions: owner read/write only (0600)
	file, err := openAuditFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open audit log: %w", err)
	}

	var written uint64
	if info, err := file.Stat(); err == nil {
		written = uint64(info.Size())
	}

	logger := &AuditLogger{file: file, path: path, written: written, partial: endsMidLine(path, written)}
	logger.authFailures.init(AuditAuthFailuresSuppressed, "authentication failures")
	logger.adminLoginFailures.init(AuditAdminLoginFailuresSuppressed, "admin login failures")
	logger.enrollSessions.init(AuditEnrollSessionsSuppressed, "enroll connections")
	logger.cosignerRejections.init(AuditCosignerRejectionsSuppressed, "cosigner component rejections")
	return logger, nil
}

// normalizeEntry bounds every string field of entry, so no request makes a
// large entry, whatever path logged it and whether or not the request was
// later refused: free text (reason, transaction details) to maxEntryReason,
// a name or path to maxAuditName, every identifier to maxAuditField, and
// each list to maxAuditSelectors members. Legitimate identifiers (addresses, transaction IDs, digests,
// generation IDs, principals) are far shorter and pass unchanged, so
// rotating-release entries stay exact. Only the log copy is bounded: the
// request and result it describes are untouched, and lists are copied, never
// cut in place. TestNormalizeEntryBoundsEveryStringField keeps this list
// complete.
func normalizeEntry(entry AuditEntry) AuditEntry {
	entry.OperationID = boundOperationID(entry.OperationID)
	entry.Reason = boundText(entry.Reason, maxEntryReason)
	entry.TxnDetails = boundText(entry.TxnDetails, maxEntryReason)
	entry.Event = AuditEventType(boundText(string(entry.Event), maxAuditField))
	for _, field := range []*string{
		&entry.Principal, &entry.RequesterPrincipal, &entry.ApproverPrincipal,
		&entry.AdminSessionID, &entry.Transport, &entry.Outcome,
		&entry.TxnAuth, &entry.TxnSender, &entry.TxnType, &entry.TxID,
		&entry.RemoteAddr, &entry.PolicyRuleID, &entry.ApprovalSource, &entry.WitnessKeyID,
		&entry.ArchiveSHA256, &entry.GenerationID, &entry.ParentGenerationID,
		&entry.ManifestSHA256, &entry.LiveInventorySHA256, &entry.ClientLabel, &entry.SSHFingerprint, &entry.Role, &entry.AgentChanges,
		&entry.ResultCode, &entry.ExpectedPolicySetSHA256, &entry.ExpectedSnapshotSHA256,
		&entry.BasePolicySetSHA256, &entry.PolicySetSHA256, &entry.ASAAction,
		&entry.Network, &entry.GenesisHash, &entry.GroupID,
		&entry.SourceTokenAction, &entry.PolicySelector, &entry.ExternalSource, &entry.TokenBinding,
		&entry.KeyTypeAction, &entry.KeyType,
		&entry.Setting, &entry.OldValue, &entry.NewValue,
		&entry.AuthorizationAction, &entry.ResourceType, &entry.CosignerAction,
		&entry.PolicyPresetAction, &entry.PolicyPreset, &entry.ExpectedPolicyPresetSHA256, &entry.PolicyPresetSHA256,
		&entry.ChangeID, &entry.ContentSHA256,
	} {
		*field = boundText(*field, maxAuditField)
	}
	for _, field := range []*string{&entry.Archive, &entry.KeyFile, &entry.ResourceID, &entry.CosignerName, &entry.ExternalBaseURL} {
		*field = boundText(*field, maxAuditName)
	}
	var omitted int
	if entry.GenerationIDs, omitted = boundList(entry.GenerationIDs); omitted > 0 {
		entry.GenerationIDsOmitted = omitted
	}
	if entry.GroupTxIDs, omitted = boundList(entry.GroupTxIDs); omitted > 0 {
		entry.GroupTxIDsOmitted = omitted
	}
	if entry.ArchiveEntries, omitted = boundList(entry.ArchiveEntries); omitted > 0 {
		entry.ArchiveEntriesOmitted = omitted
	}
	// A result already lists at most 64 skipped or delegated keys and counts
	// the rest, so what the bound leaves out adds to that count.
	if entry.SkippedKeys, omitted = boundList(entry.SkippedKeys); omitted > 0 {
		entry.SkippedKeysOmitted += omitted
	}
	if entry.DelegatedKeys, omitted = boundList(entry.DelegatedKeys); omitted > 0 {
		entry.DelegatedKeysOmitted += omitted
	}
	if entry.PolicyUpdates, omitted = boundList(entry.PolicyUpdates); omitted > 0 {
		entry.PolicyUpdatesOmitted = omitted
	}
	if entry.PolicyRemovals, omitted = boundList(entry.PolicyRemovals); omitted > 0 {
		entry.PolicyRemovalsOmitted = omitted
	}
	return entry
}

// maxEntryReason bounds any entry's free text: its reason and transaction
// details. It is larger than the policy and ASA bound because a signing rejection's reason lists every violation of a
// group of up to 16 transactions (about 5 KiB with two each); it exists to
// stop multi-megabyte entries, not to shorten real evidence. With JSON
// escaping (up to six bytes per byte) and a full list, an entry stays under
// 128 KiB.
const maxEntryReason = 8 * 1024

// maxAuditName bounds a name or path an entry takes from a request or the
// store: a backup, a key file, a cosigner reference, an authorization
// resource or a source's base URL. Nothing caps those at 128 bytes, and reason, where they were,
// kept them whole, so they get Linux's PATH_MAX.
const maxAuditName = 4096

// maxAuditOperationID bounds an entry's operation ID. Most are request IDs
// a client chose, so one longer than this is replaced by a short prefix and
// the SHA-256 of the whole ID: deterministic, so an intent and its outcome
// still correlate, and small, so oversized IDs cannot rotate away the log's
// history.
const maxAuditOperationID = 128

func boundOperationID(id string) string {
	if len(id) <= maxAuditOperationID {
		return id
	}
	cut := 32
	for cut > 0 && !utf8.RuneStart(id[cut]) {
		cut--
	}
	sum := sha256.Sum256([]byte(id))
	return id[:cut] + "…sha256:" + hex.EncodeToString(sum[:])
}

// Log writes an audit entry, best effort: a failure is a warning on stderr. A
// nil logger, which a daemon whose audit log could not be opened has, writes
// nothing.
func (a *AuditLogger) Log(entry AuditEntry) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	line, err := a.lineLocked(entry)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to marshal audit entry: %v\n", err)
		return
	}
	if a.file == nil {
		fmt.Fprintf(os.Stderr, "Warning: audit log unavailable, dropping entry\n")
		return
	}
	if err := a.writeLineLocked(line); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: %v\n", err)
	}
}

// lineLocked encodes entry as one log line and readies the file for it: it
// rotates the log first when the line would take it over the size limit, and
// reopens the current file when a failed rotation left no handle. A failed
// rotation is only a warning: the line still goes to the oversized current
// file. The caller checks a.file before writing. Must be called with a.mu
// held.
func (a *AuditLogger) lineLocked(entry AuditEntry) ([]byte, error) {
	entry = normalizeEntry(entry)
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	line := append(data, '\n')
	if a.written+uint64(len(line)) > maxAuditLogSize {
		if err := a.rotate(); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to rotate audit log: %v\n", err)
		}
	}
	if a.file == nil {
		a.reopenCurrent()
	}
	return line, nil
}

// endsMidLine reports whether the file at path, of size bytes, ends without
// a newline: a line an earlier run left torn by a crash or a full disk. The
// logger's own handle is write-only, so the last byte is read separately.
func endsMidLine(path string, size uint64) bool {
	if size == 0 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, int64(size)-1); err != nil {
		return false
	}
	return last[0] != '\n'
}

// writeLineLocked appends line, one entry ending in a newline, and syncs it
// to disk (important for audit trails). A write that stops partway leaves a
// fragment with no newline; the next line then starts with one, so a later
// entry, a durable rotating release among them, is never merged into the
// fragment and dropped with it by the reader. Must be called with a.mu held.
func (a *AuditLogger) writeLineLocked(line []byte) error {
	if a.closed {
		return fmt.Errorf("audit log is closed")
	}
	if a.partial {
		line = append([]byte{'\n'}, line...)
	}
	n, err := a.file.Write(line)
	a.written += uint64(n)
	if err != nil {
		if n > 0 {
			a.partial = line[n-1] != '\n'
		}
		return fmt.Errorf("write audit entry: %w", err)
	}
	a.partial = false
	if err := a.file.Sync(); err != nil {
		return fmt.Errorf("sync audit log: %w", err)
	}
	return nil
}

// logDurable appends entry and reports failure instead of dropping it: the
// entry counts as recorded only after both the write and the fsync succeed.
// Rotation failure alone is tolerated (the entry still lands durably in the
// oversized current file), matching Log; every path that would silently drop
// or leave the entry unsynced returns an error instead. A nil logger returns
// adminserver.ErrAuditUnavailable.
func (a *AuditLogger) logDurable(entry AuditEntry) error {
	if a == nil {
		return adminserver.ErrAuditUnavailable
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return fmt.Errorf("audit log is closed")
	}
	line, err := a.lineLocked(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	if a.file == nil {
		return fmt.Errorf("audit log unavailable at %s", a.path)
	}
	return a.writeLineLocked(line)
}

// rotate archives the current log file and opens a fresh one. A step that
// fails stops the rotation with no history lost: the current file stays in
// use and keeps growing, and the next entry tries again.
// Must be called with a.mu held.
func (a *AuditLogger) rotate() error {
	if err := a.carryReleases(); err != nil {
		// The rotation goes on: the releases the rotation before copied are
		// still in the file that becomes .2, and refusing to rotate would let
		// the log grow without limit.
		fmt.Fprintf(os.Stderr, "Warning: rotating accounts' release history was not carried over the log rotation: %v\n", err)
	}
	var err error
	if a.file != nil {
		err = a.file.Close()
	}
	// The handle is gone either way: if closing failed, the next write
	// reopens the current file rather than writing to a closed one.
	a.file = nil
	if err != nil {
		return fmt.Errorf("close current log: %w", err)
	}
	// Keep the previous log. If it cannot be moved to .2, renaming the
	// current file to .1 would destroy it, so the rotation stops here.
	if _, err := os.Lstat(a.path + ".1"); err == nil {
		if err := renameAuditFile(a.path+".1", a.path+".2"); err != nil {
			a.reopenCurrent()
			return fmt.Errorf("keep previous log: %w", err)
		}
	} else if !os.IsNotExist(err) {
		a.reopenCurrent()
		return fmt.Errorf("inspect previous log: %w", err)
	}
	if err := renameAuditFile(a.path, a.path+".1"); err != nil {
		// Reopen the original path so logging can continue
		a.reopenCurrent()
		return fmt.Errorf("rename log: %w", err)
	}
	file, err := openAuditFile(a.path)
	if err != nil {
		// The old log was already renamed away; restore it so the logger
		// keeps a valid handle instead of writing to a closed file forever.
		_ = renameAuditFile(a.path+".1", a.path)
		a.reopenCurrent()
		return fmt.Errorf("open new log: %w", err)
	}
	a.file = file
	a.written = 0
	a.partial = false
	a.releasesCarried = false
	return nil
}

// reopenCurrent opens a.path for append and refreshes the byte counter from
// the file's actual size, so rotation re-attempts at the right threshold.
// Used to recover a usable handle after a rotation step fails; leaves a.file
// nil if the open itself fails (Log drops entries until recovery succeeds).
// Must be called with a.mu held.
func (a *AuditLogger) reopenCurrent() {
	a.file = nil
	a.written = 0
	if a.closed {
		return
	}
	file, err := openAuditFile(a.path)
	if err != nil {
		return
	}
	a.file = file
	if info, err := a.file.Stat(); err == nil {
		a.written = uint64(info.Size())
	}
	a.partial = a.partial || endsMidLine(a.path, a.written)
}

// FlushSummaries writes the pending summaries of rate-limited entries without
// closing the log, for a shutdown that leaves the log open because something
// may still write to it. Close flushes them too.
func (a *AuditLogger) FlushSummaries() {
	for _, l := range a.limiters() {
		l.flush(a)
	}
}

// Close closes the audit log file
func (a *AuditLogger) Close() error {
	for _, l := range a.limiters() {
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()
		l.flush(a)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	if a.file == nil {
		return nil
	}
	err := a.file.Close()
	a.file = nil
	return err
}

// Helper methods for common events

type Attribution struct {
	RequesterPrincipal string
	ApproverPrincipal  string
	AdminSessionID     string
	Transport          string
	RemoteAddr         string
	// RequestID is the request_id a signing or planning request carried. It
	// is the entry's operation_id, so every entry one request writes, from
	// what it asked to what was signed, can be found together.
	RequestID string
}

func (attr Attribution) entry(includeApprover bool) AuditEntry {
	requester := attr.RequesterPrincipal
	principal := requester
	approver := ""
	if includeApprover {
		approver = attr.ApproverPrincipal
	}
	return AuditEntry{
		Principal:          principal,
		RequesterPrincipal: requester,
		ApproverPrincipal:  approver,
		AdminSessionID:     attr.AdminSessionID,
		Transport:          attr.Transport,
		RemoteAddr:         attr.RemoteAddr,
		OperationID:        attr.RequestID,
	}
}

type attributionContextKey struct{}

// WithAttribution returns ctx carrying a request's attribution, for a service
// call outside an admin session (e.g. a client's REST key mutation) whose
// audit events must name the requester.
func WithAttribution(ctx context.Context, attr Attribution) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, attributionContextKey{}, attr)
}

// contextAuditFields attributes an event to whoever ctx says requested it: a
// request attribution, else an admin session, else the product admin.
func contextAuditFields(ctx context.Context) AuditEntry {
	if ctx != nil {
		if attr, ok := ctx.Value(attributionContextKey{}).(Attribution); ok && attr.RequesterPrincipal != "" {
			return attr.entry(false)
		}
		if session, ok := adminserver.SessionContextFromContext(ctx); ok {
			return sessionAuditFields(session)
		}
	}
	return productPrincipalAuditFields()
}

func productPrincipalAuditFields() AuditEntry {
	return AuditEntry{
		Principal:          auth.SystemProductAdminPrincipalID,
		RequesterPrincipal: auth.SystemProductAdminPrincipalID,
	}
}

func sessionAuditFields(ctx adminserver.SessionContext) AuditEntry {
	principal := ctx.AdminPrincipal.ID
	requester := ctx.RequesterPrincipal.ID
	approver := ctx.ApproverPrincipal.ID
	if requester == "" {
		requester = principal
	}
	if approver == "" {
		approver = principal
	}
	return AuditEntry{
		Principal:          principal,
		RequesterPrincipal: requester,
		ApproverPrincipal:  approver,
		AdminSessionID:     ctx.SessionID,
		Transport:          ctx.Origin.AuditTransport(),
		RemoteAddr:         ctx.RemoteAddr,
	}
}

// requestEntry is a SIGN_REQUEST or PLAN_REQUEST entry: one slot of a request
// as it arrived, before planning.
func requestEntry(event AuditEventType, attr Attribution, address, txnSender, txnType, txnDetails string) AuditEntry {
	entry := attr.entry(false)
	entry.Event = event
	entry.Outcome = "requested"
	entry.TxnAuth = address
	entry.TxnSender = txnSender
	entry.TxnType = txnType
	entry.TxnDetails = txnDetails
	return entry
}

// TxnRecord identifies one transaction of a signing request, with the group
// it is in. A SIGN_APPROVED entry records it for a transaction the signer
// signed: the transaction as signed, after planning raised its fee, set its
// group ID and added dummies, and the group it was signed in. A SIGN_REJECTED
// entry for a refusal that names a transaction records it the same way for a
// transaction the signer did not sign: the transaction as planned, in the
// group the signer was asked to sign. It never holds key material,
// signatures or LogicSig argument values.
type TxnRecord struct {
	TxnAuth        string // the signing key's address, a cosigner's Witness Key ID, or empty for a position the signer does not sign
	TxnSender      string
	TxnDetails     string
	PolicyRuleID   string // the policy rule that matched, if one did
	ApprovalSource string // client signing authorization path: human, user_auto_approve, or always_approve
	TxID           string
	Fee            uint64 // microAlgos
	// GroupID (base64) and GroupTxIDs, every transaction of the group in
	// order, are empty for a transaction alone. The last DummyCount of
	// GroupTxIDs are dummies this request added, which the signer signs.
	GroupID    string
	GroupTxIDs []string
	DummyCount int
}

// txnRecordEntry is an entry of event and outcome that identifies record's
// transaction and its group.
func txnRecordEntry(attr Attribution, event AuditEventType, outcome string, record TxnRecord) AuditEntry {
	entry := attr.entry(true)
	entry.Event = event
	entry.Outcome = outcome
	entry.TxnAuth = record.TxnAuth
	entry.TxnSender = record.TxnSender
	entry.TxnDetails = record.TxnDetails
	entry.PolicyRuleID = record.PolicyRuleID
	entry.ApprovalSource = record.ApprovalSource
	entry.TxID = record.TxID
	fee := record.Fee
	entry.Fee = &fee
	entry.GroupID = record.GroupID
	// Shared, not copied: normalizeEntry bounds a copy of its own.
	entry.GroupTxIDs = record.GroupTxIDs
	entry.DummyCount = record.DummyCount
	return entry
}

func signRejectedEntry(attr Attribution, address, txnSender, reason, policyRuleID string) AuditEntry {
	entry := attr.entry(true)
	entry.Event = AuditSignRejected
	entry.Outcome = "rejected"
	entry.TxnAuth = address
	entry.TxnSender = txnSender
	entry.Reason = reason
	entry.PolicyRuleID = policyRuleID
	return entry
}

func signFailedEntry(attr Attribution, address, txnSender, reason string) AuditEntry {
	entry := attr.entry(false)
	entry.Event = AuditSignFailed
	entry.Outcome = "failed"
	entry.TxnAuth = address
	entry.TxnSender = txnSender
	entry.Reason = reason
	return entry
}

// LogSignRequestAttributed logs a signing request with explicit request attribution.
func (a *AuditLogger) LogSignRequestAttributed(attr Attribution, address, txnSender, txnType, txnDetails string) {
	a.Log(requestEntry(AuditSignRequest, attr, address, txnSender, txnType, txnDetails))
}

// LogPlanRequestAttributed logs one slot of a /plan request with explicit
// request attribution.
func (a *AuditLogger) LogPlanRequestAttributed(attr Attribution, address, txnSender, txnType, txnDetails string) {
	a.Log(requestEntry(AuditPlanRequest, attr, address, txnSender, txnType, txnDetails))
}

// LogSignApprovedAttributed logs a transaction the signer signed, with
// explicit request attribution.
func (a *AuditLogger) LogSignApprovedAttributed(attr Attribution, approval TxnRecord) {
	a.Log(txnRecordEntry(attr, AuditSignApproved, "approved", approval))
}

// LogSignRejectedTxnAttributed logs, with explicit request attribution, a
// refusal that names one transaction of the request, which the signer did
// not sign: record identifies it as planned, in the group the signer was
// asked to sign, the way a SIGN_APPROVED identifies a signed one.
func (a *AuditLogger) LogSignRejectedTxnAttributed(attr Attribution, record TxnRecord, reason string) {
	entry := txnRecordEntry(attr, AuditSignRejected, "rejected", record)
	entry.Reason = reason
	a.Log(entry)
}

// LogSignRejectedAttributed logs a signing rejection with explicit request
// attribution. policyRuleID is the policy rule that forced manual review, or
// empty when none did.
func (a *AuditLogger) LogSignRejectedAttributed(attr Attribution, address, txnSender, reason, policyRuleID string) {
	a.Log(signRejectedEntry(attr, address, txnSender, reason, policyRuleID))
}

// LogCosignerComponentRejectedAttributed logs a cosigner policy rejection of
// one component target, subject to the cosigner-rejection rate limit.
func (a *AuditLogger) LogCosignerComponentRejectedAttributed(attr Attribution, witnessKeyID, txnSender, reason, policyRuleID string) {
	if a == nil || !a.cosignerRejections.admit(a) {
		return
	}
	a.Log(signRejectedEntry(attr, witnessKeyID, txnSender, reason, policyRuleID))
}

// Path is the audit log's current file; rotated files are Path()+".1" and
// Path()+".2".
func (a *AuditLogger) Path() string { return a.path }

// LogRotatingReleaseAttributed records that a rotating account's stage signed
// a transaction, durably, before the signature leaves the signer. It is the
// source the release memory is rebuilt from.
func (a *AuditLogger) LogRotatingReleaseAttributed(attr Attribution, account, txid string, stage, lastValid, tree uint64, index uint32) error {
	entry := attr.entry(true)
	entry.Event = AuditRotatingRelease
	entry.Outcome = "released"
	entry.TxnAuth = account
	entry.TxnSender = account
	entry.TxID = txid
	entry.RotatingStage = &stage
	entry.RotatingLastValid = lastValid
	entry.RotatingTree = tree
	entry.RotatingIndex = index
	return a.logDurable(entry)
}

// LogRotatingRecovery records an operator's request to start or cancel a
// stage recovery grant for a rotating account, attributed to whoever ctx
// says sent it: an HTTP client or an admin session. Recovery derives stage
// addresses into the signer's cache and never signs, so the entry is
// informational: Outcome is the action, GrantID the grant, and Reason
// describes it: a started grant's budget, or what a cancel did.
func (a *AuditLogger) LogRotatingRecovery(ctx context.Context, account, action string, grantID uint64, detail string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditRotatingRecovery
	entry.Outcome = action
	entry.TxnAuth = account
	entry.Reason = detail
	entry.GrantID = grantID
	a.Log(entry)
}

// LogSignFailedAttributed logs a signing failure with explicit request attribution.
func (a *AuditLogger) LogSignFailedAttributed(attr Attribution, address, txnSender, reason string) {
	a.Log(signFailedEntry(attr, address, txnSender, reason))
}

// LogSignWithheldAttributed logs, as SIGN_FAILED, a signature already
// recorded as SIGN_APPROVED that never left the signer. It carries that
// entry's txid and group_id (empty for a transaction signed alone), so a
// search on either finds both.
func (a *AuditLogger) LogSignWithheldAttributed(attr Attribution, address, txnSender, txID, groupID, reason string) {
	entry := signFailedEntry(attr, address, txnSender, reason)
	entry.TxID = txID
	entry.GroupID = groupID
	a.Log(entry)
}

// LogAuthFailed logs an authentication failure before a principal is known.
func (a *AuditLogger) LogAuthFailed(remoteAddr, reason string) {
	if a == nil || !a.authFailures.admit(a) {
		return
	}
	a.LogAuthFailedAttributed("", remoteAddr, reason)
}

// LogAdminLoginFailedContext logs an admin login the passphrase check refused.
// It has a limit of its own: a flood of client authentication failures, which
// anyone who reaches the SSH port can cause, must not hide a local one. The
// passphrase is never part of an entry.
func (a *AuditLogger) LogAdminLoginFailedContext(ctx adminserver.SessionContext, reason string) {
	if a == nil || !a.adminLoginFailures.admit(a) {
		return
	}
	entry := sessionAuditFields(ctx)
	entry.Event = AuditAdminLoginFailed
	entry.Outcome = "failed"
	entry.Reason = reason
	a.Log(entry)
}

func (l *entryLimiter) init(summaryEvent AuditEventType, subject string) {
	l.summaryEvent = summaryEvent
	l.subject = subject
	l.now = time.Now
	l.summaryAfter = authFailureSummaryInterval
	l.tokens = authFailureBurst
}

// admit reports whether the next entry of this stream is logged
// individually; otherwise it is counted toward the next summary.
func (l *entryLimiter) admit(a *AuditLogger) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.refilledAt.IsZero() {
		l.refilledAt = now
	}
	if refills := int(now.Sub(l.refilledAt) / authFailureRefillInterval); refills > 0 {
		l.tokens = min(authFailureBurst, l.tokens+refills)
		l.refilledAt = l.refilledAt.Add(time.Duration(refills) * authFailureRefillInterval)
	}
	if l.tokens > 0 {
		l.tokens--
		return true
	}
	if l.suppressed == 0 {
		l.suppressedSince = now
		if !l.closed {
			l.summary = time.AfterFunc(l.summaryAfter, func() { l.flush(a) })
		}
	}
	l.suppressed++
	return false
}

// flush records how many entries were suppressed since the first one that
// was not logged individually. It holds the limiter lock through the write,
// so Close, which flushes under the same lock, cannot close the file while a
// timer-driven summary is still being written. Lock order is limiter, then
// file (a.mu), as in every other path.
func (l *entryLimiter) flush(a *AuditLogger) {
	l.mu.Lock()
	defer l.mu.Unlock()
	count, since := l.suppressed, l.suppressedSince
	l.suppressed = 0
	if l.summary != nil {
		l.summary.Stop()
		l.summary = nil
	}
	if count == 0 {
		return
	}
	if l.beforeSummary != nil {
		l.beforeSummary()
	}
	a.Log(AuditEntry{
		Event:           l.summaryEvent,
		Outcome:         "suppressed",
		SuppressedCount: count,
		Reason:          fmt.Sprintf("%d %s since %s were not logged individually", count, l.subject, since.UTC().Format(time.RFC3339)),
	})
}

// LogAuthFailedAttributed logs a failed authorization attempt by an
// authenticated principal.
func (a *AuditLogger) LogAuthFailedAttributed(principal, remoteAddr, reason string) {
	entry := AuditEntry{Principal: principal, RequesterPrincipal: principal}
	entry.Event = AuditAuthFailed
	entry.Outcome = "failed"
	entry.RemoteAddr = remoteAddr
	entry.Reason = reason
	a.Log(entry)
}

// LogAuthorizationDenied logs an authorization denial for an authenticated admin session.
func (a *AuditLogger) LogAuthorizationDenied(ctx adminserver.SessionContext, action auth.Action, resource auth.Resource, reason string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditAuthorizationDenied
	entry.Outcome = "denied"
	entry.AuthorizationAction, entry.ResourceType, entry.ResourceID = string(action), resource.Type, resource.ID
	entry.Reason = reason
	a.Log(entry)
}

// LogServerStart logs the startup of the signing server.
func (a *AuditLogger) LogServerStart(keyCount int) {
	a.Log(AuditEntry{
		Event:    AuditServerStart,
		KeyCount: keyCount,
	})
}

// LogServerStop logs the shutdown of the signing server.
func (a *AuditLogger) LogServerStop() {
	a.Log(AuditEntry{
		Event: AuditServerStop,
	})
}

// LogServerStopIncomplete records a shutdown that could not prove all service
// handlers had exited. The logger deliberately remains open after this event
// because those handlers may still emit audit entries before process exit.
func (a *AuditLogger) LogServerStopIncomplete(reason string) {
	a.Log(AuditEntry{
		Event:   AuditServerStopIncomplete,
		Outcome: "failed",
		Reason:  reason,
	})
}

// LogKeyReload logs when keys are reloaded from the keystore.
func (a *AuditLogger) LogKeyReload(keyCount int) {
	entry := productPrincipalAuditFields()
	entry.Event = AuditKeyReload
	entry.Outcome = "reloaded"
	entry.KeyCount = keyCount
	a.Log(entry)
}

// sshSessionReason is an SSH session entry's reason: "ssh" for an enrolled
// key's connection, "ssh-enroll" for an enroll connection, whose key is not
// enrolled and which anyone who reaches the SSH port can open.
func sshSessionReason(role auth.Role) string {
	if role != "" {
		return "ssh"
	}
	return "ssh-enroll"
}

// sshSessionAuditFields attributes an SSH connection event with transport
// "ssh". role is the role an enrolled key's connection was bound to, and
// empty for an enroll connection. Enrolled connections identify the key's
// principal ("client:<fingerprint>", "agent:<fingerprint>"); enroll
// connections carry no principal because anyone who can reach the SSH port
// can open one, and are identified by ssh_fingerprint and reason
// "ssh-enroll".
func sshSessionAuditFields(remoteAddr, sshFingerprint string, role auth.Role) AuditEntry {
	principal := ""
	if role != "" && sshFingerprint != "" {
		principal = role.PrincipalID(sshFingerprint)
	}
	return AuditEntry{
		Principal:          principal,
		RequesterPrincipal: principal,
		Transport:          "ssh",
		RemoteAddr:         remoteAddr,
		Reason:             sshSessionReason(role),
		SSHFingerprint:     sshFingerprint,
		Role:               string(role),
	}
}

// LogSSHSessionConnected logs an SSH connection opening. role is the role
// of the enrolled key that opened it, and empty for an enroll connection.
// Anyone who reaches the SSH port can open an enroll connection, so those
// are rate limited.
func (a *AuditLogger) LogSSHSessionConnected(remoteAddr, sshFingerprint string, role auth.Role) {
	if a == nil {
		return
	}
	if role == "" {
		if !a.enrollSessions.admit(a) {
			return
		}
		a.enrollSessionsLogged.Store(remoteAddr, true)
	}
	entry := sshSessionAuditFields(remoteAddr, sshFingerprint, role)
	entry.Event = AuditSessionConnected
	entry.Outcome = "connected"
	a.Log(entry)
}

// LogSessionConnectedContext logs a structured admin session connection.
// reason is empty for the session that owns the signer, and names any other
// kind: an auth_only session observes and does not own it.
func (a *AuditLogger) LogSessionConnectedContext(ctx adminserver.SessionContext, reason string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditSessionConnected
	entry.Outcome = "connected"
	entry.Reason = reason
	a.Log(entry)
}

// LogSSHSessionDisconnected logs an SSH connection closing.
func (a *AuditLogger) LogSSHSessionDisconnected(remoteAddr, sshFingerprint string, role auth.Role) {
	if a == nil {
		return
	}
	if role == "" {
		if _, logged := a.enrollSessionsLogged.LoadAndDelete(remoteAddr); !logged {
			return
		}
	}
	entry := sshSessionAuditFields(remoteAddr, sshFingerprint, role)
	entry.Event = AuditSessionDisconnected
	entry.Outcome = "disconnected"
	a.Log(entry)
}

// LogSessionDisconnectedContext logs a structured admin session disconnection,
// with the reason its connection was logged with.
func (a *AuditLogger) LogSessionDisconnectedContext(ctx adminserver.SessionContext, reason string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditSessionDisconnected
	entry.Outcome = "disconnected"
	entry.Reason = reason
	a.Log(entry)
}

// LogIdentityLockedContext logs a lock of the identity by an admin session: a
// lock request, or the end of the owning session under lock_on_disconnect.
func (a *AuditLogger) LogIdentityLockedContext(ctx adminserver.SessionContext, reason string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditIdentityLocked
	entry.Outcome = "locked"
	entry.Reason = reason
	a.Log(entry)
}

// LogIdentityUnlocked logs how an unlock ended, whether an admin login, an
// unlock command or the startup asked for it: outcome is unlocked, recovery or
// failed, and code and reason say why it is not unlocked.
func (a *AuditLogger) LogIdentityUnlocked(ctx context.Context, outcome string, keyCount int, code, reason string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditIdentityUnlocked
	entry.Outcome = outcome
	entry.KeyCount = keyCount
	entry.ResultCode = code
	entry.Reason = reason
	a.Log(entry)
}

// LogSettingChangeIntentDurable records a non-restrictive admin setting
// update durably before the setting is saved or published.
func (a *AuditLogger) LogSettingChangeIntentDurable(ctx context.Context, operationID, key, oldValue, newValue string) error {
	entry := contextAuditFields(ctx)
	entry.Event = AuditSettingChangeIntent
	entry.Outcome = "requested"
	entry.OperationID = operationID
	entry.Setting, entry.OldValue, entry.NewValue = key, oldValue, newValue
	return a.logDurable(entry)
}

// LogSettingChanged records a saved admin setting change (best effort).
func (a *AuditLogger) LogSettingChanged(ctx context.Context, operationID, key, oldValue, newValue string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditSettingChanged
	entry.Outcome = "changed"
	entry.OperationID = operationID
	entry.Setting, entry.OldValue, entry.NewValue = key, oldValue, newValue
	a.Log(entry)
}

// LogSettingSaveErrorContext records an admin setting update whose save
// failed: the setting, the value it tried to save, and the cause. inEffect
// reports whether that value is in effect anyway (a restrictive value
// published before the save, which a restart reverts; nothing else durable
// records it) or nothing changed. The outcome says the same: "applied" or
// "failed".
func (a *AuditLogger) LogSettingSaveErrorContext(ctx adminserver.SessionContext, key, value string, inEffect bool, cause string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditSettingSaveError
	entry.Outcome = "failed"
	if inEffect {
		entry.Outcome = "applied"
	}
	entry.Setting, entry.NewValue, entry.InEffect = key, value, &inEffect
	entry.Reason = cause
	a.Log(entry)
}

// LogClientEnrollmentRequested logs that a key asked, over SSH, to be
// enrolled in role; the request now waits for the operator. The requester
// is the principal the key would become.
func (a *AuditLogger) LogClientEnrollmentRequested(sshFingerprint string, role auth.Role, label, remoteAddr string) {
	entry := AuditEntry{
		Principal:          role.PrincipalID(sshFingerprint),
		RequesterPrincipal: role.PrincipalID(sshFingerprint),
		Role:               string(role),
	}
	entry.Event = AuditClientEnrollmentRequested
	entry.Outcome = "pending"
	entry.RemoteAddr = remoteAddr
	entry.SSHFingerprint = sshFingerprint
	entry.ClientLabel = label
	a.Log(entry)
}

// LogClientEnrolledContext logs that an admin session enrolled a key in
// role, by approving its request (remoteAddr is where the request came
// from) or by importing it (remoteAddr empty), with the agent_changes mode
// an agent's approval confirmed and enrolled it under and the aplane keys
// it gives it.
func (a *AuditLogger) LogClientEnrolledContext(ctx adminserver.SessionContext, sshFingerprint string, role auth.Role, label, remoteAddr, agentChanges string, delegated []adminproto.Delegation) {
	entry := sessionAuditFields(ctx)
	entry.Role = string(role)
	entry.Event = AuditClientEnrolled
	entry.Outcome = "enrolled"
	entry.RemoteAddr = remoteAddr
	entry.SSHFingerprint = sshFingerprint
	entry.ClientLabel = label
	entry.AgentChanges = agentChanges
	entry.DelegatedKeys = delegatedKeys(delegated)
	a.Log(entry)
}

// LogClientEnrollmentRejectedContext logs that an admin session rejected a
// waiting enrollment request for role.
func (a *AuditLogger) LogClientEnrollmentRejectedContext(ctx adminserver.SessionContext, sshFingerprint string, role auth.Role, label string) {
	entry := sessionAuditFields(ctx)
	entry.Role = string(role)
	entry.Event = AuditClientEnrollmentRejected
	entry.Outcome = "rejected"
	entry.SSHFingerprint = sshFingerprint
	entry.ClientLabel = label
	a.Log(entry)
}

// LogClientKeyRevokedContext logs that an admin session revoked a key
// enrolled in role, with the number of live connections that were closed.
func (a *AuditLogger) LogClientKeyRevokedContext(ctx adminserver.SessionContext, sshFingerprint string, role auth.Role, label string, closedConnections int) {
	entry := sessionAuditFields(ctx)
	entry.Role = string(role)
	entry.Event = AuditClientKeyRevoked
	entry.Outcome = "revoked"
	entry.SSHFingerprint = sshFingerprint
	entry.ClientLabel = label
	entry.ClosedConnections = closedConnections
	a.Log(entry)
}

// LogKeyGenerated logs a key generation event.
func (a *AuditLogger) LogKeyGenerated(ctx context.Context, address, keyType string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditKeyGenerated
	entry.Outcome = "generated"
	entry.TxnAuth = address
	entry.KeyType = keyType
	a.Log(entry)
}

// LogKeyDeleted logs a key deletion event.
func (a *AuditLogger) LogKeyDeleted(ctx context.Context, address, deletedPath string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditKeyDeleted
	entry.Outcome = "deleted"
	entry.TxnAuth = address
	entry.KeyFile = keyFileName(deletedPath)
	a.Log(entry)
}

// LogKeyImported logs a key import event.
func (a *AuditLogger) LogKeyImported(ctx context.Context, address, keyType string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditKeyImported
	entry.Outcome = "imported"
	entry.TxnAuth = address
	entry.KeyType = keyType
	a.Log(entry)
}

// LogKeyRejected logs when a key file is skipped during scan because it violates
// a load-time key-file invariant.
func (a *AuditLogger) LogKeyRejected(keyFile, reason string) {
	entry := productPrincipalAuditFields()
	entry.Event = AuditKeyRejected
	entry.Outcome = "rejected"
	entry.KeyFile = keyFileName(keyFile)
	entry.Reason = reason
	a.Log(entry)
}

// keyFileName is the name of the key file at path, or "" for a path that
// names none, so an entry carries a file name and never a directory.
func keyFileName(path string) string {
	if name := filepath.Base(path); name != "." && name != string(filepath.Separator) {
		return name
	}
	return ""
}

func (a *AuditLogger) LogBackupCreatedContext(ctx adminserver.SessionContext, archivePath string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditBackupCreated
	entry.Outcome = "created"
	entry.Archive = archivePath
	a.Log(entry)
}

// LogBackupImportedContext records a published import: the archive, and the
// keys in it a restore would skip, as a preview of it would.
func (a *AuditLogger) LogBackupImportedContext(ctx adminserver.SessionContext, result adminproto.CommitBackupImportResult) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditBackupImported
	entry.Outcome = "imported"
	entry.Archive, entry.ByteCount = result.Backup.FileName, result.Backup.Size
	entry.SkippedKeys, entry.SkippedKeysOmitted = skippedSelectors(result.Skipped), result.SkippedOmitted
	a.Log(entry)
}

func (a *AuditLogger) LogBackupExportStartedContext(ctx adminserver.SessionContext, fileName string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditBackupExportStarted
	entry.Outcome = "started"
	entry.Archive = fileName
	a.Log(entry)
}

func (a *AuditLogger) LogBackupFailedContext(ctx adminserver.SessionContext, reason string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditBackupFailed
	entry.Outcome = "failed"
	entry.Reason = reason
	a.Log(entry)
}

// LogBackupDeletedContext records a request to delete a managed backup, which
// archivePath names as the request did.
func (a *AuditLogger) LogBackupDeletedContext(ctx adminserver.SessionContext, archivePath string, result adminproto.DeleteBackupResult) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditBackupDeleted
	entry.Outcome = "deleted"
	entry.Archive = archivePath
	if !result.Success {
		entry.Outcome = "failed"
		entry.ResultCode, entry.Reason = result.Code, result.Error
	}
	a.Log(entry)
}

// LogStoreReconciledContext records an explicit reconcile of the store. What it
// quarantined has entries of its own.
func (a *AuditLogger) LogStoreReconciledContext(ctx adminserver.SessionContext, result adminproto.ReconcileStoreResult) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditStoreReconciled
	entry.Outcome = "succeeded"
	entry.GenerationID = result.GenerationID
	entry.KeyCount = result.KeyCount
	if !result.Success {
		entry.Outcome = "failed"
		entry.ResultCode, entry.Reason = result.Code, result.Error
	}
	a.Log(entry)
}

// LogBackupRestorePreviewedContext records a preview: the archive, how many
// credentials a restore would admit, and the ones it would skip.
func (a *AuditLogger) LogBackupRestorePreviewedContext(ctx adminserver.SessionContext, result adminproto.RestorePreviewResult) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditBackupRestorePreviewed
	entry.Outcome = "previewed"
	entry.Archive = result.ArchivePath
	entry.KeyCount = len(result.Keys)
	entry.SkippedKeys, entry.SkippedKeysOmitted = skippedSelectors(result.Skipped), result.SkippedOmitted
	a.Log(entry)
}

// skippedSelectors lists the selectors of the credentials a restore skips.
func skippedSelectors(skipped []adminproto.RestoreSkipped) []string {
	if len(skipped) == 0 {
		return nil
	}
	out := make([]string, len(skipped))
	for i, entry := range skipped {
		out[i] = entry.Selector
	}
	return out
}

func delegatedKeys(delegated []adminproto.Delegation) []string {
	if len(delegated) == 0 {
		return nil
	}
	out := make([]string, len(delegated))
	for i, delegation := range delegated {
		out[i] = delegation.Selector + " " + auth.RoleAgent.PrincipalID(delegation.Fingerprint)
	}
	return out
}

func (a *AuditLogger) LogBackupRestorePreviewFailedContext(ctx adminserver.SessionContext, reason string) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditBackupRestorePreviewFailed
	entry.Outcome = "failed"
	entry.Reason = reason
	a.Log(entry)
}

func (a *AuditLogger) LogCredentialRestoreIntentDurableContext(
	ctx adminserver.SessionContext,
	operationID, archivePath string,
	replaceExisting bool,
) error {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditCredentialRestoreIntent
	entry.Outcome = "requested"
	entry.OperationID = operationID
	entry.Archive = archivePath
	entry.ReplaceExisting = replaceExisting
	return a.logDurable(entry)
}

func (a *AuditLogger) LogCredentialRestoreContext(
	ctx adminserver.SessionContext,
	result adminproto.RestoreBackupResult,
) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditCredentialRestoreSuccess
	entry.Outcome = "restored"
	entry.OperationID = result.OperationID
	entry.ArchiveSHA256 = result.ArchiveSHA256
	entry.KeyCount = len(result.Restored) + result.RestoredOmitted
	entry.SkippedKeys, entry.SkippedKeysOmitted = skippedSelectors(result.Skipped), result.SkippedOmitted
	entry.DelegatedKeys, entry.DelegatedKeysOmitted = delegatedKeys(result.Delegated), result.DelegatedOmitted
	if !result.Success {
		if result.CommitUncertain {
			entry.Event = AuditCredentialRestoreUncertain
		} else {
			entry.Event = AuditCredentialRestoreFailed
		}
		entry.Outcome = "failed"
		entry.ResultCode, entry.Reason = result.Code, result.Error
	}
	a.Log(entry)
}

func (a *AuditLogger) LogCredentialRestoreRollbackContext(
	ctx adminserver.SessionContext,
	result adminproto.RollbackRestoreResult,
) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditCredentialRestoreRollback
	entry.Outcome = "rolled_back"
	entry.OperationID = result.OperationID
	entry.KeyCount = result.KeyCount
	entry.GenerationID = result.GenerationID
	entry.DelegatedKeys, entry.DelegatedKeysOmitted = delegatedKeys(result.Delegated), result.DelegatedOmitted
	if !result.Success {
		entry.Outcome = "failed"
		if result.CommitUncertain {
			// The rollback may have committed as its generation.
			entry.Outcome = "commit_uncertain"
		}
		entry.ResultCode, entry.Reason = result.Code, result.Error
	}
	a.Log(entry)
}

func (a *AuditLogger) LogGenerationQuarantineIntentDurable(
	record genstore.QuarantineRecord,
) error {
	entry := quarantineAuditEntry(record)
	entry.Event = AuditGenerationQuarantineIntent
	entry.Outcome = "requested"
	return a.logDurable(entry)
}

func (a *AuditLogger) LogGenerationQuarantined(record genstore.QuarantineRecord) {
	entry := quarantineAuditEntry(record)
	entry.Event = AuditGenerationQuarantined
	entry.Outcome = "quarantined"
	a.Log(entry)
}

func quarantineAuditEntry(record genstore.QuarantineRecord) AuditEntry {
	entry := productPrincipalAuditFields()
	entry.GenerationID = record.GenerationID
	entry.ParentGenerationID = record.ParentID
	entry.ManifestSHA256 = record.ManifestSHA256
	entry.LiveInventorySHA256 = record.LiveInventorySHA256
	atMintMatch := record.AtMintInventoryMatch
	entry.AtMintInventoryMatch = &atMintMatch
	entry.QuarantineEntryCount = record.EntryCount
	entry.ByteCount = record.EncodedBytes
	entry.TermVerified = record.TermValidation.Verified
	entry.TermUnavailable = record.TermValidation.TermUnavailable
	entry.TermFailed = record.TermValidation.Failed
	return entry
}

func (a *AuditLogger) LogGenerationQuarantinePruneIntentDurableContext(
	ctx adminserver.SessionContext,
	operationID string,
	generationIDs []string,
) error {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditGenerationQuarantinePruneIntent
	entry.Outcome = "requested"
	entry.OperationID = operationID
	entry.GenerationIDs = append([]string(nil), generationIDs...)
	return a.logDurable(entry)
}

func (a *AuditLogger) LogGenerationQuarantinePruneContext(
	ctx adminserver.SessionContext,
	operationID string,
	result adminproto.PruneGenerationQuarantineResult,
) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditGenerationQuarantinePruned
	entry.Outcome = "pruned"
	entry.OperationID = operationID
	entry.GenerationIDs = make([]string, 0, len(result.Pruned))
	for _, item := range result.Pruned {
		entry.GenerationIDs = append(entry.GenerationIDs, item.GenerationID)
		entry.ByteCount += item.EncodedBytes
	}
	if !result.Success {
		entry.Outcome = "failed"
		entry.Reason = result.Error
	}
	a.Log(entry)
}

func (a *AuditLogger) LogGenerationAbandonedDiscardIntentDurableContext(
	ctx adminserver.SessionContext,
	operationID string,
	generationIDs []string,
) error {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditGenerationAbandonedDiscardIntent
	entry.Outcome = "requested"
	entry.OperationID = operationID
	entry.GenerationIDs = append([]string(nil), generationIDs...)
	return a.logDurable(entry)
}

func (a *AuditLogger) LogGenerationAbandonedDiscardContext(
	ctx adminserver.SessionContext,
	operationID string,
	result adminproto.DiscardAbandonedGenerationsResult,
) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditGenerationAbandonedDiscarded
	entry.Outcome = "discarded"
	entry.OperationID = operationID
	for _, item := range result.Discarded {
		entry.GenerationIDs = append(entry.GenerationIDs, item.GenerationID)
		entry.ByteCount += item.EncodedBytes
	}
	if !result.Success {
		entry.Outcome = "failed"
		entry.Reason = result.Error
	}
	a.Log(entry)
}

func (a *AuditLogger) LogDeletedArchivePruneIntentDurableContext(
	ctx adminserver.SessionContext,
	operationID string,
	entries []string,
) error {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditDeletedArchivePruneIntent
	entry.Outcome = "requested"
	entry.OperationID = operationID
	entry.ArchiveEntries = append([]string(nil), entries...)
	return a.logDurable(entry)
}

func (a *AuditLogger) LogDeletedArchivePruneContext(
	ctx adminserver.SessionContext,
	operationID string,
	result adminproto.PruneDeletedArchiveResult,
) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditDeletedArchivePruned
	entry.Outcome = "pruned"
	entry.OperationID = operationID
	for _, item := range result.Pruned {
		entry.ArchiveEntries = append(entry.ArchiveEntries, item.Path)
		entry.ByteCount += item.EncodedBytes
	}
	if !result.Success {
		entry.Outcome = "failed"
		entry.Reason = result.Error
	}
	a.Log(entry)
}

func (a *AuditLogger) LogPassphraseChanged(ctx context.Context, keysMigrated, templatesMigrated, policySidecarsMigrated, sourceTokenFilesMigrated int) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditPassphraseChanged
	entry.Outcome = "changed"
	entry.Migrated = &PassphraseMigration{
		Keys: keysMigrated, Templates: templatesMigrated,
		PolicySidecars: policySidecarsMigrated, SourceTokenFiles: sourceTokenFilesMigrated,
	}
	a.Log(entry)
}

func (a *AuditLogger) LogPassphraseChangeFailed(ctx context.Context, reason string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditPassphraseChangeFailed
	entry.Outcome = "failed"
	entry.Reason = reason
	a.Log(entry)
}

// LogCosignerReferenceChangedContext records authenticated online cosigner
// reference mutations by stable Witness Key ID without placing public-key
// material in the audit log.
func (a *AuditLogger) LogCosignerReferenceChangedContext(ctx adminserver.SessionContext, action, name, componentKey string, success bool) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditCosignerReferenceChanged
	entry.Outcome = action
	if !success {
		entry.Outcome = "failed"
	}
	entry.CosignerAction, entry.CosignerName = action, name
	entry.WitnessKeyID = componentKey
	a.Log(entry)
}

// LogKeyTypeChangedContext records a command that changes the key types the
// node offers: a template installed, imported or removed, or a key type
// activated or deactivated.
func (a *AuditLogger) LogKeyTypeChangedContext(ctx adminserver.SessionContext, change adminserver.KeyTypeChange) {
	entry := sessionAuditFields(ctx)
	entry.Event = AuditKeyTypeChanged
	entry.Outcome = "succeeded"
	entry.KeyTypeAction, entry.KeyType, entry.Changed = change.Action, change.KeyType, change.Changed
	if !change.Success {
		entry.Outcome = "failed"
		entry.ResultCode, entry.Reason = change.Code, change.Error
	}
	a.Log(entry)
}

// LogKeyExported records recovery-material release attempts, never the material.
func (a *AuditLogger) LogKeyExported(ctx context.Context, address, keyType, outcome string) {
	entry := contextAuditFields(ctx)
	entry.Event = AuditKeyExported
	entry.Outcome = outcome
	entry.TxnAuth = address
	entry.KeyType = keyType
	a.Log(entry)
}
