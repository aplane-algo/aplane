// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminproto

import (
	"fmt"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// KeyInfo is the admin-domain view of a key listed over the admin protocol.
type KeyInfo struct {
	Address string
	KeyType string
	// Label and GeneratedBy are the key's recorded provenance.
	Label                    string
	GeneratedBy              string
	TemplateProvenanceStatus string
	TemplateProvenanceNote   string
}

// AdminSettings is the admin-domain view of current admin settings.
type AdminSettings struct {
	UserAutoApprove      bool
	LockOnDisconnect     bool
	PassphraseTimeout    string
	PassphraseMethod     string
	NodeRole             string
	SSHListenAddress     string
	SSHPort              int
	SSHFingerprint       string
	SSHClients           int
	SignerPort           int
	TEALCompileNet       string
	EndpointAdvertiseURL string
	EndpointDisplayURL   string
	Theme                string
	// These restrict new accounts of the per-key types, the plain hosts
	// (aplane.falcon1024.v1, aplane.ed25519.v1, aplane.slhdsa128s.v1,
	// aplane.leansphincs-beta.v1), only.
	RequireContained bool
	RequireCosigner  bool
	// AgentChanges is how an enrolled agent's changes take effect: review
	// or direct.
	AgentChanges string
	// UnsavedSettings are the settings whose value in effect is ahead of
	// identities/default/config.yaml: a restrictive value whose save did not
	// complete. A restart loads the saved value.
	UnsavedSettings []string
}

const (
	AdminSettingUserAutoApprove   = "user_auto_approve"
	AdminSettingRequireContained  = "require_contained"
	AdminSettingRequireCosigner   = "require_cosigner"
	AdminSettingLockOnDisconnect  = "lock_on_disconnect"
	AdminSettingPassphraseTimeout = "passphrase_timeout"
	AdminSettingTheme             = "theme"
	AdminSettingAgentChanges      = "agent_changes"
)

// The agent_changes values: an enrolled agent's changes are filed for the
// operator's review, or take effect at once.
const (
	AgentChangesReview = "review"
	AgentChangesDirect = "direct"
)

// SignerLockedNotification is the admin-domain notification emitted when the signer locks.
type SignerLockedNotification struct {
	Reason string
}

// KeysChangedNotification is the admin-domain notification emitted when key inventory changes.
type KeysChangedNotification struct {
	KeyCount int
}

// EnrollmentChangedNotification is the admin-domain notification emitted when
// the enrollment queue or the enrolled-client registry changes. Reason is one
// of the protocol.EnrollmentChange* values; Fingerprint names the key
// concerned and is empty when every key was revoked.
type EnrollmentChangedNotification struct {
	Reason      string
	Fingerprint string
}

// EnrollmentKey is an aplane key an agent's enrollment gives it management
// of: a key on the node whose generated_by records the agent.
type EnrollmentKey struct {
	Selector string
	KeyType  string
	Label    string
}

// EnrollmentDelegation is what approving an enrollment request gives the
// key: the aplane keys it will manage, at most 64 listed in selector order
// and the rest counted, under the node's agent_changes mode, which
// ModeAndKeysDigest confirms with them. An agent's approval always
// carries the mode and the digest, an agent that no key records included,
// since it enrolls the agent under the mode. A client's approval gives
// nothing and is the zero value. AgentChangesUnsaved says, in a request's
// listing, that the mode is in effect but not saved: the approval is
// refused until it is saved.
type EnrollmentDelegation struct {
	Delegated           []EnrollmentKey
	DelegatedOmitted    int
	AgentChanges        string
	AgentChangesUnsaved bool
	DelegationDigest    string
}

// ApproveEnrollmentRequest enrolls the key of a waiting enrollment request
// in Role, which must be the role the request asks for. ShownLabel is the
// request's label as the operator was shown it, empty for none, and must be
// the one the request carries now. Label, when set, replaces the label the
// key asked for. DelegationDigest confirms what the
// approval gives, as the request's listing reported it: required for an
// agent, whose approval gives it the mode with any keys, and empty for a
// client.
type ApproveEnrollmentRequest struct {
	Fingerprint      string
	Role             auth.Role
	ShownLabel       string
	Label            string
	DelegationDigest string
}

// ApproveEnrollmentResult is what an approval did: the label recorded and
// what the approval gives. A refusal for what it gives carries the
// delegation it would give and the digest that confirms it. Waiting is set
// only on a refusal for the request's label.
type ApproveEnrollmentResult struct {
	Label   string
	Waiting *WaitingEnrollment
	EnrollmentDelegation
}

// WaitingEnrollment is what the key itself sent with its waiting request,
// as it stands now: asking again replaces all of it.
type WaitingEnrollment struct {
	Label       string
	RemoteAddr  string
	RequestedAt time.Time
}

// BackupIdentityRequest is the admin-domain request to create a signer-managed
// backup archive for the currently bound identity.
type BackupIdentityRequest struct {
	ExportPassphrase []byte
	Addresses        []string
}

// BackupIdentityResult is the admin-domain result of backup creation.
type BackupIdentityResult struct {
	Success         bool
	ArchivePath     string
	ArchiveChecksum string
	ArchiveSize     int64
	KeyCount        int
	Addresses       []string
	Verified        bool
	Warning         string
	Code            string
	Error           string
}

type BackupInfo struct {
	FileName  string
	CreatedAt int64
	Size      int64
	Checksum  string
}

type ListBackupsResult struct {
	Backups []BackupInfo
	Code    string
	Error   string
}

type DeleteBackupRequest struct {
	ArchivePath string
}

type DeleteBackupResult struct {
	Success bool
	Code    string
	Error   string
}

const (
	BackupTransferChunkBytes = 256 * 1024
	// MaxBackupImportBytes bounds daemon-owned incomplete backup uploads.
	// Signer backups contain credential records rather than arbitrary user data;
	// one GiB leaves ample operational headroom while bounding disk exhaustion.
	MaxBackupImportBytes int64 = 1 << 30
)

type BeginBackupImportRequest struct {
	FileName string
}

type BeginBackupImportResult struct {
	Success  bool
	UploadID string
	Code     string
	Error    string
}

type AppendBackupImportRequest struct {
	UploadID string
	Offset   int64
	Data     []byte
}

type AppendBackupImportResult struct {
	Success    bool
	NextOffset int64
	Code       string
	Error      string
}

type CommitBackupImportRequest struct {
	UploadID         string
	FileName         string
	ExpectedSize     int64
	ExpectedSHA256   string
	ExportPassphrase []byte
}

type CommitBackupImportResult struct {
	Success bool
	Backup  BackupInfo
	Warning string
	// Skipped lists the archived credentials a restore of the imported
	// archive would skip, with the reason; they do not block the import.
	Skipped []RestoreSkipped
	// SkippedOmitted counts the skipped credentials left out of Skipped.
	SkippedOmitted int
	Code           string
	Error          string
}

type AbortBackupImportRequest struct {
	UploadID string
}

type AbortBackupImportResult struct {
	Success bool
	Code    string
	Error   string
}

type ReadBackupChunkRequest struct {
	FileName string
	Offset   int64
}

type ReadBackupChunkResult struct {
	Success  bool
	FileName string
	Offset   int64
	Data     []byte
	EOF      bool
	Code     string
	Error    string
}

type ChangeStorePassphraseRequest struct {
	CurrentPassphrase []byte
	NewPassphrase     []byte
}

type ChangeStorePassphraseResult struct {
	Success                bool
	KeysMigrated           int
	TemplatesMigrated      int
	PolicySidecarsMigrated int
	// SourceTokenFilesMigrated counts the active and archived source token
	// files re-encrypted under the new term.
	SourceTokenFilesMigrated int
	PriorGenerations         int
	HelperWarning            string
	RootCommitted            bool
	Code                     string
	Error                    string
}

// RestoreKeyInfo is an archived credential the restore would admit.
type RestoreKeyInfo struct {
	StageHint      *uint64
	StageHintRound *uint64
	Address        string
	KeyType        string
	AlreadyExists  bool
	HasPolicy      bool
	// SourceTokens names the sources the archive carries a token for under
	// this cosigner key, never a token. A preview lists the names of at
	// most 4,096 tokens across its keys, so it fits one admin frame;
	// SourceTokensOmitted counts this key's names it left out.
	SourceTokens        []string
	SourceTokensOmitted int
	// Label is the archived key's label. LabelHeldBy names another key that
	// holds it, on the node or in the archive, and LabelHeldByOmitted counts
	// the rest; see backup.RestorePreview.MarkLabelHolders.
	Label              string
	LabelHeldBy        string
	LabelHeldByOmitted int
	// DelegatesTo is the fingerprint of the agent enrolled on the node that
	// restoring this key gives management of it to, empty when it gives
	// none.
	DelegatesTo string
}

type PreviewRestoreRequest struct {
	ArchivePath      string
	ExportPassphrase []byte
}

type RestorePreviewResult struct {
	ArchivePath      string
	ArchiveCreatedAt int64
	// AgentChanges is the node's agent_changes mode, which a restore that
	// gives keys to agents confirms with them (DelegationDigest).
	// AgentChangesUnsaved says the mode is in effect but not saved, so such
	// a restore is refused (agent_changes_unsaved) until it is.
	AgentChanges        string
	AgentChangesUnsaved bool
	Keys                []RestoreKeyInfo
	Skipped             []RestoreSkipped
	SkippedOmitted      int
	Code                string
	Error               string
}

// RestoreCredential identifies one complete managed credential selected from
// an authenticated credential backup.
type RestoreCredential struct {
	Selector string
	Category string
	KeyType  string
}

// RestoreConflict reports a destination credential that differs from the
// incoming canonical plaintext or cannot be decoded for comparison.
type RestoreConflict struct {
	Selector       string
	Category       string
	KeyType        string
	ExistingSHA256 string
	Reason         string
}

// RestoreSkipped is an archived credential a restore leaves out because the
// node cannot admit it, with the reason. Its archived policy is left out
// with it. A result lists at most 64, each with its selector and reason
// bounded, so it fits one admin frame whatever the archive holds; the
// result counts the ones it leaves out.
type RestoreSkipped struct {
	Selector string
	Reason   string
}

// RestoreBackupRequest performs one direct, generational credential restore.
// OperationID is supplied by the protocol boundary for durable audit and
// generation-manifest correlation.
type RestoreBackupRequest struct {
	OperationID      string
	ArchivePath      string
	Addresses        []string
	ExportPassphrase []byte
	ReplaceExisting  bool
	// DelegationDigest is DelegationDigest of the delegations and
	// agent_changes mode the operator confirmed for this selection, from
	// its preview; empty when the restore is expected to give no key to an
	// agent.
	DelegationDigest string
}

// RestoreBackupResult describes one direct credential restore transaction.
type RestoreBackupResult struct {
	Success       bool
	OperationID   string
	ArchiveSHA256 string
	GenerationID  string
	// CommitUncertain is process-local audit metadata. It is set when the
	// store-root replacement may have landed but could not be confirmed
	// (genstore.RootCommitUncertain), and is deliberately not projected onto
	// the admin protocol.
	CommitUncertain bool
	// Restored, Identical and Conflicts each list at most 64, and the
	// matching omitted count says how many more there are.
	Restored         []RestoreCredential
	RestoredOmitted  int
	Identical        []RestoreCredential
	IdenticalOmitted int
	Conflicts        []RestoreConflict
	ConflictsOmitted int
	// Skipped lists the archived credentials the restore left out, or, on
	// a refusal for what it would skip, the ones it would have; it lists at
	// most 64, and SkippedOmitted counts the rest.
	Skipped        []RestoreSkipped
	SkippedOmitted int
	// PoliciesRestored lists the keys whose archived policy document was
	// installed, and SourceTokensRestored those whose archived source
	// tokens were.
	PoliciesRestored     []string
	SourceTokensRestored []string
	// Delegated lists the keys the restore gives to enrolled agents: given
	// on success and on recovery_blocked, perhaps given on
	// restore_rollback_failed, and not given on any other refusal. It lists
	// at most 64, and DelegatedOmitted counts the rest.
	Delegated        []Delegation
	DelegatedOmitted int
	KeyCount         int
	Code             string
	Error            string
}

// RollbackRestoreRequest identifies an authenticated request to reconstruct
// the sealed parent of the latest clean credential restore.
type RollbackRestoreRequest struct {
	OperationID string
	// DelegationDigest confirms the keys the rollback gives to enrolled
	// agents, and the agent_changes mode, as its restore_delegation_mismatch
	// refusal reported them; empty when it gives none.
	DelegationDigest string
}

type RollbackRestoreResult struct {
	Success      bool
	OperationID  string
	GenerationID string
	KeyCount     int
	// CommitUncertain is process-local audit metadata: the rollback's root
	// commit may have landed but could not be confirmed
	// (genstore.RootCommitUncertain). It is not projected onto the admin
	// protocol.
	CommitUncertain bool
	// Delegated lists the keys the rollback gives to enrolled agents, as a
	// restore's result does. On a restore_delegation_mismatch refusal,
	// AgentChanges is the mode in force and DelegationDigest the digest
	// that confirms both, for the operator to send back. On that refusal
	// and on agent_changes_unsaved, AgentChangesUnsaved says the mode is in
	// effect but not saved, so the rollback is refused until it is.
	Delegated           []Delegation
	DelegatedOmitted    int
	AgentChanges        string
	AgentChangesUnsaved bool
	DelegationDigest    string
	Code                string
	Error               string
}

type ReconcileStoreResult struct {
	Success      bool
	GenerationID string
	KeyCount     int
	State        string
	Code         string
	Error        string
}

// CosignerReferenceInfo is the admin-domain projection of a stored public
// cosigner reference. It never contains private witness material.
type CosignerReferenceInfo struct {
	Schema       string
	Name         string
	ComponentKey string
	KeyType      string
	PublicKeyHex string
	ImportedAt   string
}

// InvalidCosignerReference is a file in the reference directory that is not a
// valid reference. Removable says whether removing the reference named Name
// clears it; any other one has to be deleted by hand.
type InvalidCosignerReference struct {
	Path      string
	Name      string
	Reason    string
	Removable bool
}

type ListCosignerReferencesResult struct {
	References []CosignerReferenceInfo
	Invalid    []InvalidCosignerReference
	Code       string
	Error      string
}

type GetCosignerReferenceRequest struct {
	Name string
}

type GetCosignerReferenceResult struct {
	Success   bool
	Reference CosignerReferenceInfo
	Code      string
	Error     string
}

type ImportCosignerReferenceRequest struct {
	Name         string
	EnvelopeJSON string
}

type ImportCosignerReferenceResult struct {
	Success   bool
	Reference CosignerReferenceInfo
	Code      string
	Error     string
}

type RemoveCosignerReferenceRequest struct {
	Name string
}

type RemoveCosignerReferenceResult struct {
	Success      bool
	Name         string
	ComponentKey string
	Removed      bool
	Path         string // the file removed, when Removed
	Code         string
	Error        string
}

type ExportCosignerPublicRequest struct {
	WitnessKeyID string
}

type ExportCosignerPublicResult struct {
	Success      bool
	WitnessKeyID string
	EnvelopeJSON string
	Code         string
	Error        string
}

type GenerationInventory struct {
	Current                string
	SealedPriors           []string
	Quarantined            []QuarantinedGenerationInfo
	PendingStaging         []string
	RetainedUnsealedParent string
	Code                   string
	Error                  string
}

type QuarantinedGenerationInfo struct {
	GenerationID         string
	ParentID             string
	ManifestSHA256       string
	LiveInventorySHA256  string
	AtMintInventoryMatch bool
	EntryCount           int
	EncodedBytes         int64
	TermVerified         int
	TermUnavailable      int
	TermFailed           int
}

type PruneGenerationQuarantineRequest struct {
	GenerationIDs []string
}

type PrunedQuarantinedGeneration struct {
	GenerationID  string
	EncodedBytes  int64
	AlreadyAbsent bool
}

type PruneGenerationQuarantineResult struct {
	Success bool
	Pruned  []PrunedQuarantinedGeneration
	Code    string
	Error   string
}

type DiscardAbandonedGenerationsRequest struct {
	GenerationIDs []string
}

type DiscardAbandonedGenerationsResult struct {
	Success   bool
	Discarded []PrunedQuarantinedGeneration
	Code      string
	Error     string
}

type DeletedArchiveInventory struct {
	Entries      []DeletedArchiveEntry
	EntryCount   int
	EncodedBytes int64
	Warning      bool
	Code         string
	Error        string
}

type DeletedArchiveEntry struct {
	Path         string
	EncodedBytes int64
}

type PruneDeletedArchiveRequest struct {
	Entries []string
}

type PrunedDeletedArchiveEntry struct {
	Path          string
	EncodedBytes  int64
	AlreadyAbsent bool
}

type PruneDeletedArchiveResult struct {
	Success bool
	Pruned  []PrunedDeletedArchiveEntry
	Code    string
	Error   string
}

// UpdateAdminSettingRequest is the admin-domain request to change one setting.
type UpdateAdminSettingRequest struct {
	OperationID string
	Key         string
	Value       string
}

// SettingSaveError is a setting update whose save failed after its value was
// accepted. InEffect reports whether the value is in effect anyway (a
// restrictive value published before the save, which a restart reverts) or
// nothing changed. A request refused before any save is not one.
type SettingSaveError struct {
	Key, Value string
	InEffect   bool
	Err        error
}

func (e *SettingSaveError) Error() string {
	if e.InEffect {
		return fmt.Sprintf("%s is set to %s and in effect now, but it was not saved, so a restart loads the old value: %v", e.Key, e.Value, e.Err)
	}
	return fmt.Sprintf("failed to save config.yaml; %s is unchanged: %v", e.Key, e.Err)
}

func (e *SettingSaveError) Unwrap() error { return e.Err }

// PolicyDocument is one policy document's exact bytes in a check or apply
// request. Key is "default" for the node default, or the selector of the key
// the document governs (an address on a signer node, a Witness Key ID on a
// cosigner node).
type PolicyDocument struct {
	Key      string
	Document string
}

// PolicyDocumentInfo describes one stored policy document without its bytes.
type PolicyDocumentInfo struct {
	Key          string
	SHA256       string
	Size         int
	SignedAtUnix int64
}

// PolicyDocumentResult is one stored policy document's exact bytes.
type PolicyDocumentResult struct {
	Success      bool
	Key          string
	Document     string
	SHA256       string
	SignedAtUnix int64
	Code         string
	Error        string
}

// Key policy coverage states.
const (
	// PolicyKeyOwn: the node holds the key and it has a policy of its own.
	PolicyKeyOwn = "own"
	// PolicyKeyDefault: the node holds the key and it follows the node default.
	PolicyKeyDefault = "default"
	// PolicyKeyNotHeld: a document exists for a key the node does not hold.
	PolicyKeyNotHeld = "key_not_held"
)

// PolicyKeyStatus reports one key's policy coverage.
type PolicyKeyStatus struct {
	Key    string
	Status string
}

// PolicyProblem is one validation problem located by document key and JSON
// Pointer.
type PolicyProblem struct {
	Key     string
	Pointer string
	Message string
}

// PolicyView summarizes the node's active policy: each document without its
// bytes (the default first), each held key's coverage, and the set digest
// that apply uses as its concurrency base.
type PolicyView struct {
	Success         bool
	NodeRole        string
	Documents       []PolicyDocumentInfo
	Keys            []PolicyKeyStatus
	PolicySetSHA256 string
	GenerationID    string
	Code            string
	Error           string
}

// Wire projects the view onto the admin protocol's policy message.
func (v PolicyView) Wire(id string) protocol.PolicyMessage {
	msg := protocol.PolicyMessage{
		BaseMessage:     protocol.BaseMessage{Type: protocol.MsgTypePolicy, ID: id},
		Success:         v.Success,
		NodeRole:        v.NodeRole,
		PolicySetSHA256: v.PolicySetSHA256,
		GenerationID:    v.GenerationID,
		Code:            v.Code,
		Error:           v.Error,
	}
	for _, doc := range v.Documents {
		msg.Documents = append(msg.Documents, protocol.PolicyDocumentInfoWire{
			Key: doc.Key, SHA256: doc.SHA256, Size: doc.Size, SignedAtUnix: doc.SignedAtUnix,
		})
	}
	for _, key := range v.Keys {
		msg.Keys = append(msg.Keys, protocol.PolicyKeyStatusWire{Key: key.Key, Status: key.Status})
	}
	return msg
}

// CheckPolicyRequest validates candidate documents without writing. Remove
// lists keys whose own documents the candidate change would delete.
// SourceTokensReadable is set by the server, never sent: the requesting
// session may read source token names (policy.update), so the check may warn
// of a missing token. Without it no token name, and no missing-token
// warning, is given.
type CheckPolicyRequest struct {
	Documents            []PolicyDocument
	Remove               []string
	SourceTokensReadable bool
}

// CheckPolicyResult reports validation problems; Valid means no errors.
type CheckPolicyResult struct {
	Success  bool
	Valid    bool
	Errors   []PolicyProblem
	Warnings []PolicyProblem
	Code     string
	Error    string
}

// ApplyPolicyRequest replaces policy documents in one generation commit.
type ApplyPolicyRequest struct {
	Documents               []PolicyDocument
	Remove                  []string
	ExpectedPolicySetSHA256 string
	// ExpectedSnapshotSHA256 is the composite snapshot (policy set plus
	// context) the change was reviewed against; the commit is refused if the
	// documents, the ASA set or the network mapping moved since.
	ExpectedSnapshotSHA256 string
	// OperationID, when set, is the operation identity the commit records in
	// the generation it mints: an approved change sets its own, so an
	// interrupted application can be resolved from the generations. Empty
	// records "policy-" and the generation ID. No admin request sets it.
	OperationID string
}

// ApplyPolicyResult reports an apply; Policy is the new active policy.
type ApplyPolicyResult struct {
	Success         bool
	Errors          []PolicyProblem
	Policy          *PolicyView
	CommitUncertain bool
	Code            string
	Error           string
	// Audit evidence, captured where the commit ran under the store mutation
	// lock; it is not sent on the wire. Changed reports a successful apply
	// that minted a generation (false for one that changed nothing).
	// GenerationID is the generation minted, also when the commit is
	// uncertain. BasePolicySetSHA256 is the verified set the change applied
	// to and PolicySetSHA256 the set it leaves, when known.
	Changed             bool
	GenerationID        string
	BasePolicySetSHA256 string
	PolicySetSHA256     string
}

// PrepareGenerateKeyRequest asks what a generation request would create.
type PrepareGenerateKeyRequest struct {
	KeyType    string
	Parameters map[string]string
	Label      string
}

// PreparedHostBounds is what a prepared bounded host enforces on a spend.
type PreparedHostBounds struct {
	SpendEffects []string
	// MaxFee is nil for a bounded3 account with no transfer ceiling.
	MaxFee *uint64
	// KeyregMaxFee is a bounded3 account's key registration ceiling, nil
	// for none.
	KeyregMaxFee *uint64
	Layer3Policy string
	// RecipientsParameter names the creation parameter holding the recipient
	// list Layer3Policy enforces; empty with such a policy when that can't
	// be told.
	RecipientsParameter string
}

// PreparedHostProfile is the signing contract of a host account, one
// prepared for review or one the node holds.
type PreparedHostProfile struct {
	Rekey            string
	RekeyList        bool
	CosignerRequired bool
	// CosignerKeyType is the cosigner's key type, when the account has one.
	CosignerKeyType string
	// CosignerRequiredOn lists the host paths guarded by the cosigner.
	CosignerRequiredOn []string
	// Bounds is nil for a plain host.
	Bounds *PreparedHostBounds
}

// PrepareGenerateKeyResult describes the account a request would create. It has
// no address, because the spending key does not exist yet.
type PrepareGenerateKeyResult struct {
	Success           bool
	KeyType           string
	BaseKeyType       string
	Parameters        map[string]string
	Fingerprint       string
	ReviewFingerprint string
	BoundaryDigest    string
	Host              *PreparedHostProfile
	CosignerKeyID     string
	Warnings          []string
	Code              string
	Error             string
}

// GenerateKeyRequest is the admin-domain request to generate a key.
// The Expected fields are optional and come from a prepared review.
type GenerateKeyRequest struct {
	KeyType string
	Label   string
	// Principal is the principal ID the session authenticated, which the
	// key records as generated_by. The server sets it from its own identity,
	// never from the request.
	Principal              string
	Parameters             map[string]string
	ExpectedFingerprint    string
	ExpectedBoundaryDigest string
}

// GenerateKeyResult is the admin-domain result of key generation.
//
// Recovery material is intentionally absent from generation results. Native
// recovery phrases cross the admin boundary only through explicit ExportKey.
type GenerateKeyResult struct {
	Success    bool
	Address    string
	KeyType    string
	Parameters map[string]string
	// Warnings are the signer's notes about the account it created. One can
	// differ from the review's when the signer's keys changed in between.
	Warnings []string
	Code     string
	Error    string
}

// DeleteKeyRequest is the admin-domain request to delete a key.
type DeleteKeyRequest struct {
	Address string
}

// DeleteKeyResult is the admin-domain result of key deletion.
type DeleteKeyResult struct {
	Success bool
	Code    string
	Error   string
}

// Actions of RotatingRecoverRequest.
const (
	RotatingRecoverActionStart  = "start"
	RotatingRecoverActionCancel = "cancel"
)

// RotatingRecoverRequest starts or cancels an operator's recovery grant for a
// rotating account. Start derives from the stage table's edge until the
// authorizer appears, or, with a hint, probes the hinted stage and its
// neighbours within Window and then fills the table up to the stage it
// found. The grant ends when the stage is found, MaxStages derivations are
// spent, TimeoutSeconds of derivation time pass, or it is cancelled.
type RotatingRecoverRequest struct {
	Account string
	// Action is RotatingRecoverActionStart or RotatingRecoverActionCancel.
	Action string
	// Stage is the hint: the stage the operator believes is live. Optional.
	Stage *uint64
	// Window is how many stages on each side of the hint to probe (default
	// 64, at most 4096). Ignored without a hint.
	Window uint64
	// MaxStages is the grant's derivation budget (default 4096).
	MaxStages uint64
	// TimeoutSeconds caps the grant's derivation time (default 300).
	TimeoutSeconds int64
}

// Validate checks the request's shape.
func (r RotatingRecoverRequest) Validate() error {
	if r.Account == "" {
		return fmt.Errorf("account is required")
	}
	switch r.Action {
	case RotatingRecoverActionStart, RotatingRecoverActionCancel:
	default:
		return fmt.Errorf("action must be %q or %q", RotatingRecoverActionStart, RotatingRecoverActionCancel)
	}
	if r.TimeoutSeconds < 0 {
		return fmt.Errorf("timeout_seconds must not be negative")
	}
	return nil
}

// RotatingRecoverResponse reports the grant started or cancelled and the
// account's recovery status after the request.
type RotatingRecoverResponse struct {
	Account string
	Action  string
	// GrantID is the grant started, or the one cancelled; 0 on a cancel
	// that found nothing to cancel.
	GrantID  uint64
	Recovery signerapi.RotatingRecoveryStatus
}

// RotatingRecoverResult is a rotating recovery request's outcome: the
// signer's response, or a refusal's code and message.
type RotatingRecoverResult struct {
	Success  bool
	Response RotatingRecoverResponse
	Code     string
	Error    string
}

// ImportKeyRequest is the admin-domain request to import a key. The caller
// owns Mnemonic and zeroes it once ImportKey returns; the service keeps no
// reference to it.
type ImportKeyRequest struct {
	KeyType    string
	Mnemonic   []byte
	Parameters map[string]string
	Label      string
	// Principal is as for GenerateKeyRequest.
	Principal string
}

// ImportKeyResult is the admin-domain result of key import.
type ImportKeyResult struct {
	Success bool
	Address string
	KeyType string
	Code    string
	Error   string
}

// GetKeyDetailsRequest is the admin-domain request for detailed key info.
type GetKeyDetailsRequest struct {
	Address string
}

// GetKeyDetailsResult is the admin-domain response for detailed key info.
type GetKeyDetailsResult struct {
	Success                  bool
	Address                  string
	KeyType                  string
	PublicKeyHex             string
	Parameters               map[string]string
	DisplayTEAL              string
	TemplateProvenanceStatus string
	TemplateProvenanceNote   string
	PolicyLabel              string
	// RecipientsParameter names the parameter holding the recipient list the
	// program enforces, when it has one that can be told.
	RecipientsParameter string
	Code                string
	Error               string
}

type LibraryTemplateInfo struct {
	KeyType      string
	TemplateType string
	DisplayName  string
	Description  string
	SourcePath   string
	FileName     string
	Parameters   []signerapi.CreationParamInfo
	RuntimeArgs  []signerapi.RuntimeArgInfo
	Installed    bool
	Enabled      bool
	Conflict     string
	Invalid      string
	// Deprecated marks a key type new accounts should not use.
	Deprecated bool
}

type ListLibraryTemplatesResult struct {
	Templates []LibraryTemplateInfo
	Code      string
	Error     string
}

type InstallLibraryTemplateRequest struct {
	KeyType      string
	TemplateType string
}

type InstallLibraryTemplateResult struct {
	Success       bool
	KeyType       string
	TemplateType  string
	AlreadyExists bool
	Code          string
	Error         string
}

type InstalledTemplateInfo struct {
	KeyType      string
	TemplateType string
	Size         int64
	Enabled      bool
}

type ListInstalledTemplatesResult struct {
	Templates []InstalledTemplateInfo
	Code      string
	Error     string
}

type ShowInstalledTemplateRequest struct {
	KeyType string
}

type ShowInstalledTemplateResult struct {
	Success      bool
	KeyType      string
	TemplateType string
	TemplateYAML []byte
	Code         string
	Error        string
}

type ShowLibraryTemplateRequest struct {
	KeyType      string
	TemplateType string
}

type ShowLibraryTemplateResult struct {
	Success       bool
	KeyType       string
	TemplateType  string
	SourcePath    string
	SourceSHA256  string
	SourceModTime int64
	TemplateYAML  []byte
	Code          string
	Error         string
}

type ImportInstalledTemplateRequest struct {
	TemplateYAML []byte
}

type ImportInstalledTemplateResult struct {
	Success       bool
	KeyType       string
	TemplateType  string
	AlreadyExists bool
	Code          string
	Error         string
}

type RemoveInstalledTemplateRequest struct {
	KeyType string
}

type RemoveInstalledTemplateResult struct {
	Success      bool
	KeyType      string
	TemplateType string
	Removed      bool
	Code         string
	Error        string
}

type ActivateKeyTypeRequest struct {
	KeyType string
}

type ActivateKeyTypeResult struct {
	Success       bool
	KeyType       string
	AlreadyExists bool
	Code          string
	Error         string
}

type DeactivateKeyTypeRequest struct {
	KeyType string
}

type DeactivateKeyTypeResult struct {
	Success bool
	KeyType string
	Removed bool
	Code    string
	Error   string
}

type ListKeyTypesResult struct {
	KeyTypes []signerapi.KeyTypeInfo
	Code     string
	Error    string
}

// ASAInfo is one asset of a node's effective ASA set.
type ASAInfo struct {
	// Network is the token that names the asset's chain on this node now,
	// empty when no token does (the entry is inactive).
	Network     string
	GenesisHash string
	AssetID     uint64
	Name        string
	UnitName    string
	Decimals    uint64
	// Origin is "builtin" or "operator".
	Origin string
	// Shadowed marks an operator entry a later release made built-in; the
	// built-in entry is the one used.
	Shadowed bool
	// Operator entries only.
	Creator               string
	ConfirmedAt           string
	NetworkAtConfirmation string
}

type ListASASetResult struct {
	Assets []ASAInfo
	Code   string
	Error  string
}

// ASAObservation is what the node's own algod reports for an asset, shown to
// the operator for confirmation. The manager, reserve, freeze and clawback
// addresses can change after confirmation and are not stored.
type ASAObservation struct {
	Network       string
	GenesisHash   string
	AssetID       uint64
	Name          string
	UnitName      string
	Decimals      uint64
	Total         uint64
	DefaultFrozen bool
	URL           string
	Creator       string
	Manager       string
	Reserve       string
	Freeze        string
	Clawback      string
}

type LookupASARequest struct {
	Network string
	AssetID uint64
}

type LookupASAResult struct {
	Success bool
	Asset   ASAObservation
	Code    string
	Error   string
}

// AddASARequest carries the observation the operator confirmed. The node
// looks the asset up again and adds it only if every value still matches.
type AddASARequest struct {
	Confirmed ASAObservation
}

type AddASAResult struct {
	Success         bool
	Asset           ASAInfo
	GenerationID    string
	CommitUncertain bool
	Code            string
	Error           string
}

// RemoveASARequest names an operator entry by network token and ID, or, for
// an inactive entry whose token now names another chain, by genesis hash and
// ID.
type RemoveASARequest struct {
	Network     string
	GenesisHash string
	AssetID     uint64
}

// ASAReference is a stored document's explicit reference to an asset.
type ASAReference struct {
	Document string
	Pointer  string
}

type RemoveASAResult struct {
	Success         bool
	GenerationID    string
	CommitUncertain bool
	// GenesisHash is the chain the entry was resolved to, from the network
	// or the given genesis hash, once resolved; audit evidence, not sent on
	// the wire.
	GenesisHash string
	// Blocking lists the references that keep the entry from being removed,
	// and BlockingOmitted how many more there are beyond the reported ones.
	Blocking        []ASAReference
	BlockingOmitted int
	Code            string
	Error           string
}

// SetSourceTokenRequest sets Source's token for a cosigner policy selector,
// bound to Binding, the lowercase hex of the destination the operator
// confirmed. The service copies Token; the caller zeroes it.
type SetSourceTokenRequest struct {
	Selector string
	Source   string
	Binding  string
	Token    []byte
}

// RemoveSourceTokenRequest removes Source's token from a selector.
type RemoveSourceTokenRequest struct {
	Selector string
	Source   string
}

// SourceTokenChangeResult is the result of a token set or remove: the
// selector's tokens after the change, without values.
type SourceTokenChangeResult struct {
	Success  bool
	Selector string
	Source   string
	Tokens   []SourceTokenInfo
	Code     string
	Error    string
}

// ListSourceTokensRequest names one selector, or none for every selector
// that has a token or needs one. After pages a listing of every selector: it
// lists the selectors that come after it.
type ListSourceTokensRequest struct {
	Selector string
	After    string
}

// ListSourceTokensResult lists token names. Omitted counts the selectors a
// listing of every selector left out.
type ListSourceTokensResult struct {
	Success   bool
	Selectors []SourceTokenSelector
	Omitted   int
	Code      string
	Error     string
}

// SourceTokenSelector is one selector's tokens. Policy is
// SourceTokenPolicyOwn or SourceTokenPolicyDefault, and Sources names the
// sources of the selector's own document.
type SourceTokenSelector struct {
	Selector string
	Policy   string
	Sources  []string
	Tokens   []SourceTokenInfo
}

// Source token states and selector policies: the wire values, named here for
// the services that produce them.
const (
	SourceTokenInUse          = protocol.SourceTokenInUse
	SourceTokenBoundElsewhere = protocol.SourceTokenBoundElsewhere
	SourceTokenUnused         = protocol.SourceTokenUnused
	SourceTokenNeeded         = protocol.SourceTokenNeeded
	SourceTokenPolicyOwn      = protocol.SourceTokenPolicyOwn
	SourceTokenPolicyDefault  = protocol.SourceTokenPolicyDefault
)

// SourceTokenInfo is one token, or one a source needs, without its value.
// SetAt is zero and Binding empty for a needed one. State is
// SourceTokenInUse, SourceTokenBoundElsewhere, SourceTokenUnused or
// SourceTokenNeeded. Destination is where the selector's document sends the
// source's token, nil when no source of it takes one by this name.
type SourceTokenInfo struct {
	Source      string
	SetAt       time.Time
	Binding     string
	State       string
	Destination *SourceTokenDestination
}

// SourceTokenDestination is where a source sends its token, and the binding
// of the four: protocol.SourceTokenDestination.
type SourceTokenDestination struct {
	BaseURL string
	TLSPins []string
	Header  string
	Prefix  string
	Binding string
}

// PolicyNetwork is one network token and the chain it names on the node.
type PolicyNetwork struct {
	Network     string
	GenesisHash string
}

// PolicyContextView is the node's policy context with its digests: what an
// export carries and what an apply checks it still matches. PolicySetSHA256
// and SnapshotSHA256 are read with the context, so the three agree.
type PolicyContextView struct {
	Success         bool
	NodeRole        string
	RulesVersion    int
	Networks        []PolicyNetwork
	Assets          []ASAInfo
	ContextSHA256   string
	PolicySetSHA256 string
	SnapshotSHA256  string
	Code            string
	Error           string
}

// GetPolicyDocumentRequest names one active document. A non-empty
// ExpectedSnapshotSHA256 refuses the read if the node's policy or context
// changed since that snapshot, so a multi-document read is coherent.
type GetPolicyDocumentRequest struct {
	Key                    string
	ExpectedSnapshotSHA256 string
}

// GoverningPolicyDocumentResult is the document that governs one key:
// Source is PolicyKeyOwn for its own document, PolicyKeyDefault for the node
// default. SnapshotSHA256 is the snapshot it was read at.
type GoverningPolicyDocumentResult struct {
	PolicyDocumentResult
	Source         string
	SnapshotSHA256 string
}

// ExportKeyRequest requires fresh authentication even on an unlocked session.
type ExportKeyRequest struct {
	Address    string
	Passphrase []byte
}

// ExportDelivery sends a successful export result. The service calls it while
// still holding the key for use, so a lock cannot complete mid-release and the
// audit records whether delivery succeeded. It must not retain Mnemonic.
type ExportDelivery func(ExportKeyResult) error

// ExportKeyResult carries recovery material only into ExportDelivery; results
// returned by the service never hold it.
type ExportKeyResult struct {
	Success   bool
	Address   string
	KeyType   string
	Mnemonic  []byte
	WordCount int
	Code      string
	Error     string
}

// PolicyPresetInfo describes one of a node's own policy presets. Valid is
// false for a preset that no longer decodes for the node, with Problem
// saying why; Summary is its document's description.
type PolicyPresetInfo struct {
	Name    string
	Summary string
	SHA256  string
	Size    int
	Valid   bool
	Problem string
}

type ListPolicyPresetsResult struct {
	Success bool
	Presets []PolicyPresetInfo
	Code    string
	Error   string
}

type GetPolicyPresetRequest struct {
	Name string
}

type GetPolicyPresetResult struct {
	Success bool
	Info    PolicyPresetInfo
	// Document is the preset's document, compact JSON.
	Document string
	Code     string
	Error    string
}

// SavePolicyPresetRequest saves Document as the preset Name: a new preset
// when ExpectedSHA256 is empty, or a replacement for the one whose document
// it names.
type SavePolicyPresetRequest struct {
	Name           string
	Document       string
	ExpectedSHA256 string
}

type SavePolicyPresetResult struct {
	Success bool
	Info    PolicyPresetInfo
	// Errors are why the document was refused; Warnings what admission
	// would refuse today and the document's advisories, which never block a
	// save.
	Errors          []PolicyProblem
	Warnings        []PolicyProblem
	GenerationID    string
	CommitUncertain bool
	Code            string
	Error           string
}

// DeletePolicyPresetRequest deletes the preset Name, the one whose document
// ExpectedSHA256 names when it is set, or with All (and no name) every
// preset, without reading them: the repair for presets that no longer
// authenticate.
type DeletePolicyPresetRequest struct {
	Name           string
	ExpectedSHA256 string
	All            bool
}

type DeletePolicyPresetResult struct {
	Success         bool
	GenerationID    string
	CommitUncertain bool
	Code            string
	Error           string
}

// MaxReportedEntries bounds each list of keys or credentials an admin result
// names: the result lists the first ones and counts the rest, so a reply
// fits one admin frame whatever the node or archive holds. A result that
// reports an operation which took effect must never read as a transport
// failure. The audit record bounds its lists the same way.
const MaxReportedEntries = 64

// Reported returns the first MaxReportedEntries items and how many it left
// out.
func Reported[T any](items []T) ([]T, int) {
	return items[:min(len(items), MaxReportedEntries)], max(len(items)-MaxReportedEntries, 0)
}
