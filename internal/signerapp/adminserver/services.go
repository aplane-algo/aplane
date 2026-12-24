// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"context"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

type ProductServices interface {
	ProductRuntime() *productruntime.Runtime
	// VerifyPassphrase checks a login passphrase against the store root. A
	// passphrase that does not open the root must be reported as an error
	// wrapping crypto.ErrInvalidPassphrase: the login treats any other error
	// as a store root it cannot open and ends instead of asking again, so an
	// implementation that drops the sentinel ends the login on every typo.
	VerifyPassphrase(passphrase []byte) error
	UnlockIdentity(ctx context.Context, passphrase []byte) (bool, int, string, string)
	ChangeStorePassphrase(ctx context.Context, req adminproto.ChangeStorePassphraseRequest) adminproto.ChangeStorePassphraseResult
	NewSessionIdentity(method string) *auth.Identity
	// EnrolledKeys lists the enrolled client keys.
	EnrolledKeys() []protocol.EnrolledKeyInfo
	// RevokeEnrolledKey removes one enrolled client key and closes its
	// connections, reporting how many were closed.
	RevokeEnrolledKey(ctx SessionContext, fingerprint string) (closedConnections int, err error)
	// SetClientDeploy lets one enrolled client key deploy, or stops it and
	// ends its pending changes, and reports whether the key may deploy now,
	// an error included.
	SetClientDeploy(ctx SessionContext, fingerprint string, mayDeploy bool) (mayDeployNow bool, err error)
	// RevokeAllEnrolledKeys removes every enrolled client key and closes
	// every client connection.
	RevokeAllEnrolledKeys(ctx SessionContext) (revoked, closedConnections int, err error)
	// PendingEnrollments lists the enrollment requests waiting for the
	// operator, oldest first.
	PendingEnrollments() []protocol.PendingEnrollmentInfo
	// ApproveEnrollment enrolls the key of a waiting request, which must
	// still carry the label the operator was shown; a label, when set,
	// replaces it. It returns the label recorded, or, refused for the label
	// shown, the request as it waits now.
	ApproveEnrollment(ctx SessionContext, req adminproto.ApproveEnrollmentRequest) (adminproto.ApproveEnrollmentResult, error)
	// RejectEnrollment drops a waiting request without enrolling its key.
	RejectEnrollment(ctx SessionContext, fingerprint string) error
	// ImportClientKey enrolls an OpenSSH public-key line the operator
	// supplied.
	ImportClientKey(ctx SessionContext, publicKey, label string) (ImportedClientKey, error)
	// RecoverRotating starts or cancels an operator's recovery grant for a
	// rotating account, and audits it as the session ctx carries.
	RecoverRotating(ctx context.Context, req adminproto.RotatingRecoverRequest) adminproto.RotatingRecoverResult
}

// ImportedClientKey is what an import recorded: the key's fingerprint, the
// label, whether the key was new to the registry, and whether the key line's
// comment, taken for the label when the operator gave none, was left out
// because it is not a label the registry admits.
type ImportedClientKey struct {
	Fingerprint    string
	Label          string
	Added          bool
	CommentRefused bool
}

type SettingsServices interface {
	BuildAdminSettings() adminproto.AdminSettings
	UpdateAdminSetting(ctx context.Context, req adminproto.UpdateAdminSettingRequest) error
	GetPolicy() adminproto.PolicyView
	GetPolicyDocumentAt(req adminproto.GetPolicyDocumentRequest) adminproto.PolicyDocumentResult
	GetPolicyContext() adminproto.PolicyContextView
	CheckPolicy(req adminproto.CheckPolicyRequest) adminproto.CheckPolicyResult
	ApplyPolicy(req adminproto.ApplyPolicyRequest) adminproto.ApplyPolicyResult
	ListASASet() adminproto.ListASASetResult
	LookupASA(ctx context.Context, req adminproto.LookupASARequest) adminproto.LookupASAResult
	AddASA(ctx context.Context, req adminproto.AddASARequest) adminproto.AddASAResult
	RemoveASA(req adminproto.RemoveASARequest) adminproto.RemoveASAResult
	ListCosignerReferences() adminproto.ListCosignerReferencesResult
	GetCosignerReference(req adminproto.GetCosignerReferenceRequest) adminproto.GetCosignerReferenceResult
	ImportCosignerReference(req adminproto.ImportCosignerReferenceRequest) adminproto.ImportCosignerReferenceResult
	RemoveCosignerReference(req adminproto.RemoveCosignerReferenceRequest) adminproto.RemoveCosignerReferenceResult
	ListPolicyPresets() adminproto.ListPolicyPresetsResult
	GetPolicyPreset(req adminproto.GetPolicyPresetRequest) adminproto.GetPolicyPresetResult
	SavePolicyPreset(req adminproto.SavePolicyPresetRequest) adminproto.SavePolicyPresetResult
	DeletePolicyPreset(req adminproto.DeletePolicyPresetRequest) adminproto.DeletePolicyPresetResult
	ListChanges(req adminproto.ListChangesRequest) adminproto.ListChangesResult
	ReviewChange(req adminproto.ChangeReviewRequest) adminproto.ChangeReviewResult
	ChangeDocument(req adminproto.ChangeDocumentRequest) adminproto.PolicyDocumentResult
	// ApproveChange and RejectChange record their transitions themselves,
	// with the identity ctx carries.
	ApproveChange(ctx context.Context, req adminproto.ApproveChangeRequest, authorize adminproto.ReferenceAuthorizer) adminproto.ApproveChangeResult
	RejectChange(ctx context.Context, req adminproto.RejectChangeRequest) adminproto.ChangeResult
	ListDeploymentClients() adminproto.ListDeploymentClientsResult
	InspectDeployment(req adminproto.InspectDeploymentRequest) adminproto.DeploymentInspection
}

type KeyServices interface {
	ExportKey(ctx context.Context, req adminproto.ExportKeyRequest, deliver adminproto.ExportDelivery) adminproto.ExportKeyResult
	ListKeys() ([]adminproto.KeyInfo, error)
	GetKeyDetails(req adminproto.GetKeyDetailsRequest) adminproto.GetKeyDetailsResult
	PrepareGenerateKey(req adminproto.PrepareGenerateKeyRequest) adminproto.PrepareGenerateKeyResult
	GenerateKey(ctx context.Context, req adminproto.GenerateKeyRequest) adminproto.GenerateKeyResult
	DeleteKey(ctx context.Context, req adminproto.DeleteKeyRequest) adminproto.DeleteKeyResult
	ImportKey(ctx context.Context, req adminproto.ImportKeyRequest) adminproto.ImportKeyResult
	// SetSourceToken copies req.Token; the caller zeroes it.
	SetSourceToken(req adminproto.SetSourceTokenRequest) adminproto.SourceTokenChangeResult
	RemoveSourceToken(req adminproto.RemoveSourceTokenRequest) adminproto.SourceTokenChangeResult
	ListSourceTokens(req adminproto.ListSourceTokensRequest) adminproto.ListSourceTokensResult
}

type BackupServices interface {
	BackupIdentity(req adminproto.BackupIdentityRequest) adminproto.BackupIdentityResult
	ListBackups() adminproto.ListBackupsResult
	DeleteBackup(req adminproto.DeleteBackupRequest) adminproto.DeleteBackupResult
	BeginBackupImport(req adminproto.BeginBackupImportRequest) adminproto.BeginBackupImportResult
	AppendBackupImport(req adminproto.AppendBackupImportRequest) adminproto.AppendBackupImportResult
	CommitBackupImport(req adminproto.CommitBackupImportRequest) adminproto.CommitBackupImportResult
	AbortBackupImport(req adminproto.AbortBackupImportRequest) adminproto.AbortBackupImportResult
	ReadBackupChunk(req adminproto.ReadBackupChunkRequest) adminproto.ReadBackupChunkResult
	PreviewRestore(req adminproto.PreviewRestoreRequest) adminproto.RestorePreviewResult
	RestoreBackup(req adminproto.RestoreBackupRequest) adminproto.RestoreBackupResult
	RollbackRestore(req adminproto.RollbackRestoreRequest) adminproto.RollbackRestoreResult
	ReconcileStore() adminproto.ReconcileStoreResult
}

type TemplateServices interface {
	ListLibraryTemplates() adminproto.ListLibraryTemplatesResult
	InstallLibraryTemplate(req adminproto.InstallLibraryTemplateRequest) adminproto.InstallLibraryTemplateResult
	ListInstalledTemplates() adminproto.ListInstalledTemplatesResult
	ShowInstalledTemplate(req adminproto.ShowInstalledTemplateRequest) adminproto.ShowInstalledTemplateResult
	ShowLibraryTemplate(req adminproto.ShowLibraryTemplateRequest) adminproto.ShowLibraryTemplateResult
	ImportInstalledTemplate(req adminproto.ImportInstalledTemplateRequest) adminproto.ImportInstalledTemplateResult
	RemoveInstalledTemplate(req adminproto.RemoveInstalledTemplateRequest) adminproto.RemoveInstalledTemplateResult
	ActivateKeyType(req adminproto.ActivateKeyTypeRequest) adminproto.ActivateKeyTypeResult
	DeactivateKeyType(req adminproto.DeactivateKeyTypeRequest) adminproto.DeactivateKeyTypeResult
	ListKeyTypes() adminproto.ListKeyTypesResult
}

type StoreInspectionServices interface {
	ExportCosignerPublic(req adminproto.ExportCosignerPublicRequest) adminproto.ExportCosignerPublicResult
	ListGenerations() adminproto.GenerationInventory
	PruneGenerationQuarantine(req adminproto.PruneGenerationQuarantineRequest) adminproto.PruneGenerationQuarantineResult
	DiscardAbandonedGenerations(req adminproto.DiscardAbandonedGenerationsRequest) adminproto.DiscardAbandonedGenerationsResult
	ListDeletedArchive() adminproto.DeletedArchiveInventory
	PruneDeletedArchive(req adminproto.PruneDeletedArchiveRequest) adminproto.PruneDeletedArchiveResult
}

// Audit records admin commands. The daemon's audit logger implements it, and a
// daemon with no audit log passes one that records nothing and refuses every
// durable intent with ErrAuditUnavailable: a command that must be recorded
// before it runs is refused then, and every other command runs unrecorded.
type Audit interface {
	LogAuthorizationDenied(ctx SessionContext, action auth.Action, resource auth.Resource, reason string)
	LogAdminLoginFailedContext(ctx SessionContext, reason string)
	LogIdentityLockedContext(ctx SessionContext, reason string)
	LogSettingSaveErrorContext(ctx SessionContext, key, value string, inEffect bool, cause string)

	LogPolicyApplyIntentDurableContext(ctx SessionContext, operationID string, req adminproto.ApplyPolicyRequest) error
	LogPolicyApplyResultContext(ctx SessionContext, operationID string, result adminproto.ApplyPolicyResult)
	LogASASetUpdateIntentDurableContext(ctx SessionContext, operationID, action, network, genesisHash string, assetID uint64) error
	LogASASetAddResultContext(ctx SessionContext, operationID string, req adminproto.AddASARequest, result adminproto.AddASAResult)
	LogASASetRemoveResultContext(ctx SessionContext, operationID string, req adminproto.RemoveASARequest, result adminproto.RemoveASAResult)
	LogPolicyPresetUpdateIntentDurableContext(ctx SessionContext, operationID, action, name, expectedSHA256 string) error
	LogPolicyPresetSaveResultContext(ctx SessionContext, operationID string, req adminproto.SavePolicyPresetRequest, result adminproto.SavePolicyPresetResult)
	LogPolicyPresetDeleteResultContext(ctx SessionContext, operationID string, req adminproto.DeletePolicyPresetRequest, result adminproto.DeletePolicyPresetResult)
	// Neither source token method takes the token.
	LogSourceTokenChangeIntentDurableContext(ctx SessionContext, operationID string, change SourceTokenChange) error
	LogSourceTokenChangeResultContext(ctx SessionContext, operationID string, change SourceTokenChange, result adminproto.SourceTokenChangeResult)
	LogCosignerReferenceChangedContext(ctx SessionContext, action, name, componentKey string, success bool)
	LogKeyTypeChangedContext(ctx SessionContext, change KeyTypeChange)

	LogBackupCreatedContext(ctx SessionContext, archivePath string)
	LogBackupImportedContext(ctx SessionContext, result adminproto.CommitBackupImportResult)
	LogBackupExportStartedContext(ctx SessionContext, fileName string)
	LogBackupFailedContext(ctx SessionContext, reason string)
	LogBackupDeletedContext(ctx SessionContext, archivePath string, result adminproto.DeleteBackupResult)
	LogBackupRestorePreviewedContext(ctx SessionContext, result adminproto.RestorePreviewResult)
	LogBackupRestorePreviewFailedContext(ctx SessionContext, reason string)
	LogCredentialRestoreIntentDurableContext(ctx SessionContext, operationID, archivePath string, replaceExisting bool) error
	LogCredentialRestoreContext(ctx SessionContext, result adminproto.RestoreBackupResult)
	LogCredentialRestoreRollbackContext(ctx SessionContext, result adminproto.RollbackRestoreResult)
	LogStoreReconciledContext(ctx SessionContext, result adminproto.ReconcileStoreResult)

	LogGenerationQuarantinePruneIntentDurableContext(ctx SessionContext, operationID string, generationIDs []string) error
	LogGenerationQuarantinePruneContext(ctx SessionContext, operationID string, result adminproto.PruneGenerationQuarantineResult)
	LogGenerationAbandonedDiscardIntentDurableContext(ctx SessionContext, operationID string, generationIDs []string) error
	LogGenerationAbandonedDiscardContext(ctx SessionContext, operationID string, result adminproto.DiscardAbandonedGenerationsResult)
	LogDeletedArchivePruneIntentDurableContext(ctx SessionContext, operationID string, entries []string) error
	LogDeletedArchivePruneContext(ctx SessionContext, operationID string, result adminproto.PruneDeletedArchiveResult)
}

// SourceTokenChange is a source token change as its audit entries name it:
// set or remove, the selector and source, and, for a set, the binding of
// the destination the request confirmed, as the request gave it.
type SourceTokenChange struct {
	Action   string // set or remove
	Selector string
	Source   string
	Binding  string
}

// KeyTypeChange is what a command that changes the key types the node offers
// did.
type KeyTypeChange struct {
	Action  string // install, import, remove, activate or deactivate
	KeyType string
	Success bool
	// Changed is whether the command changed the store. It is nil for a
	// failure that does not say.
	Changed *bool
	Code    string
	Error   string
}

type SessionDeps struct {
	Product    ProductServices
	Settings   SettingsServices
	Keys       KeyServices
	Backups    BackupServices
	Templates  TemplateServices
	Inspection StoreInspectionServices
	Authorizer auth.Authorizer
	// Audit is called without a nil check, so it is never nil: a daemon with
	// no audit log passes one that refuses and drops (see Audit).
	Audit       Audit
	NodeFailure func() error
}
