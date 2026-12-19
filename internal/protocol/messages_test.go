// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package protocol

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestMessageTypeConstantsAreUnique(t *testing.T) {
	types := []string{
		MsgTypeAuthRequired,
		MsgTypeAuth,
		MsgTypeAuthOnly,
		MsgTypeAuthResult,
		MsgTypeUnlock,
		MsgTypeUnlockResult,
		MsgTypeLockIdentity,
		MsgTypeLockIdentityResult,
		MsgTypeChangeStorePass,
		MsgTypeChangeStorePassResult,
		MsgTypeBackup,
		MsgTypeBackupResult,
		MsgTypeListBackups,
		MsgTypeBackupsList,
		MsgTypeDeleteBackup,
		MsgTypeDeleteBackupResult,
		MsgTypeBeginBackupImport,
		MsgTypeBeginBackupImportResult,
		MsgTypeAppendBackupImport,
		MsgTypeAppendBackupImportResult,
		MsgTypeCommitBackupImport,
		MsgTypeCommitBackupImportResult,
		MsgTypeAbortBackupImport,
		MsgTypeAbortBackupImportResult,
		MsgTypeReadBackupChunk,
		MsgTypeBackupChunk,
		MsgTypePreviewRestore,
		MsgTypeRestorePreview,
		MsgTypeSignRequest,
		MsgTypeSignRequestCanceled,
		MsgTypeSignResponse,
		MsgTypeStatus,
		MsgTypeError,
		MsgTypeClientEnrollmentRequest,
		MsgTypeListPendingEnrollments,
		MsgTypeApproveEnrollment,
		MsgTypeRejectEnrollment,
		MsgTypeImportClientKey,
		MsgTypeListEnrolledKeys,
		MsgTypeEnrolledKeysList,
		MsgTypeRevokeEnrolledKey,
		MsgTypeRevokeEnrolledKeyResult,
		MsgTypeRevokeAllEnrolledKeys,
		MsgTypeRevokeAllEnrolledKeysResult,
		MsgTypeListKeys,
		MsgTypeKeysList,
		MsgTypePrepareGenerateKey,
		MsgTypePrepareGenerateResult,
		MsgTypeGenerateKey,
		MsgTypeGenerateResult,
		MsgTypeDeleteKey,
		MsgTypeDeleteResult,
		MsgTypeExportKey,
		MsgTypeExportResult,
		MsgTypeImportKey,
		MsgTypeImportResult,
		MsgTypeGetKeyDetails,
		MsgTypeKeyDetails,
		MsgTypeListLibraryTemplates,
		MsgTypeLibraryTemplates,
		MsgTypeInstallLibraryTemplate,
		MsgTypeInstallLibraryTemplateResult,
		MsgTypeListInstalledTemplates,
		MsgTypeInstalledTemplates,
		MsgTypeShowInstalledTemplate,
		MsgTypeShowInstalledTemplateResult,
		MsgTypeShowLibraryTemplate,
		MsgTypeShowLibraryTemplateResult,
		MsgTypeImportInstalledTemplate,
		MsgTypeImportInstalledTemplateResult,
		MsgTypeRemoveInstalledTemplate,
		MsgTypeRemoveInstalledTemplateResult,
		MsgTypeActivateKeyType,
		MsgTypeActivateKeyTypeResult,
		MsgTypeDeactivateKeyType,
		MsgTypeDeactivateKeyTypeResult,
		MsgTypeListKeyTypes,
		MsgTypeKeyTypes,
		MsgTypeKeysChanged,
		MsgTypeEnrollmentChanged,
		MsgTypeChangesChanged,
		MsgTypeSignerLocked,
		MsgTypeGetAdminSettings,
		MsgTypeAdminSettings,
		MsgTypeUpdateAdminSetting,
		MsgTypeUpdateAdminSettingResult,
		MsgTypeGetPolicy,
		MsgTypePolicy,
		MsgTypeGetPolicyDocument,
		MsgTypePolicyDocument,
		MsgTypeCheckPolicy,
		MsgTypeCheckPolicyResult,
		MsgTypeApplyPolicy,
		MsgTypeApplyPolicyResult,
		MsgTypeGetPolicyContext,
		MsgTypePolicyContext,
		MsgTypeListASASet,
		MsgTypeASASet,
		MsgTypeLookupASA,
		MsgTypeLookupASAResult,
		MsgTypeAddASA,
		MsgTypeAddASAResult,
		MsgTypeRemoveASA,
		MsgTypeRemoveASAResult,
		MsgTypeSourceTokenSet,
		MsgTypeSourceTokenSetResult,
		MsgTypeSourceTokenRemove,
		MsgTypeSourceTokenRemoveResult,
		MsgTypeSourceTokenList,
		MsgTypeSourceTokenListResult,
		MsgTypeRotatingRecover,
		MsgTypeRotatingRecoverResult,
		MsgTypeListCosignerReferences,
		MsgTypeCosignerReferencesList,
		MsgTypeGetCosignerReference,
		MsgTypeCosignerReference,
		MsgTypeImportCosignerReference,
		MsgTypeImportCosignerReferenceResult,
		MsgTypeRemoveCosignerReference,
		MsgTypeRemoveCosignerReferenceResult,
		MsgTypeExportCosignerPublic,
		MsgTypeExportCosignerPublicResult,
		MsgTypeListGenerations,
		MsgTypeGenerationsList,
		MsgTypePruneGenerationQuarantine,
		MsgTypePruneGenerationQuarantineResult,
		MsgTypeClientExists,
		MsgTypeDisplaceConfirm,
		MsgTypeDisplaced,
	}

	seen := make(map[string]struct{}, len(types))
	for _, msgType := range types {
		if _, ok := seen[msgType]; ok {
			t.Fatalf("duplicate message type constant: %q", msgType)
		}
		seen[msgType] = struct{}{}
	}
}

// Pinned so a change of the version is a deliberate edit, made by the rule in
// docs/ARCH_ADMIN.md ("Transport notes"). 16 binds every agent's enrollment
// approval to the agent_changes mode: approve_enrollment's
// delegation_digest, once omitted for an agent no key records, is now
// required for every agent, and a listing's delegation_digest, once absent
// for such an agent, now carries the digest of the mode and no key.
func TestAdminProtocolVersionIsV16(t *testing.T) {
	if AdminProtocolVersion != 16 {
		t.Fatalf("AdminProtocolVersion = %d, want 16", AdminProtocolVersion)
	}
}

// The source token messages: the set request carries its token as a
// sensitive value, no result has a field that could carry one, and every
// request is a request and every result a response.
func TestSourceTokenMessageShapes(t *testing.T) {
	var set SourceTokenSetMessage
	if err := json.Unmarshal([]byte(`{"kind":"request","type":"source_token_set","id":"set-1","selector":"default","source":"screening","token":"tok-123"}`), &set); err != nil {
		t.Fatal(err)
	}
	if set.Selector != "default" || set.Source != "screening" || string(set.Token) != "tok-123" {
		t.Fatalf("set request = %+v", set)
	}
	if got := fmt.Sprintf("%v %+v", set.Token, set); strings.Contains(got, "tok-123") {
		t.Fatalf("formatting a set request shows its token: %s", got)
	}
	set.Token.Zero()
	if string(set.Token) == "tok-123" {
		t.Fatal("Zero left the token intact")
	}

	list := SourceTokenListResultMessage{
		BaseMessage: BaseMessage{Type: MsgTypeSourceTokenListResult, ID: "list-1"},
		Success:     true,
		Selectors: []SourceTokenSelector{{
			Selector: "default", Policy: SourceTokenPolicyOwn, Sources: []string{"screening"},
			Tokens: []SourceTokenInfo{{Source: "screening", SetAt: "2026-11-21T01:00:00Z", State: SourceTokenInUse}},
		}},
	}
	data, err := MarshalAdminMessage(list)
	if err != nil {
		t.Fatal(err)
	}
	var shape map[string]any
	if err := json.Unmarshal(data, &shape); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"kind": "response", "type": MsgTypeSourceTokenListResult, "id": "list-1", "success": true,
		"selectors": []any{map[string]any{
			"selector": "default", "policy": "own", "sources": []any{"screening"},
			"tokens": []any{map[string]any{"source": "screening", "set_at": "2026-11-21T01:00:00Z", "state": "in_use"}},
		}},
	}
	if !reflect.DeepEqual(shape, want) {
		t.Fatalf("list result shape\n got: %#v\nwant: %#v", shape, want)
	}

	for _, request := range []string{MsgTypeSourceTokenSet, MsgTypeSourceTokenRemove, MsgTypeSourceTokenList} {
		if kind, ok := InferMessageKind(request); !ok || kind != MessageKindRequest {
			t.Errorf("%s: kind %q, %v", request, kind, ok)
		}
	}
	for _, response := range []string{MsgTypeSourceTokenSetResult, MsgTypeSourceTokenRemoveResult, MsgTypeSourceTokenListResult} {
		if kind, ok := InferMessageKind(response); !ok || kind != MessageKindResponse {
			t.Errorf("%s: kind %q, %v", response, kind, ok)
		}
	}
	for _, result := range []any{SourceTokenChangeResultMessage{}, SourceTokenListResultMessage{}, SourceTokenSelector{}, SourceTokenInfo{}} {
		if hasSensitiveField(reflect.TypeOf(result)) {
			t.Errorf("%T can carry a sensitive value", result)
		}
	}
}

func hasSensitiveField(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct:
		for i := range t.NumField() {
			if hasSensitiveField(t.Field(i).Type) {
				return true
			}
		}
	case reflect.Slice:
		return t == reflect.TypeFor[SensitiveBytes]() || (t.Elem().Kind() != reflect.Uint8 && hasSensitiveField(t.Elem()))
	}
	return false
}

func TestGenerationQuarantineJSONShapes(t *testing.T) {
	request := PruneGenerationQuarantineMessage{
		BaseMessage: BaseMessage{
			Kind: MessageKindRequest,
			Type: MsgTypePruneGenerationQuarantine,
			ID:   "prune-1",
		},
		GenerationIDs: []string{"gen-1700000000-0123abcd"},
		Confirm:       true,
	}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var requestShape map[string]any
	if err := json.Unmarshal(data, &requestShape); err != nil {
		t.Fatal(err)
	}
	if requestShape["confirm"] != true || !reflect.DeepEqual(
		requestShape["generation_ids"],
		[]any{"gen-1700000000-0123abcd"},
	) {
		t.Fatalf("prune request shape = %#v", requestShape)
	}

	list := GenerationsListMessage{
		BaseMessage: BaseMessage{Type: MsgTypeGenerationsList, ID: "list-1"},
		Quarantined: []QuarantinedGenerationInfo{{
			GenerationID:         "gen-1700000000-0123abcd",
			ManifestSHA256:       "manifest",
			LiveInventorySHA256:  "live",
			AtMintInventoryMatch: false,
			EntryCount:           3,
			EncodedBytes:         42,
		}},
		SealedPriors:   []string{},
		PendingStaging: []string{},
	}
	data, err = json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	var listShape map[string]any
	if err := json.Unmarshal(data, &listShape); err != nil {
		t.Fatal(err)
	}
	if _, ok := listShape["pending_attempts"]; ok {
		t.Fatalf("generations list retained removed pending_attempts field: %#v", listShape)
	}
	if _, ok := listShape["quarantined"]; !ok {
		t.Fatalf("generations list missing quarantined field: %#v", listShape)
	}
}

func TestCoreMessageJSONShapes(t *testing.T) {
	generatedKeys := 2
	tests := []struct {
		name    string
		msg     any
		wantMap map[string]any
	}{
		{
			name: "sign_request",
			msg: SignRequestMessage{
				BaseMessage: BaseMessage{Type: MsgTypeSignRequest, ID: "sign-1"},
				Address:     "ADDR1",
				TxnSender:   "ADDR2",
				Description: "pay 1 algo",
				Timestamp:   1700000000,
				FirstValid:  123,
				LastValid:   456,
				Violations: []PolicyViolation{{
					Field:    "RekeyTo",
					Value:    "ADDR3",
					Severity: "critical",
					Message:  "rekey detected",
				}},
				Review: &Review{
					Version: ReviewVersion,
					Group:   true,
					Banners: []string{"[MIXED MODE: 1 to sign, 1 passthrough]"},
					Changes: ReviewChanges{Heading: "[MODIFIED BY SERVER]", Lines: []string{"Group ID recomputed"}, Dummies: 1, FeeAdded: 2000},
					Items: []ReviewItem{{
						Position: ReviewPositionSign,
						Notes:    []ReviewField{{Label: "Signing key", Value: "ADDR1"}},
						Claims:   []string{"Mode: Raw"},
						Title:    "Payment: 1.000000 ALGO",
						Sender:   "ADDR2",
						Fields:   []ReviewField{{Label: "REKEY TO", Value: "ADDR3", Party: "ADDR3", Alert: true}, {Label: "[0]", Value: "x", Depth: 1}},
						Effects:  []ReviewEffect{{Kind: "rekey", From: "ADDR2", To: "ADDR3", Text: "REKEY: control moves", Severity: ReviewSeverityDanger}},
						Findings: []PolicyViolation{{Field: "RekeyTo", Value: "ADDR3", Severity: "critical", Message: "rekey detected"}},
					}},
					Parties: []ReviewParty{{Address: "ADDR2", Held: true, Signs: true, KeyType: "native.falcon1024"}, {Address: "ADDR3", Lookalike: true}},
				},
			},
			wantMap: map[string]any{
				"review": map[string]any{
					"version": "aplane.review.v1",
					"group":   true,
					"banners": []any{"[MIXED MODE: 1 to sign, 1 passthrough]"},
					"changes": map[string]any{
						"heading": "[MODIFIED BY SERVER]", "lines": []any{"Group ID recomputed"},
						"dummies": float64(1), "fee_added": float64(2000),
					},
					"items": []any{map[string]any{
						"position": "sign",
						"notes":    []any{map[string]any{"label": "Signing key", "value": "ADDR1"}},
						"claims":   []any{"Mode: Raw"},
						"title":    "Payment: 1.000000 ALGO",
						"sender":   "ADDR2",
						"fields": []any{
							map[string]any{"label": "REKEY TO", "value": "ADDR3", "party": "ADDR3", "alert": true},
							map[string]any{"label": "[0]", "value": "x", "depth": float64(1)},
						},
						"effects": []any{map[string]any{
							"kind": "rekey", "from": "ADDR2", "to": "ADDR3", "text": "REKEY: control moves", "severity": "danger",
						}},
						"findings": []any{map[string]any{
							"field": "RekeyTo", "value": "ADDR3", "severity": "critical", "message": "rekey detected",
						}},
					}},
					"parties": []any{
						map[string]any{"address": "ADDR2", "held": true, "signs": true, "key_type": "native.falcon1024"},
						map[string]any{"address": "ADDR3", "lookalike": true},
					},
				},
				"type":        MsgTypeSignRequest,
				"id":          "sign-1",
				"address":     "ADDR1",
				"txn_sender":  "ADDR2",
				"description": "pay 1 algo",
				"timestamp":   float64(1700000000),
				"first_valid": float64(123),
				"last_valid":  float64(456),
				"violations": []any{
					map[string]any{
						"field":    "RekeyTo",
						"value":    "ADDR3",
						"severity": "critical",
						"message":  "rekey detected",
					},
				},
			},
		},
		{
			name: "sign_request_canceled",
			msg: SignRequestCanceledMessage{
				BaseMessage: BaseMessage{Type: MsgTypeSignRequestCanceled, ID: "sign-1"},
				Reason:      "client_canceled",
			},
			wantMap: map[string]any{
				"type":   MsgTypeSignRequestCanceled,
				"id":     "sign-1",
				"reason": "client_canceled",
			},
		},
		{
			name: "client_enrollment_request",
			msg: ClientEnrollmentRequestMessage{
				BaseMessage:    BaseMessage{Type: MsgTypeClientEnrollmentRequest, ID: "token-1"},
				SSHFingerprint: "SHA256:abc",
				Role:           "agent",
				RemoteAddr:     "127.0.0.1:1234",
				Timestamp:      1700000001,
				GeneratedKeys:  &generatedKeys,
				EnrollmentDelegation: EnrollmentDelegation{
					Delegated:        []EnrollmentKey{{Selector: "ADDR1", KeyType: "native.ed25519", Label: "builder-1"}, {Selector: "ADDR2", KeyType: "native.ed25519"}},
					DelegatedOmitted: 3, AgentChanges: "review", DelegationDigest: "ab12",
				},
			},
			wantMap: map[string]any{
				"type":            MsgTypeClientEnrollmentRequest,
				"id":              "token-1",
				"ssh_fingerprint": "SHA256:abc",
				"role":            "agent",
				"remote_addr":     "127.0.0.1:1234",
				"timestamp":       float64(1700000001),
				"generated_keys":  float64(2),
				"delegated": []any{
					map[string]any{"selector": "ADDR1", "key_type": "native.ed25519", "label": "builder-1"},
					map[string]any{"selector": "ADDR2", "key_type": "native.ed25519"},
				},
				"delegated_omitted": float64(3),
				"agent_changes":     "review",
				"delegation_digest": "ab12",
			},
		},
		{
			name: "admin_settings",
			msg: AdminSettingsMessage{
				BaseMessage:          BaseMessage{Type: MsgTypeAdminSettings, ID: "settings-1"},
				UserAutoApprove:      true,
				LockOnDisconnect:     false,
				PassphraseTimeout:    "15m",
				PassphraseMethod:     "ipc",
				NodeRole:             "signer",
				SSHListenAddress:     "127.0.0.1",
				SSHPort:              1127,
				SSHFingerprint:       "SHA256:host",
				SSHClients:           2,
				SignerPort:           11270,
				TEALCompileNet:       "testnet",
				EndpointAdvertiseURL: "ssh://signer.example:1127",
				EndpointDisplayURL:   "ssh://192.168.1.42:1127",
				Theme:                "dark",
				AgentChanges:         "review",
			},
			wantMap: map[string]any{
				"type":                   MsgTypeAdminSettings,
				"id":                     "settings-1",
				"user_auto_approve":      true,
				"lock_on_disconnect":     false,
				"passphrase_timeout":     "15m",
				"passphrase_method":      "ipc",
				"node_role":              "signer",
				"ssh_listen_address":     "127.0.0.1",
				"ssh_port":               float64(1127),
				"ssh_fingerprint":        "SHA256:host",
				"ssh_clients":            float64(2),
				"signer_port":            float64(11270),
				"teal_compile_network":   "testnet",
				"endpoint_advertise_url": "ssh://signer.example:1127",
				"endpoint_display_url":   "ssh://192.168.1.42:1127",
				"theme":                  "dark",
				"agent_changes":          "review",
			},
		},
		{
			name: "keys_changed",
			msg: KeysChangedMessage{
				BaseMessage: BaseMessage{Type: MsgTypeKeysChanged, ID: "keys-1"},
				KeyCount:    7,
			},
			wantMap: map[string]any{
				"type":      MsgTypeKeysChanged,
				"id":        "keys-1",
				"key_count": float64(7),
			},
		},
		{
			name: "enrollment_changed",
			msg: EnrollmentChangedMessage{
				BaseMessage: BaseMessage{Type: MsgTypeEnrollmentChanged, ID: "enroll-1"},
				Reason:      EnrollmentChangeApproved,
				Fingerprint: "SHA256:abc",
			},
			wantMap: map[string]any{
				"type":        MsgTypeEnrollmentChanged,
				"id":          "enroll-1",
				"reason":      "approved",
				"fingerprint": "SHA256:abc",
			},
		},
		{
			name: "changes_changed",
			msg:  ChangesChangedMessage{BaseMessage: BaseMessage{Type: MsgTypeChangesChanged}},
			wantMap: map[string]any{
				"type": MsgTypeChangesChanged,
				"id":   "",
			},
		},
		{
			name: "signer_locked",
			msg: SignerLockedMessage{
				BaseMessage: BaseMessage{Type: MsgTypeSignerLocked, ID: "lock-1"},
				Reason:      "manual lock",
			},
			wantMap: map[string]any{
				"type":   MsgTypeSignerLocked,
				"id":     "lock-1",
				"reason": "manual lock",
			},
		},
		{
			name: "auth_result",
			msg: AuthResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeAuthResult, ID: "auth-1"},
				Success:     false,
				Code:        ErrCodeInvalidPassphrase,
				Error:       "invalid passphrase",
			},
			wantMap: map[string]any{
				"type":    MsgTypeAuthResult,
				"id":      "auth-1",
				"success": false,
				"code":    ErrCodeInvalidPassphrase,
				"error":   "invalid passphrase",
			},
		},
		{
			name: "unlock_result",
			msg: UnlockResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeUnlockResult, ID: "unlock-1"},
				Success:     true,
				KeyCount:    4,
			},
			wantMap: map[string]any{
				"type":      MsgTypeUnlockResult,
				"id":        "unlock-1",
				"success":   true,
				"key_count": float64(4),
			},
		},
		{
			name: "lock_identity",
			msg: LockIdentityMessage{
				BaseMessage: BaseMessage{Type: MsgTypeLockIdentity, ID: "lock-identity-1"},
				Reason:      "apadmin manual lock",
			},
			wantMap: map[string]any{
				"type":   MsgTypeLockIdentity,
				"id":     "lock-identity-1",
				"reason": "apadmin manual lock",
			},
		},
		{
			name: "lock_identity_result",
			msg: LockIdentityResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeLockIdentityResult, ID: "lock-identity-1"},
				Success:     false,
				Code:        ErrCodeAuthorizationDenied,
				Error:       "authorization denied",
			},
			wantMap: map[string]any{
				"type":    MsgTypeLockIdentityResult,
				"id":      "lock-identity-1",
				"success": false,
				"code":    ErrCodeAuthorizationDenied,
				"error":   "authorization denied",
			},
		},
		{
			name: "change_store_passphrase_result",
			msg: ChangeStorePassphraseResultMessage{
				BaseMessage:       BaseMessage{Type: MsgTypeChangeStorePassResult, ID: "change-1"},
				Success:           true,
				KeysMigrated:      2,
				TemplatesMigrated: 1,
				PriorGenerations:  1,
				HelperWarning:     "helper update failed",
				RootCommitted:     true,
			},
			wantMap: map[string]any{
				"type":               MsgTypeChangeStorePassResult,
				"id":                 "change-1",
				"success":            true,
				"keys_migrated":      float64(2),
				"templates_migrated": float64(1),
				"prior_generations":  float64(1),
				"helper_warning":     "helper update failed",
				"root_committed":     true,
			},
		},
		{
			name: "backup",
			msg: BackupMessage{
				BaseMessage:      BaseMessage{Type: MsgTypeBackup, ID: "backup-1"},
				ExportPassphrase: NewSensitiveBytes("export-passphrase"),
				Addresses:        []string{"ADDR1"},
			},
			wantMap: map[string]any{
				"type":              MsgTypeBackup,
				"id":                "backup-1",
				"export_passphrase": "export-passphrase",
				"addresses":         []any{"ADDR1"},
			},
		},
		{
			name: "begin_backup_import",
			msg: BeginBackupImportMessage{
				BaseMessage: BaseMessage{Type: MsgTypeBeginBackupImport, ID: "backup-import-1"},
				FileName:    "backup.tar.gz",
			},
			wantMap: map[string]any{
				"type":      MsgTypeBeginBackupImport,
				"id":        "backup-import-1",
				"file_name": "backup.tar.gz",
			},
		},
		{
			name: "commit_backup_import",
			msg: CommitBackupImportMessage{
				BaseMessage:      BaseMessage{Type: MsgTypeCommitBackupImport, ID: "backup-import-commit-1"},
				UploadID:         ".import-123.part",
				FileName:         "backup.tar.gz",
				ExpectedSize:     4096,
				ExpectedSHA256:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				ExportPassphrase: NewSensitiveBytes("export-passphrase"),
			},
			wantMap: map[string]any{
				"type":              MsgTypeCommitBackupImport,
				"id":                "backup-import-commit-1",
				"upload_id":         ".import-123.part",
				"file_name":         "backup.tar.gz",
				"expected_size":     float64(4096),
				"expected_sha256":   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"export_passphrase": "export-passphrase",
			},
		},
		{
			name: "commit_backup_import_result",
			msg: CommitBackupImportResultMessage{
				BaseMessage:    BaseMessage{Type: MsgTypeCommitBackupImportResult, ID: "backup-import-commit-1"},
				Success:        true,
				Backup:         BackupInfo{FileName: "backup.tar.gz", Size: 4096},
				Skipped:        []RestoreSkipped{{Selector: "ADDR2", Reason: "failed to parse backup credential"}},
				SkippedOmitted: 1,
			},
			wantMap: map[string]any{
				"skipped_omitted": float64(1),
				"type":            MsgTypeCommitBackupImportResult,
				"id":              "backup-import-commit-1",
				"success":         true,
				"backup":          map[string]any{"file_name": "backup.tar.gz", "size": float64(4096)},
				"skipped": []any{
					map[string]any{"selector": "ADDR2", "reason": "failed to parse backup credential"},
				},
			},
		},
		{
			name: "backups_list",
			msg: BackupsListMessage{
				BaseMessage: BaseMessage{Type: MsgTypeBackupsList, ID: "backups-1"},
				Backups: []BackupInfo{{
					FileName:  "backup.tar.gz",
					CreatedAt: 1710000000,
					Size:      4096,
				}},
			},
			wantMap: map[string]any{
				"type": MsgTypeBackupsList,
				"id":   "backups-1",
				"backups": []any{
					map[string]any{
						"file_name":  "backup.tar.gz",
						"created_at": float64(1710000000),
						"size":       float64(4096),
					},
				},
			},
		},
		{
			name: "restore_preview",
			msg: RestorePreviewMessage{
				BaseMessage: BaseMessage{Type: MsgTypeRestorePreview, ID: "restore-preview-1"},
				ArchivePath: "/data/backups/default/backup.tar.gz",
				Keys: []RestoreKeyInfo{{
					Address:       "ADDR1",
					KeyType:       "native.ed25519",
					AlreadyExists: true,
				}},
				Skipped: []RestoreSkipped{{
					Selector: "ADDR2",
					Reason:   "failed to parse backup credential",
				}},
			},
			wantMap: map[string]any{
				"type":         MsgTypeRestorePreview,
				"id":           "restore-preview-1",
				"archive_path": "/data/backups/default/backup.tar.gz",
				"keys": []any{
					map[string]any{
						"address":        "ADDR1",
						"key_type":       "native.ed25519",
						"already_exists": true,
					},
				},
				"skipped": []any{
					map[string]any{
						"selector": "ADDR2",
						"reason":   "failed to parse backup credential",
					},
				},
			},
		},
		{
			name: "restore_backup_result",
			msg: RestoreBackupResultMessage{
				BaseMessage:      BaseMessage{Type: MsgTypeRestoreBackupResult, ID: "restore-1"},
				Success:          true,
				OperationID:      "restore-1",
				ArchiveSHA256:    "abc",
				GenerationID:     "gen-2",
				Restored:         []RestoreCredential{{Selector: "ADDR1", Category: "ed25519", KeyType: "native.ed25519"}},
				RestoredOmitted:  3,
				Identical:        []RestoreCredential{{Selector: "ADDR2", Category: "ed25519", KeyType: "native.ed25519"}},
				IdenticalOmitted: 4,
				ConflictsOmitted: 5,
				Conflicts:        []RestoreConflict{{Selector: "ADDR3", Category: "ed25519", KeyType: "native.ed25519", Reason: "existing credential differs from backup"}},
				Skipped:          []RestoreSkipped{{Selector: "ADDR4", Reason: "failed to parse backup credential"}},
				SkippedOmitted:   2,
				PoliciesRestored: []string{"ADDR1"},
				KeyCount:         3,
			},
			wantMap: map[string]any{
				"type":           MsgTypeRestoreBackupResult,
				"id":             "restore-1",
				"success":        true,
				"operation_id":   "restore-1",
				"archive_sha256": "abc",
				"generation_id":  "gen-2",
				"restored": []any{
					map[string]any{"selector": "ADDR1", "category": "ed25519", "key_type": "native.ed25519"},
				},
				"identical": []any{
					map[string]any{"selector": "ADDR2", "category": "ed25519", "key_type": "native.ed25519"},
				},
				"conflicts": []any{
					map[string]any{"selector": "ADDR3", "category": "ed25519", "key_type": "native.ed25519", "reason": "existing credential differs from backup"},
				},
				"skipped": []any{
					map[string]any{"selector": "ADDR4", "reason": "failed to parse backup credential"},
				},
				"skipped_omitted":   float64(2),
				"policies_restored": []any{"ADDR1"},
				"key_count":         float64(3),
				"restored_omitted":  float64(3),
				"identical_omitted": float64(4),
				"conflicts_omitted": float64(5),
			},
		},
		{
			name: "library_templates",
			msg: LibraryTemplatesMessage{
				BaseMessage: BaseMessage{Type: MsgTypeLibraryTemplates, ID: "tmpl-list-1"},
				Templates: []LibraryTemplateInfo{{
					KeyType:      "test.timed-policy.v1",
					TemplateType: "generic",
					DisplayName:  "Timed Allowlist",
					FileName:     "test.timed-policy.v1.yaml",
					Parameters: []TemplateParamInfo{{
						Name:      "unlock_round",
						Label:     "Unlock Round",
						Type:      "uint64",
						Required:  true,
						Min:       uint64Ptr(1),
						MaxLength: 20,
					}},
					Installed: true,
				}},
			},
			wantMap: map[string]any{
				"type": MsgTypeLibraryTemplates,
				"id":   "tmpl-list-1",
				"templates": []any{
					map[string]any{
						"key_type":      "test.timed-policy.v1",
						"template_type": "generic",
						"display_name":  "Timed Allowlist",
						"file_name":     "test.timed-policy.v1.yaml",
						"parameters": []any{
							map[string]any{
								"name":       "unlock_round",
								"label":      "Unlock Round",
								"type":       "uint64",
								"required":   true,
								"min":        float64(1),
								"max_length": float64(20),
							},
						},
						"installed": true,
					},
				},
			},
		},
		{
			name: "install_library_template_result",
			msg: InstallLibraryTemplateResultMessage{
				BaseMessage:   BaseMessage{Type: MsgTypeInstallLibraryTemplateResult, ID: "tmpl-install-1"},
				Success:       true,
				KeyType:       "test.timed-policy.v1",
				TemplateType:  "generic",
				AlreadyExists: true,
			},
			wantMap: map[string]any{
				"type":           MsgTypeInstallLibraryTemplateResult,
				"id":             "tmpl-install-1",
				"success":        true,
				"key_type":       "test.timed-policy.v1",
				"template_type":  "generic",
				"already_exists": true,
			},
		},
		{
			name: "installed_templates",
			msg: InstalledTemplatesMessage{
				BaseMessage: BaseMessage{Type: MsgTypeInstalledTemplates, ID: "installed-list-1"},
				Templates: []InstalledTemplateInfo{{
					KeyType:      "escrow-v1",
					TemplateType: "generic",
					Size:         123,
					Enabled:      true,
				}},
			},
			wantMap: map[string]any{
				"type": MsgTypeInstalledTemplates,
				"id":   "installed-list-1",
				"templates": []any{
					map[string]any{
						"key_type":      "escrow-v1",
						"template_type": "generic",
						"size":          float64(123),
						"enabled":       true,
					},
				},
			},
		},
		{
			name: "show_installed_template_result",
			msg: ShowInstalledTemplateResultMessage{
				BaseMessage:  BaseMessage{Type: MsgTypeShowInstalledTemplateResult, ID: "show-installed-1"},
				Success:      true,
				KeyType:      "escrow-v1",
				TemplateType: "generic",
				TemplateYAML: SensitiveBytes("schema_version: 1\n"),
			},
			wantMap: map[string]any{
				"type":          MsgTypeShowInstalledTemplateResult,
				"id":            "show-installed-1",
				"success":       true,
				"key_type":      "escrow-v1",
				"template_type": "generic",
				"template_yaml": "schema_version: 1\n",
			},
		},
		{
			name: "show_library_template_result",
			msg: ShowLibraryTemplateResultMessage{
				BaseMessage:   BaseMessage{Type: MsgTypeShowLibraryTemplateResult, ID: "show-library-1"},
				Success:       true,
				KeyType:       "escrow-v1",
				TemplateType:  "generic",
				SourcePath:    "/tmp/aplane/library/templates/escrow.yaml",
				SourceSHA256:  "0123456789abcdef",
				SourceModTime: 1778600000,
				TemplateYAML:  SensitiveBytes("schema_version: 1\n"),
			},
			wantMap: map[string]any{
				"type":          MsgTypeShowLibraryTemplateResult,
				"id":            "show-library-1",
				"success":       true,
				"key_type":      "escrow-v1",
				"template_type": "generic",
				"source_path":   "/tmp/aplane/library/templates/escrow.yaml",
				"source_sha256": "0123456789abcdef",
				"source_mtime":  float64(1778600000),
				"template_yaml": "schema_version: 1\n",
			},
		},
		{
			name: "import_installed_template_result",
			msg: ImportInstalledTemplateResultMessage{
				BaseMessage:   BaseMessage{Type: MsgTypeImportInstalledTemplateResult, ID: "import-installed-1"},
				Success:       true,
				KeyType:       "escrow-v1",
				TemplateType:  "generic",
				AlreadyExists: true,
			},
			wantMap: map[string]any{
				"type":           MsgTypeImportInstalledTemplateResult,
				"id":             "import-installed-1",
				"success":        true,
				"key_type":       "escrow-v1",
				"template_type":  "generic",
				"already_exists": true,
			},
		},
		{
			name: "remove_installed_template_result",
			msg: RemoveInstalledTemplateResultMessage{
				BaseMessage:  BaseMessage{Type: MsgTypeRemoveInstalledTemplateResult, ID: "remove-installed-1"},
				Success:      true,
				KeyType:      "escrow-v1",
				TemplateType: "generic",
				Removed:      true,
			},
			wantMap: map[string]any{
				"type":          MsgTypeRemoveInstalledTemplateResult,
				"id":            "remove-installed-1",
				"success":       true,
				"key_type":      "escrow-v1",
				"template_type": "generic",
				"removed":       true,
			},
		},
		{
			name: "activate_key_type_result",
			msg: ActivateKeyTypeResultMessage{
				BaseMessage:   BaseMessage{Type: MsgTypeActivateKeyTypeResult, ID: "activate-keytype-1"},
				Success:       true,
				KeyType:       "aplane.ed25519.v1",
				AlreadyExists: true,
			},
			wantMap: map[string]any{
				"type":           MsgTypeActivateKeyTypeResult,
				"id":             "activate-keytype-1",
				"success":        true,
				"key_type":       "aplane.ed25519.v1",
				"already_exists": true,
			},
		},
		{
			name: "deactivate_key_type_result",
			msg: DeactivateKeyTypeResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeDeactivateKeyTypeResult, ID: "deactivate-keytype-1"},
				Success:     true,
				KeyType:     "aplane.ed25519.v1",
				Removed:     true,
			},
			wantMap: map[string]any{
				"type":     MsgTypeDeactivateKeyTypeResult,
				"id":       "deactivate-keytype-1",
				"success":  true,
				"key_type": "aplane.ed25519.v1",
				"removed":  true,
			},
		},
		{
			name: "key_types",
			msg: KeyTypesMessage{
				BaseMessage: BaseMessage{Type: MsgTypeKeyTypes, ID: "keytypes-1"},
				KeyTypes: []KeyTypeInfo{{
					KeyType:                   "test.timed-policy.v1",
					Family:                    "timed-allowlist",
					DisplayName:               "Timed Allowlist",
					Description:               "Lock until a round",
					AuthorizationKind:         "logic_sig",
					MnemonicWordCount:         0,
					CosignerComponentKeyTypes: []string{"aplane.witness-falcon1024.v1"},
					CreationParams: []TemplateParamInfo{{
						Name:      "unlock_round",
						Label:     "Unlock Round",
						Type:      "uint64",
						Required:  true,
						Min:       uint64Ptr(1),
						MaxLength: 20,
					}},
				}},
			},
			wantMap: map[string]any{
				"type": MsgTypeKeyTypes,
				"id":   "keytypes-1",
				"key_types": []any{
					map[string]any{
						"key_type":                     "test.timed-policy.v1",
						"family":                       "timed-allowlist",
						"display_name":                 "Timed Allowlist",
						"description":                  "Lock until a round",
						"authorization_kind":           "logic_sig",
						"mnemonic_word_count":          float64(0),
						"mnemonic_import":              false,
						"mnemonic_scheme":              "",
						"cosigner_component_key_types": []any{"aplane.witness-falcon1024.v1"},
						"creation_params": []any{
							map[string]any{
								"name":       "unlock_round",
								"label":      "Unlock Round",
								"type":       "uint64",
								"required":   true,
								"min":        float64(1),
								"max_length": float64(20),
							},
						},
						"runtime_args": nil,
					},
				},
			},
		},
		{
			name: "keys_list",
			msg: KeysListMessage{
				BaseMessage: BaseMessage{Type: MsgTypeKeysList, ID: "keys-1"},
				Keys: []AdminKeyInfo{{
					Address:                  "ADDR1",
					KeyType:                  "native.ed25519",
					Label:                    "treasury",
					GeneratedBy:              "system:product-admin",
					TemplateProvenanceStatus: "conflict",
					TemplateProvenanceNote:   "changed",
				}},
			},
			wantMap: map[string]any{
				"type": MsgTypeKeysList,
				"id":   "keys-1",
				"keys": []any{
					map[string]any{
						"address":                    "ADDR1",
						"key_type":                   "native.ed25519",
						"label":                      "treasury",
						"generated_by":               "system:product-admin",
						"template_provenance_status": "conflict",
						"template_provenance_note":   "changed",
					},
				},
			},
		},
		{
			// The bounded profile carries one rekey setting, never bounded1's
			// administrative operations.
			name: "prepare_generate_result",
			msg: PrepareGenerateResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypePrepareGenerateResult, ID: "prepare-1"},
				Success:     true,
				KeyType:     "aplane.falcon1024.v1",
				Host: &PreparedHostProfile{
					Rekey:  "refused",
					Bounds: &PreparedHostBounds{SpendEffects: []string{"pay"}, MaxFee: 2_000, Layer3Policy: "none"},
				},
			},
			wantMap: map[string]any{
				"type":     MsgTypePrepareGenerateResult,
				"id":       "prepare-1",
				"success":  true,
				"key_type": "aplane.falcon1024.v1",
				"host": map[string]any{
					"rekey": "refused",
					"bounds": map[string]any{
						"spend_effects": []any{"pay"},
						"max_fee":       float64(2_000),
						"layer3_policy": "none",
					},
				},
			},
		},
		{
			// A plain host has no bounds, and its profile carries none.
			name: "prepare_generate_result for a plain host",
			msg: PrepareGenerateResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypePrepareGenerateResult, ID: "prepare-plain"},
				Success:     true,
				KeyType:     "aplane.falcon1024.v1",
				Host:        &PreparedHostProfile{Rekey: "spending_key", CosignerRequired: true},
			},
			wantMap: map[string]any{
				"type":     MsgTypePrepareGenerateResult,
				"id":       "prepare-plain",
				"success":  true,
				"key_type": "aplane.falcon1024.v1",
				"host": map[string]any{
					"rekey":             "spending_key",
					"cosigner_required": true,
				},
			},
		},
		{
			// The signer's warnings ride beside the profile; a fee limit of zero
			// is a value, not an absent one.
			name: "prepare_generate_result with warnings",
			msg: PrepareGenerateResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypePrepareGenerateResult, ID: "prepare-2"},
				Success:     true,
				KeyType:     "aplane.falcon1024.v1",
				Host: &PreparedHostProfile{
					Rekey:  "refused",
					Bounds: &PreparedHostBounds{SpendEffects: []string{"pay"}, MaxFee: 0, Layer3Policy: "none"},
				},
				Warnings: []string{"Fee limit 0 is too low to pay alone. A transaction on its own costs more: spend (at least 2000).", "a second note"},
			},
			wantMap: map[string]any{
				"type":     MsgTypePrepareGenerateResult,
				"id":       "prepare-2",
				"success":  true,
				"key_type": "aplane.falcon1024.v1",
				"host": map[string]any{
					"rekey": "refused",
					"bounds": map[string]any{
						"spend_effects": []any{"pay"},
						"max_fee":       float64(0),
						"layer3_policy": "none",
					},
				},
				"warnings": []any{"Fee limit 0 is too low to pay alone. A transaction on its own costs more: spend (at least 2000).", "a second note"},
			},
		},
		{
			// A generation result carries the signer's warnings about the
			// account it created: one can be new since the review.
			name: "generate_result with warnings",
			msg: GenerateResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeGenerateResult, ID: "generate-1"},
				Success:     true,
				Address:     "ADDR",
				KeyType:     "aplane.falcon1024.v1",
				Warnings:    []string{"Fee limit 0 is too low to pay alone. A transaction on its own costs more: spend (at least 2000).", "The cosigner is a key this signer holds."},
			},
			wantMap: map[string]any{
				"type":     MsgTypeGenerateResult,
				"id":       "generate-1",
				"success":  true,
				"address":  "ADDR",
				"key_type": "aplane.falcon1024.v1",
				"warnings": []any{"Fee limit 0 is too low to pay alone. A transaction on its own costs more: spend (at least 2000).", "The cosigner is a key this signer holds."},
			},
		},
		{
			// An empty list of warnings is left off the wire, like an absent one.
			name: "generate_result without warnings",
			msg: GenerateResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeGenerateResult, ID: "generate-2"},
				Success:     true,
				Address:     "ADDR",
				KeyType:     "native.ed25519",
				Warnings:    []string{},
			},
			wantMap: map[string]any{
				"type":     MsgTypeGenerateResult,
				"id":       "generate-2",
				"success":  true,
				"address":  "ADDR",
				"key_type": "native.ed25519",
			},
		},
		{
			name: "update_admin_setting_result",
			msg: UpdateAdminSettingResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeUpdateAdminSettingResult, ID: "setting-1"},
				Success:     true,
				Key:         "lock_on_disconnect",
				Value:       "false",
			},
			wantMap: map[string]any{
				"type":    MsgTypeUpdateAdminSettingResult,
				"id":      "setting-1",
				"success": true,
				"key":     "lock_on_disconnect",
				"value":   "false",
			},
		},
		{
			name: "get_policy",
			msg:  GetPolicyMessage{BaseMessage: BaseMessage{Type: MsgTypeGetPolicy, ID: "policy-1"}},
			wantMap: map[string]any{
				"type": MsgTypeGetPolicy,
				"id":   "policy-1",
			},
		},
		{
			name: "policy",
			msg: PolicyMessage{
				BaseMessage:     BaseMessage{Type: MsgTypePolicy, ID: "policy-1"},
				Success:         true,
				NodeRole:        "cosigner",
				Documents:       []PolicyDocumentInfoWire{{Key: "K1", SHA256: "abc", Size: 3, SignedAtUnix: 1700000000}},
				Keys:            []PolicyKeyStatusWire{{Key: "K1", Status: "active"}, {Key: "K2", Status: "no_policy"}},
				PolicySetSHA256: "set1",
				GenerationID:    "gen-1",
			},
			wantMap: map[string]any{
				"type":      MsgTypePolicy,
				"id":        "policy-1",
				"success":   true,
				"node_role": "cosigner",
				"documents": []any{map[string]any{"key": "K1", "sha256": "abc", "size": float64(3), "signed_at_unix": float64(1700000000)}},
				"keys": []any{
					map[string]any{"key": "K1", "status": "active"},
					map[string]any{"key": "K2", "status": "no_policy"},
				},
				"policy_set_sha256": "set1",
				"generation_id":     "gen-1",
			},
		},
		{
			name: "get_policy_document",
			msg:  GetPolicyDocumentMessage{BaseMessage: BaseMessage{Type: MsgTypeGetPolicyDocument, ID: "doc-1"}, Key: "K1"},
			wantMap: map[string]any{
				"type": MsgTypeGetPolicyDocument,
				"id":   "doc-1",
				"key":  "K1",
			},
		},
		{
			name: "policy_document",
			msg: PolicyDocumentMessage{
				BaseMessage: BaseMessage{Type: MsgTypePolicyDocument, ID: "doc-1"},
				Success:     true, Key: "K1", Document: "{}\n", SHA256: "abc", SignedAtUnix: 1700000000,
			},
			wantMap: map[string]any{
				"type":           MsgTypePolicyDocument,
				"id":             "doc-1",
				"success":        true,
				"key":            "K1",
				"document":       "{}\n",
				"sha256":         "abc",
				"signed_at_unix": float64(1700000000),
			},
		},
		{
			name: "check_policy",
			msg: CheckPolicyMessage{
				BaseMessage: BaseMessage{Type: MsgTypeCheckPolicy, ID: "check-1"},
				Documents:   []PolicyDocumentWire{{Document: "{}"}},
				Remove:      []string{"K2"},
			},
			wantMap: map[string]any{
				"type":      MsgTypeCheckPolicy,
				"id":        "check-1",
				"documents": []any{map[string]any{"document": "{}"}},
				"remove":    []any{"K2"},
			},
		},
		{
			name: "check_policy_result",
			msg: CheckPolicyResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeCheckPolicyResult, ID: "check-1"},
				Success:     true,
				Errors:      []PolicyProblemWire{{Key: "K1", Pointer: "/limits", Message: "bad"}},
				Warnings:    []PolicyProblemWire{{Key: "K3", Message: "key not held"}},
			},
			wantMap: map[string]any{
				"type":     MsgTypeCheckPolicyResult,
				"id":       "check-1",
				"success":  true,
				"valid":    false,
				"errors":   []any{map[string]any{"key": "K1", "pointer": "/limits", "message": "bad"}},
				"warnings": []any{map[string]any{"key": "K3", "message": "key not held"}},
			},
		},
		{
			name: "apply_policy",
			msg: ApplyPolicyMessage{
				BaseMessage:             BaseMessage{Type: MsgTypeApplyPolicy, ID: "apply-1"},
				Documents:               []PolicyDocumentWire{{Key: "K1", Document: "{}"}},
				Remove:                  []string{"K2"},
				ExpectedPolicySetSHA256: "set1",
				ExpectedSnapshotSHA256:  "snap1",
			},
			wantMap: map[string]any{
				"type":                       MsgTypeApplyPolicy,
				"id":                         "apply-1",
				"documents":                  []any{map[string]any{"key": "K1", "document": "{}"}},
				"remove":                     []any{"K2"},
				"expected_policy_set_sha256": "set1",
				"expected_snapshot_sha256":   "snap1",
			},
		},
		{
			name: "apply_policy_result",
			msg: ApplyPolicyResultMessage{
				BaseMessage: BaseMessage{Type: MsgTypeApplyPolicyResult, ID: "apply-1"},
				Code:        "policy_snapshot_changed",
				Error:       "policy changed",
			},
			wantMap: map[string]any{
				"type":    MsgTypeApplyPolicyResult,
				"id":      "apply-1",
				"success": false,
				"code":    "policy_snapshot_changed",
				"error":   "policy changed",
			},
		},
		{
			name: "client_exists",
			msg: ClientExistsMessage{
				BaseMessage: BaseMessage{Type: MsgTypeClientExists, ID: "client-1"},
			},
			wantMap: map[string]any{
				"type": MsgTypeClientExists,
				"id":   "client-1",
			},
		},
		{
			name: "displace_confirm",
			msg: DisplaceConfirmMessage{
				BaseMessage: BaseMessage{Type: MsgTypeDisplaceConfirm, ID: "client-1"},
			},
			wantMap: map[string]any{
				"type": MsgTypeDisplaceConfirm,
				"id":   "client-1",
			},
		},
		{
			name: "displaced",
			msg: DisplacedMessage{
				BaseMessage: BaseMessage{Type: MsgTypeDisplaced, ID: "client-2"},
				Reason:      "replaced by new admin session",
			},
			wantMap: map[string]any{
				"type":   MsgTypeDisplaced,
				"id":     "client-2",
				"reason": "replaced by new admin session",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := MarshalAdminMessage(tt.msg)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			var got map[string]any
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if msgType, _ := tt.wantMap["type"].(string); msgType != "" {
				if kind, ok := InferMessageKind(msgType); ok {
					tt.wantMap["kind"] = string(kind)
				}
			}
			if !reflect.DeepEqual(got, tt.wantMap) {
				t.Fatalf("JSON shape mismatch\n got: %#v\nwant: %#v", got, tt.wantMap)
			}
		})
	}
}

func uint64Ptr(v uint64) *uint64 {
	return &v
}

func TestSensitiveBytesMarshalUnmarshalAndZero(t *testing.T) {
	backupData := []byte(`{"kind":"request","type":"backup","id":"backup-1","export_passphrase":"backup-secret"}`)
	var backupMsg BackupMessage
	if err := json.Unmarshal(backupData, &backupMsg); err != nil {
		t.Fatalf("Unmarshal(backup) error = %v", err)
	}
	if got := string(backupMsg.ExportPassphrase); got != "backup-secret" {
		t.Fatalf("backup ExportPassphrase = %q, want backup-secret", got)
	}
	backupMsg.ExportPassphrase.Zero()
	if string(backupMsg.ExportPassphrase) == "backup-secret" {
		t.Fatal("backup Zero() left passphrase contents intact")
	}

	data := []byte(`{"kind":"request","type":"preview_restore","id":"preview-1","archive_path":"backup.tar.gz","export_passphrase":"secret"}`)
	var msg PreviewRestoreMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if got := string(msg.ExportPassphrase); got != "secret" {
		t.Fatalf("ExportPassphrase = %q, want secret", got)
	}

	clone := msg.ExportPassphrase.Clone()
	if string(clone) != "secret" {
		t.Fatalf("Clone() = %q, want secret", string(clone))
	}
	msg.ExportPassphrase.Zero()
	if string(msg.ExportPassphrase) == "secret" {
		t.Fatal("Zero() left passphrase contents intact")
	}
	if string(clone) != "secret" {
		t.Fatalf("Zero() mutated clone to %q", string(clone))
	}

	escaped := []byte(`{"kind":"request","type":"preview_restore","id":"preview-escaped","archive_path":"backup.tar.gz","export_passphrase":"sec\u0072et\n"}`)
	var escapedMsg PreviewRestoreMessage
	if err := json.Unmarshal(escaped, &escapedMsg); err != nil {
		t.Fatalf("Unmarshal(escaped) error = %v", err)
	}
	if got := string(escapedMsg.ExportPassphrase); got != "secret\n" {
		t.Fatalf("escaped ExportPassphrase = %q, want secret newline", got)
	}

	marshaled, err := MarshalAdminMessage(PreviewRestoreMessage{
		BaseMessage:      BaseMessage{Type: MsgTypePreviewRestore, ID: "preview-2"},
		ArchivePath:      "backup.tar.gz",
		ExportPassphrase: NewSensitiveBytes("secret"),
	})
	if err != nil {
		t.Fatalf("MarshalAdminMessage() error = %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(marshaled, &got); err != nil {
		t.Fatalf("Unmarshal(marshaled) error = %v", err)
	}
	if got["export_passphrase"] != "secret" {
		t.Fatalf("export_passphrase = %#v, want JSON string", got["export_passphrase"])
	}
}

// TestSensitiveBytesUTF8RoundTrip pins the documented contract: SensitiveBytes
// carries UTF-8 text and survives marshal/unmarshal byte-for-byte, including
// multi-byte runes. (Non-UTF-8 binary must not use this type — a JSON string
// would corrupt it to U+FFFD on the peer.)
func TestSensitiveBytesUTF8RoundTrip(t *testing.T) {
	original := NewSensitiveBytes("p\u00e4ss\u00fcw\u00f6rd \u26a0 \U0001f510 \u3053\u3093\u306b\u3061\u306f")
	encoded, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var decoded SensitiveBytes
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if string(decoded) != string(original) {
		t.Fatalf("round-trip = %q, want %q", decoded, original)
	}
}

func TestAdminPassphraseMessagesKeepStringJSONShape(t *testing.T) {
	tests := []struct {
		name       string
		raw        []byte
		msg        any
		fieldNames []string
		values     []string
		check      func(*testing.T, any)
		zero       func(any)
	}{
		{
			name:       "auth",
			raw:        []byte(`{"kind":"request","type":"auth","id":"auth-1","passphrase":"auth-secret","protocol_version":16}`),
			msg:        &AuthMessage{},
			fieldNames: []string{"passphrase"},
			values:     []string{"auth-secret"},
			check: func(t *testing.T, msg any) {
				t.Helper()
				auth := msg.(*AuthMessage)
				if got := string(auth.Passphrase); got != "auth-secret" {
					t.Fatalf("AuthMessage.Passphrase = %q, want auth-secret", got)
				}
			},
			zero: func(msg any) {
				msg.(*AuthMessage).Passphrase.Zero()
			},
		},
		{
			name:       "unlock",
			raw:        []byte(`{"kind":"request","type":"unlock","id":"unlock-1","passphrase":"unlock-secret"}`),
			msg:        &UnlockMessage{},
			fieldNames: []string{"passphrase"},
			values:     []string{"unlock-secret"},
			check: func(t *testing.T, msg any) {
				t.Helper()
				unlock := msg.(*UnlockMessage)
				if got := string(unlock.Passphrase); got != "unlock-secret" {
					t.Fatalf("UnlockMessage.Passphrase = %q, want unlock-secret", got)
				}
			},
			zero: func(msg any) {
				msg.(*UnlockMessage).Passphrase.Zero()
			},
		},
		{
			name:       "change_store_passphrase",
			raw:        []byte(`{"kind":"request","type":"change_store_passphrase","id":"change-1","current_passphrase":"old-secret","new_passphrase":"new-secret"}`),
			msg:        &ChangeStorePassphraseMessage{},
			fieldNames: []string{"current_passphrase", "new_passphrase"},
			values:     []string{"old-secret", "new-secret"},
			check: func(t *testing.T, msg any) {
				t.Helper()
				change := msg.(*ChangeStorePassphraseMessage)
				if got := string(change.CurrentPassphrase); got != "old-secret" {
					t.Fatalf("ChangeStorePassphraseMessage.CurrentPassphrase = %q, want old-secret", got)
				}
				if got := string(change.NewPassphrase); got != "new-secret" {
					t.Fatalf("ChangeStorePassphraseMessage.NewPassphrase = %q, want new-secret", got)
				}
			},
			zero: func(msg any) {
				change := msg.(*ChangeStorePassphraseMessage)
				change.CurrentPassphrase.Zero()
				change.NewPassphrase.Zero()
			},
		},
		{
			name:       "export_key",
			raw:        []byte(`{"kind":"request","type":"export_key","id":"export-1","address":"ADDR","passphrase":"export-secret"}`),
			msg:        &ExportKeyMessage{},
			fieldNames: []string{"passphrase"},
			values:     []string{"export-secret"},
			check: func(t *testing.T, msg any) {
				t.Helper()
				export := msg.(*ExportKeyMessage)
				if got := string(export.Passphrase); got != "export-secret" {
					t.Fatalf("ExportKeyMessage.Passphrase = %q, want export-secret", got)
				}
			},
			zero: func(msg any) {
				msg.(*ExportKeyMessage).Passphrase.Zero()
			},
		},
		{
			name:       "import_key",
			raw:        []byte(`{"kind":"request","type":"import_key","id":"import-1","key_type":"native.ed25519","mnemonic":"recovery words"}`),
			msg:        &ImportKeyMessage{},
			fieldNames: []string{"mnemonic"},
			values:     []string{"recovery words"},
			check: func(t *testing.T, msg any) {
				t.Helper()
				imported := msg.(*ImportKeyMessage)
				if got := string(imported.Mnemonic); got != "recovery words" {
					t.Fatalf("ImportKeyMessage.Mnemonic = %q, want recovery words", got)
				}
			},
			zero: func(msg any) {
				msg.(*ImportKeyMessage).Mnemonic.Zero()
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := json.Unmarshal(tt.raw, tt.msg); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			tt.check(t, tt.msg)

			marshaled, err := MarshalAdminMessage(tt.msg)
			if err != nil {
				t.Fatalf("MarshalAdminMessage() error = %v", err)
			}
			var got map[string]any
			if err := json.Unmarshal(marshaled, &got); err != nil {
				t.Fatalf("Unmarshal(marshaled) error = %v", err)
			}
			for i, fieldName := range tt.fieldNames {
				if got[fieldName] != tt.values[i] {
					t.Fatalf("%s = %#v, want JSON string %q", fieldName, got[fieldName], tt.values[i])
				}
			}

			tt.zero(tt.msg)
			for i, fieldName := range tt.fieldNames {
				marshaled, err := MarshalAdminMessage(tt.msg)
				if err != nil {
					t.Fatalf("MarshalAdminMessage(zeroed) error = %v", err)
				}
				var zeroed map[string]any
				if err := json.Unmarshal(marshaled, &zeroed); err != nil {
					t.Fatalf("Unmarshal(zeroed) error = %v", err)
				}
				if zeroed[fieldName] == tt.values[i] {
					t.Fatalf("%s retained passphrase contents after Zero()", fieldName)
				}
			}
		})
	}
}

func TestParseAdminBaseMessageRejectsMissingKind(t *testing.T) {
	data := []byte(`{"type":"keys_changed","key_count":2}`)

	_, err := ParseAdminBaseMessage(data)
	if err == nil {
		t.Fatal("ParseAdminBaseMessage() error = nil, want missing-kind error")
	}
}

func TestCodeForErrorPrefersAttachedCode(t *testing.T) {
	err := WithCode(ErrCodeKeyNotFound, fmt.Errorf("reworded operator-facing message"))
	if got := CodeForError(err); got != ErrCodeKeyNotFound {
		t.Fatalf("CodeForError(coded) = %q, want %q", got, ErrCodeKeyNotFound)
	}

	err = fmt.Errorf("Key not found: ADDR")
	if got := CodeForError(err); got != ErrCodeInternal {
		t.Fatalf("CodeForError(uncoded prose) = %q, want %q", got, ErrCodeInternal)
	}
}
