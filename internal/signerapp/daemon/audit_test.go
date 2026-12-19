// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	signerapproval "github.com/aplane-algo/aplane/internal/signerapp/approval"
	signeraudit "github.com/aplane-algo/aplane/internal/signerapp/audit"
	signersigning "github.com/aplane-algo/aplane/internal/signerapp/signing"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func init() {
	// Register providers for tests
	RegisterProviders()
}

func TestSigningProvidersAreRegistered(t *testing.T) {
	// Verify signing providers are registered
	families := signing.GetRegisteredFamilies()
	if len(families) == 0 {
		t.Fatal("no signing providers registered")
	}
}

func TestAuditRuntimeEventsOmitProductLocator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogSignRequestAttributed(auditAttribution{}, "ADDR", "SENDER", "pay", "send 1 ALGO")
	logger.LogSignApprovedAttributed(auditAttribution{}, signeraudit.TxnRecord{TxnAuth: "ADDR", TxnSender: "SENDER", TxnDetails: "send 1 ALGO"})
	logger.LogSignRejectedAttributed(auditAttribution{}, "ADDR", "SENDER", "operator rejected", "")
	logger.LogSignFailedAttributed(auditAttribution{}, "ADDR", "SENDER", "key load error")
	logger.LogKeyReload(5)
	logger.LogKeyRejected("/tmp/BAD.key", "logic_sig_address_invalid: logic sig key file address is on-curve")
	logger.LogClientEnrolledContext(adminserver.SessionContext{}, "SHA256:abc", auth.RoleClient, "laptop", "10.0.0.1", "", nil)
	logger.LogAuthFailedAttributed("alice", "10.0.0.1", "invalid_credentials")
	logger.LogSSHSessionConnected("10.0.0.1", "SHA256:abc", auth.RoleClient)
	logger.LogSSHSessionDisconnected("10.0.0.1", "SHA256:abc", auth.RoleClient)
	logger.LogPassphraseChanged(context.Background(), 2, 1, 3, 4)
	logger.LogPassphraseChangeFailed(context.Background(), "invalid passphrase")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 12 {
		t.Fatalf("expected 12 audit entries, got %d", len(lines))
	}

	for i, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d: unmarshal error: %v", i, err)
		}
		if _, ok := entry["identity_id"]; ok {
			t.Errorf("line %d contains identity_id: %#v", i, entry)
		}
		if _, ok := entry["target_identity_id"]; ok {
			t.Errorf("line %d contains target_identity_id: %#v", i, entry)
		}
	}

	var keyReload signeraudit.AuditEntry
	if err := json.Unmarshal([]byte(lines[4]), &keyReload); err != nil {
		t.Fatalf("decode key reload entry: %v", err)
	}
	if keyReload.Event != signeraudit.AuditKeyReload || keyReload.Principal != auth.SystemProductAdminPrincipalID || keyReload.RequesterPrincipal != auth.SystemProductAdminPrincipalID {
		t.Fatalf("key reload attribution = %#v", keyReload)
	}

	var sshConn, sshDisc, passChanged signeraudit.AuditEntry
	if err := json.Unmarshal([]byte(lines[8]), &sshConn); err != nil {
		t.Fatalf("decode ssh connect entry: %v", err)
	}
	if sshConn.Event != signeraudit.AuditSessionConnected || sshConn.Transport != "ssh" ||
		sshConn.Principal != auth.RoleClient.PrincipalID("SHA256:abc") ||
		sshConn.RequesterPrincipal != auth.RoleClient.PrincipalID("SHA256:abc") ||
		sshConn.SSHFingerprint != "SHA256:abc" {
		t.Fatalf("ssh connect attribution = %#v", sshConn)
	}
	if err := json.Unmarshal([]byte(lines[9]), &sshDisc); err != nil {
		t.Fatalf("decode ssh disconnect entry: %v", err)
	}
	if sshDisc.Event != signeraudit.AuditSessionDisconnected || sshDisc.Transport != "ssh" ||
		sshDisc.Principal != auth.RoleClient.PrincipalID("SHA256:abc") ||
		sshDisc.RequesterPrincipal != auth.RoleClient.PrincipalID("SHA256:abc") {
		t.Fatalf("ssh disconnect attribution = %#v", sshDisc)
	}
	if err := json.Unmarshal([]byte(lines[10]), &passChanged); err != nil {
		t.Fatalf("decode passphrase changed entry: %v", err)
	}
	wantMigrated := signeraudit.PassphraseMigration{Keys: 2, Templates: 1, PolicySidecars: 3, SourceTokenFiles: 4}
	if passChanged.Event != signeraudit.AuditPassphraseChanged || passChanged.Migrated == nil ||
		*passChanged.Migrated != wantMigrated || passChanged.Reason != "" {
		t.Fatalf("passphrase changed = %#v, want migrated %+v", passChanged, wantMigrated)
	}
}

func TestAuditKeyRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogKeyRejected("/tmp/BAD.key", "logic_sig_address_invalid: logic sig key file address is on-curve")

	entries := readAuditEntries(t, path)
	if len(entries) != 1 {
		t.Fatalf("entry count = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Event != signeraudit.AuditKeyRejected || entry.Outcome != "rejected" {
		t.Fatalf("entry event/outcome = %s/%s, want %s/rejected", entry.Event, entry.Outcome, signeraudit.AuditKeyRejected)
	}
	if entry.KeyFile != "BAD.key" || entry.Reason != "logic_sig_address_invalid: logic sig key file address is on-curve" {
		t.Fatalf("entry key file %q, reason %q", entry.KeyFile, entry.Reason)
	}
}

func TestAuditSigningAttributionFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogSignRequestAttributed(auditAttribution{}, "ADDR", "SENDER", "pay", "send 1 ALGO")
	logger.LogSignApprovedAttributed(auditAttribution{}, signeraudit.TxnRecord{TxnAuth: "ADDR", TxnSender: "SENDER", TxnDetails: "txn signed"})
	logger.LogSignRejectedAttributed(auditAttribution{}, "ADDR", "SENDER", "operator rejected", "")

	entries := readAuditEntries(t, path)
	if len(entries) != 3 {
		t.Fatalf("entry count = %d, want 3", len(entries))
	}

	if entries[0].RequesterPrincipal != "" || entries[0].ApproverPrincipal != "" || entries[0].Outcome != "requested" {
		t.Fatalf("request attribution = %#v", entries[0])
	}
	if entries[1].RequesterPrincipal != "" || entries[1].ApproverPrincipal != "" || entries[1].Outcome != "approved" {
		t.Fatalf("approval attribution = %#v", entries[1])
	}
	if entries[2].RequesterPrincipal != "" || entries[2].ApproverPrincipal != "" || entries[2].Outcome != "rejected" {
		t.Fatalf("rejection attribution = %#v", entries[2])
	}
}

func TestAuditSigningPolicyRuleID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogSignApprovedAttributed(auditAttribution{}, signeraudit.TxnRecord{TxnAuth: "ADDR", TxnSender: "SENDER", TxnDetails: "txn signed", PolicyRuleID: "review_algo_payment_exceeded"})
	logger.LogSignRejectedAttributed(auditAttribution{}, "ADDR", "SENDER", "operator rejected", "always_review_warnings")

	entries := readAuditEntries(t, path)
	if len(entries) != 2 {
		t.Fatalf("entry count = %d, want 2", len(entries))
	}
	if got := entries[0].PolicyRuleID; got != "review_algo_payment_exceeded" {
		t.Fatalf("approved policy_rule_id = %q", got)
	}
	if got := entries[1].PolicyRuleID; got != "always_review_warnings" {
		t.Fatalf("rejected policy_rule_id = %q", got)
	}
}

func TestAuditSessionContextAttribution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	ctx := adminserver.SessionContext{
		SessionID:  "admin-42",
		Origin:     adminserver.OriginLocal,
		RemoteAddr: "10.0.0.1:2222",
		AdminPrincipal: adminserver.SessionPrincipal{
			ID:     "alice-admin",
			Type:   "service",
			Method: "ssh-passphrase",
		},
		RequesterPrincipal: adminserver.SessionPrincipal{ID: "requester"},
		ApproverPrincipal:  adminserver.SessionPrincipal{ID: "approver"},
	}
	logger.LogSessionConnectedContext(ctx, "")
	logger.LogSessionDisconnectedContext(ctx, "")

	entries := readAuditEntries(t, path)
	if len(entries) != 2 {
		t.Fatalf("entry count = %d, want 2", len(entries))
	}
	for _, entry := range entries {
		if entry.Principal != "alice-admin" || entry.RequesterPrincipal != "requester" || entry.ApproverPrincipal != "approver" {
			t.Fatalf("session principal attribution = %#v", entry)
		}
		if entry.AdminSessionID != "admin-42" || entry.Transport != "ipc" || entry.RemoteAddr != "10.0.0.1:2222" {
			t.Fatalf("session transport attribution = %#v", entry)
		}
	}
	if entries[0].Outcome != "connected" || entries[1].Outcome != "disconnected" {
		t.Fatalf("session outcomes = %q/%q, want connected/disconnected", entries[0].Outcome, entries[1].Outcome)
	}
}

func TestAuditAuthorizationDeniedCarriesSessionAndActionContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	ctx := adminserver.SessionContext{
		SessionID:      "admin-42",
		Origin:         adminserver.OriginLocal,
		RemoteAddr:     "10.0.0.1:2222",
		AdminPrincipal: adminserver.SessionPrincipal{ID: "alice-admin"},
	}
	logger.LogAuthorizationDenied(ctx, auth.ActionKeysDelete, auth.Resource{
		Type: "key",
		ID:   "ADDR",
	}, "forbidden")

	entries := readAuditEntries(t, path)
	if len(entries) != 1 {
		t.Fatalf("entry count = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Event != signeraudit.AuditAuthorizationDenied || entry.Outcome != "denied" {
		t.Fatalf("entry event/outcome = %q/%q, want authorization denied", entry.Event, entry.Outcome)
	}
	if entry.Principal != "alice-admin" || entry.RequesterPrincipal != "alice-admin" {
		t.Fatalf("entry principal fields = %#v, want alice-admin", entry)
	}
	if entry.AdminSessionID != "admin-42" || entry.Transport != "ipc" || entry.RemoteAddr != "10.0.0.1:2222" {
		t.Fatalf("entry session fields = %#v", entry)
	}
	if entry.AuthorizationAction != "keys.delete" || entry.ResourceType != "key" || entry.ResourceID != "ADDR" ||
		entry.Reason != "forbidden" {
		t.Fatalf("entry = %#v, want keys.delete on key ADDR, reason forbidden", entry)
	}
}

func TestHTTPSigningAuditAttributionUsesRequestIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	r := requestWithIdentityID(http.MethodPost, "/sign", nil, "alice")
	r.RemoteAddr = "203.0.113.10:4000"
	attr := signingAuditAttributionFromRequest(r)
	attr.RequestID = "req-1"
	audit := &signingAuditLogger{log: logger, attribution: attr}

	audit.LogRequest(signersigning.RequestToSign, "ADDR", "SENDER", "pay", "send 1 ALGO")
	audit.RecordApprovalResponse(signerapproval.SignResponse{ID: "req-1", Approved: true, ApproverPrincipal: "alice-admin"})
	audit.LogSignApproved(signersigning.SignedRecord{AuthAddress: "ADDR", TxnSender: "SENDER", Details: "txn signed", PolicyRuleID: "always_review_warnings"})

	entries := readAuditEntries(t, path)
	if len(entries) != 2 {
		t.Fatalf("entry count = %d, want 2", len(entries))
	}
	for _, entry := range entries {
		if entry.RequesterPrincipal != "alice" {
			t.Fatalf("HTTP signing attribution = %#v", entry)
		}
		if entry.Transport != auditTransportHTTP || entry.RemoteAddr != "203.0.113.10:4000" {
			t.Fatalf("HTTP transport attribution = %#v", entry)
		}
	}
	if entries[0].ApproverPrincipal != "" {
		t.Fatalf("request approver_principal = %q, want empty", entries[0].ApproverPrincipal)
	}
	if entries[1].ApproverPrincipal != "alice-admin" {
		t.Fatalf("approval approver_principal = %q, want alice-admin", entries[1].ApproverPrincipal)
	}
	if entries[1].PolicyRuleID != "always_review_warnings" {
		t.Fatalf("approval policy_rule_id = %q, want always_review_warnings", entries[1].PolicyRuleID)
	}
	for _, entry := range entries {
		if entry.OperationID != "req-1" {
			t.Fatalf("%s operation_id = %q, want the request ID", entry.Event, entry.OperationID)
		}
	}
}

func TestHandleSignWritesHTTPAttributedAuditEntries(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	server.config.UserAutoApprove = true
	server.productRuntime().Config().SetUserAutoApprove(true)

	genBody, _ := json.Marshal(AdminGenerateRequest{KeyType: "native.ed25519"})
	genW := httptest.NewRecorder()
	server.handleAdminGenerate(genW, requestWithIdentity(http.MethodPost, "/admin/generate", genBody))
	if genW.Code != http.StatusOK {
		t.Fatalf("generate failed: %d: %s", genW.Code, genW.Body.String())
	}

	var genResp AdminGenerateResponse
	decodeResponse(t, genW, &genResp)

	if err := reloadKeysForTest(server); err != nil {
		t.Fatalf("reloadKeysForTest() error = %v", err)
	}
	ir := server.productRuntime()
	ir.SnapshotKeySession().InitializeSession()

	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	server.auditLog = logger

	sp := types.SuggestedParams{
		Fee:             types.MicroAlgos(1000),
		GenesisHash:     testnetGenesisHashBytes(t),
		GenesisID:       "testnet-v1.0",
		FirstRoundValid: 100,
		LastRoundValid:  200,
	}
	txn, err := transaction.MakePaymentTxn(
		genResp.Address,
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
		12345,
		[]byte("audit-attribution"),
		"",
		sp,
	)
	if err != nil {
		t.Fatalf("MakePaymentTxn() error = %v", err)
	}
	reqJSON, err := json.Marshal(signerapi.GroupSignRequest{
		Requests: []signerapi.SignRequest{{
			AuthAddress: genResp.Address,
			TxnBytesHex: txnutil.EncodeWithPrefixHex(txn),
		}},
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	fingerprint := enrollTestClient(t, server, "audit-client")
	r := httptest.NewRequest(http.MethodPost, "/sign", bytes.NewReader(reqJSON))
	r = r.WithContext(auth.ContextWithConnIdentity(r.Context(), auth.ConnIdentity{KeyFingerprint: fingerprint, Role: auth.RoleClient}))
	r.RemoteAddr = "203.0.113.12:5000"
	w := httptest.NewRecorder()
	server.requireAuth(
		auth.ActionSignRequest,
		auth.Resource{Type: "transaction"},
		server.handleSign,
	)(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("/sign failed: %d: %s", w.Code, w.Body.String())
	}

	entries := readAuditEntries(t, path)
	if len(entries) != 2 {
		t.Fatalf("entry count = %d, want 2", len(entries))
	}
	if entries[0].Event != signeraudit.AuditSignRequest || entries[1].Event != signeraudit.AuditSignApproved {
		t.Fatalf("audit events = %q/%q, want request/approved", entries[0].Event, entries[1].Event)
	}
	for _, entry := range entries {
		if entry.RequesterPrincipal != auth.RoleClient.PrincipalID(fingerprint) {
			t.Fatalf("HTTP signing identity attribution = %#v, want client %s", entry, fingerprint)
		}
		if entry.Transport != auditTransportHTTP || entry.RemoteAddr != "203.0.113.12:5000" {
			t.Fatalf("HTTP signing transport attribution = %#v", entry)
		}
	}
}

func TestAuditProcessLevelEventsOmitProductLocator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogServerStart(3)
	logger.LogServerStop()
	logger.LogServerStopIncomplete("SSH server: deadline exceeded")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit entries, got %d", len(lines))
	}

	for i, line := range lines {
		var entry signeraudit.AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d: unmarshal error: %v", i, err)
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("line %d: unmarshal fields: %v", i, err)
		}
		if _, ok := fields["identity_id"]; ok {
			t.Errorf("line %d contains identity_id: %#v", i, fields)
		}
		if _, ok := fields["target_identity_id"]; ok {
			t.Errorf("line %d contains target_identity_id: %#v", i, fields)
		}
		if entry.Event == signeraudit.AuditServerStopIncomplete && (entry.Outcome != "failed" || entry.Reason == "") {
			t.Errorf("incomplete shutdown entry = %#v, want failed outcome and reason", entry)
		}
	}
}

func TestAuditPreAuthFailureHasNoPrincipalOrProductLocator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogAuthFailed("10.0.0.1", "missing_credentials")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &entry); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"identity_id", "target_identity_id", "principal"} {
		if _, ok := entry[field]; ok {
			t.Errorf("pre-auth failure contains %s: %#v", field, entry)
		}
	}
}

func TestAuditKeyMutationEventsCarryAddressAndReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogKeyGenerated(context.Background(), "ADDR1", "native.ed25519")
	logger.LogKeyDeleted(context.Background(), "ADDR2", "/tmp/deleted/ADDR2.key")
	logger.LogKeyImported(context.Background(), "ADDR4", "native.ed25519")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit entries, got %d", len(lines))
	}

	var generated signeraudit.AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &generated); err != nil {
		t.Fatal(err)
	}
	if generated.Event != signeraudit.AuditKeyGenerated || generated.TxnAuth != "ADDR1" ||
		generated.KeyType != "native.ed25519" || generated.Reason != "" {
		t.Fatalf("unexpected generated entry: %#v", generated)
	}

	var deleted signeraudit.AuditEntry
	if err := json.Unmarshal([]byte(lines[1]), &deleted); err != nil {
		t.Fatal(err)
	}
	if deleted.Event != signeraudit.AuditKeyDeleted || deleted.TxnAuth != "ADDR2" ||
		deleted.KeyFile != "ADDR2.key" || deleted.Reason != "" {
		t.Fatalf("unexpected deleted entry: %#v", deleted)
	}

	var imported signeraudit.AuditEntry
	if err := json.Unmarshal([]byte(lines[2]), &imported); err != nil {
		t.Fatal(err)
	}
	if imported.Event != signeraudit.AuditKeyImported || imported.TxnAuth != "ADDR4" ||
		imported.KeyType != "native.ed25519" || imported.Reason != "" {
		t.Fatalf("unexpected imported entry: %#v", imported)
	}
}

func readAuditEntries(t *testing.T, path string) []signeraudit.AuditEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	entries := make([]signeraudit.AuditEntry, 0, len(lines))
	for i, line := range lines {
		var entry signeraudit.AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d: unmarshal error: %v", i, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

// Key and passphrase events name whoever the context says asked: a request
// attribution, else an admin session, else the product admin.
func TestAuditKeyMutationAttributionFromContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()

	session := adminserver.SessionContext{
		SessionID:      "sess-1",
		Origin:         adminserver.OriginLocal,
		AdminPrincipal: adminserver.SessionPrincipal{ID: "system:product-admin"},
	}
	logger.LogKeyGenerated(context.Background(), "ADDR1", "native.ed25519")
	logger.LogKeyGenerated(signeraudit.WithAttribution(context.Background(), auditAttribution{
		RequesterPrincipal: "client:SHA256:abc", Transport: auditTransportHTTP, RemoteAddr: "127.0.0.1:5",
	}), "ADDR2", "native.ed25519")
	logger.LogPassphraseChanged(adminserver.WithSessionContext(context.Background(), session), 1, 0, 2, 3)

	entries := readAuditEntries(t, path)
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(entries))
	}
	if e := entries[0]; e.Principal != "system:product-admin" || e.AdminSessionID != "" || e.Transport != "" {
		t.Errorf("no attribution: %#v", e)
	}
	if e := entries[1]; e.Principal != "client:SHA256:abc" || e.RequesterPrincipal != "client:SHA256:abc" || e.Transport != auditTransportHTTP || e.RemoteAddr != "127.0.0.1:5" {
		t.Errorf("request attribution: %#v", e)
	}
	if e := entries[2]; e.Principal != "system:product-admin" || e.AdminSessionID != "sess-1" || e.Transport != "ipc" {
		t.Errorf("session attribution: %#v", e)
	}
}

// The signing service's recovery entries name whoever the request context
// says sent them: the HTTP client, through the context its handler passes,
// or the apadmin session. The grant goes in grant_id and the service's detail
// in reason.
func TestSigningAuditLoggerRecordsRotatingRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	r := requestWithIdentityID(http.MethodPost, "/admin/rotating/recover", nil, "alice")
	audit := &signingAuditLogger{log: logger, attribution: signingAuditAttributionFromRequest(r)}
	session := adminserver.SessionContext{
		SessionID:      "sess-1",
		Origin:         adminserver.OriginLocal,
		AdminPrincipal: adminserver.SessionPrincipal{ID: "system:product-admin"},
	}

	audit.LogRotatingRecovery(keyMutationAuditContext(r), "ACCT", "cancel", 7, "cancelled")
	audit.LogRotatingRecovery(adminserver.WithSessionContext(context.Background(), session), "ACCT", "start", 8, "max_stages 4, timeout 1m0s")

	entries := readAuditEntries(t, path)
	if len(entries) != 2 {
		t.Fatalf("entries = %#v", entries)
	}
	if e := entries[0]; e.Event != signeraudit.AuditRotatingRecovery || e.RequesterPrincipal != "alice" || e.Transport != auditTransportHTTP ||
		e.TxnAuth != "ACCT" || e.Outcome != "cancel" || e.GrantID != 7 || e.Reason != "cancelled" {
		t.Fatalf("HTTP entry = %#v", e)
	}
	if e := entries[1]; e.Event != signeraudit.AuditRotatingRecovery || e.Principal != "system:product-admin" || e.AdminSessionID != "sess-1" ||
		e.Transport != "ipc" || e.Outcome != "start" || e.GrantID != 8 || e.Reason != "max_stages 4, timeout 1m0s" {
		t.Fatalf("session entry = %#v", e)
	}
}
