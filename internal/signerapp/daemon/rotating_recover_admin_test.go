// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
	signeraudit "github.com/aplane-algo/aplane/internal/signerapp/audit"
	"github.com/aplane-algo/aplane/lsig/rotatingtriplewotsc/signerops"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// An apadmin session's start runs a grant the stage table worker carries out,
// and /status reports the stage it found. A second start and a start while
// locked are refused, and a cancel runs either way. Each request the service
// takes is audited as the session.
func TestRotatingRecoverThroughAnAdminSession(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	node := &mockAccountNode{}
	server.config.Algod = config.AlgodConfig{"testnet": &config.AlgodNetworkConfig{Server: "http://mock-algod"}}
	server.config.Rotating.StageHorizon = 2
	server.config.Rotating.RecoveryMaxStages = 0
	server.stageFillBatch, server.stageFillMaxDeriv = 4, 4
	server.makeAlgod = func(serverURL, token string) (*algod.Client, error) {
		return algod.MakeClientWithTransport(serverURL, token, nil, node.transport())
	}
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	server.auditLog = logger
	account, secret := installRotatingKey(t, server)
	acct := account.String()

	recorder := &ipcJSONRecorderConn{}
	session := newBoundTestSession(&IPCServer{signer: server}, recorder, ir)
	recover := func(id, account, action string, stage *uint64) map[string]any {
		t.Helper()
		dispatchIPCMessage(t, session, protocol.RotatingRecoverMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRotatingRecover, ID: id},
			Account:     account, Action: action, Stage: stage, MaxStages: 50,
		})
		for _, msg := range recorder.messages(t) {
			if msg["id"] == id {
				return msg
			}
		}
		t.Fatalf("%s: no response", id)
		return nil
	}

	if got := recover("unknown", types.Address{1}.String(), "start", nil); got["success"] != false || got["code"] != protocol.ErrCodeInvalidRequest {
		t.Fatalf("unknown account: %v", got)
	}

	hint := uint64(5)
	started := recover("start", acct, "start", &hint)
	recovery, _ := started["recovery"].(map[string]any)
	if started["success"] != true || started["grant_id"] == nil || recovery["active"] != true || recovery["kind"] != "operator" || recovery["hint"] != float64(5) {
		t.Fatalf("start: %v", started)
	}
	grantID := uint64(started["grant_id"].(float64))
	if got := recover("again", acct, "start", nil); got["success"] != false || got["code"] != protocol.ErrCodeInvalidRequest {
		t.Fatalf("second start: %v", got)
	}

	// The worker runs the grant to the account's stage, 5.
	stage5, err := signerops.StageOps{}.StageAddress(secret, 5)
	if err != nil {
		t.Fatal(err)
	}
	node.set(stage5.String(), 100)
	for i := 0; i < 8; i++ {
		if wait := server.fillStageTables(context.Background(), ir); wait == stageTableIdleInterval {
			break
		}
	}
	status := server.restService().Status(ir)
	if len(status.Rotating) != 1 || status.Rotating[0].Account != acct || status.Rotating[0].Classification != signerapi.RotatingClassStage ||
		status.Rotating[0].Stage == nil || *status.Rotating[0].Stage != 5 {
		t.Fatalf("/status rotating = %+v", status.Rotating)
	}
	if rec := status.Rotating[0].Recovery; rec == nil || rec.Active || rec.Stopped != "found" || rec.StoppedGrantID != grantID ||
		rec.StoppedStage == nil || *rec.StoppedStage != 5 {
		t.Fatalf("/status recovery = %+v", rec)
	}

	if got := recover("cancel-none", acct, "cancel", nil); got["success"] != true || got["grant_id"] != nil {
		t.Fatalf("cancel of nothing: %v", got)
	}

	server.lock()
	if got := recover("locked-start", acct, "start", nil); got["success"] != false || got["code"] != protocol.ErrCodeSignerLocked {
		t.Fatalf("locked start: %v", got)
	}
	if got := recover("locked-cancel", acct, "cancel", nil); got["success"] != true {
		t.Fatalf("locked cancel: %v", got)
	}

	sessionID := session.SessionContext().SessionID
	var recorded []string
	for _, e := range readAuditEntries(t, auditPath) {
		if e.Event != signeraudit.AuditRotatingRecovery {
			continue
		}
		if e.AdminSessionID != sessionID || e.Transport != "ipc" || e.TxnAuth != acct {
			t.Errorf("entry not attributed to the session: %#v", e)
		}
		recorded = append(recorded, e.Outcome)
	}
	if want := []string{adminproto.RotatingRecoverActionStart, adminproto.RotatingRecoverActionCancel, adminproto.RotatingRecoverActionCancel}; !slices.Equal(recorded, want) {
		t.Fatalf("recovery entries = %v, want %v", recorded, want)
	}
}

// A grant lives only while the signer stays unlocked. An owning session's end
// locks the signer under lock_on_disconnect, which ends every grant, so
// apadmin starts one in an auth_only session, whose end never locks: the
// grant outlives it.
func TestRotatingRecoverGrantOutlivesAnAuthOnlySession(t *testing.T) {
	for _, tc := range []struct {
		authType     string
		wantUnlocked bool
	}{
		{protocol.MsgTypeAuth, false},
		{protocol.MsgTypeAuthOnly, true},
	} {
		t.Run(tc.authType, func(t *testing.T) {
			server, cleanup := setupTestSigner(t)
			defer cleanup()
			ir := server.productRuntime()
			ir.SetUnlocked()
			ir.Config().SetLockOnDisconnect(true)
			account, _ := installRotatingKey(t, server)
			ipcServer := &IPCServer{signer: server, manager: adminserver.NewSessionManager()}
			server.ipcServer = ipcServer
			server.hub = ipcServer

			serverConn, clientConn := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				ipcServer.acceptAdminSession(adminproto.NewUnixAdminConn(serverConn))
			}()
			reader := bufio.NewReader(clientConn)
			readAdminMessageType(t, clientConn, reader, protocol.MsgTypeAuthRequired)
			writeAdminMessage(t, clientConn, protocol.AuthMessage{
				BaseMessage:     protocol.BaseMessage{Kind: protocol.MessageKindRequest, Type: tc.authType},
				Passphrase:      protocol.NewSensitiveBytes(string(testPassphrase)),
				ProtocolVersion: protocol.AdminProtocolVersion,
			})
			readAdminMessageType(t, clientConn, reader, protocol.MsgTypeAuthResult)
			if tc.authType == protocol.MsgTypeAuth {
				// The owner is sent the signer's status first.
				readAdminMessageType(t, clientConn, reader, protocol.MsgTypeStatus)
			}
			writeAdminMessage(t, clientConn, protocol.RotatingRecoverMessage{
				BaseMessage: protocol.BaseMessage{Kind: protocol.MessageKindRequest, Type: protocol.MsgTypeRotatingRecover, ID: "start"},
				Account:     account.String(), Action: adminproto.RotatingRecoverActionStart,
			})
			var started protocol.RotatingRecoverResultMessage
			if err := json.Unmarshal(readAdminMessageType(t, clientConn, reader, protocol.MsgTypeRotatingRecoverResult), &started); err != nil {
				t.Fatal(err)
			}
			if !started.Success || started.GrantID == 0 {
				t.Fatalf("start = %+v", started)
			}
			_ = clientConn.Close()
			select {
			case <-done:
			case <-time.After(ipcDisconnectTestTimeout):
				t.Fatal("timed out waiting for the session to end")
			}

			if ir.IsUnlocked() != tc.wantUnlocked {
				t.Fatalf("unlocked after the session = %v, want %v", ir.IsUnlocked(), tc.wantUnlocked)
			}
			// A cancel names the grant it ended; one that finds none ended none.
			resp, svcErr := server.restService().RecoverRotating(context.Background(), ir, adminproto.RotatingRecoverRequest{
				Account: account.String(), Action: adminproto.RotatingRecoverActionCancel,
			})
			if svcErr != nil {
				t.Fatal(svcErr)
			}
			if survived := resp.GrantID == started.GrantID; survived != tc.wantUnlocked {
				t.Fatalf("grant %d survived the session = %v, want %v", started.GrantID, survived, tc.wantUnlocked)
			}
		})
	}
}
