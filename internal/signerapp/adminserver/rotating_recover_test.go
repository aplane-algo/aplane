// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const recoverFrame = `{"kind":"request","type":"rotating_recover","id":"rec-1","account":"ACCT","action":"start","stage":5,"window":8,"max_stages":100,"timeout_seconds":60}`

// A recovery takes keys.recover on the account, reaches the service with
// every field of the request and the session's attribution, and answers with
// the grant and the account's recovery status.
func TestRotatingRecoverAuthorizesAsKeyRecoveryAndRunsAsTheSession(t *testing.T) {
	hint := uint64(5)
	svc := &stubServices{recoverResult: adminproto.RotatingRecoverResult{Success: true, Response: adminproto.RotatingRecoverResponse{
		Account: "ACCT", Action: "start", GrantID: 3,
		Recovery: signerapi.RotatingRecoveryStatus{Active: true, Kind: "operator", GrantID: 3, MaxStages: 100, Hint: &hint, AllowanceMax: 64},
	}}}
	session, authorizer, conn := boundSourceTokenSession(svc, &mutationAudit{})
	session.Dispatch([]byte(recoverFrame))

	if authorizer.got.action != auth.ActionKeysRecover || authorizer.got.resource != (auth.Resource{Type: "key", ID: "ACCT"}) {
		t.Fatalf("authorization = %+v", authorizer.got)
	}
	want := []adminproto.RotatingRecoverRequest{{Account: "ACCT", Action: "start", Stage: &hint, Window: 8, MaxStages: 100, TimeoutSeconds: 60}}
	if !reflect.DeepEqual(svc.recoverCalls, want) {
		t.Fatalf("service calls = %+v", svc.recoverCalls)
	}
	attribution, ok := SessionContextFromContext(svc.recoverCtx)
	if !ok || attribution.SessionID == "" || attribution.SessionID != session.SessionContext().SessionID {
		t.Fatalf("the service ran without the session's attribution: %+v, %v", attribution, ok)
	}

	writes := conn.writes
	if len(writes) != 1 {
		t.Fatalf("writes = %d", len(writes))
	}
	var got protocol.RotatingRecoverResultMessage
	if err := json.Unmarshal(writes[0], &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != protocol.MsgTypeRotatingRecoverResult || got.ID != "rec-1" || !got.Success || got.Account != "ACCT" || got.GrantID != 3 ||
		got.Recovery == nil || !got.Recovery.Active || got.Recovery.Hint == nil || *got.Recovery.Hint != 5 {
		t.Fatalf("response = %+v", got)
	}
}

// A refusal answers with its code and message and no recovery status.
func TestRotatingRecoverRefusalCarriesNoStatus(t *testing.T) {
	svc := &stubServices{recoverResult: adminproto.RotatingRecoverResult{Code: protocol.ErrCodeSignerLocked, Error: "signer is locked"}}
	session, _, conn := boundSourceTokenSession(svc, &mutationAudit{})
	session.Dispatch([]byte(recoverFrame))
	var shape map[string]any
	if err := json.Unmarshal(conn.writes[0], &shape); err != nil {
		t.Fatal(err)
	}
	if shape["success"] != false || shape["code"] != protocol.ErrCodeSignerLocked || shape["error"] != "signer is locked" {
		t.Fatalf("refusal = %v", shape)
	}
	if _, ok := shape["recovery"]; ok {
		t.Fatalf("a refusal carries a recovery status: %v", shape)
	}
}

// A session without keys.recover never reaches the service, an auth_only
// one denied it neither.
func TestRotatingRecoverDeniedNeverReachesTheService(t *testing.T) {
	svc := &stubServices{}
	for _, authOnly := range []bool{false, true} {
		session, authorizer, conn := boundSourceTokenSession(svc, &mutationAudit{})
		session.authenticatedOnly = authOnly
		authorizer.err = errors.New("denied")
		session.Dispatch([]byte(recoverFrame))
		writes := decodeAdminProtoWrites(t, conn)
		if len(writes) != 1 || writes[0].Code != protocol.ErrCodeAuthorizationDenied {
			t.Fatalf("auth_only=%v: responses = %+v", authOnly, writes)
		}
	}
	if len(svc.recoverCalls) != 0 {
		t.Fatalf("a denied session reached the service: %+v", svc.recoverCalls)
	}
}

// An auth_only session, which never owns the signer and so never locks it
// when it ends, starts a grant as itself: a grant lives only while the
// signer stays unlocked.
func TestRotatingRecoverRunsInAnAuthOnlySession(t *testing.T) {
	svc := &stubServices{recoverResult: adminproto.RotatingRecoverResult{Success: true, Response: adminproto.RotatingRecoverResponse{Account: "ACCT", Action: "start", GrantID: 1}}}
	session, authorizer, conn := boundSourceTokenSession(svc, &mutationAudit{})
	session.authenticatedOnly = true
	session.Dispatch([]byte(recoverFrame))
	if len(svc.recoverCalls) != 1 || authorizer.got.action != auth.ActionKeysRecover {
		t.Fatalf("service calls = %+v, authorization = %+v", svc.recoverCalls, authorizer.got)
	}
	if attribution, ok := SessionContextFromContext(svc.recoverCtx); !ok || attribution.SessionID != session.SessionContext().SessionID {
		t.Fatalf("the service ran without the session's attribution: %+v, %v", attribution, ok)
	}
	var got protocol.RotatingRecoverResultMessage
	if err := json.Unmarshal(conn.writes[0], &got); err != nil || !got.Success || got.GrantID != 1 {
		t.Fatalf("response = %+v, %v", got, err)
	}
}
