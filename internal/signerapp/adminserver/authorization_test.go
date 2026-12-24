// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"context"
	"errors"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

type recordingAuthorizer struct {
	err   error
	calls int
	// actions are every action asked about, in order.
	actions []auth.Action
	got     struct {
		identityID string
		action     auth.Action
		resource   auth.Resource
	}
}

func (a *recordingAuthorizer) Authorize(ctx context.Context, identity *auth.Identity, action auth.Action, resource auth.Resource) error {
	_ = ctx
	a.calls++
	a.actions = append(a.actions, action)
	if identity != nil {
		a.got.identityID = identity.ID
	}
	a.got.action = action
	a.got.resource = resource
	return a.err
}

type recordingAuthorizationAudit struct {
	stubAudit
	calls    int
	ctx      SessionContext
	action   auth.Action
	resource auth.Resource
	reason   string
}

func (a *recordingAuthorizationAudit) LogAuthorizationDenied(ctx SessionContext, action auth.Action, resource auth.Resource, reason string) {
	a.calls++
	a.ctx = ctx
	a.action = action
	a.resource = resource
	a.reason = reason
}

func TestSessionAuthorizationDenialStopsAdminOperation(t *testing.T) {
	ir := productruntime.New(productruntime.Config{})
	svc := &stubServices{}
	authorizer := &recordingAuthorizer{err: auth.ErrForbidden}
	audit := &recordingAuthorizationAudit{}
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{
		Product:    svc,
		Settings:   svc,
		Keys:       svc,
		Templates:  svc,
		Authorizer: authorizer,
		Audit:      audit,
	}, OriginLocal)
	session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)

	session.HandleListKeyTypes("req-authz")

	if svc.listKeyTypesCalls != 0 {
		t.Fatalf("ListKeyTypes calls = %d, want 0", svc.listKeyTypesCalls)
	}
	if authorizer.got.identityID != "admin-principal" {
		t.Fatalf("authorizer identityID = %q, want admin-principal", authorizer.got.identityID)
	}
	if authorizer.got.action != auth.ActionKeyTypesView {
		t.Fatalf("authorizer action = %q, want %q", authorizer.got.action, auth.ActionKeyTypesView)
	}
	if authorizer.got.resource.Type != "keytypes" {
		t.Fatalf("authorizer resource = %+v, want keytypes", authorizer.got.resource)
	}

	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 {
		t.Fatalf("write count = %d, want 1", len(msgs))
	}
	if msgs[0].Type != protocol.MsgTypeError || msgs[0].ID != "req-authz" || msgs[0].Code != protocol.ErrCodeAuthorizationDenied {
		t.Fatalf("response = %+v, want authorization_denied error", msgs[0])
	}
	if audit.calls != 1 {
		t.Fatalf("audit calls = %d, want 1", audit.calls)
	}
	if audit.ctx.AdminPrincipal.ID != "admin-principal" {
		t.Fatalf("audit context = %+v, want admin-principal", audit.ctx)
	}
	if audit.action != auth.ActionKeyTypesView || audit.resource.Type != "keytypes" {
		t.Fatalf("audit decision = action %q resource %+v, want keytypes", audit.action, audit.resource)
	}
	if audit.reason != auth.ErrForbidden.Error() {
		t.Fatalf("audit reason = %q, want %q", audit.reason, auth.ErrForbidden.Error())
	}
}

func TestSessionAuthorizationWithoutBoundRuntimeFailsClosed(t *testing.T) {
	authorizer := &recordingAuthorizer{}
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{Authorizer: authorizer}, OriginLocal)

	if session.authorize("req-missing", auth.ActionKeysView, auth.Resource{Type: "keys"}) {
		t.Fatal("authorize() = true, want false")
	}
	if authorizer.calls != 0 {
		t.Fatalf("authorizer calls = %d, want 0", authorizer.calls)
	}

	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 {
		t.Fatalf("write count = %d, want 1", len(msgs))
	}
	if msgs[0].Type != protocol.MsgTypeError || msgs[0].Code != protocol.ErrCodeNoRuntimeBound {
		t.Fatalf("response = %+v, want no_runtime_bound error", msgs[0])
	}
}

func TestAdminHandlersWithoutBoundRuntimeReturnProtocolError(t *testing.T) {
	tests := []struct {
		name   string
		handle func(*Session)
	}{
		{
			name: "list enrolled keys",
			handle: func(session *Session) {
				session.HandleListEnrolledKeys(&protocol.ListEnrolledKeysMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}})
			},
		},
		{
			name: "revoke enrolled key",
			handle: func(session *Session) {
				session.HandleRevokeEnrolledKey(&protocol.RevokeEnrolledKeyMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}, Fingerprint: "SHA256:x"})
			},
		},
		{
			name: "set client deploy",
			handle: func(session *Session) {
				session.HandleSetClientDeploy(&protocol.SetClientDeployMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}, Fingerprint: "SHA256:x", MayDeploy: true})
			},
		},
		{
			name: "revoke all enrolled keys",
			handle: func(session *Session) {
				session.HandleRevokeAllEnrolledKeys(&protocol.RevokeAllEnrolledKeysMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}})
			},
		},
		{
			name: "get admin settings",
			handle: func(session *Session) {
				session.HandleGetAdminSettings("request-1")
			},
		},
		{
			name: "update admin setting",
			handle: func(session *Session) {
				session.HandleUpdateAdminSetting(&protocol.UpdateAdminSettingMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}})
			},
		},
		{
			name: "get policy",
			handle: func(session *Session) {
				session.HandleGetPolicy(&protocol.GetPolicyMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}})
			},
		},
		{
			name: "get policy document",
			handle: func(session *Session) {
				session.HandleGetPolicyDocument(&protocol.GetPolicyDocumentMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}})
			},
		},
		{
			name: "check policy",
			handle: func(session *Session) {
				session.HandleCheckPolicy(&protocol.CheckPolicyMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}})
			},
		},
		{
			name: "apply policy",
			handle: func(session *Session) {
				session.HandleApplyPolicy(&protocol.ApplyPolicyMessage{BaseMessage: protocol.BaseMessage{ID: "request-1"}})
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn := &queueConn{}
			test.handle(NewSession(conn, SessionDeps{}, OriginLocal))

			msgs := decodeAdminProtoWrites(t, conn)
			if len(msgs) != 1 {
				t.Fatalf("write count = %d, want 1", len(msgs))
			}
			if msgs[0].Type != protocol.MsgTypeError || msgs[0].ID != "request-1" || msgs[0].Code != protocol.ErrCodeNoRuntimeBound {
				t.Fatalf("response = %+v, want no_runtime_bound error for request-1", msgs[0])
			}
		})
	}
}

// boundPolicySession binds a session over svc with a recording authorizer.
func boundPolicySession(svc *stubServices) (*Session, *recordingAuthorizer, *queueConn) {
	session, authorizer, conn, _ := boundAuditedPolicySession(svc, &mutationAudit{})
	return session, authorizer, conn
}

func boundAuditedPolicySession(svc *stubServices, audit Audit) (*Session, *recordingAuthorizer, *queueConn, Audit) {
	ir := productruntime.New(productruntime.Config{})
	authorizer := &recordingAuthorizer{}
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{Product: svc, Settings: svc, Authorizer: authorizer, Audit: audit}, OriginLocal)
	session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)
	return session, authorizer, conn, audit
}

func TestHandleGetPolicyAuthorizesPolicyView(t *testing.T) {
	svc := &stubServices{getPolicyResult: adminproto.PolicyView{Success: true, NodeRole: "cosigner", PolicySetSHA256: "set1"}}
	session, authorizer, conn := boundPolicySession(svc)

	session.HandleGetPolicy(&protocol.GetPolicyMessage{BaseMessage: protocol.BaseMessage{ID: "policy-1", Type: protocol.MsgTypeGetPolicy}})

	if svc.getPolicyCalls != 1 || authorizer.got.action != auth.ActionPolicyView || authorizer.got.resource.Type != "policy" {
		t.Fatalf("calls = %d, authorization = %+v", svc.getPolicyCalls, authorizer.got)
	}
	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 || msgs[0].Type != protocol.MsgTypePolicy || msgs[0].ID != "policy-1" ||
		!msgs[0].Success || msgs[0].PolicySetSHA256 != "set1" {
		t.Fatalf("responses = %+v", msgs)
	}
}

func TestHandleGetPolicyDocumentAuthorizesPolicyView(t *testing.T) {
	svc := &stubServices{}
	session, authorizer, conn := boundPolicySession(svc)

	session.HandleGetPolicyDocument(&protocol.GetPolicyDocumentMessage{
		BaseMessage: protocol.BaseMessage{ID: "doc-1", Type: protocol.MsgTypeGetPolicyDocument},
		Key:         "K1",
	})

	if authorizer.got.action != auth.ActionPolicyView || authorizer.got.resource.Type != "policy" {
		t.Fatalf("authorization = %+v", authorizer.got)
	}
	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 || msgs[0].Type != protocol.MsgTypePolicyDocument || msgs[0].ID != "doc-1" || !msgs[0].Success {
		t.Fatalf("responses = %+v", msgs)
	}
}

func TestHandleCheckPolicyAuthorizesPolicyView(t *testing.T) {
	svc := &stubServices{checkPolicyResult: adminproto.CheckPolicyResult{Success: true, Valid: true}}
	session, authorizer, conn := boundPolicySession(svc)

	session.HandleCheckPolicy(&protocol.CheckPolicyMessage{
		BaseMessage: protocol.BaseMessage{ID: "check-1", Type: protocol.MsgTypeCheckPolicy},
		Documents:   []protocol.PolicyDocumentWire{{Key: "K1", Document: "{}"}},
		Remove:      []string{"K2"},
	})

	// The request is authorized at policy.view; policy.update is then only
	// asked about, for whether the check may name source tokens.
	if svc.checkPolicyCalls != 1 || len(authorizer.actions) != 2 || authorizer.actions[0] != auth.ActionPolicyView ||
		authorizer.actions[1] != auth.ActionPolicyUpdate {
		t.Fatalf("calls = %d, authorizations = %v", svc.checkPolicyCalls, authorizer.actions)
	}
	if got := svc.lastCheckPolicy; len(got.Documents) != 1 || got.Documents[0] != (adminproto.PolicyDocument{Key: "K1", Document: "{}"}) ||
		len(got.Remove) != 1 || got.Remove[0] != "K2" {
		t.Fatalf("CheckPolicy request = %+v", got)
	}
	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 || msgs[0].Type != protocol.MsgTypeCheckPolicyResult || !msgs[0].Valid {
		t.Fatalf("responses = %+v", msgs)
	}
}

func TestHandleApplyPolicyAuthorizesPolicyUpdate(t *testing.T) {
	svc := &stubServices{applyPolicyResult: adminproto.ApplyPolicyResult{Success: true, Policy: &adminproto.PolicyView{Success: true, PolicySetSHA256: "set2"}}}
	session, authorizer, conn := boundPolicySession(svc)

	session.HandleApplyPolicy(&protocol.ApplyPolicyMessage{
		BaseMessage:             protocol.BaseMessage{ID: "apply-1", Type: protocol.MsgTypeApplyPolicy},
		Documents:               []protocol.PolicyDocumentWire{{Document: "{}"}},
		ExpectedPolicySetSHA256: "set1",
	})

	if svc.applyPolicyCalls != 1 || authorizer.got.action != auth.ActionPolicyUpdate || authorizer.got.resource.Type != "policy" {
		t.Fatalf("calls = %d, authorization = %+v", svc.applyPolicyCalls, authorizer.got)
	}
	if got := svc.lastApplyPolicy; got.ExpectedPolicySetSHA256 != "set1" || len(got.Documents) != 1 || got.Documents[0].Document != "{}" {
		t.Fatalf("ApplyPolicy request = %+v", got)
	}
	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 || msgs[0].Type != protocol.MsgTypeApplyPolicyResult || msgs[0].ID != "apply-1" || !msgs[0].Success {
		t.Fatalf("responses = %+v", msgs)
	}
}

// Changing the ASA set is a policy update; reading it is a policy view.
func TestASASetMessagesAuthorizeAsPolicy(t *testing.T) {
	svc := &stubServices{}
	session, authorizer, _ := boundPolicySession(svc)
	session.HandleAddASA(&protocol.AddASAMessage{BaseMessage: protocol.BaseMessage{ID: "add-1", Type: protocol.MsgTypeAddASA}})
	if svc.addASACalls != 1 || authorizer.got.action != auth.ActionPolicyUpdate || authorizer.got.resource.Type != "asa_set" {
		t.Fatalf("add: calls = %d, authorization = %+v", svc.addASACalls, authorizer.got)
	}
	session.HandleRemoveASA(&protocol.RemoveASAMessage{BaseMessage: protocol.BaseMessage{ID: "rm-1", Type: protocol.MsgTypeRemoveASA}})
	if authorizer.got.action != auth.ActionPolicyUpdate {
		t.Fatalf("remove: authorization = %+v", authorizer.got)
	}
	for _, read := range []func(){
		func() {
			session.HandleListASASet(&protocol.ListASASetMessage{BaseMessage: protocol.BaseMessage{ID: "l", Type: protocol.MsgTypeListASASet}})
		},
		func() {
			session.HandleLookupASA(&protocol.LookupASAMessage{BaseMessage: protocol.BaseMessage{ID: "k", Type: protocol.MsgTypeLookupASA}})
		},
	} {
		read()
		if authorizer.got.action != auth.ActionPolicyView || authorizer.got.resource.Type != "asa_set" {
			t.Fatalf("read: authorization = %+v", authorizer.got)
		}
	}
}

// Presets are policy material: reading them takes policy.view and changing
// them policy.update, on the policy_presets resource, and a refusal stops
// the request before its service runs.
func TestPolicyPresetMessagesAuthorizeAsPolicy(t *testing.T) {
	svc := &stubServices{}
	session, authorizer, _ := boundPolicySession(svc)
	session.HandleSavePolicyPreset(&protocol.SavePolicyPresetMessage{BaseMessage: protocol.BaseMessage{ID: "save-1", Type: protocol.MsgTypeSavePolicyPreset}, Name: "ops"})
	if svc.savePresetCalls != 1 || authorizer.got.action != auth.ActionPolicyUpdate || authorizer.got.resource != (auth.Resource{Type: "policy_presets", ID: "ops"}) {
		t.Fatalf("save: calls = %d, authorization = %+v", svc.savePresetCalls, authorizer.got)
	}
	session.HandleDeletePolicyPreset(&protocol.DeletePolicyPresetMessage{BaseMessage: protocol.BaseMessage{ID: "del-1", Type: protocol.MsgTypeDeletePolicyPreset}, Name: "ops"})
	if svc.deletePresetCalls != 1 || authorizer.got.action != auth.ActionPolicyUpdate || authorizer.got.resource.Type != "policy_presets" {
		t.Fatalf("delete: calls = %d, authorization = %+v", svc.deletePresetCalls, authorizer.got)
	}
	for _, read := range []func(){
		func() {
			session.HandleListPolicyPresets(&protocol.ListPolicyPresetsMessage{BaseMessage: protocol.BaseMessage{ID: "l", Type: protocol.MsgTypeListPolicyPresets}})
		},
		func() {
			session.HandleGetPolicyPreset(&protocol.GetPolicyPresetMessage{BaseMessage: protocol.BaseMessage{ID: "g", Type: protocol.MsgTypeGetPolicyPreset}, Name: "ops"})
		},
	} {
		read()
		if authorizer.got.action != auth.ActionPolicyView || authorizer.got.resource.Type != "policy_presets" {
			t.Fatalf("read: authorization = %+v", authorizer.got)
		}
	}

	authorizer.err = errors.New("not authorized")
	session.HandleSavePolicyPreset(&protocol.SavePolicyPresetMessage{BaseMessage: protocol.BaseMessage{ID: "save-2", Type: protocol.MsgTypeSavePolicyPreset}, Name: "ops"})
	session.HandleDeletePolicyPreset(&protocol.DeletePolicyPresetMessage{BaseMessage: protocol.BaseMessage{ID: "del-2", Type: protocol.MsgTypeDeletePolicyPreset}, Name: "ops"})
	if svc.savePresetCalls != 1 || svc.deletePresetCalls != 1 {
		t.Fatalf("a refused change ran: save %d, delete %d", svc.savePresetCalls, svc.deletePresetCalls)
	}
}
