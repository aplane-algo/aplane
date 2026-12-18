// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminserver

import (
	"context"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// actionDenier denies one action and allows every other, recording each
// action asked about.
type actionDenier struct {
	deny    auth.Action
	actions []auth.Action
	denied  auth.Resource
}

func (a *actionDenier) Authorize(_ context.Context, _ *auth.Identity, action auth.Action, resource auth.Resource) error {
	a.actions = append(a.actions, action)
	if action == a.deny {
		a.denied = resource
		return auth.ErrForbidden
	}
	return nil
}

// Approving a reference change imports a cosigner reference, so it takes
// cosigners.manage on the reference's name as well as policy.update; a
// denial is refused and audited. The service asks it, through the request,
// of the record it applies (see admin's authorizeReference), so the
// handler reads no queue. Any other change, and the rejection of a
// reference change, take policy.update alone.
func TestApprovingAReferenceNeedsCosignersManage(t *testing.T) {
	ir := productruntime.New(productruntime.Config{})
	ir.SetUnlocked()
	svc := &stubServices{referenceChanges: map[string]string{"chg-ref": "ops-cosigner"}}
	authorizer := &actionDenier{deny: auth.ActionCosignersManage}
	audit := &recordingAuthorizationAudit{}
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{Settings: svc, Authorizer: authorizer, Audit: audit}, OriginLocal)
	session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)
	approve := func(id string) {
		session.HandleApproveChange(&protocol.ApproveChangeMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeApproveChange, ID: "approve-" + id}, ChangeID: id, ContentSHA256: "ab",
		})
	}

	approve("chg-ref")
	if len(svc.changeDecisions) != 0 {
		t.Fatalf("the denied approval was decided: %v", svc.changeDecisions)
	}
	if want := []auth.Action{auth.ActionPolicyUpdate, auth.ActionCosignersManage}; !slices.Equal(authorizer.actions, want) {
		t.Fatalf("actions = %v, want %v", authorizer.actions, want)
	}
	if authorizer.denied != (auth.Resource{Type: "cosigner_reference", ID: "ops-cosigner"}) {
		t.Fatalf("denied resource = %+v", authorizer.denied)
	}
	if audit.calls != 1 || audit.action != auth.ActionCosignersManage || audit.resource.ID != "ops-cosigner" {
		t.Fatalf("the denial was not audited: %+v", audit)
	}
	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 || msgs[0].Code != protocol.ErrCodeAuthorizationDenied {
		t.Fatalf("responses = %#v", msgs)
	}

	authorizer.actions = nil
	approve("chg-policies")
	session.HandleRejectChange(&protocol.RejectChangeMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRejectChange, ID: "reject"}, ChangeID: "chg-ref",
	})
	if want := []auth.Action{auth.ActionPolicyUpdate, auth.ActionPolicyUpdate}; !slices.Equal(authorizer.actions, want) {
		t.Fatalf("actions = %v, want %v", authorizer.actions, want)
	}
	if want := []string{"approve:chg-policies@admin-principal", "reject:chg-ref@admin-principal"}; !slices.Equal(svc.changeDecisions, want) {
		t.Fatalf("decisions = %v, want %v", svc.changeDecisions, want)
	}
}

// A reference change's review names library entries, the Witness Key ID
// its name holds and the other names holding its own, only to a session
// that may view the cosigner references; asking audits no denial.
func TestAReferenceReviewShowsTheLibraryToItsViewersOnly(t *testing.T) {
	ir := productruntime.New(productruntime.Config{})
	ir.SetUnlocked()
	for _, deny := range []auth.Action{"", auth.ActionCosignersView} {
		svc := &stubServices{}
		audit := &recordingAuthorizationAudit{}
		session := NewSession(&queueConn{}, SessionDeps{Settings: svc, Authorizer: &actionDenier{deny: deny}, Audit: audit}, OriginLocal)
		session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)
		session.HandleGetChangeReview(&protocol.GetChangeReviewMessage{
			BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeGetChangeReview, ID: "review"}, ChangeID: "chg-ref",
		})
		if svc.lastChangeReview.ReferencesReadable != (deny == "") || audit.calls != 0 {
			t.Errorf("denying %q: readable %v, audited %d", deny, svc.lastChangeReview.ReferencesReadable, audit.calls)
		}
	}
}

func TestHandleCosignerReferenceMutationsRejectLockedIdentity(t *testing.T) {
	ir := productruntime.New(productruntime.Config{})
	if ir.IsUnlocked() {
		t.Fatal("new product runtime unexpectedly unlocked")
	}
	svc := &stubServices{}
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{Settings: svc, Authorizer: &recordingAuthorizer{}}, OriginLocal)
	session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)

	session.HandleImportCosignerReference(&protocol.ImportCosignerReferenceMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeImportCosignerReference, ID: "import-cosigner"},
		Name:        "lab", EnvelopeJSON: `{}`,
	})
	session.HandleRemoveCosignerReference(&protocol.RemoveCosignerReferenceMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeRemoveCosignerReference, ID: "remove-cosigner"},
		Name:        "lab",
	})

	if svc.refImportCalls != 0 || svc.refRemoveCalls != 0 {
		t.Fatalf("mutation calls = import:%d remove:%d, want none", svc.refImportCalls, svc.refRemoveCalls)
	}
	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 2 || msgs[0].Code != protocol.ErrCodeSignerLocked || msgs[1].Code != protocol.ErrCodeSignerLocked {
		t.Fatalf("responses = %#v, want two signer_locked errors", msgs)
	}
}

func TestHandleListCosignerReferencesAuthorizesBeforeReading(t *testing.T) {
	ir := productruntime.New(productruntime.Config{})
	svc := &stubServices{refListResult: adminproto.ListCosignerReferencesResult{
		References: []adminproto.CosignerReferenceInfo{{Name: "lab", ComponentKey: "WKID", KeyType: "witness"}},
	}}
	authorizer := &recordingAuthorizer{}
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{Settings: svc, Authorizer: authorizer}, OriginLocal)
	session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)

	session.HandleListCosignerReferences("list-cosigners")

	if svc.refListCalls != 1 {
		t.Fatalf("ListCosignerReferences calls = %d, want 1", svc.refListCalls)
	}
	if authorizer.got.action != auth.ActionCosignersView || authorizer.got.resource.Type != "cosigner_references" {
		t.Fatalf("authorization = %q %+v", authorizer.got.action, authorizer.got.resource)
	}
	var response protocol.CosignerReferencesListMessage
	if err := decodeSingleWrite(conn, &response); err != nil {
		t.Fatal(err)
	}
	if response.Type != protocol.MsgTypeCosignerReferencesList || len(response.References) != 1 || response.References[0].Name != "lab" {
		t.Fatalf("response = %#v", response)
	}
}

func TestHandleImportCosignerReferenceDenialStopsMutation(t *testing.T) {
	ir := productruntime.New(productruntime.Config{})
	ir.SetUnlocked()
	svc := &stubServices{}
	authorizer := &recordingAuthorizer{err: auth.ErrForbidden}
	conn := &queueConn{}
	session := NewSession(conn, SessionDeps{Settings: svc, Authorizer: authorizer, Audit: &stubAudit{}}, OriginLocal)
	session.Bind(&auth.Identity{ID: "admin-principal", Type: "human", Method: "test"}, ir)

	session.HandleImportCosignerReference(&protocol.ImportCosignerReferenceMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeImportCosignerReference, ID: "import-cosigner"},
		Name:        "lab", EnvelopeJSON: `{}`,
	})

	if svc.refImportCalls != 0 {
		t.Fatalf("ImportCosignerReference calls = %d, want 0", svc.refImportCalls)
	}
	if authorizer.got.action != auth.ActionCosignersManage {
		t.Fatalf("authorization action = %q, want %q", authorizer.got.action, auth.ActionCosignersManage)
	}
	msgs := decodeAdminProtoWrites(t, conn)
	if len(msgs) != 1 || msgs[0].Code != protocol.ErrCodeAuthorizationDenied {
		t.Fatalf("responses = %#v", msgs)
	}
}
