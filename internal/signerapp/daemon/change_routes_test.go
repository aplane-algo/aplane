// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// policyBase reads the node's base as a client.
func policyBase(t *testing.T, server *Signer, deployer string) signerapi.PolicyContextResponse {
	t.Helper()
	w := serveAs(server, deployer, http.MethodGet, "/policy/context", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("/policy/context = %d %s", w.Code, w.Body.String())
	}
	return decodeRouteReply[signerapi.PolicyContextResponse](t, w)
}

func proposal(base signerapi.PolicyContextResponse, requestID string, docs ...signerapi.PolicyChangeDocument) signerapi.FileChangeRequest {
	return signerapi.FileChangeRequest{RequestID: requestID, Kind: signerapi.ChangeKindPolicies, Policies: &signerapi.PolicyChangeContent{
		BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256, Documents: docs,
	}}
}

func keyDocument(selector, sparse string) signerapi.PolicyChangeDocument {
	return signerapi.PolicyChangeDocument{Selector: selector, Document: policytest.MustDocument(noderole.RoleSigner, selector, sparse)}
}

func fileAs(t *testing.T, server *Signer, deployer string, req signerapi.FileChangeRequest, status int) signerapi.Change {
	t.Helper()
	w := serveAs(server, deployer, http.MethodPost, "/changes", req)
	if w.Code != status {
		t.Fatalf("POST /changes = %d %s, want %d", w.Code, w.Body.String(), status)
	}
	return decodeRouteReply[signerapi.ChangeResponse](t, w).Change
}

// A client files a proposal for a key the node holds, retries it by request
// ID, reads and lists its own changes, and withdraws one; filings that
// conflict, change nothing, are invalid, name a moved base or a key the
// node does not hold are refused with their codes.
func TestClientFilesReadsAndWithdrawsChanges(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	tighter := keyDocument(mine, `{"max_fee_microalgos":"5000"}`)

	filed := fileAs(t, server, deployer, proposal(base, "r1", tighter), http.StatusCreated)
	if filed.State != signerapi.ChangeStatePending || len(filed.Selectors) != 1 || filed.Selectors[0] != mine ||
		filed.RequestID != "r1" || filed.ContentSHA256 == "" || filed.Policies != nil || filed.Stale {
		t.Fatalf("filed = %+v", filed)
	}
	w := serveAs(server, deployer, http.MethodPost, "/changes", proposal(base, "r1", tighter))
	if reply := decodeRouteReply[signerapi.ChangeResponse](t, w); w.Code != http.StatusOK || !reply.Replayed || reply.Change.ID != filed.ID {
		t.Fatalf("replay = %d %+v", w.Code, reply)
	}

	other := enrollTestDeployer(t, server, "other")
	for name, tc := range map[string]struct {
		req    signerapi.FileChangeRequest
		status int
		code   string
	}{
		"request ID reused": {proposal(base, "r1", keyDocument(mine, `{"max_fee_microalgos":"6000"}`)), http.StatusConflict, signerapi.ErrCodeChangeConflict},
		"key already named": {proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"6000"}`)), http.StatusConflict, signerapi.ErrCodeChangeConflict},
		"no change": {proposal(base, "", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey, Document: testSignerPolicy}),
			http.StatusConflict, signerapi.ErrCodeNoChange},
		"invalid document": {proposal(base, "", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey, Document: `{"schema":"nope"}`}),
			http.StatusUnprocessableEntity, signerapi.ErrCodePolicyInvalid},
		"a key the node does not hold": {proposal(base, "", signerapi.PolicyChangeDocument{Selector: "AAAA", Document: "{}"}),
			http.StatusNotFound, signerapi.ErrCodeNotFound},
		"malformed":          {signerapi.FileChangeRequest{Kind: "settings"}, http.StatusBadRequest, signerapi.ErrCodeBadRequest},
		"too many documents": {proposal(base, "", tooManyDocuments()...), http.StatusBadRequest, signerapi.ErrCodeBadRequest},
	} {
		routeError(t, name, serveAs(server, deployer, http.MethodPost, "/changes", tc.req), tc.status, tc.code)
	}
	moved := base
	moved.SnapshotSHA256 = strings.Repeat("0", 64)
	routeError(t, "a base the node moved from", serveAs(server, deployer, http.MethodPost, "/changes", proposal(moved, "", tighter)),
		http.StatusConflict, signerapi.ErrCodePolicySnapshotChanged)

	w = serveAs(server, deployer, http.MethodGet, "/changes/"+filed.ID, nil)
	got := decodeRouteReply[signerapi.ChangeResponse](t, w).Change
	if w.Code != http.StatusOK || got.Policies == nil || len(got.Policies.Documents) != 1 || got.Policies.Documents[0].Document != tighter.Document ||
		got.Policies.BaseSnapshotSHA256 != base.SnapshotSHA256 {
		t.Fatalf("GET /changes/{id} = %d %+v", w.Code, got)
	}
	routeError(t, "another client's change", serveAs(server, other, http.MethodGet, "/changes/"+filed.ID, nil), http.StatusNotFound, signerapi.ErrCodeNotFound)
	routeError(t, "another client's withdrawal", serveAs(server, other, http.MethodDelete, "/changes/"+filed.ID, nil), http.StatusNotFound, signerapi.ErrCodeNotFound)
	if list := decodeRouteReply[signerapi.ChangeListResponse](t, serveAs(server, other, http.MethodGet, "/changes", nil)); len(list.Changes) != 0 {
		t.Fatalf("another client lists %+v", list)
	}

	second := fileAs(t, server, deployer, proposal(base, "", signerapi.PolicyChangeDocument{Selector: policy.DefaultKey,
		Document: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"7000"}`)}), http.StatusCreated)
	list := decodeRouteReply[signerapi.ChangeListResponse](t, serveAs(server, deployer, http.MethodGet, "/changes?limit=1", nil))
	if len(list.Changes) != 1 || list.Changes[0].ID != second.ID || list.NextCursor != second.ID {
		t.Fatalf("first page = %+v", list)
	}
	list = decodeRouteReply[signerapi.ChangeListResponse](t, serveAs(server, deployer, http.MethodGet, "/changes?limit=1&cursor="+list.NextCursor, nil))
	if len(list.Changes) != 1 || list.Changes[0].ID != filed.ID || list.NextCursor != "" {
		t.Fatalf("second page = %+v", list)
	}
	routeError(t, "a bad limit", serveAs(server, deployer, http.MethodGet, "/changes?limit=0", nil), http.StatusBadRequest, signerapi.ErrCodeBadRequest)

	w = serveAs(server, deployer, http.MethodDelete, "/changes/"+filed.ID, nil)
	if withdrawn := decodeRouteReply[signerapi.ChangeResponse](t, w).Change; w.Code != http.StatusOK || withdrawn.State != signerapi.ChangeStateWithdrawn {
		t.Fatalf("DELETE = %d %+v", w.Code, withdrawn)
	}
	routeError(t, "a second withdrawal", serveAs(server, deployer, http.MethodDelete, "/changes/"+filed.ID, nil), http.StatusConflict, signerapi.ErrCodeChangeNotPending)
	if got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, deployer, http.MethodGet, "/changes/"+filed.ID, nil)).Change; got.Policies != nil {
		t.Fatalf("a receipt keeps its content: %+v", got)
	}
	// With the first one withdrawn, the key is free for a new proposal.
	fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"6000"}`)), http.StatusCreated)

	server.productRuntime().Lock()
	routeError(t, "a locked signer", serveAs(server, deployer, http.MethodPost, "/changes", proposal(base, "", tighter)), http.StatusForbidden, signerapi.ErrCodeLocked)
}

// A proposal whose base the node moves from reads as stale, and the next
// filing ends it, freeing its keys for a proposal on the new base.
func TestAMovedBaseMakesAProposalStale(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	base := policyBase(t, server, deployer)
	mine := generateAs(t, server, deployer, "mine")
	filed := fileAs(t, server, deployer, proposal(base, "", keyDocument(mine, `{"max_fee_microalgos":"5000"}`)), http.StatusCreated)

	if applied := server.adminServices().adminApp().ApplyPolicy(adminproto.ApplyPolicyRequest{
		Documents:               []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"9000"}`)}},
		ExpectedPolicySetSHA256: base.PolicySetSHA256, ExpectedSnapshotSHA256: base.SnapshotSHA256,
	}); !applied.Success {
		t.Fatalf("operator apply: %s %s", applied.Code, applied.Error)
	}
	if got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, deployer, http.MethodGet, "/changes/"+filed.ID, nil)).Change; !got.Stale || got.State != signerapi.ChangeStatePending {
		t.Fatalf("after the base moved = %+v", got)
	}
	fileAs(t, server, deployer, proposal(policyBase(t, server, deployer), "", keyDocument(mine, `{"max_fee_microalgos":"6000"}`)), http.StatusCreated)
	if got := decodeRouteReply[signerapi.ChangeResponse](t, serveAs(server, deployer, http.MethodGet, "/changes/"+filed.ID, nil)).Change; got.State != signerapi.ChangeStateStale {
		t.Fatalf("the old proposal after a new filing = %+v", got)
	}
}

// A request whose connection was revoked after it authenticated is refused
// under the store mutation lock, and so is one whose key left the registry.
func TestFilingAdmitsOnlyALiveConnection(t *testing.T) {
	server, _, deployer := routeTestSigner(t)
	base := policyBase(t, server, deployer)
	app := server.adminServices().adminApp()
	req := adminproto.FileChangeRequest{Kind: string(changequeue.KindPolicies), BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256,
		Documents: []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: policytest.MustDocument(noderole.RoleSigner, policy.DefaultKey, `{"max_fee_microalgos":"7000"}`)}}}

	revocation := &auth.Revocation{}
	revocation.Revoke()
	revoked := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleClient, deployer, "builder", revocation))
	if result := app.FileChange(revoked, req); result.Success || result.Code != protocol.ErrCodeAuthorizationDenied {
		t.Fatalf("a revoked connection's filing = %+v", result)
	}
	gone := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleClient, "SHA256:"+strings.Repeat("A", 43), "", &auth.Revocation{}))
	if result := app.FileChange(gone, req); result.Success || result.Code != protocol.ErrCodeAuthorizationDenied {
		t.Fatalf("an unenrolled key's filing = %+v", result)
	}
	live := auth.ContextWithIdentity(context.Background(), auth.NewEnrolledKeyIdentity(auth.RoleClient, deployer, "builder", &auth.Revocation{}))
	if result := app.FileChange(live, req); !result.Success {
		t.Fatalf("a live connection's filing = %+v", result)
	}
}

// tooManyDocuments is one more document than a change may name.
func tooManyDocuments() []signerapi.PolicyChangeDocument {
	docs := make([]signerapi.PolicyChangeDocument, changequeue.MaxDocuments+1)
	for i := range docs {
		docs[i] = signerapi.PolicyChangeDocument{Selector: fmt.Sprintf("K%d", i), Document: "{}"}
	}
	return docs
}
