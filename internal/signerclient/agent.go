// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerclient

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The agent-only routes: the signer answers them for an agent's key and
// refuses a client's with 403 forbidden. Requests are sent unchecked: the
// signer checks each before it charges any budget, so a local check would
// only repeat its own.

// Cosigners lists the node's cosigner references, imported by the operator
// or by an agent's reference change (GET /cosigners).
func (c *Client) Cosigners(ctx context.Context) (*signerapi.CosignersResponse, error) {
	return doJSON[signerapi.CosignersResponse](c, ctx, http.MethodGet, "/cosigners", nil, answersOK, inventoryTimeout, "failed to list cosigners")
}

// PolicyContext reads the context the node evaluates policy in, with the
// digests a policies change names as its base (GET /policy/context).
func (c *Client) PolicyContext(ctx context.Context) (*signerapi.PolicyContextResponse, error) {
	return doJSON[signerapi.PolicyContextResponse](c, ctx, http.MethodGet, "/policy/context", nil, answersOK, inventoryTimeout, "failed to read policy context")
}

// DefaultPolicy reads the node default (GET /policy/default). A snapshot
// pins the read: the node refuses it with ErrCodePolicySnapshotChanged once
// its policy snapshot is no longer that digest. An empty one reads the
// current policy.
func (c *Client) DefaultPolicy(ctx context.Context, snapshot string) (*signerapi.PolicyDocumentResponse, error) {
	return doJSON[signerapi.PolicyDocumentResponse](c, ctx, http.MethodGet, atSnapshot("/policy/default", snapshot), nil, answersOK, inventoryTimeout, "failed to read default policy")
}

// KeyPolicy reads the document that governs a key the agent generated, its
// own or the default (GET /policy/keys/{selector}), pinned to snapshot as
// DefaultPolicy pins its read.
func (c *Client) KeyPolicy(ctx context.Context, selector, snapshot string) (*signerapi.PolicyDocumentResponse, error) {
	path := atSnapshot("/policy/keys/"+url.PathEscape(selector), snapshot)
	return doJSON[signerapi.PolicyDocumentResponse](c, ctx, http.MethodGet, path, nil, answersOK, inventoryTimeout, "failed to read key policy")
}

func atSnapshot(path, snapshot string) string {
	if snapshot == "" {
		return path
	}
	return path + "?" + url.Values{"snapshot": {snapshot}}.Encode()
}

// CompareGeneration compares a key the agent generated with the account a
// generation request would create (POST /admin/generate/compare). It waits
// on the store's mutation lock as a generation does, so it takes a
// mutation's deadline.
func (c *Client) CompareGeneration(ctx context.Context, req signerapi.AdminGenerateCompareRequest) (*signerapi.AdminGenerateCompareResponse, error) {
	return doJSON[signerapi.AdminGenerateCompareResponse](c, ctx, http.MethodPost, "/admin/generate/compare", req, answersOK, mutationTimeout, "failed to compare generation")
}

// LookupAsset asks the node's algod for an asset its ASA set could add
// (POST /assets/lookup). The node keeps nothing.
func (c *Client) LookupAsset(ctx context.Context, req signerapi.AssetLookupRequest) (*signerapi.AssetLookupResponse, error) {
	return doJSON[signerapi.AssetLookupResponse](c, ctx, http.MethodPost, "/assets/lookup", req, answersOK, inventoryTimeout, "failed to look up asset")
}

// AccountAuthorizers asks the node's algod who authorizes each of the
// accounts, for a key the agent generated (POST /accounts/authorizers).
// The node keeps nothing.
func (c *Client) AccountAuthorizers(ctx context.Context, req signerapi.AccountAuthorizersRequest) (*signerapi.AccountAuthorizersResponse, error) {
	return doJSON[signerapi.AccountAuthorizersResponse](c, ctx, http.MethodPost, "/accounts/authorizers", req, answersOK, inventoryTimeout, "failed to read account authorizers")
}

// FileChange files a change (POST /changes): for the operator's review, or
// under agent_changes direct applied at once, its state saying what became
// of it. The node answers 201 for a new change and 200 when the request ID
// returned the change it filed before, which the response's Replayed
// reports.
func (c *Client) FileChange(ctx context.Context, req signerapi.FileChangeRequest) (*signerapi.ChangeResponse, error) {
	return doJSON[signerapi.ChangeResponse](c, ctx, http.MethodPost, "/changes", req, answersFiled, mutationTimeout, "failed to file change")
}

// ListChanges reads a page of the agent's changes, newest first (GET
// /changes): from the start for an empty cursor, else from the NextCursor
// a page gave. A zero limit takes the node's page size.
func (c *Client) ListChanges(ctx context.Context, cursor string, limit int) (*signerapi.ChangeListResponse, error) {
	query := url.Values{}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	if limit != 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	path := "/changes"
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return doJSON[signerapi.ChangeListResponse](c, ctx, http.MethodGet, path, nil, answersOK, inventoryTimeout, "failed to list changes")
}

// GetChange reads one of the agent's changes, with its content while it is
// open (GET /changes/{id}).
func (c *Client) GetChange(ctx context.Context, id string) (*signerapi.ChangeResponse, error) {
	return doJSON[signerapi.ChangeResponse](c, ctx, http.MethodGet, "/changes/"+url.PathEscape(id), nil, answersOK, inventoryTimeout, "failed to read change")
}

// WithdrawChange ends one of the agent's pending changes and returns its
// receipt (DELETE /changes/{id}).
func (c *Client) WithdrawChange(ctx context.Context, id string) (*signerapi.ChangeResponse, error) {
	return doJSON[signerapi.ChangeResponse](c, ctx, http.MethodDelete, "/changes/"+url.PathEscape(id), nil, answersOK, mutationTimeout, "failed to withdraw change")
}
