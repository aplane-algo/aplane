// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"net/http"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// handlePolicyContext handles GET /policy/context.
func (fs *Signer) handlePolicyContext(w http.ResponseWriter, r *http.Request) {
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	result, err := fs.restService().PolicyContext(ir)
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handlePolicyDefault handles GET /policy/default.
func (fs *Signer) handlePolicyDefault(w http.ResponseWriter, r *http.Request) {
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	result, err := fs.restService().DefaultPolicy(ir, r.URL.Query().Get("snapshot"))
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handlePolicyKey handles GET /policy/keys/{selector}.
func (fs *Signer) handlePolicyKey(w http.ResponseWriter, r *http.Request) {
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	result, err := fs.restService().KeyPolicy(r.Context(), ir, r.PathValue("selector"), r.URL.Query().Get("snapshot"))
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handleAssetLookup handles POST /assets/lookup.
func (fs *Signer) handleAssetLookup(w http.ResponseWriter, r *http.Request) {
	ir, req, ok := decodeAuthenticatedJSONRequest[signerapi.AssetLookupRequest](fs, w, r, http.MethodPost)
	if !ok {
		return
	}
	result, err := fs.restService().AssetLookup(r.Context(), ir, req)
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handleAccountAuthorizers handles POST /accounts/authorizers.
func (fs *Signer) handleAccountAuthorizers(w http.ResponseWriter, r *http.Request) {
	ir, req, ok := decodeAuthenticatedJSONRequest[signerapi.AccountAuthorizersRequest](fs, w, r, http.MethodPost)
	if !ok {
		return
	}
	result, err := fs.restService().AccountAuthorizers(r.Context(), ir, req)
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
