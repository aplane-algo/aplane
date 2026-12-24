// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"net/http"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// handleChanges handles GET /changes (the client's changes) and POST
// /changes (a new proposal).
func (fs *Signer) handleChanges(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		ir, req, ok := decodeAuthenticatedJSONRequest[signerapi.FileChangeRequest](fs, w, r, http.MethodPost)
		if !ok {
			return
		}
		result, status, err := fs.restService().FileChange(keyMutationAuditContext(r), ir, req)
		if err != nil {
			writeServiceErrorJSON(w, err)
			return
		}
		writeJSON(w, status, result)
		return
	}
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	query := r.URL.Query()
	result, err := fs.restService().ListChanges(r.Context(), ir, query.Get("cursor"), query.Get("limit"))
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// handleChange handles GET /changes/{id} (one of the client's changes) and
// DELETE /changes/{id} (its withdrawal).
func (fs *Signer) handleChange(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodDelete)
		if !ok {
			return
		}
		result, err := fs.restService().WithdrawChange(keyMutationAuditContext(r), ir, r.PathValue("id"))
		if err != nil {
			writeServiceErrorJSON(w, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	result, err := fs.restService().GetChange(r.Context(), ir, r.PathValue("id"))
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
