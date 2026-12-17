// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"net/http"

	"github.com/aplane-algo/aplane/internal/auth"
)

func (fs *Signer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, fs.restService().Health(fs.productRuntime()))
}

func (fs *Signer) handleStatus(w http.ResponseWriter, r *http.Request) {
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	status := fs.restService().Status(ir)
	// requireAuth admitted an enrolled key, whose identity names its role.
	status.Role = string(auth.IdentityFromContext(r.Context()).Role)
	writeJSON(w, http.StatusOK, status)
}

func (fs *Signer) handleCosigners(w http.ResponseWriter, r *http.Request) {
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	result, err := fs.restService().Cosigners(ir)
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (fs *Signer) handleKeys(w http.ResponseWriter, r *http.Request) {
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	result, err := fs.restService().Keys(ir)
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (fs *Signer) handleKeyTypes(w http.ResponseWriter, r *http.Request) {
	ir, ok := requireMethodAndRuntime(fs, w, r, http.MethodGet)
	if !ok {
		return
	}
	result, err := fs.restService().KeyTypes(ir)
	if err != nil {
		writeServiceErrorJSON(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
