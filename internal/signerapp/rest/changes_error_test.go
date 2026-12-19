// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"net/http"
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The codes a filing meets only under agent_changes direct answer with
// their own status: a mode that changed during an asset filing is a 409 the
// agent resolves by reading the mode again; the direct budget is a 429 that
// says what it bounds; and the refusals for the node's own state are a 503
// with a fixed message, never their detail, which may name the node's
// files.
func TestDirectFilingCodesMapToTheirStatus(t *testing.T) {
	for code, want := range map[string]struct {
		kind    svcerr.Kind
		status  int
		message string
	}{
		protocol.ResultCodeAgentChangesChanged: {svcerr.KindAgentChangesChanged, http.StatusConflict,
			"the node's agent_changes mode changed while the change was being filed; nothing was filed. Read /status and submit again"},
		protocol.ResultCodeDirectChangeLimit:     {svcerr.KindRateLimited, http.StatusTooManyRequests, "detail"},
		protocol.ResultCodeReferenceNameHeld:     {svcerr.KindUnavailable, http.StatusServiceUnavailable, "the node cannot take changes now; try again later"},
		protocol.ResultCodeImportFailed:          {svcerr.KindUnavailable, http.StatusServiceUnavailable, "the node cannot take changes now; try again later"},
		protocol.ResultCodeAuditUnavailable:      {svcerr.KindUnavailable, http.StatusServiceUnavailable, "the node cannot take changes now; try again later"},
		protocol.ResultCodeChangeNotDurable:      {svcerr.KindUnavailable, http.StatusServiceUnavailable, "detail"},
		protocol.ResultCodePolicySnapshotChanged: {svcerr.KindPolicySnapshotChanged, http.StatusConflict, "detail"},
	} {
		got := changeError(code, "detail", nil)
		if got.Kind != want.kind || got.Message != want.message || got.Kind.HTTPStatus() != want.status {
			t.Errorf("changeError(%s) = %+v (status %d), want %+v", code, got, got.Kind.HTTPStatus(), want)
		}
	}
	if signerapi.ErrCodeAgentChangesChanged != protocol.ResultCodeAgentChangesChanged {
		t.Fatal("the wire code differs from the admin code")
	}
}
