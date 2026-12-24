// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"net/http"
	"testing"

	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
)

// The refusals for the node's own state are a 503 with a fixed message,
// never their detail, which may name the node's files; a write that is not
// durable says so, and a base that moved is a 409 the client resolves by
// reading the policy again.
func TestFilingCodesMapToTheirStatus(t *testing.T) {
	for code, want := range map[string]struct {
		kind    svcerr.Kind
		status  int
		message string
	}{
		protocol.ResultCodeChangeQueueUnavailable:   {svcerr.KindUnavailable, http.StatusServiceUnavailable, "the node cannot take changes now; try again later"},
		protocol.ResultCodeRecoveryBlocked:          {svcerr.KindUnavailable, http.StatusServiceUnavailable, "the node cannot take changes now; try again later"},
		protocol.ResultCodePolicyUnavailable:        {svcerr.KindUnavailable, http.StatusServiceUnavailable, "the node cannot take changes now; try again later"},
		protocol.ResultCodePolicyContextUnavailable: {svcerr.KindUnavailable, http.StatusServiceUnavailable, "the node cannot take changes now; try again later"},
		protocol.ResultCodeChangeNotDurable:         {svcerr.KindUnavailable, http.StatusServiceUnavailable, "detail"},
		protocol.ResultCodePolicySnapshotChanged:    {svcerr.KindPolicySnapshotChanged, http.StatusConflict, "detail"},
	} {
		got := changeError(code, "detail", nil)
		if got.Kind != want.kind || got.Message != want.message || got.Kind.HTTPStatus() != want.status {
			t.Errorf("changeError(%s) = %+v (status %d), want %+v", code, got, got.Kind.HTTPStatus(), want)
		}
	}
}
