// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/changequeue"
)

// A lock empties the key index. An approval the lock overtook answers that
// the signer is locked, not that the change names a key the node no
// longer holds, which would tell the operator to reject a valid change.
func TestALockIsNotAKeyGone(t *testing.T) {
	svc, ir, _ := setupAdminService(t)
	if ir.IsUnlocked() {
		t.Fatal("the test runtime should start locked")
	}
	rec := changequeue.Record{Filer: auth.RoleAgent.PrincipalID("SHA256:agent"), Keys: []string{"KEYA"}}
	if refusal := svc.checkFilerStillOwns(rec); refusal == nil || refusal.Code != protocol.ErrCodeSignerLocked {
		t.Fatalf("refusal = %+v, want %s", refusal, protocol.ErrCodeSignerLocked)
	}
}

// A summary names who decided its change: its agent when the queue
// records it filed under direct; otherwise the operator, whatever principal
// the queue recorded deciding it, the product admin's or another admin
// role's, the filer's own included; and no one for a change the queue
// records no decider of.
func TestASummaryNamesWhoDecided(t *testing.T) {
	const filer = "agent:SHA256:AgentAgentAgentAgentAgentAgentAgentAgent12"
	for _, tc := range []struct {
		decidedBy string
		direct    bool
		want      string
	}{
		{"", false, ""},
		{auth.SystemProductAdminPrincipalID, false, adminproto.ChangeDecidedByOperator},
		{"admin:SHA256:Operator", false, adminproto.ChangeDecidedByOperator},
		{filer, true, adminproto.ChangeDecidedByAgent},
		{filer, false, adminproto.ChangeDecidedByOperator},
	} {
		rec := changequeue.Record{ID: "chg-1", Filer: filer, Kind: changequeue.KindPolicies, State: changequeue.StateFailed, DecidedBy: tc.decidedBy, Direct: tc.direct}
		decidedBy, want := tc.decidedBy, tc.want
		if got := changeSummary(rec, nodeBase{}, "").DecidedBy; got != want {
			t.Errorf("decided by %q: summary says %q, want %q", decidedBy, got, want)
		}
	}
}
