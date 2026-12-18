// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"testing"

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
