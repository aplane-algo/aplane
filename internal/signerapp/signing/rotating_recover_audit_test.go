// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"context"
	"reflect"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
)

type recoveryEntry struct {
	action  string
	grantID uint64
	detail  string
}

// recordingRecoveryAudit captures ROTATING_RECOVERY entries.
type recordingRecoveryAudit struct {
	recordingReleaseAudit
	entries []recoveryEntry
}

func (a *recordingRecoveryAudit) LogRotatingRecovery(_ context.Context, _ string, action string, grantID uint64, detail string) {
	a.entries = append(a.entries, recoveryEntry{action, grantID, detail})
}

// A recovery's entries carry the grant by number and describe it once: a
// start gives its budget and any hint, and a cancel says what happened to
// the grant, not which grant it was again.
func TestRotatingRecoveryAuditsTheGrantOnce(t *testing.T) {
	f, _ := newSigningFixtureFor(t, wotscTestType)
	audit := &recordingRecoveryAudit{}
	f.svc.AuditLog = audit
	account := f.account.String()
	recover := func(action string, hint *uint64) *adminproto.RotatingRecoverResponse {
		t.Helper()
		req := adminproto.RotatingRecoverRequest{Account: account, Action: action}
		if action == adminproto.RotatingRecoverActionStart {
			req.MaxStages, req.TimeoutSeconds, req.Stage = 4, 60, hint
			if hint != nil {
				req.Window = 2
			}
		}
		resp, err := f.svc.RecoverRotatingWithContext(context.Background(), req)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return resp
	}
	started := recover(adminproto.RotatingRecoverActionStart, nil)
	if started.GrantID == 0 {
		t.Fatal("start returned no grant")
	}
	recover(adminproto.RotatingRecoverActionCancel, nil)
	recover(adminproto.RotatingRecoverActionCancel, nil)
	stage := uint64(3)
	hinted := recover(adminproto.RotatingRecoverActionStart, &stage)
	recover(adminproto.RotatingRecoverActionCancel, nil)

	want := []recoveryEntry{
		{adminproto.RotatingRecoverActionStart, started.GrantID, "max_stages 4, timeout 1m0s"},
		{adminproto.RotatingRecoverActionCancel, started.GrantID, "cancelled"},
		{adminproto.RotatingRecoverActionCancel, 0, "nothing to cancel"},
		{adminproto.RotatingRecoverActionStart, hinted.GrantID, "max_stages 4, timeout 1m0s, hint stage 3, window 2"},
		{adminproto.RotatingRecoverActionCancel, hinted.GrantID, "cancelled"},
	}
	if !reflect.DeepEqual(audit.entries, want) {
		t.Fatalf("entries = %+v, want %+v", audit.entries, want)
	}
}
