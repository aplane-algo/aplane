// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"context"
	"os"
	"strconv"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// agent_changes is review until the operator chooses direct, and accepts
// exactly review or direct: anything else changes nothing, live or saved.
func TestAgentChangesAcceptsOnlyReviewOrDirect(t *testing.T) {
	svc, ir, deps := setupAdminService(t)
	if got := svc.BuildAdminSettings().AgentChanges; got != string(productruntime.AgentChangesReview) {
		t.Fatalf("default agent_changes = %q, want review", got)
	}
	for _, value := range []string{"", "Review", "DIRECT", "auto", "true"} {
		err := svc.UpdateAdminSetting(context.Background(), adminproto.UpdateAdminSettingRequest{Key: adminproto.AdminSettingAgentChanges, Value: value})
		if err == nil || protocol.CodeForError(err) != protocol.ErrCodeInvalidRequest {
			t.Errorf("agent_changes=%s error = %v, want an invalid_request refusal", strconv.Quote(value), err)
		}
	}
	if got := ir.Config().AgentChanges(); got != productruntime.AgentChangesReview {
		t.Fatalf("agent_changes after refusals = %q, want review", got)
	}
	if _, err := os.Stat(productruntime.ConfigPath(deps.dataDir)); !os.IsNotExist(err) {
		t.Fatalf("a refused value wrote the runtime config: %v", err)
	}
}

// A saved agent_changes is what the next start loads, and a value the
// signer cannot read refuses the config rather than start in another mode.
func TestStoredAgentChangesIsLoaded(t *testing.T) {
	for _, tc := range []struct {
		stored string
		want   productruntime.AgentChanges
		bad    bool
	}{
		{"", productruntime.AgentChangesReview, false},
		{"review", productruntime.AgentChangesReview, false},
		{"direct", productruntime.AgentChangesDirect, false},
		{"Direct", "", true},
	} {
		stored := productruntime.StoredConfig{AgentChanges: tc.stored}
		got, err := stored.Apply(productruntime.EffectiveConfig{AgentChanges: productruntime.AgentChangesReview})
		if tc.bad {
			if err == nil {
				t.Errorf("Apply(agent_changes %q) = %q, want an error", tc.stored, got.AgentChanges)
			}
			continue
		}
		if err != nil || got.AgentChanges != tc.want {
			t.Errorf("Apply(agent_changes %q) = %q, %v; want %q", tc.stored, got.AgentChanges, err, tc.want)
		}
	}
}
