// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/signerapp/adminserver"
)

func TestSourceTokenEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := NewAuditLogger(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	ctx := adminserver.SessionContext{SessionID: "s-1", AdminPrincipal: adminserver.SessionPrincipal{ID: "operator"}}
	binding := strings.Repeat("ab", 32)
	set := adminserver.SourceTokenChange{Action: "set", Selector: "default", Source: "screening", Binding: binding}
	remove := adminserver.SourceTokenChange{Action: "remove", Selector: "KEY1", Source: "ops"}
	if err := logger.LogSourceTokenChangeIntentDurableContext(ctx, "set-1", set); err != nil {
		t.Fatal(err)
	}
	logger.LogSourceTokenChangeResultContext(ctx, "set-1", set, adminproto.SourceTokenChangeResult{Success: true, Tokens: []adminproto.SourceTokenInfo{
		{Source: "other", Destination: &adminproto.SourceTokenDestination{BaseURL: "https://other.example/api"}},
		{Source: "screening", Binding: binding, Destination: &adminproto.SourceTokenDestination{BaseURL: "https://screen.example.com/api", Binding: binding}},
	}})
	// A policy published after the set moved the source: its row names
	// another destination, whose base URL is not recorded as the token's.
	logger.LogSourceTokenChangeResultContext(ctx, "set-moved", set, adminproto.SourceTokenChangeResult{Success: true, Tokens: []adminproto.SourceTokenInfo{
		{Source: "screening", Binding: binding, Destination: &adminproto.SourceTokenDestination{BaseURL: "https://moved.example/api", Binding: strings.Repeat("cd", 32)}},
	}})
	logger.LogSourceTokenChangeResultContext(ctx, "rm-1", remove, adminproto.SourceTokenChangeResult{Success: true})
	logger.LogSourceTokenChangeResultContext(ctx, "rm-2", remove,
		adminproto.SourceTokenChangeResult{Code: "source_token_not_set", Error: "no token is set for this source"})
	logger.LogSourceTokenChangeResultContext(ctx, "set-2", set,
		adminproto.SourceTokenChangeResult{Code: "source_token_destination_changed", Error: "the source's destination changed"})

	entries := mutationEntries(t, path)
	if len(entries) != 6 {
		t.Fatalf("%d entries, want 6", len(entries))
	}
	for i, want := range []struct{ event, outcome, action, selector, source, binding, baseURL string }{
		{"SOURCE_TOKEN_CHANGE_INTENT", "requested", "set", "default", "screening", binding, ""},
		{"SOURCE_TOKEN_SET", "succeeded", "set", "default", "screening", binding, "https://screen.example.com/api"},
		{"SOURCE_TOKEN_SET", "succeeded", "set", "default", "screening", binding, ""},
		{"SOURCE_TOKEN_REMOVED", "succeeded", "remove", "KEY1", "ops", "", ""},
		{"SOURCE_TOKEN_CHANGE_FAILED", "failed", "remove", "KEY1", "ops", "", ""},
		{"SOURCE_TOKEN_CHANGE_FAILED", "failed", "set", "default", "screening", binding, ""},
	} {
		e := entries[i]
		if e["event"] != want.event || e["outcome"] != want.outcome || e["source_token_action"] != want.action ||
			e["policy_selector"] != want.selector || e["external_source"] != want.source || e["admin_session_id"] != "s-1" ||
			stringField(e, "token_binding") != want.binding || stringField(e, "external_base_url") != want.baseURL {
			t.Fatalf("entry %d = %#v, want %+v", i, e, want)
		}
	}
	if failed := entries[4]; failed["result_code"] != "source_token_not_set" || failed["reason"] != "no token is set for this source" {
		t.Fatalf("failure entry = %#v", failed)
	}
	if entries[1]["reason"] != nil || entries[1]["result_code"] != nil {
		t.Fatalf("a success carries a failure: %#v", entries[1])
	}

	// The binding is the request's, so only a binding is recorded; and
	// request strings are bounded, as every intent's are.
	huge := strings.Repeat("x", 64*1024)
	for _, bad := range []string{huge, strings.ToUpper(binding), binding[:62]} {
		if err := logger.LogSourceTokenChangeIntentDurableContext(ctx, "set-3", adminserver.SourceTokenChange{Action: huge, Selector: huge, Source: huge, Binding: bad}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for _, line := range lines[len(lines)-3:] {
		if len(line) > 4096 || strings.Contains(line, "token_binding") {
			t.Fatalf("a huge intent with a malformed binding wrote %d bytes: %.200s", len(line), line)
		}
	}

	_ = logger.file.Close()
	if err := logger.LogSourceTokenChangeIntentDurableContext(ctx, "set-4", set); err == nil {
		t.Fatal("an intent on a closed log reported success")
	}
}

func stringField(e map[string]any, name string) string {
	s, _ := e[name].(string)
	return s
}
