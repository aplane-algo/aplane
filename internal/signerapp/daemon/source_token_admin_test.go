// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// cosignerDefaultWithSources is the external checks contract fixture as the
// node default: screening and treasury take a token, ops takes none.
// cosignerDocumentWithSources is a cosigner document for key whose sources
// take tokens: screening, which its checks use, and treasury.
func cosignerDocumentWithSources(t *testing.T, key string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "contracts", "policy", "v1", "cosigner_key_external_checks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["key"] = key
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// Set, list and remove through a real admin session: the token reaches the
// runtime index and the store, and no response or audit entry carries it.
func TestSourceTokenMessagesThroughTheDaemon(t *testing.T) {
	const secret = "tok-daemon-9c1e"
	server, cleanup := setupTestNode(t, noderole.RoleCosigner, cosignerDocumentWithSources(t, policy.DefaultKey))
	defer cleanup()
	ir := server.productRuntime()
	ipcServer := &IPCServer{signer: server}
	recorder := &ipcJSONRecorderConn{}
	session := newBoundTestSession(ipcServer, recorder, ir)

	set := protocol.SourceTokenSetMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSourceTokenSet, ID: "set-1"},
		Selector:    policy.DefaultKey, Source: "screening", Binding: screeningBinding(t), Token: protocol.NewSensitiveBytes(secret),
	}
	dispatchIPCMessage(t, session, set)
	if got, ok := ir.SourceTokenFor(policy.DefaultKey, "screening", screeningSource(t)); !ok || got != secret {
		t.Fatalf("SourceTokenFor() = %q, %v", got, ok)
	}
	dispatchIPCMessage(t, session, protocol.SourceTokenListMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSourceTokenList, ID: "ls-1"},
	})
	dispatchIPCMessage(t, session, protocol.SourceTokenRemoveMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeSourceTokenRemove, ID: "rm-1"},
		Selector:    policy.DefaultKey, Source: "screening",
	})
	if _, ok := ir.SourceTokenFor(policy.DefaultKey, "screening", screeningSource(t)); ok {
		t.Fatal("a removed token is still served")
	}

	recorder.mu.Lock()
	wire := bytes.Clone(recorder.buf.Bytes())
	recorder.mu.Unlock()
	if bytes.Contains(wire, []byte(secret)) {
		t.Fatalf("a response carries the token:\n%s", wire)
	}
	msgs := recorder.messages(t)
	if len(msgs) != 3 || msgs[0]["success"] != true || msgs[1]["success"] != true || msgs[2]["success"] != true {
		t.Fatalf("responses = %#v", msgs)
	}
	selectors, _ := msgs[1]["selectors"].([]any)
	if len(selectors) != 1 {
		t.Fatalf("list = %#v", msgs[1])
	}
	listing := selectors[0].(map[string]any)
	var states []string
	for _, token := range listing["tokens"].([]any) {
		row := token.(map[string]any)
		states = append(states, row["source"].(string)+"="+row["state"].(string))
		// Each source that takes a token says where it sends it; a set
		// token carries the binding it was set with.
		destination, _ := row["destination"].(map[string]any)
		if destination == nil || destination["base_url"] == "" || destination["binding"] == "" {
			t.Fatalf("%s has no destination: %#v", row["source"], row)
		}
		if row["source"] == "screening" && (row["binding"] != screeningBinding(t) || destination["binding"] != row["binding"]) {
			t.Fatalf("screening's row = %#v", row)
		}
	}
	if listing["selector"] != "default" || listing["policy"] != "own" || strings.Join(states, " ") != "screening=in_use treasury=needed" {
		t.Fatalf("listing = %#v", listing)
	}

	auditPath := filepath.Join(server.dataDir, "audit.log")
	log, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(log, []byte(secret)) {
		t.Fatal("the audit log carries the token")
	}
	entries := auditEntries(t, auditPath, "SOURCE_TOKEN_CHANGE_INTENT", "SOURCE_TOKEN_SET", "SOURCE_TOKEN_REMOVED", "SOURCE_TOKEN_CHANGE_FAILED")
	var events []string
	for _, entry := range entries {
		events = append(events, entry["event"].(string))
		if entry["policy_selector"] != "default" || entry["external_source"] != "screening" || entry["transport"] != "ipc" {
			t.Fatalf("entry lacks its selector, source or attribution: %#v", entry)
		}
	}
	if strings.Join(events, " ") != "SOURCE_TOKEN_CHANGE_INTENT SOURCE_TOKEN_SET SOURCE_TOKEN_CHANGE_INTENT SOURCE_TOKEN_REMOVED" {
		t.Fatalf("events = %v", events)
	}
	// The set's entries record where the token was authorized to go; the
	// remove's record no destination.
	for i, want := range []struct{ binding, baseURL any }{
		{screeningBinding(t), nil},
		{screeningBinding(t), screeningSource(t).BaseURL},
		{nil, nil},
		{nil, nil},
	} {
		if entries[i]["token_binding"] != want.binding || entries[i]["external_base_url"] != want.baseURL {
			t.Fatalf("%s entry records binding %v and base URL %v, want %v and %v", events[i],
				entries[i]["token_binding"], entries[i]["external_base_url"], want.binding, want.baseURL)
		}
	}
}

// A live check through an admin session warns, against the live token index,
// of each source the document takes a token for that its selector has none
// of: the session has policy.update, the authorization that reads token
// names. The service alone, asked without that, names no token.
func TestLivePolicyCheckWarnsOfAMissingSourceToken(t *testing.T) {
	doc := cosignerDocumentWithSources(t, policy.DefaultKey)
	server, cleanup := setupTestNode(t, noderole.RoleCosigner, doc)
	defer cleanup()
	keys := server.adminServices().keyApp()
	if result := keys.SetSourceToken(adminproto.SetSourceTokenRequest{Selector: policy.DefaultKey, Source: "screening",
		Binding: screeningBinding(t), Token: []byte("tok-live")}); !result.Success {
		t.Fatalf("SetSourceToken() = %+v", result)
	}
	recorder := &ipcJSONRecorderConn{}
	session := newBoundTestSession(&IPCServer{signer: server}, recorder, server.productRuntime())
	dispatchIPCMessage(t, session, protocol.CheckPolicyMessage{
		BaseMessage: protocol.BaseMessage{Type: protocol.MsgTypeCheckPolicy, ID: "check-1"},
		Documents:   []protocol.PolicyDocumentWire{{Key: policy.DefaultKey, Document: doc}},
	})
	msgs := recorder.messages(t)
	if len(msgs) != 1 || msgs[0]["success"] != true || msgs[0]["valid"] != true {
		t.Fatalf("check_policy responses = %#v", msgs)
	}
	var pointers []string
	warnings, _ := msgs[0]["warnings"].([]any)
	for _, w := range warnings {
		if pointer, _ := w.(map[string]any)["pointer"].(string); strings.HasSuffix(pointer, "/token") {
			pointers = append(pointers, pointer)
		}
	}
	if strings.Join(pointers, " ") != "/external_sources/treasury/token" {
		t.Fatalf("token warnings at %v, want treasury's alone: %#v", pointers, warnings)
	}

	result := server.adminServices().adminApp().CheckPolicy(adminproto.CheckPolicyRequest{
		Documents: []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: doc}},
	})
	if !result.Success || !result.Valid {
		t.Fatalf("CheckPolicy() = %+v", result)
	}
	for _, w := range result.Warnings {
		if strings.HasSuffix(w.Pointer, "/token") {
			t.Fatalf("a check not told the session may read token names warned at %s", w.Pointer)
		}
	}
}

// screeningAt is the test default document with screening's base_url set to
// baseURL.
func screeningAt(t *testing.T, baseURL string) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(cosignerDocumentWithSources(t, policy.DefaultKey)), &doc); err != nil {
		t.Fatal(err)
	}
	doc["external_sources"].(map[string]any)["screening"].(map[string]any)["base_url"] = baseURL
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// applyDefault applies doc as the node default and returns its screening
// source as the live policy now defines it.
func applyDefault(t *testing.T, server *Signer, doc string) policy.ExternalSourceV1 {
	t.Helper()
	app := server.adminServices().adminApp()
	result := app.ApplyPolicy(adminproto.ApplyPolicyRequest{
		Documents:               []adminproto.PolicyDocument{{Key: policy.DefaultKey, Document: doc}},
		ExpectedPolicySetSHA256: app.GetPolicy().PolicySetSHA256,
		ExpectedSnapshotSHA256:  app.GetPolicyContext().SnapshotSHA256,
	})
	if !result.Success {
		t.Fatalf("ApplyPolicy() = %+v", result)
	}
	return server.productRuntime().NodePolicy().Default.ExternalSources["screening"]
}

// A token keeps the destination it was set for through a restart: a
// document that moves its source to B leaves it unsent, the listing says it
// is set elsewhere, and once the document moves the source back to A, after
// the node has locked and unlocked from its files, A's token is sent at A
// again.
func TestATokenSetForAWorksAtAAgainAfterARestart(t *testing.T) {
	const secret = "tok-at-a-41c7"
	server, cleanup := setupTestNode(t, noderole.RoleCosigner, cosignerDocumentWithSources(t, policy.DefaultKey))
	defer cleanup()
	ir := server.productRuntime()
	atA := screeningSource(t)
	setTokenForBackupTest(t, server, policy.DefaultKey, secret)

	atB := applyDefault(t, server, screeningAt(t, "https://screen-b.example.com/api"))
	if _, ok := ir.SourceTokenFor(policy.DefaultKey, "screening", atB); ok {
		t.Fatal("A's token is served for B")
	}
	listing := server.adminServices().keyApp().ListSourceTokens(adminproto.ListSourceTokensRequest{Selector: policy.DefaultKey})
	if !listing.Success || len(listing.Selectors) != 1 {
		t.Fatalf("ListSourceTokens() = %+v", listing)
	}
	for _, row := range listing.Selectors[0].Tokens {
		if row.Source == "screening" && (row.State != adminproto.SourceTokenBoundElsewhere || row.Destination == nil ||
			row.Destination.BaseURL != "https://screen-b.example.com/api" || row.Binding != screeningBinding(t)) {
			t.Fatalf("screening's row after the move = %+v", row)
		}
	}

	ir.Lock()
	if success, _, errMsg, _ := server.adminServices().UnlockIdentity(context.Background(), testPassphrase); !success {
		t.Fatalf("UnlockIdentity() failed: %s", errMsg)
	}
	if _, ok := ir.SourceTokenFor(policy.DefaultKey, "screening", atB); ok {
		t.Fatal("after the restart A's token is served for B")
	}
	back := applyDefault(t, server, cosignerDocumentWithSources(t, policy.DefaultKey))
	if back.BaseURL != atA.BaseURL {
		t.Fatalf("the document did not move back: %q", back.BaseURL)
	}
	if got, ok := ir.SourceTokenFor(policy.DefaultKey, "screening", back); !ok || got != secret {
		t.Fatalf("SourceTokenFor(A) after the restart = %q, %v; want A's token", got, ok)
	}
}
