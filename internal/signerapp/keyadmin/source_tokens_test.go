// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/policyruntime"
	"github.com/aplane-algo/aplane/internal/sourcetokens"
	"github.com/aplane-algo/aplane/internal/witness"
)

const unheldWitnessKeyID = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPQ"

// cosignerWithKey is an unlocked cosigner runtime holding one cosigner key.
func cosignerWithKey(t *testing.T) (Service, string) {
	t.Helper()
	ir := setupProductRuntimeWithRole(t, noderole.RoleCosigner)
	svc := Service{Runtime: ir, MutationLock: &recordingLock{}}
	result, err := svc.GenerateKey(context.Background(), witness.Falcon1024V1, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey(cosigner) error = %#v", err)
	}
	return svc, result.Address
}

// tokenSource is where the tests' documents send a source's token.
func tokenSource(name string) policy.ExternalSourceV1 {
	return policy.ExternalSourceV1{BaseURL: "https://" + name + ".example/api", Token: &policy.ExternalTokenV1{Header: "Authorization", Prefix: "Bearer "}}
}

// bindingOf is source's binding, as a set carries it.
func bindingOf(t *testing.T, source policy.ExternalSourceV1) string {
	t.Helper()
	binding, ok := source.TokenBinding()
	if !ok {
		t.Fatal("the source takes no token")
	}
	return binding.String()
}

// sendTokenTo makes selector's own document define name as source, keeping
// the rest of the published policy, as an operator's policy change would.
func sendTokenTo(svc Service, selector, name string, source policy.ExternalSourceV1) {
	current, set := svc.Runtime.PolicyState()
	next := &policyruntime.NodePolicy{Role: noderole.RoleCosigner}
	if current != nil {
		*next = *current
	}
	next.Keys = maps.Clone(next.Keys)
	if next.Keys == nil {
		next.Keys = map[string]*policy.Config{}
	}
	doc := policy.Config{DocumentKey: selector}
	if own := selectorDocument(next, selector); own != nil {
		doc = *own
	}
	doc.ExternalSources = maps.Clone(doc.ExternalSources)
	if doc.ExternalSources == nil {
		doc.ExternalSources = map[string]policy.ExternalSourceV1{}
	}
	doc.ExternalSources[name] = source
	if selector == sourcetokens.DefaultSelector {
		next.Default = &doc
	} else {
		next.Keys[selector] = &doc
	}
	svc.Runtime.SetVerifiedPolicyState(next, set, nil)
}

// setToken sets token for source under selector, bound to where the
// selector's own document, made to send it to tokenSource(source) first,
// sends it.
func setToken(t *testing.T, svc Service, selector, source, token string) ([]sourcetokens.Entry, *Error) {
	t.Helper()
	sendTokenTo(svc, selector, source, tokenSource(source))
	return svc.SetSourceToken(selector, source, bindingOf(t, tokenSource(source)), []byte(token))
}

func readTokenFile(t *testing.T, svc Service, selector string) (*sourcetokens.File, bool) {
	t.Helper()
	active, err := svc.Runtime.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	var f *sourcetokens.File
	var ok bool
	if err := svc.Runtime.WithKeyring(func(kr *crypto.Keyring) error {
		var readErr error
		f, ok, readErr = sourcetokens.ReadFile(active, selector, kr)
		return readErr
	}); err != nil {
		t.Fatal(err)
	}
	return f, ok
}

func TestSetSourceTokenWritesTheFileAndPublishesTheIndex(t *testing.T) {
	svc, keyID := cosignerWithKey(t)
	listing, svcErr := setToken(t, svc, keyID, "screening", "first-token")
	if svcErr != nil {
		t.Fatalf("SetSourceToken() error = %#v", svcErr)
	}
	if len(listing) != 1 || listing[0].Source != "screening" || listing[0].SetAt.IsZero() {
		t.Fatalf("SetSourceToken() listing = %+v", listing)
	}
	if got, ok := svc.Runtime.SourceTokenFor(keyID, "screening", tokenSource("screening")); !ok || got != "first-token" {
		t.Fatalf("SourceTokenFor() = %q, %v", got, ok)
	}
	active, err := svc.Runtime.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(active.SourceTokenPath(keyID))
	if err != nil || strings.Contains(string(raw), "first-token") {
		t.Fatalf("token file = %v; it must exist and hold no token in the clear", err)
	}

	// Another source, and the same source replaced.
	if _, svcErr := setToken(t, svc, keyID, "ops", "ops-token"); svcErr != nil {
		t.Fatalf("SetSourceToken(second source) error = %#v", svcErr)
	}
	listing, svcErr = setToken(t, svc, keyID, "screening", "second-token")
	if svcErr != nil || len(listing) != 2 || listing[0].Source != "ops" || listing[1].Source != "screening" {
		t.Fatalf("SetSourceToken(replace) = %+v, %#v", listing, svcErr)
	}
	f, ok := readTokenFile(t, svc, keyID)
	defer f.Zero()
	if !ok || string(f.Tokens["screening"].Value) != "second-token" || string(f.Tokens["ops"].Value) != "ops-token" {
		t.Fatalf("token file after the replace = %+v", f.Listing())
	}
	if got, _ := svc.Runtime.SourceTokenFor(keyID, "screening", tokenSource("screening")); got != "second-token" {
		t.Fatalf("SourceTokenFor() after the replace = %q", got)
	}

	// The node default's tokens need no key.
	if _, svcErr := setToken(t, svc, sourcetokens.DefaultSelector, "screening", "default-token"); svcErr != nil {
		t.Fatalf("SetSourceToken(default) error = %#v", svcErr)
	}
	if got, _ := svc.Runtime.SourceTokenFor(sourcetokens.DefaultSelector, "screening", tokenSource("screening")); got != "default-token" {
		t.Fatalf("SourceTokenFor(default) = %q", got)
	}
	if got, _ := svc.Runtime.SourceTokenFor(keyID, "screening", tokenSource("screening")); got != "second-token" {
		t.Fatalf("setting the default's token changed a key's: %q", got)
	}
}

func TestSetSourceTokenRefusals(t *testing.T) {
	svc, keyID := cosignerWithKey(t)
	for i := range sourcetokens.MaxTokens {
		if _, svcErr := setToken(t, svc, keyID, fmt.Sprintf("s%d", i), "t"); svcErr != nil {
			t.Fatalf("SetSourceToken(%d) error = %#v", i, svcErr)
		}
	}
	long := strings.Repeat("x", sourcetokens.MaxTokenBytes)
	tests := []struct {
		name     string
		selector string
		source   string
		token    string
		wantKind ErrorKind
	}{
		{"a key the node does not hold", unheldWitnessKeyID, "screening", "t", ErrorNotFound},
		{"an address", "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM", "screening", "t", ErrorInvalidInput},
		{"a ninth token", keyID, "s8", "t", ErrorSourceTokenFileFull},
		{"a token with a space", sourcetokens.DefaultSelector, "screening", "Bearer secret-value", ErrorInvalidInput},
		{"a token with a newline", sourcetokens.DefaultSelector, "screening", "secret-value\r\nX: y", ErrorInvalidInput},
		{"an empty token", sourcetokens.DefaultSelector, "screening", "", ErrorInvalidInput},
		{"a bad source name", sourcetokens.DefaultSelector, "Screening", "t", ErrorInvalidInput},
		{"a file over the size limit", sourcetokens.DefaultSelector, "s2", long, ErrorSourceTokenFileFull},
	}
	// Two long tokens fit; a third does not.
	for _, source := range []string{"s0", "s1"} {
		if _, svcErr := setToken(t, svc, sourcetokens.DefaultSelector, source, long); svcErr != nil {
			t.Fatalf("SetSourceToken(long %s) error = %#v", source, svcErr)
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, svcErr := setToken(t, svc, tt.selector, tt.source, tt.token)
			if svcErr == nil || svcErr.Kind != tt.wantKind {
				t.Fatalf("SetSourceToken() error = %#v, want kind %v", svcErr, tt.wantKind)
			}
			if strings.Contains(svcErr.Message, "secret-value") || (len(tt.token) > 8 && strings.Contains(svcErr.Message, tt.token)) {
				t.Fatalf("the error quotes the token: %s", svcErr.Message)
			}
		})
	}
	if _, ok := svc.Runtime.SourceTokenFor(unheldWitnessKeyID, "screening", tokenSource("screening")); ok {
		t.Fatal("a refused set published a token")
	}
	f, _ := readTokenFile(t, svc, sourcetokens.DefaultSelector)
	defer f.Zero()
	if len(f.Tokens) != 2 {
		t.Fatalf("the default's file after the refused sets = %+v, want its two tokens", f.Listing())
	}
}

func TestSourceTokensAreRefusedOnASignerNode(t *testing.T) {
	ir := setupProductRuntimeWithRole(t, noderole.RoleSigner)
	svc := Service{Runtime: ir}
	if _, svcErr := svc.SetSourceToken(sourcetokens.DefaultSelector, "screening", bindingOf(t, tokenSource("screening")), []byte("t")); svcErr == nil || svcErr.Kind != ErrorInvalidInput {
		t.Fatalf("SetSourceToken(signer) error = %#v", svcErr)
	}
	if _, svcErr := svc.RemoveSourceToken(sourcetokens.DefaultSelector, "screening"); svcErr == nil || svcErr.Kind != ErrorInvalidInput {
		t.Fatalf("RemoveSourceToken(signer) error = %#v", svcErr)
	}
	active, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(active.SourceTokensDir()); err != nil || len(entries) != 0 {
		t.Fatalf("source tokens on a signer node = %v, %v", entries, err)
	}
}

// A token change is a key write: recovery refuses it as a lock does, and it
// writes nothing (RB2 in docs/FORMAL_TRACEABILITY.md).
func TestSourceTokenChangesRefuseWhileLocked(t *testing.T) {
	for name, leave := range map[string]func(svc Service){
		"locked":   func(svc Service) { svc.Runtime.Lock() },
		"recovery": func(svc Service) { svc.Runtime.EnterRecovery(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			svc, keyID := cosignerWithKey(t)
			if _, svcErr := setToken(t, svc, keyID, "screening", "t"); svcErr != nil {
				t.Fatal(svcErr)
			}
			active, err := svc.Runtime.ActivePaths()
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(active.SourceTokenPath(keyID))
			if err != nil {
				t.Fatal(err)
			}
			leave(svc)
			if _, svcErr := setToken(t, svc, keyID, "screening", "other"); svcErr == nil || svcErr.Kind != ErrorLocked {
				t.Fatalf("SetSourceToken(%s) error = %#v", name, svcErr)
			}
			// The state is answered before the request's own content.
			if _, svcErr := svc.SetSourceToken(keyID, "screening", "not a binding", []byte("other")); svcErr == nil || svcErr.Kind != ErrorLocked {
				t.Fatalf("SetSourceToken(%s, a malformed binding) error = %#v", name, svcErr)
			}
			if _, svcErr := svc.RemoveSourceToken(keyID, "screening"); svcErr == nil || svcErr.Kind != ErrorLocked {
				t.Fatalf("RemoveSourceToken(%s) error = %#v", name, svcErr)
			}
			if after, err := os.ReadFile(active.SourceTokenPath(keyID)); err != nil || string(after) != string(before) {
				t.Fatalf("a refused change wrote the token file: %v", err)
			}
		})
	}
}

func TestRemoveSourceTokenDeletesTheLastTokensFile(t *testing.T) {
	svc, keyID := cosignerWithKey(t)
	for _, source := range []string{"ops", "screening"} {
		if _, svcErr := setToken(t, svc, keyID, source, source+"-token"); svcErr != nil {
			t.Fatal(svcErr)
		}
	}
	listing, svcErr := svc.RemoveSourceToken(keyID, "ops")
	if svcErr != nil || len(listing) != 1 || listing[0].Source != "screening" {
		t.Fatalf("RemoveSourceToken(one of two) = %+v, %#v", listing, svcErr)
	}
	if _, ok := svc.Runtime.SourceTokenFor(keyID, "ops", tokenSource("ops")); ok {
		t.Fatal("a removed token is still published")
	}
	if _, svcErr := svc.RemoveSourceToken(keyID, "ops"); svcErr == nil || svcErr.Kind != ErrorSourceTokenNotSet {
		t.Fatalf("RemoveSourceToken(again) error = %#v, want no token set", svcErr)
	}
	// On the wire it is its own code, not a missing key.
	if got := ErrorSourceTokenNotSet.IPCCode(); got != protocol.ErrCodeSourceTokenNotSet {
		t.Fatalf("wire code = %q, want %q", got, protocol.ErrCodeSourceTokenNotSet)
	}
	listing, svcErr = svc.RemoveSourceToken(keyID, "screening")
	if svcErr != nil || len(listing) != 0 {
		t.Fatalf("RemoveSourceToken(last) = %+v, %#v", listing, svcErr)
	}
	active, err := svc.Runtime.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(active.SourceTokenPath(keyID)); !os.IsNotExist(err) {
		t.Fatalf("the file survived the removal of its last token: %v", err)
	}
	// Removal never archives.
	if entries, err := os.ReadDir(active.DeletedSourceTokensDir()); err != nil || len(entries) != 0 {
		t.Fatalf("deleted source tokens after a removal = %v, %v", entries, err)
	}
	if _, ok := svc.Runtime.SourceTokenFor(keyID, "screening", tokenSource("screening")); ok {
		t.Fatal("the last removed token is still published")
	}
	if _, svcErr := svc.RemoveSourceToken(unheldWitnessKeyID, "screening"); svcErr == nil || svcErr.Kind != ErrorSourceTokenNotSet {
		t.Fatalf("RemoveSourceToken(no file) error = %#v, want no token set", svcErr)
	}
}

// A write whose directory sync fails after the rename has put the new file
// in place: the change is reported as failed, and the index follows the file,
// as a key reload follows a key write.
func TestSetSourceTokenWithUncertainDurabilityPublishesWhatTheFileHolds(t *testing.T) {
	svc, keyID := cosignerWithKey(t)
	if _, svcErr := setToken(t, svc, keyID, "screening", "old-token"); svcErr != nil {
		t.Fatal(svcErr)
	}
	active, err := svc.Runtime.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpDirSync && path == active.SourceTokensDir() {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	_, svcErr := setToken(t, svc, keyID, "screening", "new-token")
	fsutil.TestHook = nil
	if svcErr == nil || svcErr.Kind != ErrorInternal || !strings.Contains(svcErr.Message, "directory sync failed") {
		t.Fatalf("SetSourceToken(sync fails) error = %#v, want a durability failure", svcErr)
	}
	if strings.Contains(svcErr.Message, "new-token") {
		t.Fatalf("the error quotes the token: %s", svcErr.Message)
	}
	if got, ok := svc.Runtime.SourceTokenFor(keyID, "screening", tokenSource("screening")); !ok || got != "new-token" {
		t.Fatalf("SourceTokenFor() = %q, %v; want the token the file now holds", got, ok)
	}
}

// Deleting a cosigner key archives its token file with it.
func TestDeleteKeyArchivesTheKeysSourceTokens(t *testing.T) {
	svc, keyID := cosignerWithKey(t)
	if _, svcErr := setToken(t, svc, keyID, "screening", "token"); svcErr != nil {
		t.Fatal(svcErr)
	}
	if _, svcErr := svc.DeleteKey(context.Background(), keyID); svcErr != nil {
		t.Fatalf("DeleteKey() error = %#v", svcErr)
	}
	active, err := svc.Runtime.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(active.SourceTokenPath(keyID)); !os.IsNotExist(err) {
		t.Fatalf("the deleted key's token file is still active: %v", err)
	}
	if _, err := os.Stat(active.DeletedSourceTokenPath(keyID)); err != nil {
		t.Fatalf("the deleted key's token file was not archived: %v", err)
	}
	if _, svcErr := setToken(t, svc, keyID, "screening", "token"); svcErr == nil || svcErr.Kind != ErrorNotFound {
		t.Fatalf("SetSourceToken(deleted key) error = %#v, want not found", svcErr)
	}
}

// A set is bound to the destination the operator confirmed, and only if the
// live policy still sends the source's token there: a source moved since,
// in any of its four bound fields, is refused, and so is a set with nothing
// to bind to. A refused set writes nothing.
func TestSetSourceTokenRefusesADestinationThatIsNotTheLiveOne(t *testing.T) {
	svc, keyID := cosignerWithKey(t)
	shown := tokenSource("screening")
	if _, svcErr := setToken(t, svc, keyID, "screening", "tok-a"); svcErr != nil {
		t.Fatal(svcErr)
	}
	moves := map[string]func(s *policy.ExternalSourceV1){
		"base URL": func(s *policy.ExternalSourceV1) { s.BaseURL += "/v2" },
		"pins":     func(s *policy.ExternalSourceV1) { s.TLSPins = [][32]byte{{7}} },
		"header": func(s *policy.ExternalSourceV1) {
			s.Token = &policy.ExternalTokenV1{Header: "X-Api-Key", Prefix: s.Token.Prefix}
		},
		"prefix": func(s *policy.ExternalSourceV1) {
			s.Token = &policy.ExternalTokenV1{Header: s.Token.Header, Prefix: "Token "}
		},
	}
	for name, move := range moves {
		t.Run(name, func(t *testing.T) {
			moved := tokenSource("screening")
			moved.Token = &policy.ExternalTokenV1{Header: moved.Token.Header, Prefix: moved.Token.Prefix}
			move(&moved)
			sendTokenTo(svc, keyID, "screening", moved)
			_, svcErr := svc.SetSourceToken(keyID, "screening", bindingOf(t, shown), []byte("tok-b"))
			if svcErr == nil || svcErr.Kind != ErrorSourceTokenDestinationChanged || svcErr.Kind.IPCCode() != protocol.ErrCodeSourceTokenDestinationChanged {
				t.Fatalf("SetSourceToken(shown before the move) error = %#v", svcErr)
			}
			if got, ok := svc.Runtime.SourceTokenFor(keyID, "screening", shown); !ok || got != "tok-a" {
				t.Fatalf("the refused set changed the token: %q, %v", got, ok)
			}
			if _, ok := svc.Runtime.SourceTokenFor(keyID, "screening", moved); ok {
				t.Fatal("the token set for the old destination is served for the new one")
			}
			sendTokenTo(svc, keyID, "screening", shown)
		})
	}

	other, err := svc.GenerateKey(context.Background(), witness.Falcon1024V1, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey() error = %#v", err)
	}
	sendTokenTo(svc, keyID, "ops", policy.ExternalSourceV1{BaseURL: "http://127.0.0.1:8650"})
	for name, tt := range map[string]struct{ selector, source, want string }{
		"a source the document does not define": {keyID, "retired", `no source "retired" of the policy document for ` + keyID + " takes a token"},
		"a source that takes no token":          {keyID, "ops", `no source "ops" of the policy document for ` + keyID + " takes a token"},
		"a key that follows the node default":   {other.Address, "screening", other.Address + " has no policy document of its own"},
	} {
		_, svcErr := svc.SetSourceToken(tt.selector, tt.source, bindingOf(t, shown), []byte("tok-c"))
		if svcErr == nil || svcErr.Kind != ErrorInvalidInput || !strings.Contains(svcErr.Message, tt.want) {
			t.Fatalf("%s: SetSourceToken() error = %#v, want %q", name, svcErr, tt.want)
		}
	}
	if _, ok := readTokenFile(t, svc, other.Address); ok {
		t.Fatal("a refused set wrote a token file for the key that follows the default")
	}
	for _, bad := range []string{"", "AB" + strings.Repeat("ab", 31), strings.Repeat("ab", 31)} {
		if _, svcErr := svc.SetSourceToken(keyID, "screening", bad, []byte("tok-d")); svcErr == nil || svcErr.Kind != ErrorInvalidInput {
			t.Fatalf("SetSourceToken(binding %q) error = %#v", bad, svcErr)
		}
	}
}
