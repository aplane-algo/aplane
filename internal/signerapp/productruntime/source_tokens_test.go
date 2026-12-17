// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package productruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/sourcetokens"
)

// These tests anchor the source token index in KU2 of
// docs/FORMAL_TRACEABILITY.md: lock cleanup zeroes it only after the drain.

const sourceTokenTestKeyID = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"

// sourceTokenTestSource is the source the tests' tokens are set for.
var sourceTokenTestSource = policy.ExternalSourceV1{
	BaseURL: "https://screen.example.com/api",
	Token:   &policy.ExternalTokenV1{Header: "Authorization", Prefix: "Bearer "},
}

func sourceTokenTestFile(t *testing.T, token string) *sourcetokens.File {
	t.Helper()
	binding, ok := sourceTokenTestSource.TokenBinding()
	if !ok {
		t.Fatal("the test source takes no token")
	}
	f, err := sourcetokens.SetToken(nil, sourceTokenTestKeyID, "screening", []byte(token), binding, time.Unix(1_785_200_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func sourceTokenIndex(t *testing.T, token string) *sourcetokens.Index {
	t.Helper()
	f := sourceTokenTestFile(t, token)
	defer f.Zero()
	return sourcetokens.NewIndex([]*sourcetokens.File{f})
}

// requireZeroed reads a retired index through a pointer the test kept, after
// the operation that zeroed it returned.
func requireZeroed(t *testing.T, x *sourcetokens.Index, what string) {
	t.Helper()
	got, ok := x.TokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource)
	if !ok || strings.Trim(got, "\x00") != "" {
		t.Fatalf("%s: the index still holds %q, want it zeroed", what, got)
	}
}

func TestLockZeroesTheSourceTokenIndexAfterTheDrain(t *testing.T) {
	ir := New(Config{})
	ir.SetUnlocked()
	index := sourceTokenIndex(t, "token-value")
	ir.PublishSourceTokens(index)

	// An external check step: a key use, then the token read inside it.
	stepCtx, release := ir.KeyUseContext(context.Background())
	if got, ok := ir.SourceTokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource); !ok || got != "token-value" {
		t.Fatalf("SourceTokenFor() = %q, %v", got, ok)
	}
	lockDone := lockAsync(ir)
	waitClosed(t, stepCtx.Done(), "the lock to cancel the external check step")

	// The drain waits for the step, and the index is intact meanwhile.
	select {
	case <-lockDone:
		t.Fatal("Lock returned while the external check step held its key use")
	case <-time.After(50 * time.Millisecond):
	}
	if got, ok := index.TokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource); !ok || got != "token-value" {
		t.Fatalf("the index was cleared under a registered key use: %q, %v", got, ok)
	}

	release()
	waitClosed(t, lockDone, "Lock to return after the step released")
	requireZeroed(t, index, "after the lock")
	if _, ok := ir.SourceTokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource); ok {
		t.Fatal("SourceTokenFor() found a token while locked")
	}
}

// A token change publishes only in the session it began in: after a lock,
// or a lock and another unlock, the index is left to the next reload.
func TestReplaceSourceTokensPublishesOnlyInItsSession(t *testing.T) {
	ir := New(Config{})
	ir.SetUnlocked()
	ir.PublishSourceTokens(sourceTokenIndex(t, "first"))
	generation, unlocked := ir.UnlockedGeneration()
	if !unlocked {
		t.Fatal("not unlocked")
	}
	f := sourceTokenTestFile(t, "second")
	defer f.Zero()
	if !ir.ReplaceSourceTokens(generation, sourceTokenTestKeyID, f) {
		t.Fatal("ReplaceSourceTokens() refused in its own session")
	}
	if got, ok := ir.SourceTokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource); !ok || got != "second" {
		t.Fatalf("SourceTokenFor() after the replace = %q, %v", got, ok)
	}

	ir.Lock()
	if ir.ReplaceSourceTokens(generation, sourceTokenTestKeyID, f) {
		t.Fatal("ReplaceSourceTokens() published while locked")
	}
	if _, ok := ir.SourceTokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource); ok {
		t.Fatal("a refused replace left an index while locked")
	}
	ir.SetUnlocked()
	if ir.ReplaceSourceTokens(generation, sourceTokenTestKeyID, f) {
		t.Fatal("ReplaceSourceTokens() published in a later session")
	}
	if ir.ReplaceSourceTokens(generation+1000, sourceTokenTestKeyID, nil) {
		t.Fatal("ReplaceSourceTokens() published in a session that never was")
	}
}

func TestDestroyZeroesTheSourceTokenIndex(t *testing.T) {
	ir := New(Config{})
	ir.SetUnlocked()
	index := sourceTokenIndex(t, "token-value")
	ir.PublishSourceTokens(index)
	ir.Destroy()
	requireZeroed(t, index, "after Destroy")
	if _, ok := ir.SourceTokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource); ok {
		t.Fatal("SourceTokenFor() found a token after Destroy")
	}
}

// A reload with a passphrase whose build read the tokens and then failed, as
// a passphrase change's can when a step after the token load fails, leaves no
// tokens in memory: the build's index is zeroed, nothing is published, and
// the signer stays locked.
func TestAFailedReloadWithAPassphraseLeavesNoSourceTokens(t *testing.T) {
	ir, _, _, _ := unlockedRuntimeForTest(t)
	ir.Lock()
	built := sourceTokenIndex(t, "token-value")
	ir.SetBuildFunc(func(*crypto.Keyring) (*Loaded, error) {
		return &Loaded{Tokens: built}, errors.New("injected failure after the token load")
	}, ReloadEffects{})
	if _, err := ir.ReloadWithPassphrase([]byte(secondUnlockPassphrase)); err == nil {
		t.Fatal("ReloadWithPassphrase() succeeded")
	}
	requireZeroed(t, built, "after the failed reload")
	if _, ok := ir.SourceTokenFor(sourceTokenTestKeyID, "screening", sourceTokenTestSource); ok {
		t.Fatal("SourceTokenFor() found a token after a failed reload")
	}
	if err := ir.WithKeyring(func(*crypto.Keyring) error { return nil }); err == nil {
		t.Fatal("the failed reload installed the keyring it opened")
	}
}
