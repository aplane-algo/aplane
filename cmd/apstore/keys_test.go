// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keymgmt"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
	falcon1024keygen "github.com/aplane-algo/aplane/lsig/falcon1024/keygen"
)

func TestCmdKeysListShowsIdentityKeyInventory(t *testing.T) {
	withPolicyCommandStore(t, func(_ string, passphrase []byte) {
		activePaths, kr := deriveTestStore(t, passphrase)
		edResult, err := keymgmt.GenerateKeyWithActivatedContext(context.Background(), activePaths, "native.ed25519", kr, nil, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
		if err != nil {
			t.Fatalf("GenerateKey(ed25519) error = %v", err)
		}
		attResult, attPublicHex := generateTestCosignerComponentKey(t, passphrase)

		out, err := withCapturedStdout(func() error {
			return withTestStdin(string(passphrase)+"\n", func() error {
				return cmdKeys([]string{"list"})
			})
		})
		if err != nil {
			t.Fatalf("cmdKeys(list) error = %v", err)
		}

		for _, want := range []string{"ADDRESS/SELECTOR", edResult.Address} {
			if !strings.Contains(out, want) {
				t.Fatalf("list output = %q, want %q", out, want)
			}
		}
		if !strings.Contains(out, attResult.Address) {
			t.Fatalf("list output = %q, want Witness Key ID %q", out, attResult.Address)
		}
		if !strings.Contains(out, "native.ed25519") {
			t.Fatalf("list output = %q, want native.ed25519 key type", out)
		}
		if !strings.Contains(out, "aplane.witness-falcon1024.v1") {
			t.Fatalf("list output = %q, want cosigner key type display", out)
		}
		if strings.Contains(out, edResult.PublicKeyHex) {
			t.Fatalf("list output exposed Ed25519 public key hex: %q", out)
		}
		if strings.Contains(out, attPublicHex) {
			t.Fatalf("list output exposed cosigner public key hex: %q", out)
		}
	})
}

func generateTestCosignerComponentKey(t *testing.T, passphrase []byte) (*keygen.GenerationResult, string) {
	t.Helper()
	activePaths, kr := deriveTestStore(t, passphrase)
	generator := &falcon1024keygen.WitnessFalcon1024Generator{}
	result, err := generator.GenerateRandom(context.Background(), activePaths, kr, witness.Falcon1024V1, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateRandom(cosigner-falcon1024) error = %v", err)
	}
	if result.PublicKeyHex == "" {
		t.Fatal("GenerateRandom(cosigner-falcon1024) public key is empty")
	}
	return result, result.PublicKeyHex
}

func deriveTestStore(t *testing.T, passphrase []byte) (storepaths.Paths, *crypto.Keyring) {
	t.Helper()
	active, keyring, err := genstore.ResolveStoreRoot(keystorePaths(), passphrase)
	if err != nil {
		t.Fatalf("ResolveStoreRoot() error = %v", err)
	}
	t.Cleanup(keyring.Zero)
	bound, err := keystorePaths().BindActive(active)
	if err != nil {
		t.Fatalf("BindActive() error = %v", err)
	}
	return bound, keyring
}

// Only a passphrase that does not open the store root exits as one. A store
// whose selected generation is damaged is an operation failure (exit 1), not
// a wrong passphrase to type again.
func TestReadStoreReportsADamagedStoreApartFromAWrongPassphrase(t *testing.T) {
	withPolicyCommandStore(t, func(_ string, passphrase []byte) {
		read := func(input string) error {
			return withTestStdin(input+"\n", func() error {
				_, kr, err := readStore()
				if err == nil {
					kr.Zero()
				}
				return err
			})
		}
		err := read("wrong-passphrase")
		if got := exitCodeForError(err); got != apstoreExitUnavailable || !strings.Contains(err.Error(), "invalid_passphrase") {
			t.Fatalf("readStore(wrong) = %v (exit %d), want invalid_passphrase (exit %d)", err, got, apstoreExitUnavailable)
		}

		active, kr, err := genstore.ResolveStoreRoot(keystorePaths(), passphrase)
		if err != nil {
			t.Fatal(err)
		}
		kr.Zero()
		if err := os.RemoveAll(active.Dir()); err != nil {
			t.Fatal(err)
		}
		err = read(string(passphrase))
		if err == nil {
			t.Fatal("readStore() opened a store whose selected generation is gone")
		}
		if got := exitCodeForError(err); got != apstoreExitFailure || strings.Contains(err.Error(), "invalid_passphrase") {
			t.Fatalf("readStore(damaged) = %v (exit %d), want an operation failure (exit %d)", err, got, apstoreExitFailure)
		}
	})
}

func TestCmdKeysRejectsUnknownSubcommand(t *testing.T) {
	err := cmdKeys([]string{"show"})
	if err == nil || !strings.Contains(err.Error(), "usage: apstore keys list") {
		t.Fatalf("cmdKeys(show) error = %v, want usage error", err)
	}
}
