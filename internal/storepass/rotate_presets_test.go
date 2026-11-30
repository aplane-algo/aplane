// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package storepass

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/policypresetstore"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// A passphrase change re-signs the presets from their exact authenticated
// bytes, the one commit that reads them: presets that do not authenticate,
// however damaged, refuse it before the root moves, naming the repair, and
// once they are cleared the change succeeds.
func TestRotateRefusesPresetsThatDoNotAuthenticate(t *testing.T) {
	write := func(t *testing.T, path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for name, damage := range map[string]func(*testing.T, storepaths.GenPaths){
		"tampered file":   func(t *testing.T, g storepaths.GenPaths) { write(t, g.PolicyPresetsPath(), []byte("damaged")) },
		"missing sidecar": func(t *testing.T, g storepaths.GenPaths) { remove(t, g.PolicyPresetsIntegritySidecar()) },
		"missing file":    func(t *testing.T, g storepaths.GenPaths) { remove(t, g.PolicyPresetsPath()) },
		"garbled sidecar": func(t *testing.T, g storepaths.GenPaths) { write(t, g.PolicyPresetsIntegritySidecar(), []byte("{}")) },
		"the ASA set's sidecar": func(t *testing.T, g storepaths.GenPaths) {
			data, err := os.ReadFile(g.ASASetIntegritySidecar())
			if err != nil {
				t.Fatal(err)
			}
			write(t, g.PolicyPresetsIntegritySidecar(), data)
		},
		"not canonical": func(t *testing.T, g storepaths.GenPaths) {
			write(t, g.PolicyPresetsPath(), []byte(`{"format":"aplane.policy-presets.v1","presets":[]}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newRotateFixture(t)
			active := fixture.paths.GenerationPaths(rotateFirstGeneration)
			damage(t, active)
			before, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir())
			if err != nil {
				t.Fatal(err)
			}
			_, err = Rotate(fixture.paths, fixture.oldPassphrase, []byte("new"), RotateOptions{ValidateCandidate: acceptCandidate})
			if err == nil || !strings.Contains(err.Error(), "apadmin policy preset clear") {
				t.Fatalf("Rotate() over damaged presets = %v, want a refusal naming the repair", err)
			}
			if after, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir()); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("the refused change moved the root: %v", err)
			}
			if err := genstore.ValidateCurrent(active); err != nil {
				t.Fatalf("the refused change left the store invalid: %v", err)
			}

			// The repair: a generation with no presets, as clear mints.
			_, kr, err := genstore.ResolveStoreRoot(fixture.paths, fixture.oldPassphrase)
			if err != nil {
				t.Fatal(err)
			}
			defer kr.Zero()
			now := time.Unix(1_785_200_100, 0)
			id, err := genstore.NewGenerationID(now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := genstore.Mint(fixture.paths, genstore.MintRequest{
				SkipCandidateValidation: true,
				GenerationID:            id, Parent: active.GenerationID(), Operation: "policy-preset-update", OperationID: "policy-preset-" + id,
				CreatedAt: now, Integrity: kr,
				Apply: func(staged storepaths.GenPaths) error {
					return policypresetstore.Write(staged, policypresets.Empty(), kr, now)
				},
			}); err != nil {
				t.Fatalf("clear: %v", err)
			}
			if _, err := Rotate(fixture.paths, fixture.oldPassphrase, []byte("new"), RotateOptions{ValidateCandidate: acceptCandidate}); err != nil {
				t.Fatalf("Rotate() after the clear: %v", err)
			}
		})
	}
}
