// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backup

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

func TestRestoreLabelConflicts(t *testing.T) {
	kr := cryptotest.Keyring(t, testExportMasterKey)
	paths := genstoretest.MintFirst(t, storepaths.NewPaths(t.TempDir()))
	active := genstoretest.Active(t, paths)

	// labeled makes an Ed25519 credential with a label, and its entry.
	labeled := func(label string) (*keys.Payload, CredentialEntry) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		payload := keys.NewEd25519Payload(public, private)
		payload.Label, payload.GeneratedBy = label, auth.SystemProductAdminPrincipalID
		keyJSON, err := keys.MarshalPayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		selector, _ := payload.Selector()
		entry, err := admitCredentialEntry(keyJSON, selector, noderole.RoleSigner)
		if err != nil {
			t.Fatal(err)
		}
		return payload, entry
	}
	onNode, onNodeEntry := labeled("treasury")
	if _, err := keys.SaveNewPayload(paths, onNode, true, keys.Provenance{Label: "treasury", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err != nil {
		t.Fatal(err)
	}
	_, other := labeled("treasury")
	_, firstCold := labeled("cold")
	_, secondCold := labeled("cold")
	_, unlabeled := labeled("")

	for _, tt := range []struct {
		name    string
		pending []CredentialEntry
		want    []LabelConflict
	}{
		{"a key restored over itself", []CredentialEntry{onNodeEntry}, nil},
		{"no labels", []CredentialEntry{unlabeled}, nil},
		{"a label the node holds on another key", []CredentialEntry{other},
			[]LabelConflict{{Label: "treasury", Selectors: sorted(onNodeEntry.Selector(), other.Selector())}}},
		{"two archived keys with one label", []CredentialEntry{firstCold, secondCold, onNodeEntry},
			[]LabelConflict{{Label: "cold", Selectors: sorted(firstCold.Selector(), secondCold.Selector())}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := RestoreLabelConflicts(active, kr, tt.pending)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(got, tt.want, func(a, b LabelConflict) bool { return a.Label == b.Label && slices.Equal(a.Selectors, b.Selectors) }) {
				t.Fatalf("RestoreLabelConflicts() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func sorted(values ...string) []string {
	slices.Sort(values)
	return values
}
