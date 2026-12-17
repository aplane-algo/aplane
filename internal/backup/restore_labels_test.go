// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backup

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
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

// A preview marks each key whose label another key holds, on the node or in
// the archive, naming the first other holder in address order and counting
// the rest. The key's own address on the node never counts.
func TestPreviewMarksLabelHolders(t *testing.T) {
	kr := cryptotest.Keyring(t, testExportMasterKey)
	paths := genstoretest.MintFirst(t, storepaths.NewPaths(t.TempDir()))
	active := genstoretest.Active(t, paths)

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	onNode := keys.NewEd25519Payload(public, private)
	if _, err := keys.SaveNewPayload(paths, onNode, true, keys.Provenance{Label: "treasury", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err != nil {
		t.Fatal(err)
	}
	nodeAddress, _ := onNode.Selector()
	public, private, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vault := keys.NewEd25519Payload(public, private)
	if _, err := keys.SaveNewPayload(paths, vault, true, keys.Provenance{Label: "vault", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err != nil {
		t.Fatal(err)
	}
	vaultAddress, _ := vault.Selector()
	// A key on the node alone, not in the archive.
	public, private, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ops := keys.NewEd25519Payload(public, private)
	if _, err := keys.SaveNewPayload(paths, ops, true, keys.Provenance{Label: "ops", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err != nil {
		t.Fatal(err)
	}
	opsAddress, _ := ops.Selector()
	// A node key whose archived copy carries another label: its node label
	// still counts for any other key, as a restore may leave it in place.
	public, private, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	east := keys.NewEd25519Payload(public, private)
	if _, err := keys.SaveNewPayload(paths, east, true, keys.Provenance{Label: "east", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err != nil {
		t.Fatal(err)
	}
	eastAddress, _ := east.Selector()
	// Archived addresses, in the order the marks name them.
	const coldA, coldB, coldC, spare = "AAAA", "BBBB", "CCCC", "DDDD"
	preview := &RestorePreview{Keys: []RestoreKeyInfo{
		{Address: nodeAddress, Label: "treasury"},
		{Address: coldB, Label: "cold"},
		{Address: coldA, Label: "cold"},
		{Address: coldC, Label: "cold"},
		{Address: spare, Label: "treasury"},
		{Address: "EEEE", Label: "hot"},
		{Address: "FFFF"},
		{Address: vaultAddress, Label: "vault"},
		{Address: "GGGG", Label: "ops"},
		{Address: eastAddress, Label: "west"},
		{Address: "HHHH", Label: "east"},
	}}
	if err := preview.MarkLabelHolders(active, kr); err != nil {
		t.Fatal(err)
	}
	firstOtherThan := func(self string) string {
		if self == nodeAddress {
			return spare
		}
		return nodeAddress
	}
	want := []struct {
		heldBy  string
		omitted int
	}{
		{firstOtherThan(nodeAddress), 0},
		{coldA, 1},
		{coldB, 1},
		{coldA, 1},
		{firstOtherThan(spare), 0},
		{"", 0},
		{"", 0},
		{"", 0},
		{opsAddress, 0},
		{"", 0},
		{eastAddress, 0},
	}
	for i, key := range preview.Keys {
		if key.LabelHeldBy != want[i].heldBy || key.LabelHeldByOmitted != want[i].omitted {
			t.Errorf("key %s (%q) marked %q +%d, want %q +%d", key.Address, key.Label, key.LabelHeldBy, key.LabelHeldByOmitted, want[i].heldBy, want[i].omitted)
		}
	}
}

// A destination scan that fails after the preview authenticated the archive
// is no wrong passphrase.
func TestFailedLabelScanKeepsTheArchiveAuthenticated(t *testing.T) {
	kr := cryptotest.Keyring(t, testExportMasterKey)
	paths := genstoretest.MintFirst(t, storepaths.NewPaths(t.TempDir()))
	active := genstoretest.Active(t, paths)
	if err := os.RemoveAll(active.KeysDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active.KeysDir(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	preview := &RestorePreview{Keys: []RestoreKeyInfo{{Address: "AAAA", Label: "cold"}}}
	err := preview.MarkLabelHolders(active, kr)
	if err == nil || !ArchiveAuthenticated(err) {
		t.Fatalf("MarkLabelHolders() error = %v, want an authenticated-archive error", err)
	}
}
