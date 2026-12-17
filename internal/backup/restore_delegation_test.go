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

const (
	enrolledAgent = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	strangerAgent = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
)

// A restore gives a key to an agent when the credential it writes records
// an agent enrolled here and the node has no readable credential for the
// key that records the same principal. The preview marks the same keys the
// restore lists.
func TestRestoreDelegations(t *testing.T) {
	kr := cryptotest.Keyring(t, testExportMasterKey)
	paths := genstoretest.MintFirst(t, storepaths.NewPaths(t.TempDir()))
	active := genstoretest.Active(t, paths)
	enrolled := map[string]bool{enrolledAgent: true}
	agent := auth.RoleAgent.PrincipalID(enrolledAgent)

	// archived makes a new Ed25519 credential recording generatedBy, and its
	// entry; onNode saves the same key on the node recording nodeBy.
	archived := func(generatedBy string) (*keys.Payload, CredentialEntry) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		payload := keys.NewEd25519Payload(public, private)
		payload.GeneratedBy = generatedBy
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
	onNode := func(payload *keys.Payload, nodeBy string) {
		t.Helper()
		if _, err := keys.SaveNewPayload(paths, payload, true, keys.Provenance{GeneratedBy: nodeBy}, kr); err != nil {
			t.Fatal(err)
		}
	}

	_, byAdmin := archived(auth.SystemProductAdminPrincipalID)
	_, byClient := archived(auth.RoleClient.PrincipalID(enrolledAgent))
	_, byStranger := archived(auth.RoleAgent.PrincipalID(strangerAgent))
	_, absent := archived(agent)
	same, identical := archived(agent)
	onNode(same, agent)
	other, replacesAdmin := archived(agent)
	onNode(other, auth.SystemProductAdminPrincipalID)
	_, unreadable := archived(agent)
	path, _, err := keys.ManagedCredentialDestinationActive(active, unreadable.Selector(), unreadable.Category())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not a credential"), 0o600); err != nil {
		t.Fatal(err)
	}

	entries := []CredentialEntry{byAdmin, byClient, byStranger, absent, identical, replacesAdmin, unreadable}
	want := []Delegation{
		{Selector: absent.Selector(), Fingerprint: enrolledAgent},
		{Selector: replacesAdmin.Selector(), Fingerprint: enrolledAgent},
		{Selector: unreadable.Selector(), Fingerprint: enrolledAgent},
	}
	if got := RestoreDelegations(active, kr, entries, enrolled); !slices.Equal(got, want) {
		t.Fatalf("RestoreDelegations() = %+v, want %+v", got, want)
	}

	preview := &RestorePreview{}
	for i := range entries {
		entry := &entries[i]
		preview.Keys = append(preview.Keys, RestoreKeyInfo{Address: entry.Selector(), category: entry.Category(), generatedBy: entry.GeneratedBy()})
	}
	preview.MarkDelegations(active, kr, enrolled)
	var marked []Delegation
	for _, key := range preview.Keys {
		if key.DelegatesTo != "" {
			marked = append(marked, Delegation{Selector: key.Address, Fingerprint: key.DelegatesTo})
		}
	}
	if !slices.Equal(marked, want) {
		t.Fatalf("preview marks = %+v, want %+v", marked, want)
	}
}
