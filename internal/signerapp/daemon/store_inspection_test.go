// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	apkeys "github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/witness"
)

func TestSignerAdminServicesExportsCosignerPublicFromAuthenticatedGeneration(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()

	publicBytes := make([]byte, witnessPublicKeySizeForTest(t))
	for i := range publicBytes {
		publicBytes[i] = 0xab
	}
	witnessKeyID, err := witness.ID(witness.Falcon1024V1, publicBytes)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := cosignerrefs.NewExportEnvelope(witnessKeyID, witness.Falcon1024V1, strings.Repeat("ab", len(publicBytes)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	active, err := server.productRuntime().ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apkeys.WitnessPublicMetadataPathActive(active, witnessKeyID), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	result := server.adminServices().ExportCosignerPublic(adminproto.ExportCosignerPublicRequest{WitnessKeyID: witnessKeyID})
	if !result.Success || result.WitnessKeyID != witnessKeyID {
		t.Fatalf("ExportCosignerPublic() = %#v", result)
	}
	var got witness.PublicReference
	if err := json.Unmarshal([]byte(result.EnvelopeJSON), &got); err != nil {
		t.Fatalf("ExportCosignerPublic() returned invalid JSON: %v", err)
	}
	if got != *envelope {
		t.Fatalf("ExportCosignerPublic() envelope = %#v, want %#v", got, *envelope)
	}
}

func TestSignerAdminServicesListsGenerationInventoryReadOnly(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	result := server.adminServices().ListGenerations()
	if result.Error != "" || result.Current == "" {
		t.Fatalf("ListGenerations() = %#v", result)
	}
}

func TestSignerAdminServicesInspectionReturnsBusyDuringMutation(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- server.withStoreMutation(func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Errorf("withStoreMutation() error = %v", err)
		}
	}()

	result := server.adminServices().ListGenerations()
	if result.Code != protocol.ResultCodeStoreBusy || !strings.Contains(result.Error, "mutation is in progress") {
		t.Fatalf("ListGenerations() = %#v, want immediate store_busy result", result)
	}
}

// Deleted-archive listing is a read-only inspection like ListGenerations: it
// does not read the archive while a store mutation holds the lock, as the
// recovery_binding Maintain action's ~lockHeld guard requires, and answers
// retryable store_busy at once instead.
func TestListDeletedArchiveReturnsBusyDuringMutation(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- server.withStoreMutation(func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	result := server.adminServices().ListDeletedArchive()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("withStoreMutation() error = %v", err)
	}
	if result.Code != protocol.ResultCodeStoreBusy || !strings.Contains(result.Error, "mutation is in progress") {
		t.Fatalf("ListDeletedArchive() = %#v, want immediate store_busy result", result)
	}
	if listed := server.adminServices().ListDeletedArchive(); listed.Error != "" {
		t.Fatalf("ListDeletedArchive() after the mutation = %#v, want a listing", listed)
	}
}

func witnessPublicKeySizeForTest(t *testing.T) int {
	t.Helper()
	size, ok := witness.PublicKeySize(witness.Falcon1024V1)
	if !ok {
		t.Fatal("missing witness public key size")
	}
	return size
}
