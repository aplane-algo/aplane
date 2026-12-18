// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/witness"
)

// testEnvelope is a public witness envelope for an Ed25519 witness key of
// bytes all b.
func testEnvelope(t *testing.T, b byte) (envelope, id string) {
	t.Helper()
	key := bytes.Repeat([]byte{b}, witness.Ed25519PublicKeySize)
	ref, err := witness.NewPublicReference(witness.Ed25519V1, witness.DeriveID(witness.Ed25519V1, key), hex.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	data, err := witness.MarshalPublicReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	return string(data), ref.WitnessKeyID
}

func TestCosignerReferenceLifecycle(t *testing.T) {
	svc, _, _ := setupAdminService(t)
	envelope, id := testEnvelope(t, 0xab)

	imported := svc.ImportCosignerReference(adminproto.ImportCosignerReferenceRequest{Name: " Lab ", EnvelopeJSON: envelope})
	if !imported.Success || imported.Reference.Name != "lab" || imported.Reference.ComponentKey != id {
		t.Fatalf("ImportCosignerReference() = %#v", imported)
	}
	listed := svc.ListCosignerReferences()
	if listed.Error != "" || len(listed.References) != 1 || listed.References[0].ComponentKey != id {
		t.Fatalf("ListCosignerReferences() = %#v", listed)
	}
	got := svc.GetCosignerReference(adminproto.GetCosignerReferenceRequest{Name: "lab"})
	if !got.Success || got.Reference.PublicKeyHex != strings.Repeat("ab", witness.Ed25519PublicKeySize) {
		t.Fatalf("GetCosignerReference() = %#v", got)
	}
	other, _ := testEnvelope(t, 0xcd)
	if clash := svc.ImportCosignerReference(adminproto.ImportCosignerReferenceRequest{Name: "lab", EnvelopeJSON: other}); clash.Success || clash.Code != protocol.ResultCodeImportFailed {
		t.Fatalf("an import over another key = %#v", clash)
	}
	removed := svc.RemoveCosignerReference(adminproto.RemoveCosignerReferenceRequest{Name: "lab"})
	if !removed.Success || !removed.Removed || removed.ComponentKey != id {
		t.Fatalf("RemoveCosignerReference() = %#v", removed)
	}
	if missing := svc.GetCosignerReference(adminproto.GetCosignerReferenceRequest{Name: "lab"}); missing.Code != protocol.ResultCodeNotFound {
		t.Fatalf("GetCosignerReference() after removal = %#v", missing)
	}
}
