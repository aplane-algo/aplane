// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// A backup keeps each key's label and generated_by, and a restore is one of
// the writers that keep labels unique: it refuses to write a key whose label
// another key holds, and it still commits while a duplicate written straight
// into the store sits beside it.
func TestRestoreKeepsProvenanceAndRefusesAHeldLabel(t *testing.T) {
	server, cleanup := setupTestSigner(t)
	defer cleanup()
	ir := server.productRuntime()
	svc := server.adminServices()
	ipcServer := &IPCServer{signer: server}
	generate := func(label, principal string) string {
		t.Helper()
		result := svc.keyApp().GenerateKey(context.Background(), adminproto.GenerateKeyRequest{KeyType: "native.ed25519", Label: label, Principal: principal})
		if !result.Success {
			t.Fatalf("GenerateKey(%s) = %+v", label, result)
		}
		return result.Address
	}
	deleteKey := func(address string) {
		t.Helper()
		if result := svc.keyApp().DeleteKey(context.Background(), adminproto.DeleteKeyRequest{Address: address}); !result.Success {
			t.Fatalf("DeleteKey(%s) = %+v", address, result)
		}
	}
	treasury := generate("treasury", auth.SystemProductAdminPrincipalID)
	cold := generate("cold", testClientPrincipal)

	backupRecorder := &ipcJSONRecorderConn{}
	dispatchIPCMessage(t, newBoundTestSession(ipcServer, backupRecorder, ir), protocol.BackupMessage{
		BaseMessage:      protocol.BaseMessage{Type: protocol.MsgTypeBackup, ID: "backup-labels"},
		ExportPassphrase: protocol.NewSensitiveBytes("export-passphrase"),
	})
	archivePath, _ := backupRecorder.messages(t)[0]["archive_path"].(string)
	if archivePath == "" {
		t.Fatal("backup made no archive")
	}
	restore := func(address string) map[string]any {
		t.Helper()
		recorder := &ipcJSONRecorderConn{}
		dispatchIPCMessage(t, newBoundTestSession(ipcServer, recorder, ir), protocol.RestoreBackupMessage{
			BaseMessage:      protocol.BaseMessage{Type: protocol.MsgTypeRestoreBackup, ID: "restore-" + address[:8]},
			ArchivePath:      filepath.Base(archivePath),
			Addresses:        []string{address},
			ExportPassphrase: protocol.NewSensitiveBytes("export-passphrase"),
		})
		return recorder.messages(t)[0]
	}
	provenance := func(address string) (string, string) {
		metadata := ir.KeyIndexSnapshot().KeyMetadata[address]
		return metadata.Label, metadata.GeneratedBy
	}

	deleteKey(treasury)
	deleteKey(cold)
	holder := generate("treasury", auth.SystemProductAdminPrincipalID)

	// The preview warns of the conflict the restore would refuse.
	previewRecorder := &ipcJSONRecorderConn{}
	dispatchIPCMessage(t, newBoundTestSession(ipcServer, previewRecorder, ir), protocol.PreviewRestoreMessage{
		BaseMessage:      protocol.BaseMessage{Type: protocol.MsgTypePreviewRestore, ID: "preview-labels"},
		ArchivePath:      filepath.Base(archivePath),
		ExportPassphrase: protocol.NewSensitiveBytes("export-passphrase"),
	})
	previewed := map[string]map[string]any{}
	listed, _ := previewRecorder.messages(t)[0]["keys"].([]any)
	for _, item := range listed {
		key, _ := item.(map[string]any)
		address, _ := key["address"].(string)
		previewed[address] = key
	}
	if key := previewed[treasury]; key["label"] != "treasury" || key["label_held_by"] != holder {
		t.Fatalf("preview of a key whose label another key holds = %#v, want label treasury held by %s", key, holder)
	}
	if key := previewed[cold]; key["label"] != "cold" || key["label_held_by"] != nil {
		t.Fatalf("preview of a key whose label is free = %#v, want label cold and no holder", key)
	}

	refused := restore(treasury)
	if refused["success"] == true || refused["code"] != protocol.ErrCodeLabelInUse {
		t.Fatalf("restore of a key whose label another key holds = %#v, want label_in_use", refused)
	}
	if message, _ := refused["error"].(string); !strings.Contains(message, `"treasury"`) || !strings.Contains(message, treasury) || !strings.Contains(message, holder) {
		t.Fatalf("refusal %q does not name the label and both keys", message)
	}
	if ir.KeyCount() != 1 {
		t.Fatalf("a refused restore left %d keys, want 1", ir.KeyCount())
	}

	// Two keys written straight into the store with one label.
	active, err := ir.ActiveKeyPaths()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		public, private, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			t.Fatal(genErr)
		}
		payload := keys.NewEd25519Payload(public, private)
		if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
			_, saveErr := keys.SaveNewPayload(active, payload, true, keys.Provenance{Label: "twice", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr)
			return saveErr
		}); err != nil {
			t.Fatal(err)
		}
		payload.ZeroSecrets()
	}
	if _, err := ir.Reload(); err != nil {
		t.Fatalf("a store holding a duplicate label did not load: %v", err)
	}
	if restored := restore(cold); restored["success"] != true {
		t.Fatalf("a restore beside a duplicate label = %#v, want it committed", restored)
	}
	if label, by := provenance(cold); label != "cold" || by != testClientPrincipal {
		t.Fatalf("restored provenance = %q, %q, want the archived cold, %s", label, by, testClientPrincipal)
	}

	deleteKey(holder)
	if restored := restore(treasury); restored["success"] != true {
		t.Fatalf("restore once the label is free = %#v", restored)
	}
	if label, by := provenance(treasury); label != "treasury" || by != auth.SystemProductAdminPrincipalID {
		t.Fatalf("restored provenance = %q, %q", label, by)
	}
}
