// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package storemut

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt/lsigsalttest"
)

var createdAtField = regexp.MustCompile(`"created_at": "[^"]*"`)

// SaveGenericLSig writes the same key file bytes, apart from created_at, for an
// unsalted and an auto-salted program. The digests were taken before the
// payload constructors lost their salt counter parameter; the unsalted one was
// retaken when salt_counter was retired, and both when every new key began
// recording generated_by, and differ only by those lines.
func TestSaveGenericLSigKeyFilesAreUnchanged(t *testing.T) {
	for _, test := range []struct {
		name       string
		program    []byte
		offset     int
		autoSalted bool
		want       string
	}{
		{name: "unsalted", program: []byte{0x06, 0x81, 0x01, 0x00}, offset: 3, want: "519a9dcd5c8083bc75198a9ad566066a6eebe31a6f8c552c23056739093b88d9"},
		{name: "auto-salted", program: []byte{13, 0x81, 0}, offset: 2, autoSalted: true, want: "3239daa998621d641822eaa78a0eccdd94cc62b298d2ac911da73bee5efb2299"},
	} {
		t.Run(test.name, func(t *testing.T) {
			paths, masterKey, cleanup := setupKeystore(t)
			defer cleanup()
			salted := lsigsalttest.OffCurve(t, test.program, test.offset)
			keyType := registerRekeyTargetTemplate(t, "key-file-golden", true)
			if err := New(paths).SaveGenericLSig(keyType, map[string]string{"unlock_round": "123"}, salted.Bytecode, test.autoSalted,
				"#pragma version 10\nint 1\nreturn", nil, lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling), keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, masterKey); err != nil {
				t.Fatalf("SaveGenericLSig() error = %v", err)
			}
			keyPath := keystest.AccountKeyFilePath(genstoretest.Active(t, paths), salted.Address.String())
			encrypted, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			credentialContext, err := keys.CredentialContextForFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			decrypted, err := masterKey.Open(encrypted, credentialContext)
			if err != nil {
				t.Fatal(err)
			}
			defer crypto.ZeroBytes(decrypted)
			sum := sha256.Sum256(createdAtField.ReplaceAll(decrypted, []byte(`"created_at": ""`)))
			if got := hex.EncodeToString(sum[:]); got != test.want {
				t.Fatalf("key file digest = %s, want %s", got, test.want)
			}
		})
	}
}
