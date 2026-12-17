// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backup

import (
	"bytes"
	"context"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	"github.com/aplane-algo/aplane/internal/noderole"
	nativefalcon1024signerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

func TestNativeFalconBackupPreservesRecoveryEntropy(t *testing.T) {
	nativefalcon1024signerreg.RegisterSigner()
	source := mintFirstGenerationForBackupTest(t, storepaths.NewPaths(t.TempDir()))
	kr := cryptotest.Keyring(t, testExportMasterKey)
	entropy := make([]byte, 32)
	defer crypto.ZeroBytes(entropy)
	for i := range entropy {
		entropy[i] = byte(i)
	}
	generated, err := (&keygen.NativeFalcon1024Generator{}).GenerateFromSeed(context.Background(), source, entropy, kr, "native.falcon1024", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatal(err)
	}
	exported := t.TempDir()
	if _, err := exportCredentials(activePathsForBackupTest(t, source).KeysDir(), ResolveBackupKeysDir(exported), []string{generated.Address}, kr, []byte("export-passphrase")); err != nil {
		t.Fatal(err)
	}
	dest := mintFirstGenerationForBackupTest(t, storepaths.NewPaths(t.TempDir()))
	active := activePathsForBackupTest(t, dest)
	_, err = rebuildForTest(t, active, noderole.RoleSigner, exported, generated.Address, kr, []byte("export-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := keys.ReadDecryptedKeyJSONWithKeyring(keystest.AccountKeyFilePath(active, generated.Address), kr)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(raw)
	payload, err := keys.ParsePayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer payload.ZeroSecrets()
	if payload.FormatVersion != keys.CurrentKeyFormatVersion || !bytes.Equal(payload.RecoveryEntropy, entropy) {
		t.Fatal("backup/restore lost recovery entropy")
	}
}
