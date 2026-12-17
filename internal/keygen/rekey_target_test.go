// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keygen

import (
	"context"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	apkeys "github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	nativeed25519 "github.com/aplane-algo/aplane/internal/signing/ed25519"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
)

// A native aplane key records its key type's valid_rekey_target when it is
// created; both native key types declare true.
func TestNativeKeysRecordValidRekeyTarget(t *testing.T) {
	nativeed25519.RegisterClient()
	nativefalcon1024.RegisterClient()
	registerNativeValidatorForKeygenTest()
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()
	kr := cryptotest.Keyring(t, testMasterKey)
	for _, tc := range []struct {
		keyType string
		gen     Generator
	}{
		{"native.ed25519", &Ed25519Generator{}},
		{nativefalcon1024.KeyType, &NativeFalcon1024Generator{}},
	} {
		result, err := tc.gen.GenerateRandom(context.Background(), paths, kr, tc.keyType, nil, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
		if err != nil {
			t.Fatalf("%s: GenerateRandom() error = %v", tc.keyType, err)
		}
		keyJSON, err := apkeys.ReadDecryptedKeyJSONWithKeyring(result.KeyFiles.PrivateFile, kr)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := apkeys.ParsePayload(keyJSON)
		if err != nil {
			t.Fatal(err)
		}
		payload.ZeroSecrets()
		if !payload.ValidRekeyTarget {
			t.Errorf("%s key recorded valid_rekey_target false, want its key type's true", tc.keyType)
		}
	}
}

// SaveNewKey refuses a key type whose valid_rekey_target does not resolve and
// writes nothing.
func TestSaveNewKeyFailsForAnUnresolvedKeyType(t *testing.T) {
	paths, cleanup := setupTestKeystore(t)
	defer cleanup()
	kr := cryptotest.Keyring(t, testMasterKey)
	account := algocrypto.GenerateAccount()
	payload := apkeys.NewEd25519Payload(account.PublicKey, account.PrivateKey)
	defer payload.ZeroSecrets()
	payload.KeyType = "test.rekey-target-unregistered.v1"
	if result, err := SaveNewKey(paths, payload, apkeys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err == nil || result != nil || !strings.Contains(err.Error(), "does not resolve") {
		t.Fatalf("SaveNewKey() = %+v, %v; want an unresolved declaration", result, err)
	}
	scanned := keystest.ScanKeys(t, paths, kr)
	if len(scanned) != 0 {
		t.Fatalf("keys written: %v, want none", scanned)
	}
}
