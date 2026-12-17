// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	algomnemonic "github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/signing"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	nativefalcon1024signerops "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerops"
	nativefalcon1024signerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
)

type nativeFalconCorpus struct {
	Source string `json:"source"`
	Keys   []struct {
		EntropyHex string `json:"entropy_hex"`
		Salt       byte   `json:"salt"`
		Address    string `json:"address"`
	} `json:"keys"`
}

// Each corpus key was written by mnemonic import before key files stopped
// storing pq_scheme and pq_address_salt; the fixture records the salt and
// address they stored, and every one stored scheme f1. Importing the same
// phrase now must give the same account, sign with scheme f1 and the same
// salt, and export the same phrase.
func TestNativeFalconCorpusKeepsItsSaltAndAddressAndExports(t *testing.T) {
	nativefalcon1024signerreg.RegisterSigner()
	data, err := os.ReadFile("testdata/native_falcon_salt_corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus nativeFalconCorpus
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	salts := map[byte]bool{}
	for _, entry := range corpus.Keys {
		salts[entry.Salt] = true
	}
	if len(corpus.Keys) < 20 || len(salts) < 4 {
		t.Fatalf("corpus has %d keys over %d salts, want at least 20 over 4", len(corpus.Keys), len(salts))
	}

	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}
	provider, ok := signing.GetProvider(nativefalcon1024.KeyType).(signing.TransactionAuthorizer)
	if !ok {
		t.Fatal("native Falcon provider does not authorize transactions")
	}
	for _, entry := range corpus.Keys {
		entropy, err := hex.DecodeString(entry.EntropyHex)
		if err != nil {
			t.Fatal(err)
		}
		words, err := algomnemonic.FromKey(entropy)
		if err != nil {
			t.Fatal(err)
		}
		imported, importErr := svc.ImportKey(context.Background(), nativefalcon1024.KeyType, []byte(words), nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
		if importErr != nil {
			t.Fatal(importErr)
		}
		if imported.Address != entry.Address {
			t.Fatalf("import derived %s, the stored key was %s", imported.Address, entry.Address)
		}

		material, err := ir.KeyStore().Get(context.Background(), entry.Address)
		if err != nil {
			t.Fatal(err)
		}
		address, err := types.DecodeAddress(entry.Address)
		if err != nil {
			t.Fatal(err)
		}
		txn := types.Transaction{Type: types.PaymentTx, Header: types.Header{Sender: address}}
		stxn, err := provider.AuthorizeTransaction(material, txn, address)
		signing.GetProvider(nativefalcon1024.KeyType).ZeroKey(material)
		if err != nil {
			t.Fatal(err)
		}
		// The literal, not keys.NativePQScheme: the envelope's scheme is
		// frozen for native.falcon1024, whatever produces it.
		if stxn.PQsig.Scheme != (types.PQScheme{'f', '1'}) {
			t.Fatalf("%s signed with scheme %q, native.falcon1024 signs with f1", entry.Address, stxn.PQsig.Scheme[:])
		}
		if byte(stxn.PQsig.Salt) != entry.Salt {
			t.Fatalf("%s signed with salt %d, the stored salt was %d", entry.Address, stxn.PQsig.Salt, entry.Salt)
		}
		if err := nativefalcon1024signerops.ValidateTransaction(stxn, txn, address); err != nil {
			t.Fatalf("%s: %v", entry.Address, err)
		}

		result, exported := exportWith(svc, context.Background(), entry.Address, bytes.Clone(testPassphrase))
		if !result.Success {
			t.Fatalf("export of %s failed: %s %s", entry.Address, result.Code, result.Error)
		}
		if string(exported.mnemonic) != words {
			t.Fatalf("export of %s returned another phrase", entry.Address)
		}
		crypto.ZeroBytes(exported.mnemonic)
	}
}
