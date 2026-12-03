// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// TestGroupSigningThroughTheSigner generates both group-signing key types
// through the signer, signs three of an account's transactions with one /sign
// request and lands them: the signer signs the first and gives the others the
// bare program. A request with a foreign transaction from the account is refused
// before anything is signed.
func TestGroupSigningThroughTheSigner(t *testing.T) {
	lockOnDisconnect := false
	harness.CloneSharedTestEnv(t, harness.TestEnvCloneOptions{LockOnDisconnect: &lockOnDisconnect})
	testnet, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	funder, err := harness.NewFundTestAccount(testnet.Client)
	if err != nil {
		t.Fatalf("funding account: %v", err)
	}
	signerd := harness.NewSignerHarness(t)
	if err := signerd.Start(); err != nil {
		t.Fatalf("start signer: %v", err)
	}
	t.Cleanup(func() { _ = signerd.Stop() })
	apadmin := harness.NewApAdminHarness(t, signerd.GetWorkDir())
	t.Cleanup(apadmin.Cleanup)
	if err := apadmin.UnlockSigner(); err != nil {
		t.Fatalf("unlock signer: %v", err)
	}
	signerClient := signerclient.NewSignerClient(signerd.GetURL())

	for _, keyType := range []string{"aplane.slhdsa128s.v2", "aplane.leansphincs-beta.v2"} {
		t.Run(keyType, func(t *testing.T) {
			if err := apadmin.ActivateKeyType(keyType); err != nil {
				t.Fatalf("activate %s: %v", keyType, err)
			}
			address := mustAdminGenerateKey(t, signerClient, signerd, keyType, nil)
			if err := funder.FundMicroAlgosAndWait(address, 1_000_000); err != nil {
				t.Fatalf("fund: %v", err)
			}
			sp, err := testnet.GetSuggestedParams()
			if err != nil {
				t.Fatal(err)
			}
			payment := func(i byte) string {
				txn, err := transaction.MakePaymentTxn(address, funder.GetAddress(), 0, []byte{'s', i}, "", sp)
				if err != nil {
					t.Fatal(err)
				}
				return txnutil.EncodeWithPrefixHex(txn)
			}

			requests := []signerapi.SignRequest{
				{AuthAddress: address, TxnBytesHex: payment(0)},
				{AuthAddress: address, TxnBytesHex: payment(1)},
				{AuthAddress: address, TxnBytesHex: payment(2)},
			}
			resp, err := signerClient.RequestGroupSignWithContext(context.Background(), requests)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if len(resp.Signed) != 8 {
				t.Fatalf("signed %d transactions, want 3 of the account's and 5 dummies", len(resp.Signed))
			}
			var raw bytes.Buffer
			for i, encoded := range resp.Signed {
				decoded, err := hex.DecodeString(encoded)
				if err != nil {
					t.Fatal(err)
				}
				raw.Write(decoded)
				if i >= len(requests) {
					continue
				}
				var stxn types.SignedTxn
				if err := msgpack.Decode(decoded, &stxn); err != nil {
					t.Fatal(err)
				}
				if leader := i == 0; leader != (len(stxn.Lsig.Args) > 0) {
					t.Fatalf("transaction %d carries %d arguments; only the first should carry the signature", i+1, len(stxn.Lsig.Args))
				}
			}
			var first types.SignedTxn
			if err := msgpack.Decode(mustHexDecode(t, resp.Signed[0]), &first); err != nil {
				t.Fatal(err)
			}
			if _, err := testnet.Client.SendRawTransaction(raw.Bytes()).Do(context.Background()); err != nil {
				t.Fatalf("submit: %v", err)
			}
			if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(first.Txn), 10); err != nil {
				t.Fatalf("confirm: %v", err)
			}

			_, err = signerClient.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{
				{AuthAddress: address, TxnBytesHex: payment(3)},
				{TxnBytesHex: payment(4)},
			})
			if err == nil || !strings.Contains(err.Error(), "sign every transaction from it here") {
				t.Fatalf("a foreign transaction from the account: error = %v", err)
			}
		})
	}
}

func mustHexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
