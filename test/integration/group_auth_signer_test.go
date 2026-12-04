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
// through the signer, signs three and then eight of an account's transactions
// with one /sign request each and lands them: the signer signs the first and
// gives the others the bare program, and eight need no dummies. A request with
// a foreign or passed-through transaction from the account is refused before
// anything is signed.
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

			// signAndLand signs n of the account's transactions with one
			// request, checks that only the first carries the signature, and
			// lands the group.
			signAndLand := func(first byte, n, want int) {
				t.Helper()
				var requests []signerapi.SignRequest
				for i := range n {
					requests = append(requests, signerapi.SignRequest{AuthAddress: address, TxnBytesHex: payment(first + byte(i))})
				}
				resp, err := signerClient.RequestGroupSignWithContext(context.Background(), requests)
				if err != nil {
					t.Fatalf("sign %d: %v", n, err)
				}
				if len(resp.Signed) != want {
					t.Fatalf("signed %d transactions for %d of the account's, want %d", len(resp.Signed), n, want)
				}
				var raw bytes.Buffer
				var lead types.SignedTxn
				for i, encoded := range resp.Signed {
					decoded := mustHexDecode(t, encoded)
					raw.Write(decoded)
					if i >= n {
						continue
					}
					var stxn types.SignedTxn
					if err := msgpack.Decode(decoded, &stxn); err != nil {
						t.Fatal(err)
					}
					if leader := i == 0; leader != (len(stxn.Lsig.Args) > 0) {
						t.Fatalf("transaction %d carries %d arguments; only the first should carry the signature", i+1, len(stxn.Lsig.Args))
					}
					if i == 0 {
						lead = stxn
					}
				}
				if _, err := testnet.Client.SendRawTransaction(raw.Bytes()).Do(context.Background()); err != nil {
					t.Fatalf("submit %d: %v", n, err)
				}
				if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(lead.Txn), 10); err != nil {
					t.Fatalf("confirm %d: %v", n, err)
				}
			}
			// Three take five dummies; eight need none.
			signAndLand(0, 3, 8)
			signAndLand(10, 8, 8)

			refused := func(name string, requests []signerapi.SignRequest) {
				t.Helper()
				_, err := signerClient.RequestGroupSignWithContext(context.Background(), requests)
				if err == nil || !strings.Contains(err.Error(), "sign every transaction from it here") {
					t.Fatalf("%s: error = %v", name, err)
				}
			}
			refused("a foreign transaction from the account", []signerapi.SignRequest{
				{AuthAddress: address, TxnBytesHex: payment(30)},
				{TxnBytesHex: payment(31)},
			})

			// A pre-grouped pair whose second transaction is passed through
			// with a signature made elsewhere.
			pair := make([]types.Transaction, 2)
			for i := range pair {
				pair[i], err = transaction.MakePaymentTxn(address, funder.GetAddress(), 0, []byte{'p', byte(i)}, "", sp)
				if err != nil {
					t.Fatal(err)
				}
			}
			gid, err := algocrypto.ComputeGroupID(pair)
			if err != nil {
				t.Fatal(err)
			}
			for i := range pair {
				pair[i].Group = gid
			}
			refused("a passthrough transaction from the account", []signerapi.SignRequest{
				{AuthAddress: address, TxnBytesHex: txnutil.EncodeWithPrefixHex(pair[0])},
				{SignedTxnHex: hex.EncodeToString(msgpack.Encode(types.SignedTxn{Txn: pair[1], Sig: types.Signature{1}}))},
			})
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
