// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	"github.com/aplane-algo/aplane/internal/witness"
	leanfamily "github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
)

// The cosigner signs once per group per account (cosigner2). A cosigned
// account's three spends, signed through the engine, the signer and a cosigner
// as one group, take one cosigner request and confirm, on a base that signs
// each transaction and on one that signs once per group, with either cosigner
// type. Only the first carries the cosigner's signature. In a mixed group, a
// native account's payment between two of the cosigned account's leaves the
// second a follower, which apshell sizes for the later /sign without the
// cosigner's signature, and the group confirms.
func TestCosignedGroupsThroughSigner(t *testing.T) {
	nativefalcon1024.RegisterClient()
	for _, cosignerKeyType := range witness.KeyTypes {
		t.Run(cosignerKeyType, func(t *testing.T) {
			n := newCosignedNode(t, cosignerKeyType)
			activatePlainHosts(t, n)
			if result := activateKeyType(t, n, leanfamily.KeyTypeV2); !result.Success {
				t.Fatalf("activate %s: %+v", leanfamily.KeyTypeV2, result)
			}
			for _, keyType := range []string{plainFalconKeyType, leanfamily.KeyTypeV2} {
				t.Run(keyType, func(t *testing.T) {
					account := generatePlainHost(t, n, keyType, map[string]string{
						cosignerrefs.ParamCosignerName: cosignedReferenceName, boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
					})
					if err := n.eng.EnsureSignerCache(context.Background()); err != nil {
						t.Fatalf("refresh signer cache: %v", err)
					}
					sp, err := n.network.GetSuggestedParams()
					if err != nil {
						t.Fatal(err)
					}
					pay := func(from, to string, note byte) types.Transaction {
						txn, err := transaction.MakePaymentTxn(from, to, 1_000, []byte{'c', 'g', note}, "", sp)
						if err != nil {
							t.Fatal(err)
						}
						return txn
					}
					funder := n.funder.GetAddress()
					submit := func(txns ...types.Transaction) []string {
						t.Helper()
						before := n.cosignerCalls.Load()
						result, err := n.eng.SignAndSubmitTransactions(context.Background(), txns, true)
						if err != nil {
							output := ""
							if result != nil {
								output = result.Output
							}
							t.Fatalf("cosigned group: %v\n%s", err, output)
						}
						if !result.Confirmed || len(result.TxIDs) < len(txns) {
							t.Fatalf("cosigned group: confirmed %v with %d txids", result.Confirmed, len(result.TxIDs))
						}
						if asked := n.cosignerCalls.Load() - before; asked != 1 {
							t.Fatalf("the cosigner was asked %d times, want once", asked)
						}
						return result.TxIDs
					}
					txids := submit(pay(account, funder, 0), pay(account, funder, 1), pay(account, funder, 2))
					// The cosigner's signature is the last argument the cosigned
					// spend carries, so only the first keeps a slot past the
					// spend's own.
					var argCounts []int
					for i := range 3 {
						info, _, err := n.network.Client.PendingTransactionInformation(txids[i]).Do(context.Background())
						if err != nil {
							t.Fatalf("read position %d: %v", i+1, err)
						}
						argCounts = append(argCounts, len(info.Transaction.Lsig.Args))
					}
					if argCounts[0] <= argCounts[1] || argCounts[1] != argCounts[2] {
						t.Fatalf("argument counts %v: the first should carry the cosigner's signature, the rest none", argCounts)
					}

					falcon := generatePlainHost(t, n, nativefalcon1024.KeyType, nil)
					if err := n.eng.EnsureSignerCache(context.Background()); err != nil {
						t.Fatalf("refresh signer cache: %v", err)
					}
					submit(pay(account, funder, 3), pay(falcon, funder, 4), pay(account, funder, 5))
				})
			}
		})
	}
}
