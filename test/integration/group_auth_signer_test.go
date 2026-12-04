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

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/txnutil"
	leanv2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	slhv2 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v2"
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

			// A bounded account with a Merkle recipient list: three payments to
			// listed recipients sign as one group, the first carrying the
			// signature and each later one only its own proof, and land. A
			// payment off the list is refused: there is no proof to build.
			bounded := mustAdminGenerateKey(t, signerClient, signerd, keyType, map[string]string{
				boundary.ParameterSpendEffects:   "pay",
				boundary.ParameterRecipients:     funder.GetAddress() + "," + address,
				boundary.ParameterListEncoding:   boundary.EncodingMerkle,
				boundary.ParameterRekeyAuthority: boundary.RekeyRefused,
			})
			if err := funder.FundMicroAlgosAndWait(bounded, 1_000_000); err != nil {
				t.Fatalf("fund bounded: %v", err)
			}
			boundedPay := func(i byte, to string) string {
				txn, err := transaction.MakePaymentTxn(bounded, to, 1, []byte{'b', i}, "", sp)
				if err != nil {
					t.Fatal(err)
				}
				return txnutil.EncodeWithPrefixHex(txn)
			}
			resp, err := signerClient.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{
				{AuthAddress: bounded, TxnBytesHex: boundedPay(0, funder.GetAddress())},
				{AuthAddress: bounded, TxnBytesHex: boundedPay(1, address)},
				{AuthAddress: bounded, TxnBytesHex: boundedPay(2, funder.GetAddress())},
			})
			if err != nil {
				t.Fatalf("sign bounded: %v", err)
			}
			var raw bytes.Buffer
			var lead types.SignedTxn
			for i, encoded := range resp.Signed {
				decoded := mustHexDecode(t, encoded)
				raw.Write(decoded)
				if i >= 3 {
					continue
				}
				var stxn types.SignedTxn
				if err := msgpack.Decode(decoded, &stxn); err != nil {
					t.Fatal(err)
				}
				// The base signature fills the first slots on the leader only;
				// every transaction carries its own recipient's proof after them.
				signed := len(stxn.Lsig.Args) > 0 && len(stxn.Lsig.Args[0]) > 0
				proof := len(stxn.Lsig.Args) > 3 && len(stxn.Lsig.Args[len(stxn.Lsig.Args)-1]) > 0
				if signed != (i == 0) || !proof {
					t.Fatalf("bounded transaction %d: signature %v, proof %v", i+1, signed, proof)
				}
				if i == 0 {
					lead = stxn
				}
			}
			// The node's costs for the leader and a follower meet the bounded
			// program's declared ceilings.
			group := make([]types.SignedTxn, len(resp.Signed))
			for i, encoded := range resp.Signed {
				if err := msgpack.Decode(mustHexDecode(t, encoded), &group[i]); err != nil {
					t.Fatal(err)
				}
			}
			ceilings := lsigresource.HostOpcodeProfile(hostCeilings[keyType][0], hostCeilings[keyType][0], hostCeilings[keyType][0])
			ceilings.Follower = hostCeilings[keyType][1]
			report, err := harness.ValidateDeclaredOpcodeCeiling(context.Background(), testnet.Client, harness.OpcodeCeilingValidation{
				Name: keyType + " bounded", FinalProgram: lead.Lsig.Logic, Profile: ceilings, Bounded: true,
				RequiredPaths: []lsigresource.AuthorizationPath{lsigresource.PathSpend, lsigresource.PathFollower},
				Vectors: []harness.OpcodeCeilingVector{
					{Name: "leader", Path: lsigresource.PathSpend, SignedTxns: group, LSigIndex: 0},
					{Name: "follower", Path: lsigresource.PathFollower, SignedTxns: group, LSigIndex: 2},
				},
			})
			if err != nil {
				t.Fatalf("bounded opcode ceilings: %v", err)
			}
			t.Logf("bounded leader %d of %d, follower %d of %d", report.Paths[lsigresource.PathSpend].MaximumObserved, ceilings.Spend,
				report.Paths[lsigresource.PathFollower].MaximumObserved, ceilings.Follower)
			if _, err := testnet.Client.SendRawTransaction(raw.Bytes()).Do(context.Background()); err != nil {
				t.Fatalf("submit bounded: %v", err)
			}
			if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(lead.Txn), 10); err != nil {
				t.Fatalf("confirm bounded: %v", err)
			}
			_, err = signerClient.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{
				{AuthAddress: bounded, TxnBytesHex: boundedPay(3, algocrypto.GenerateAccount().Address.String())},
			})
			if err == nil || !strings.Contains(err.Error(), "Merkle proof") {
				t.Fatalf("a payment off the list: error = %v", err)
			}

			// An overlay account with a rekey-to list pays and then rekeys to a
			// listed target in one group: the rekey is a follower carrying only
			// its list proof, and the group lands.
			target, other := algocrypto.GenerateAccount().Address, algocrypto.GenerateAccount().Address
			listing := mustAdminGenerateKey(t, signerClient, signerd, keyType, map[string]string{
				boundary.ParameterRekeyAuthority: boundary.RekeyOnlyThese,
				boundary.ParameterRekeyTo:        target.String() + "," + other.String(),
			})
			if err := funder.FundMicroAlgosAndWait(listing, 1_000_000); err != nil {
				t.Fatalf("fund the listing account: %v", err)
			}
			listingPay, err := transaction.MakePaymentTxn(listing, funder.GetAddress(), 1, []byte{'r', 0}, "", sp)
			if err != nil {
				t.Fatal(err)
			}
			listedRekey, err := transaction.MakePaymentTxn(listing, listing, 0, []byte{'r', 1}, "", sp)
			if err != nil {
				t.Fatal(err)
			}
			listedRekey.RekeyTo = target
			resp, err = signerClient.RequestGroupSignWithContext(context.Background(), []signerapi.SignRequest{
				{AuthAddress: listing, TxnBytesHex: txnutil.EncodeWithPrefixHex(listingPay)},
				{AuthAddress: listing, TxnBytesHex: txnutil.EncodeWithPrefixHex(listedRekey)},
			})
			if err != nil {
				t.Fatalf("sign a payment and a listed rekey: %v", err)
			}
			raw.Reset()
			var rekeyed types.SignedTxn
			for i, encoded := range resp.Signed {
				decoded := mustHexDecode(t, encoded)
				raw.Write(decoded)
				if i != 1 {
					continue
				}
				if err := msgpack.Decode(decoded, &rekeyed); err != nil {
					t.Fatal(err)
				}
				args := rekeyed.Lsig.Args
				if len(args) == 0 || len(args[0]) != 0 || len(args[len(args)-1]) == 0 {
					t.Fatalf("the rekey follower carries %d arguments; want empty base slots and a list proof last", len(args))
				}
			}
			if _, err := testnet.Client.SendRawTransaction(raw.Bytes()).Do(context.Background()); err != nil {
				t.Fatalf("submit the listed rekey: %v", err)
			}
			if _, err := testnet.WaitForConfirmation(algocrypto.GetTxID(rekeyed.Txn), 10); err != nil {
				t.Fatalf("confirm the listed rekey: %v", err)
			}
		})
	}
}

// hostCeilings are each group-signing key type's overlay and bounded program
// ceilings, leader and follower.
var hostCeilings = map[string][2]uint64{
	"aplane.slhdsa128s.v2":       {slhv2.HostOpcodeCeiling, slhv2.HostFollowerOpcodeCeiling},
	"aplane.leansphincs-beta.v2": {leanv2.HostOpcodeCeiling, leanv2.HostFollowerOpcodeCeiling},
}

func mustHexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
