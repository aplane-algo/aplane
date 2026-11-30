// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

func newRekeyOnlyExecutionAccount(
	t *testing.T,
	network *harness.TestnetConfig,
	contract string,
	cosignerKeyType string,
	recipients []types.Address,
	rekeyTo []types.Address,
) corridorExecutionAccount {
	t.Helper()
	_, sigMaxSize, ok := hostmeta.CosignerSizes(cosignerKeyType)
	if !ok {
		t.Fatalf("unsupported cosigner key type %q", cosignerKeyType)
	}
	profile := &composeddsa.HostProfile{
		Contract: contract,
		Rekey:    hostmeta.RekeySpendingKey,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract:         hostmeta.CosignerContractV1,
			ComponentKeyType: cosignerKeyType,
			SignatureMaxSize: sigMaxSize,
			RequiredOn:       []string{hostmeta.PathSpendingRekey},
		},
	}
	layer3 := &composeddsa.Layer3Policy{Policy: hostmeta.Layer3PolicyNone}
	var paramDefs []lsigprovider.ParameterDef
	if contract == hostmeta.BoundedContract {
		profile.Bounds = &composeddsa.ProfileBounds{
			SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay},
			MaxFee:       new(uint64(10_000)),
		}
		layer3 = &composeddsa.Layer3Policy{
			Policy:              hostmeta.Layer3PolicyFixedAllowlist,
			RecipientsParameter: boundary.ParameterRecipients,
		}
		paramDefs = append(paramDefs, lsigprovider.ParameterDef{
			Name:     boundary.ParameterRecipients,
			Type:     "address[]",
			Required: true,
			MinItems: 1,
			MaxItems: composeddsa.BoundedInlineListMax,
		})
	}
	if len(rekeyTo) > 0 {
		profile.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth}
	}
	composer := composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       plainFalconKeyType,
		BaseKeyType:   plainFalconKeyType,
		FamilyName:    "falcon1024",
		Version:       1,
		DisplayName:   "Rekey-Only Cosigner Integration Test",
		Ops:           falcon1024v1.NewFalconOps(),
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.HostOpcodeProfile(20_000, 20_000, 20_000),
		Params:        paramDefs,
		Host:          profile,
		Layer3:        layer3,
	})

	spendingPublic, spendingPrivate, edKey := newSpendingKey(t, plainFalconKeyType)
	cosignerPublic, cosignerPrivate := newTestCosignerKey(t, cosignerKeyType)
	params := map[string]string{
		hostmeta.CosignerPublicKeyParameter: hex.EncodeToString(cosignerPublic),
	}
	if len(recipients) > 0 {
		encoded := make([]string, len(recipients))
		for i, addr := range recipients {
			encoded[i] = addr.String()
		}
		params[boundary.ParameterRecipients] = strings.Join(encoded, ",")
	}
	if len(rekeyTo) > 0 {
		encoded := make([]string, len(rekeyTo))
		for i, addr := range rekeyTo {
			encoded[i] = addr.String()
		}
		params[hostmeta.RekeyListEntriesParameter] = strings.Join(encoded, ",")
		prepared, err := composer.PrepareRekeyList(spendingPrivate, params)
		if err != nil {
			t.Fatalf("PrepareRekeyList() error = %v", err)
		}
		params = prepared
	}

	teal, err := composer.GenerateTEAL(spendingPublic, params)
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}
	compileAlgod := matrixCompileAlgod(t, network)
	compiled, err := compileAlgod.TealCompile([]byte(teal)).Do(context.Background())
	if err != nil {
		t.Fatalf("TealCompile() error = %v", err)
	}
	bytecode, err := base64.StdEncoding.DecodeString(compiled.Result)
	if err != nil {
		t.Fatalf("decode compiled TEAL: %v", err)
	}
	metadata, err := composer.BuildHostMetadata(spendingPublic, params, bytecode)
	if err != nil {
		t.Fatalf("BuildHostMetadata() error = %v", err)
	}
	account := corridorExecutionAccount{
		address:            algocrypto.LogicSigAddress(types.LogicSig{Logic: bytecode}).String(),
		bytecode:           bytecode,
		recipientsParam:    params[boundary.ParameterRecipients],
		userPrivateKey:     spendingPrivate,
		edKey:              edKey,
		cosignerPrivateKey: cosignerPrivate,
		cosignerKeyType:    cosignerKeyType,
		metadata:           metadata,
	}
	if metadata.RekeyList != nil {
		list, err := composeddsa.RekeyListFor(spendingPrivate, params)
		if err != nil {
			t.Fatalf("RekeyListFor() error = %v", err)
		}
		account.rekeyList = list
	}
	return account
}

func stripCosignerArg(t *testing.T, account corridorExecutionAccount) func(types.Digest, [][]byte) [][]byte {
	t.Helper()
	slot := account.argumentIndex(t, hostmeta.ArgSourceCosigner)
	return func(_ types.Digest, args [][]byte) [][]byte {
		args = withArg(args, slot, nil)
		for len(args) > 0 && len(args[len(args)-1]) == 0 {
			args = args[:len(args)-1]
		}
		return args
	}
}

func flipFirstByte(sig []byte) []byte {
	out := append([]byte(nil), sig...)
	if len(out) > 0 {
		out[0] ^= 0xff
	}
	return out
}

// TestRekeyOnlyCosignerLogicSigExecutionLocalnet exercises compiled rekey-only
// cosigned TEAL directly on the LocalNet AVM for bounded spending_key, bounded
// plus_cosigned, and plain1 hosts: spends succeed with the spending key alone,
// pure rekeys require a valid cosigner signature bound to role/key/txid and
// refuse hybrid fields, and plus_cosigned listed rekeys succeed without the
// cosigner while unlisted rekeys require it.
func TestRekeyOnlyCosignerLogicSigExecutionLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("rekey-only cosigner execution matrix requires localnet")
	}

	testnet, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect to localnet: %v", err)
	}
	funder, err := harness.NewFundTestAccount(testnet.Client)
	if err != nil {
		t.Fatalf("load funding account: %v", err)
	}
	funderAddress := mustDecodeAddress(t, funder.GetAddress())
	allowed := algocrypto.GenerateAccount().Address
	unlistedRecipient := algocrypto.GenerateAccount().Address

	for _, cosignerKeyType := range witness.KeyTypes {
		t.Run("bounded_spending_key/"+cosignerKeyType, func(t *testing.T) {
			account := newRekeyOnlyExecutionAccount(t, testnet, hostmeta.BoundedContract, cosignerKeyType, []types.Address{allowed, funderAddress}, nil)
			if err := funder.FundMicroAlgosAndWait(account.address, 500_000); err != nil {
				t.Fatalf("fund rekey-only account: %v", err)
			}
			finalTarget := algocrypto.GenerateAccount()
			t.Cleanup(func() {
				bestEffortCloseRekeyedAccount(t, testnet, account.address, funder.GetAddress(), finalTarget.PrivateKey)
			})

			cosignerSlot := account.argumentIndex(t, hostmeta.ArgSourceCosigner)
			withCosigner := func(sign func(types.Digest) []byte) func(types.Digest, [][]byte) [][]byte {
				return func(txid types.Digest, args [][]byte) [][]byte {
					return withArg(args, cosignerSlot, sign(txid))
				}
			}

			// 1. Spend without cosigner signature succeeds; unlisted recipient still fails.
			t.Run("spend without cosigner succeeds", func(t *testing.T) {
				txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), account.address, funder.GetAddress(), 1_000, "rekey-only-spend")
				rawGroup, txid := account.signGroup(t, txn, nil, stripCosignerArg(t, account))
				submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
			})
			t.Run("spend to unlisted recipient fails", func(t *testing.T) {
				txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), account.address, unlistedRecipient.String(), 1_000, "rekey-only-spend-deny")
				rawGroup, _ := account.signGroup(t, txn, nil, stripCosignerArg(t, account))
				submitCorridorGroupExpectFailure(t, testnet, rawGroup)
			})

			pureRekey := func(note string, target types.Address) types.Transaction {
				txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), account.address, account.address, 0, note)
				txn.RekeyTo = target
				return txn
			}

			// 2. Pure rekey fails without cosigner signature.
			t.Run("pure rekey without cosigner fails", func(t *testing.T) {
				rawGroup, _ := account.signGroup(t, pureRekey("rekey-only-no-cosigner", finalTarget.Address), nil, stripCosignerArg(t, account))
				submitCorridorGroupExpectFailure(t, testnet, rawGroup)
			})

			// 3. Pure rekey fails with tampered, wrong-role, wrong-txid, or cross-account cosigner signature.
			_, otherCosignerPriv := newTestCosignerKey(t, cosignerKeyType)
			for _, tc := range []struct {
				name string
				sign func(types.Digest) []byte
			}{
				{"tampered cosigner signature", func(txid types.Digest) []byte {
					return flipFirstByte(account.signComponent(t, message.RoleCosigner, txid, account.cosignerPrivateKey))
				}},
				{"wrong-role cosigner signature", func(txid types.Digest) []byte {
					return account.signComponent(t, message.Role(0x01), txid, account.cosignerPrivateKey)
				}},
				{"wrong-txid cosigner signature", func(txid types.Digest) []byte {
					txid[0] ^= 0xff
					return account.signComponent(t, message.RoleCosigner, txid, account.cosignerPrivateKey)
				}},
				{"cross-account cosigner signature", func(txid types.Digest) []byte {
					return signCosignerMessage(t, cosignerKeyType, message.RoleCosigner, txid, otherCosignerPriv)
				}},
			} {
				t.Run("pure rekey with "+tc.name+" fails", func(t *testing.T) {
					rawGroup, _ := account.signGroup(t, pureRekey("rekey-only-bad-cosigner", finalTarget.Address), nil, withCosigner(tc.sign))
					submitCorridorGroupExpectFailure(t, testnet, rawGroup)
				})
			}

			// 4. Pure rekey with hybrid fields fails even with both valid signatures.
			for _, tc := range []struct {
				name   string
				mutate func(*types.Transaction)
			}{
				{"non-zero amount", func(txn *types.Transaction) { txn.Amount = 1 }},
				{"receiver != sender", func(txn *types.Transaction) { txn.Receiver = funderAddress }},
				{"non-zero close_remainder_to", func(txn *types.Transaction) { txn.CloseRemainderTo = funderAddress }},
			} {
				t.Run("hybrid rekey with "+tc.name+" fails", func(t *testing.T) {
					txn := pureRekey("rekey-only-hybrid", finalTarget.Address)
					tc.mutate(&txn)
					rawGroup, _ := account.signGroup(t, txn, nil, nil)
					submitCorridorGroupExpectFailure(t, testnet, rawGroup)
				})
			}

			// 5. Pure rekey with both valid signatures succeeds.
			t.Run("pure rekey with both signatures succeeds", func(t *testing.T) {
				rawGroup, txid := account.signGroup(t, pureRekey("rekey-only-ok", finalTarget.Address), nil, nil)
				submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
				if got := authAddress(t, testnet, account.address); got != finalTarget.Address.String() {
					t.Fatalf("authorizer = %q, want %s", got, finalTarget.Address)
				}
			})
		})
	}

	// 6. On plus_cosigned, listed rekey succeeds without cosigner; unlisted rekey needs it.
	t.Run("bounded_plus_cosigned/listed_and_unlisted_rekeys", func(t *testing.T) {
		listedTarget := algocrypto.GenerateAccount()
		unlistedTarget := algocrypto.GenerateAccount()

		listedAccount := newRekeyOnlyExecutionAccount(t, testnet, hostmeta.BoundedContract, witness.Falcon1024V1, []types.Address{funderAddress}, []types.Address{listedTarget.Address})
		unlistedAccount := newRekeyOnlyExecutionAccount(t, testnet, hostmeta.BoundedContract, witness.Falcon1024V1, []types.Address{funderAddress}, []types.Address{listedTarget.Address})
		for _, addr := range []string{listedAccount.address, unlistedAccount.address} {
			if err := funder.FundMicroAlgosAndWait(addr, 500_000); err != nil {
				t.Fatalf("fund plus_cosigned account %s: %v", addr, err)
			}
		}
		t.Cleanup(func() {
			bestEffortCloseRekeyedAccount(t, testnet, listedAccount.address, funder.GetAddress(), listedTarget.PrivateKey)
			bestEffortCloseRekeyedAccount(t, testnet, unlistedAccount.address, funder.GetAddress(), unlistedTarget.PrivateKey)
		})

		t.Run("spend without cosigner succeeds", func(t *testing.T) {
			txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), listedAccount.address, funder.GetAddress(), 1_000, "plus-cosigned-spend")
			rawGroup, txid := listedAccount.signGroup(t, txn, nil, stripCosignerArg(t, listedAccount))
			submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
		})
		t.Run("listed rekey without cosigner succeeds", func(t *testing.T) {
			txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), listedAccount.address, listedAccount.address, 0, "plus-cosigned-listed-rekey")
			txn.RekeyTo = listedTarget.Address
			rawGroup, txid := listedAccount.signGroup(t, txn, nil, stripCosignerArg(t, listedAccount))
			submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
			if got := authAddress(t, testnet, listedAccount.address); got != listedTarget.Address.String() {
				t.Fatalf("listedAccount authorizer = %q, want %s", got, listedTarget.Address)
			}
		})
		t.Run("unlisted rekey without cosigner fails", func(t *testing.T) {
			txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), unlistedAccount.address, unlistedAccount.address, 0, "plus-cosigned-unlisted-deny")
			txn.RekeyTo = unlistedTarget.Address
			rawGroup, _ := unlistedAccount.signGroup(t, txn, nil, stripCosignerArg(t, unlistedAccount))
			submitCorridorGroupExpectFailure(t, testnet, rawGroup)
		})
		t.Run("unlisted rekey with both signatures succeeds", func(t *testing.T) {
			txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), unlistedAccount.address, unlistedAccount.address, 0, "plus-cosigned-unlisted-ok")
			txn.RekeyTo = unlistedTarget.Address
			rawGroup, txid := unlistedAccount.signGroup(t, txn, nil, nil)
			submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
			if got := authAddress(t, testnet, unlistedAccount.address); got != unlistedTarget.Address.String() {
				t.Fatalf("unlistedAccount authorizer = %q, want %s", got, unlistedTarget.Address)
			}
		})
	})

	// Plain host (plain1) rekey-only: spends bypass cosigner, rekeys require cosigner.
	t.Run("plain1_rekey_only", func(t *testing.T) {
		account := newRekeyOnlyExecutionAccount(t, testnet, hostmeta.PlainContract, witness.Ed25519V1, nil, nil)
		if err := funder.FundMicroAlgosAndWait(account.address, 500_000); err != nil {
			t.Fatalf("fund plain1 rekey-only account: %v", err)
		}
		target := algocrypto.GenerateAccount()
		t.Cleanup(func() {
			bestEffortCloseRekeyedAccount(t, testnet, account.address, funder.GetAddress(), target.PrivateKey)
		})

		t.Run("spend without cosigner succeeds", func(t *testing.T) {
			txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), account.address, funder.GetAddress(), 1_000, "plain1-rekey-only-spend")
			rawGroup, txid := account.signGroup(t, txn, nil, stripCosignerArg(t, account))
			submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
		})
		t.Run("rekey without cosigner fails", func(t *testing.T) {
			txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), account.address, account.address, 0, "plain1-rekey-only-deny")
			txn.RekeyTo = target.Address
			rawGroup, _ := account.signGroup(t, txn, nil, stripCosignerArg(t, account))
			submitCorridorGroupExpectFailure(t, testnet, rawGroup)
		})
		t.Run("rekey with both signatures succeeds", func(t *testing.T) {
			txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), account.address, account.address, 0, "plain1-rekey-only-ok")
			txn.RekeyTo = target.Address
			rawGroup, txid := account.signGroup(t, txn, nil, nil)
			submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
			if got := authAddress(t, testnet, account.address); got != target.Address.String() {
				t.Fatalf("plain1 authorizer = %q, want %s", got, target.Address)
			}
		})
	})
}
