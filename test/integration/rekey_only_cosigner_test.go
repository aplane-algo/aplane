// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	"github.com/aplane-algo/aplane/pkg/signerapi"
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
			Contract:         hostmeta.CosignerContractV2,
			ComponentKeyType: cosignerKeyType,
			SignatureMaxSize: sigMaxSize,
			RequiredOn:       []string{hostmeta.PathSpendingRekey},
		},
	}
	layer3 := &composeddsa.Layer3Policy{Policy: hostmeta.Layer3PolicyNone}
	var paramDefs []lsigprovider.ParameterDef
	if contract == hostmeta.Bounded2Contract {
		profile.Bounds = &composeddsa.ProfileBounds{
			SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay, txeffects.SpendEffectAxfer, txeffects.SpendEffectAssetOptIn},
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
		FamilyName:    "aplane.falcon1024",
		Version:       1,
		DisplayName:   "Rekey-Only Cosigner Integration Test",
		Ops:           falcon1024v1.NewOps(),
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

func stripCosignerArg(t *testing.T, account corridorExecutionAccount) func(types.Transaction, [][]byte) [][]byte {
	t.Helper()
	slot := account.argumentIndex(t, hostmeta.ArgSourceCosigner)
	return func(_ types.Transaction, args [][]byte) [][]byte {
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
	assetID := corridorTestAssetID(t, testnet, funder)

	for _, cosignerKeyType := range witness.KeyTypes {
		t.Run("bounded_spending_key/"+cosignerKeyType, func(t *testing.T) {
			account := newRekeyOnlyExecutionAccount(t, testnet, hostmeta.Bounded2Contract, cosignerKeyType, []types.Address{allowed, funderAddress}, nil)
			if err := funder.FundMicroAlgosAndWait(account.address, 500_000); err != nil {
				t.Fatalf("fund rekey-only account: %v", err)
			}
			finalTarget := algocrypto.GenerateAccount()
			t.Cleanup(func() {
				bestEffortCloseRekeyedAccount(t, testnet, account.address, funder.GetAddress(), finalTarget.PrivateKey)
			})

			cosignerSlot := account.argumentIndex(t, hostmeta.ArgSourceCosigner)
			withCosigner := func(sign func(types.Transaction) []byte) func(types.Transaction, [][]byte) [][]byte {
				return func(txn types.Transaction, args [][]byte) [][]byte {
					return withArg(args, cosignerSlot, sign(txn))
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
				sign func(types.Transaction) []byte
			}{
				{"tampered cosigner signature", func(txn types.Transaction) []byte {
					return flipFirstByte(account.signComponent(t, cosignerMessageFor(txn), account.cosignerPrivateKey))
				}},
				{"retired-role cosigner signature", func(txn types.Transaction) []byte {
					return account.signComponent(t, retiredCosignerMessage(txn), account.cosignerPrivateKey)
				}},
				{"another transaction's cosigner signature", func(txn types.Transaction) []byte {
					return account.signComponent(t, cosignerMessageForAnotherTransaction(txn), account.cosignerPrivateKey)
				}},
				{"cross-account cosigner signature", func(txn types.Transaction) []byte {
					return signCosignerMessage(t, cosignerKeyType, cosignerMessageFor(txn), otherCosignerPriv)
				}},
			} {
				t.Run("pure rekey with "+tc.name+" fails", func(t *testing.T) {
					rawGroup, _ := account.signGroup(t, pureRekey("rekey-only-bad-cosigner", finalTarget.Address), nil, withCosigner(tc.sign))
					submitCorridorGroupExpectFailure(t, testnet, rawGroup)
				})
			}

			// 4. Pure rekey with hybrid fields fails even with both valid signatures.
			for _, tc := range []struct {
				name  string
				build func() types.Transaction
			}{
				{"non-zero amount", func() types.Transaction {
					txn := pureRekey("rekey-only-hybrid-amt", finalTarget.Address)
					txn.Amount = 1
					return txn
				}},
				{"receiver != sender", func() types.Transaction {
					txn := pureRekey("rekey-only-hybrid-rcv", finalTarget.Address)
					txn.Receiver = funderAddress
					return txn
				}},
				{"non-zero close_remainder_to", func() types.Transaction {
					txn := pureRekey("rekey-only-hybrid-close", finalTarget.Address)
					txn.CloseRemainderTo = funderAddress
					return txn
				}},
				{"axfer rekey with asset_close_to", func() types.Transaction {
					txn := corridorAssetTransferTxn(t, mustSuggestedParams(t, testnet), account.address, account.address, 0, assetID, "rekey-only-hybrid-aclose")
					txn.AssetCloseTo = funderAddress
					txn.RekeyTo = finalTarget.Address
					return txn
				}},
			} {
				t.Run("hybrid rekey with "+tc.name+" fails", func(t *testing.T) {
					rawGroup, _ := account.signGroup(t, tc.build(), nil, nil)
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

		listedAccount := newRekeyOnlyExecutionAccount(t, testnet, hostmeta.Bounded2Contract, witness.Falcon1024V1, []types.Address{funderAddress}, []types.Address{listedTarget.Address})
		unlistedAccount := newRekeyOnlyExecutionAccount(t, testnet, hostmeta.Bounded2Contract, witness.Falcon1024V1, []types.Address{funderAddress}, []types.Address{listedTarget.Address})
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

// TestRekeyOnlyOpcodeCeilingsLocalnet verifies that plainhost's declared opcode
// ceilings hold for plain1 and bounded2 rekey_only accounts across spend (no
// cosigner), spending_rekey (with cosigner), and listed_rekey (list proof, no
// cosigner).
func TestRekeyOnlyOpcodeCeilingsLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("rekey-only opcode ceiling validation requires localnet")
	}
	network, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect to localnet: %v", err)
	}
	funder, err := harness.NewFundTestAccount(network.Client)
	if err != nil {
		t.Fatalf("load funding account: %v", err)
	}
	funderAddr := mustDecodeAddress(t, funder.GetAddress())
	provider := plainHostProvider(t, network, plainFalconKeyType)
	profile := provider.HostLogicSigOpcodeProfile()

	t.Run("bounded2_merkle_plus_cosigned_rekey_only", func(t *testing.T) {
		listed := algocrypto.GenerateAccount()
		recipients := []string{funder.GetAddress()}
		for len(recipients) < 64 {
			recipients = append(recipients, algocrypto.GenerateAccount().Address.String())
		}
		rekeyTo := []string{listed.Address.String()}
		for len(rekeyTo) < rekeylist.MaxEntries {
			rekeyTo = append(rekeyTo, algocrypto.GenerateAccount().Address.String())
		}
		shape := plainhost.Shape{
			Spend:         []txeffects.SpendEffect{txeffects.SpendEffectPay, txeffects.SpendEffectAxfer, txeffects.SpendEffectAssetOptIn},
			Encoding:      boundary.EncodingMerkle,
			Rekey:         boundary.RekeyPlusCosigned,
			Cosigner:      witness.Falcon1024V1,
			CosignerScope: boundary.CosignerScopeRekeyOnly,
		}
		account := newBoundsAccount(t, provider, shape, recipients, rekeyTo)
		if err := funder.FundMicroAlgosAndWait(account.address, 500_000); err != nil {
			t.Fatalf("fund account: %v", err)
		}
		t.Cleanup(func() {
			handOver(t, network, account, listed.Address, "rekey-only-opcode-cleanup")
			bestEffortCloseRekeyedAccount(t, network, account.address, funder.GetAddress(), listed.PrivateKey)
		})

		sp := mustSuggestedParams(t, network)
		spendTxn := corridorPaymentTxn(t, sp, account.address, funder.GetAddress(), 0, "ro-opcode-spend")
		spendVec, _ := account.signedGroup(t, spendTxn, account.proofFor(t, funderAddr), stripCosignerArg(t, account))

		spendingRekeyTxn := corridorPaymentTxn(t, sp, account.address, account.address, 0, "ro-opcode-srekey")
		spendingRekeyTxn.RekeyTo = algocrypto.GenerateAccount().Address
		spendingRekeyVec, _ := account.signedGroup(t, spendingRekeyTxn, nil, nil)

		listedRekeyTxn := corridorPaymentTxn(t, sp, account.address, account.address, 0, "ro-opcode-lrekey")
		listedRekeyTxn.RekeyTo = listed.Address
		listedRekeyVec, _ := account.signedGroup(t, listedRekeyTxn, nil, stripCosignerArg(t, account))

		report, err := harness.ValidateDeclaredOpcodeCeiling(context.Background(), network.Client, harness.OpcodeCeilingValidation{
			Name:          shape.Descriptor(),
			FinalProgram:  account.bytecode,
			Profile:       profile,
			Bounded:       true,
			RequiredPaths: []lsigresource.AuthorizationPath{lsigresource.PathSpend, lsigresource.PathSpendingRekey, lsigresource.PathListedRekey},
			Vectors: []harness.OpcodeCeilingVector{
				{Name: "spend-no-cosigner", Path: lsigresource.PathSpend, SignedTxns: spendVec, LSigIndex: 0},
				{Name: "spending-rekey-cosigned", Path: lsigresource.PathSpendingRekey, SignedTxns: spendingRekeyVec, LSigIndex: 0},
				{Name: "listed-rekey-no-cosigner", Path: lsigresource.PathListedRekey, SignedTxns: listedRekeyVec, LSigIndex: 0},
			},
		})
		if err != nil {
			t.Fatalf("validate bounded2 opcode ceilings: %v", err)
		}
		for path, observed := range report.Paths {
			t.Logf("bounded2 path %d: %d observed / %d declared", path, observed.MaximumObserved, observed.DeclaredCeiling)
		}
	})

	t.Run("plain1_plus_cosigned_rekey_only", func(t *testing.T) {
		listed := algocrypto.GenerateAccount()
		rekeyTo := []string{listed.Address.String()}
		for len(rekeyTo) < rekeylist.MaxEntries {
			rekeyTo = append(rekeyTo, algocrypto.GenerateAccount().Address.String())
		}
		arrangement := plainhost.Arrangement{
			Rekey:         boundary.RekeyPlusCosigned,
			Cosigner:      witness.Falcon1024V1,
			CosignerScope: boundary.CosignerScopeRekeyOnly,
		}
		plainAccount := newPlainHostAccount(t, network, plainFalconKeyType, arrangement, rekeyTo)
		if err := funder.FundMicroAlgosAndWait(plainAccount.address, 500_000); err != nil {
			t.Fatalf("fund plain1 account: %v", err)
		}
		t.Cleanup(func() {
			closeOut := corridorPaymentTxn(t, mustSuggestedParams(t, network), plainAccount.address, funder.GetAddress(), 0, "ro-plain1-cleanup")
			mustSetAddress(t, &closeOut.CloseRemainderTo, funder.GetAddress())
			raw, txid := plainAccount.signGroup(t, closeOut, plainAccount.withoutCosignerSlot(t))
			if _, err := network.Client.SendRawTransaction(raw).Do(context.Background()); err == nil {
				_, _ = network.WaitForConfirmation(txid, 10)
			}
		})

		// Build SignedTxn slices via corridorExecutionAccount adapter for simulation.
		adapter := corridorExecutionAccount{
			address:            plainAccount.address,
			bytecode:           plainAccount.bytecode,
			userPrivateKey:     plainAccount.userPrivateKey,
			cosignerPrivateKey: plainAccount.cosignerPrivateKey,
			cosignerKeyType:    plainAccount.cosignerKeyType,
			metadata:           plainAccount.metadata,
			rekeyList:          plainAccount.rekeyList,
		}
		sp := mustSuggestedParams(t, network)
		spendTxn := corridorPaymentTxn(t, sp, adapter.address, funder.GetAddress(), 0, "ro-plain1-spend")
		spendVec, _ := adapter.signedGroup(t, spendTxn, nil, stripCosignerArg(t, adapter))

		spendingRekeyTxn := corridorPaymentTxn(t, sp, adapter.address, adapter.address, 0, "ro-plain1-srekey")
		spendingRekeyTxn.RekeyTo = algocrypto.GenerateAccount().Address
		spendingRekeyVec, _ := adapter.signedGroup(t, spendingRekeyTxn, nil, nil)

		listedRekeyTxn := corridorPaymentTxn(t, sp, adapter.address, adapter.address, 0, "ro-plain1-lrekey")
		listedRekeyTxn.RekeyTo = listed.Address
		listedRekeyVec, _ := adapter.signedGroup(t, listedRekeyTxn, nil, stripCosignerArg(t, adapter))

		report, err := harness.ValidateDeclaredOpcodeCeiling(context.Background(), network.Client, harness.OpcodeCeilingValidation{
			Name:          "plain1_plus_cosigned_rekey_only",
			FinalProgram:  adapter.bytecode,
			Profile:       profile,
			Bounded:       true,
			RequiredPaths: []lsigresource.AuthorizationPath{lsigresource.PathSpend, lsigresource.PathSpendingRekey, lsigresource.PathListedRekey},
			Vectors: []harness.OpcodeCeilingVector{
				{Name: "spend-no-cosigner", Path: lsigresource.PathSpend, SignedTxns: spendVec, LSigIndex: 0},
				{Name: "spending-rekey-cosigned", Path: lsigresource.PathSpendingRekey, SignedTxns: spendingRekeyVec, LSigIndex: 0},
				{Name: "listed-rekey-no-cosigner", Path: lsigresource.PathListedRekey, SignedTxns: listedRekeyVec, LSigIndex: 0},
			},
		})
		if err != nil {
			t.Fatalf("validate plain1 opcode ceilings: %v", err)
		}
		for path, observed := range report.Paths {
			t.Logf("plain1 path %d: %d observed / %d declared", path, observed.MaximumObserved, observed.DeclaredCeiling)
		}
	})
}

// TestRekeyOnlyThroughSignerAndPresignPlanLocalnet exercises PR C end to end
// through apsigner, engine (apshell path), a mock cosigner, and LocalNet:
// Guarded Allowlist spend via /sign (0 cosigner calls), presign-plan plugin
// group with a Guarded Allowlist spend, mixed group (spend-cosigned + rekey_only
// spend passthrough), Guarded Allowlist and plain1 rekeys via cosigned2 (1
// cosigner call), plus_cosigned listed vs unlisted rekeys, plain1 creation
// warnings, and require_cosigner refusing rekey_only generation.
func TestRekeyOnlyThroughSignerAndPresignPlanLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("rekey-only end-to-end test requires localnet")
	}
	n := newCosignedNode(t, witness.Falcon1024V1)
	activatePlainHosts(t, n)

	// Observe every HTTP path the engine hits on the signer so "via /sign"
	// subtests prove direct /sign routing (no /plan, /sign/component, or
	// /sign/assemble calls) rather than only checking cosigner call counts.
	signerTarget, err := url.Parse(n.signerd.GetURL())
	if err != nil {
		t.Fatalf("parse signer URL: %v", err)
	}
	var signCalls, planCalls, componentCalls, assembleCalls atomic.Int32
	proxy := httputil.NewSingleHostReverseProxy(signerTarget)
	obs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sign":
			signCalls.Add(1)
		case "/plan":
			planCalls.Add(1)
		case "/sign/component":
			componentCalls.Add(1)
		case "/sign/assemble":
			assembleCalls.Add(1)
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(obs.Close)
	n.eng.Connection.SignerClient = signerclient.NewSignerClient(obs.URL)

	type routeCounts struct{ sign, plan, component, assemble, cosigner int32 }
	snapshotCounts := func() routeCounts {
		return routeCounts{
			sign:      signCalls.Load(),
			plan:      planCalls.Load(),
			component: componentCalls.Load(),
			assemble:  assembleCalls.Load(),
			cosigner:  n.cosignerCalls.Load(),
		}
	}
	assertDelta := func(t *testing.T, label string, before, want routeCounts) {
		t.Helper()
		after := snapshotCounts()
		got := routeCounts{
			sign:      after.sign - before.sign,
			plan:      after.plan - before.plan,
			component: after.component - before.component,
			assemble:  after.assemble - before.assemble,
			cosigner:  after.cosigner - before.cosigner,
		}
		if got != want {
			t.Fatalf("%s: route calls = %+v, want %+v", label, got, want)
		}
	}

	ctx := context.Background()
	generateAndFund := func(t *testing.T, params map[string]string, wantWarnings []string) string {
		t.Helper()
		resp, err := n.client.AdminGenerate(ctx, signerapi.AdminGenerateRequest{KeyType: plainFalconKeyType, Parameters: params})
		if err != nil {
			t.Fatalf("AdminGenerate(%v) error = %v", params, err)
		}
		if len(wantWarnings) == 0 && len(resp.Warnings) != 0 {
			t.Fatalf("unexpected creation warnings: %v", resp.Warnings)
		}
		for _, want := range wantWarnings {
			if !slices.ContainsFunc(resp.Warnings, func(w string) bool { return strings.Contains(w, want) }) {
				t.Fatalf("warnings = %v, want substring %q", resp.Warnings, want)
			}
		}
		if err := n.funder.FundMicroAlgosAndWait(resp.Address, 1_000_000); err != nil {
			t.Fatalf("fund %s: %v", resp.Address, err)
		}
		if err := n.eng.EnsureSignerCache(ctx); err != nil {
			t.Fatalf("refresh signer cache: %v", err)
		}
		return resp.Address
	}

	// 1. Guarded Allowlist (bounded2 allowlist + cosigner_scope=rekey_only + spending_key): no warnings.
	guarded := generateAndFund(t, map[string]string{
		boundary.ParameterSpendEffects:   "pay,axfer,asset_opt_in",
		boundary.ParameterRecipients:     n.funder.GetAddress(),
		boundary.ParameterListEncoding:   boundary.EncodingAuto,
		boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
		cosignerrefs.ParamCosignerName:   cosignedReferenceName,
		boundary.ParameterCosignerScope:  boundary.CosignerScopeRekeyOnly,
	}, nil)

	// Verify /keys reports cosigned2 + required_on=["spending_rekey"].
	keysResp, err := n.client.GetKeysWithContext(ctx)
	if err != nil {
		t.Fatalf("GetKeys() error = %v", err)
	}
	var foundGuarded bool
	for _, k := range keysResp.Keys {
		if k.Address != guarded {
			continue
		}
		foundGuarded = true
		if k.SigningFlow != signerapi.SigningFlowCosigned2 {
			t.Fatalf("Guarded Allowlist signing_flow = %q, want %s", k.SigningFlow, signerapi.SigningFlowCosigned2)
		}
		if k.Host == nil || k.Host.Cosigner == nil || !slices.Equal(k.Host.Cosigner.RequiredOn, []string{signerapi.ComponentPathSpendingRekey}) {
			t.Fatalf("Guarded Allowlist host = %+v, want required_on=[spending_rekey]", k.Host)
		}
	}
	if !foundGuarded {
		t.Fatalf("Guarded Allowlist %s missing from /keys", guarded)
	}

	// 2. Plain1 + rekey_only: emits the no-bounds warning.
	plainRO := generateAndFund(t, map[string]string{
		boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
		cosignerrefs.ParamCosignerName:   cosignedReferenceName,
		boundary.ParameterCosignerScope:  boundary.CosignerScopeRekeyOnly,
	}, []string{"Spends have no bounds or cosigner."})

	// 3. Plus cosigned + rekey_only (listed & unlisted rekey accounts).
	listedTarget := algocrypto.GenerateAccount()
	plusListed := generateAndFund(t, map[string]string{
		boundary.ParameterSpendEffects:   "pay",
		boundary.ParameterRecipients:     n.funder.GetAddress(),
		boundary.ParameterRekeyAuthority: boundary.RekeyPlusCosigned,
		boundary.ParameterRekeyTo:        listedTarget.Address.String(),
		cosignerrefs.ParamCosignerName:   cosignedReferenceName,
		boundary.ParameterCosignerScope:  boundary.CosignerScopeRekeyOnly,
	}, nil)
	plusUnlisted := generateAndFund(t, map[string]string{
		boundary.ParameterSpendEffects:   "pay",
		boundary.ParameterRecipients:     n.funder.GetAddress(),
		boundary.ParameterRekeyAuthority: boundary.RekeyPlusCosigned,
		boundary.ParameterRekeyTo:        listedTarget.Address.String(),
		cosignerrefs.ParamCosignerName:   cosignedReferenceName,
		boundary.ParameterCosignerScope:  boundary.CosignerScopeRekeyOnly,
	}, nil)

	// 4. Spend-cosigned account for mixed-group testing.
	spendCosigned := n.account(t, plainFalconKeyType, boundary.RekeyRefused)

	spendDirectViaSign := func(t *testing.T, account string, amount uint64, note string) {
		t.Helper()
		sp, err := n.network.GetSuggestedParams()
		if err != nil {
			t.Fatalf("suggested params: %v", err)
		}
		txn, err := transaction.MakePaymentTxn(account, n.funder.GetAddress(), amount, []byte(note), "", sp)
		if err != nil {
			t.Fatal(err)
		}
		before := snapshotCounts()
		if err := n.submit(t, txn); err != nil {
			t.Fatalf("spend %s: %v", account, err)
		}
		assertDelta(t, "direct /sign spend of "+account, before, routeCounts{sign: 1})
	}

	t.Run("guarded allowlist spend via /sign uses 0 cosigner calls", func(t *testing.T) {
		spendDirectViaSign(t, guarded, 10_000, "guarded-spend")
	})

	t.Run("plain1 rekey_only spend via /sign uses 0 cosigner calls", func(t *testing.T) {
		spendDirectViaSign(t, plainRO, 10_000, "plain1-ro-spend")
	})

	t.Run("plus_cosigned rekey_only spend and listed rekey use 0 cosigner calls", func(t *testing.T) {
		spendDirectViaSign(t, plusListed, 10_000, "plus-ro-spend")
		// On plus_cosigned, required_on includes spending_rekey and /keys hides
		// the private rekey_to list, so the client routes rekeys through
		// cosigned2 and skips calling the cosigner once /sign/component reports
		// path=listed_rekey.
		before := snapshotCounts()
		n.rekey(t, plusListed, listedTarget, 0)
		assertDelta(t, "plus_cosigned listed rekey", before, routeCounts{plan: 1, component: 1, assemble: 1, cosigner: 0})
	})

	t.Run("presign-plan plugin group admits Guarded Allowlist spend with 0 cosigner calls", func(t *testing.T) {
		pluginAcct := algocrypto.GenerateAccount()
		if err := n.funder.FundMicroAlgosAndWait(pluginAcct.Address.String(), 500_000); err != nil {
			t.Fatalf("fund plugin acct: %v", err)
		}
		t.Cleanup(func() {
			bestEffortCloseRekeyedAccount(t, n.network, pluginAcct.Address.String(), n.funder.GetAddress(), pluginAcct.PrivateKey)
		})
		sp, err := n.network.GetSuggestedParams()
		if err != nil {
			t.Fatalf("suggested params: %v", err)
		}
		managedTxn, err := transaction.MakePaymentTxn(guarded, n.funder.GetAddress(), 5_000, []byte("presign-ro-managed"), "", sp)
		if err != nil {
			t.Fatal(err)
		}
		pluginTxn, err := transaction.MakePaymentTxn(pluginAcct.Address.String(), pluginAcct.Address.String(), 0, []byte("presign-ro-plugin"), "", sp)
		if err != nil {
			t.Fatal(err)
		}
		signSlots := func(reqs []engine.PluginSlotSignRequest) ([]engine.PluginSlotSigned, error) {
			out := make([]engine.PluginSlotSigned, len(reqs))
			for i, r := range reqs {
				raw, derr := base64.StdEncoding.DecodeString(r.Encoded)
				if derr != nil {
					return nil, derr
				}
				var txn types.Transaction
				if derr := msgpack.Decode(raw, &txn); derr != nil {
					return nil, derr
				}
				_, stx, serr := signing.SignTransactionWithKey(pluginAcct.PrivateKey, txn)
				if serr != nil {
					return nil, serr
				}
				out[i] = engine.PluginSlotSigned{Index: r.Index, Encoded: base64.StdEncoding.EncodeToString(stx)}
			}
			return out, nil
		}
		before := n.cosignerCalls.Load()
		res, err := n.eng.SignAndSubmitWithPluginSigners(
			ctx,
			[]types.Transaction{managedTxn, pluginTxn},
			map[string]string{pluginAcct.Address.String(): "plugin-ref"},
			nil,
			signSlots,
			engine.LsigArgs{},
		)
		if err != nil {
			t.Fatalf("SignAndSubmitWithPluginSigners(rekey_only spend): %v", err)
		}
		if len(res.TxIDs) == 0 {
			t.Fatalf("expected confirmed txids, got %+v", res)
		}
		if got := n.cosignerCalls.Load() - before; got != 0 {
			t.Fatalf("presign-plan rekey_only spend made %d cosigner calls, want 0", got)
		}
	})

	t.Run("mixed group of spend-cosigned and rekey_only spends uses 1 cosigner call", func(t *testing.T) {
		sp, err := n.network.GetSuggestedParams()
		if err != nil {
			t.Fatalf("suggested params: %v", err)
		}
		txnA, err := transaction.MakePaymentTxn(spendCosigned, n.funder.GetAddress(), 5_000, []byte("mixed-spend-cosigned"), "", sp)
		if err != nil {
			t.Fatal(err)
		}
		txnB, err := transaction.MakePaymentTxn(guarded, n.funder.GetAddress(), 5_000, []byte("mixed-rekey-only"), "", sp)
		if err != nil {
			t.Fatal(err)
		}
		before := snapshotCounts()
		res, err := n.eng.SignAndSubmitTransactions(ctx, []types.Transaction{txnA, txnB}, true)
		if err != nil {
			t.Fatalf("mixed group SignAndSubmitTransactions: %v", err)
		}
		if !res.Confirmed || len(res.TxIDs) < 2 {
			t.Fatalf("mixed group not confirmed: %+v", res)
		}
		assertDelta(t, "mixed group passthrough", before, routeCounts{sign: 1, plan: 1, component: 1, assemble: 1, cosigner: 1})
	})

	// Allow cosigned rekeys on the signer to verify rekey paths through cosigned2.
	ipc := mustConnectIPCClient(t, n.signerd.GetWorkDir())
	mustReplaceIPCPolicySetting(t, ipc, "rekeys", string(policy.RekeysAllow))

	t.Run("rekey_only rekeys route through cosigned2 with 1 cosigner call", func(t *testing.T) {
		for _, acct := range []string{guarded, plusUnlisted, plainRO} {
			before := snapshotCounts()
			n.rekey(t, acct, algocrypto.GenerateAccount(), 1)
			assertDelta(t, "cosigned2 rekey of "+acct, before, routeCounts{plan: 1, component: 1, assemble: 1, cosigner: 1})
		}
	})

	t.Run("require_cosigner refuses rekey_only generation", func(t *testing.T) {
		raw, err := ipc.SendAndReceive(protocol.UpdateAdminSettingMessage{
			BaseMessage: protocol.BaseMessage{
				Type: protocol.MsgTypeUpdateAdminSetting,
				ID:   fmt.Sprintf("set-req-cosigner-%d", time.Now().UnixNano()),
			},
			Key:   adminproto.AdminSettingRequireCosigner,
			Value: "true",
		}, 10*time.Second)
		if err != nil {
			t.Fatalf("update require_cosigner: %v", err)
		}
		var reply protocol.UpdateAdminSettingResultMessage
		if err := json.Unmarshal(raw, &reply); err != nil || !reply.Success {
			t.Fatalf("update require_cosigner reply = %s (err=%v)", string(raw), err)
		}
		_, genErr := n.client.AdminGenerate(ctx, signerapi.AdminGenerateRequest{KeyType: plainFalconKeyType, Parameters: map[string]string{
			boundary.ParameterSpendEffects:   "pay",
			boundary.ParameterRecipients:     n.funder.GetAddress(),
			boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
			cosignerrefs.ParamCosignerName:   cosignedReferenceName,
			boundary.ParameterCosignerScope:  boundary.CosignerScopeRekeyOnly,
		}})
		if genErr == nil || !strings.Contains(genErr.Error(), "require_cosigner") {
			t.Fatalf("AdminGenerate(rekey_only) under require_cosigner = %v, want require_cosigner refusal", genErr)
		}
	})
	ipc.Close()
}
