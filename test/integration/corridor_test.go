// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"cmp"
	"context"
	stded25519 "crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha512"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/witness"

	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/merkleallowlist"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
	"github.com/aplane-algo/aplane/test/integration/harness"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const corridorExecutionGroupSize = 10

// A Corridor account refuses rekeys, so its spend is the only path to measure.
func TestCorridorDeclaredOpcodeCeilings(t *testing.T) {
	network, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect to integration algod: %v", err)
	}
	compileAlgod := matrixCompileAlgod(t, network)
	funder, err := harness.NewFundTestAccount(network.Client)
	if err != nil {
		t.Fatalf("load funding account: %v", err)
	}
	funderAddress := mustDecodeAddress(t, funder.GetAddress())
	// Each base's and each cosigner type's program is its own, and is checked
	// at its maximum.
	for _, keyType := range []string{plainFalconKeyType, plainSLHDSA128sKeyType, plainLeanSPHINCSKeyType} {
		provider := plainHostProvider(t, network, keyType)
		for _, cosignerKeyType := range witness.KeyTypes {
			t.Run(keyType+"/"+cosignerKeyType, func(t *testing.T) {
				listed := algocrypto.GenerateAccount()
				account := newCorridorAccountFor(t, provider, cosignerKeyType, []types.Address{listed.Address}, funderAddress)
				proof := account.proofFor(t, funderAddress)
				if err := funder.FundMicroAlgosAndWait(account.address, 500_000); err != nil {
					t.Fatalf("fund Corridor opcode-validation account: %v", err)
				}
				t.Cleanup(func() {
					handOver(t, network, account, listed.Address, "corridor-opcode-cleanup")
					bestEffortCloseRekeyedAccount(t, network, account.address, funder.GetAddress(), listed.PrivateKey)
				})

				sp := mustSuggestedParams(t, network)
				spendTxn := corridorPaymentTxn(t, sp, account.address, funder.GetAddress(), 0, "corridor-opcode-spend")
				spendGroup, _ := account.signedGroup(t, spendTxn, proof, nil)
				rekeyTxn := corridorPaymentTxn(t, sp, account.address, account.address, 0, "corridor-opcode-listed-rekey")
				rekeyTxn.RekeyTo = listed.Address
				rekeyGroup, _ := account.signedGroup(t, rekeyTxn, nil, nil)

				report, err := harness.ValidateDeclaredOpcodeCeiling(context.Background(), compileAlgod, harness.OpcodeCeilingValidation{
					Name:          "Corridor " + corridorShapeFor(cosignerKeyType).Descriptor(),
					FinalProgram:  account.bytecode,
					Profile:       provider.HostLogicSigOpcodeProfile(),
					Bounded:       true,
					RequiredPaths: []lsigresource.AuthorizationPath{lsigresource.PathSpend, lsigresource.PathListedRekey},
					Vectors: []harness.OpcodeCeilingVector{
						{Name: "maximum-spend", Path: lsigresource.PathSpend, SignedTxns: spendGroup, LSigIndex: 0},
						{Name: "maximum-listed-rekey", Path: lsigresource.PathListedRekey, SignedTxns: rekeyGroup, LSigIndex: 0},
					},
				})
				if err != nil {
					t.Fatalf("validate Corridor opcode ceilings: %v", err)
				}
				for path, observed := range report.Paths {
					t.Logf("Corridor path %d opcode cost: %d observed / %d declared", path, observed.MaximumObserved, observed.DeclaredCeiling)
				}
				if keyType == plainSLHDSA128sKeyType {
					requireSLHDSA128sWorstCaseFits(t, account, report, map[lsigresource.AuthorizationPath][]types.SignedTxn{
						lsigresource.PathSpend: spendGroup, lsigresource.PathListedRekey: rekeyGroup,
					}, provider.HostLogicSigOpcodeProfile())
				}
			})
		}
	}
}

// requireSLHDSA128sWorstCaseFits separates each measured 128s execution into
// the verifier's exact cost for its signature's chain steps and the overlays'
// cost, then requires the overlays beside the verifier at the signer's cost cap
// to stay within the declared ceiling: one run proves its own steps only.
func requireSLHDSA128sWorstCaseFits(t *testing.T, account corridorExecutionAccount, report harness.OpcodeCeilingReport, groups map[lsigresource.AuthorizationPath][]types.SignedTxn, declared lsigresource.OpcodeProfile) {
	t.Helper()
	pk, err := slhdsa.ParsePublicKey(account.userPrivateKey[2*slhdsa.N:])
	if err != nil {
		t.Fatal(err)
	}
	ceilings := map[lsigresource.AuthorizationPath]uint64{
		lsigresource.PathSpend: declared.Spend, lsigresource.PathSpendingRekey: declared.SpendingRekey, lsigresource.PathListedRekey: declared.ListedRekey,
	}
	for path, group := range groups {
		txID := algocrypto.TransactionID(group[0].Txn)
		var sig []byte
		for _, arg := range group[0].Lsig.Args[:3] {
			sig = append(sig, arg...)
		}
		stats, err := slhdsa.SHA2128s.VerifyStats(pk, append([]byte{0, 0}, txID...), sig)
		if err != nil {
			t.Fatalf("path %d: the spending signature does not verify: %v", path, err)
		}
		observed := report.Paths[path].MaximumObserved
		// An overlay program ends in return, so its salt never runs.
		overlay := observed - slhv1.OpcodeCost(stats.Chain, false)
		if stats.Chain > slhv1.MaxSignedSteps {
			t.Fatalf("path %d: the signer released a signature of %d chain steps, over its cap of %d", path, stats.Chain, slhv1.MaxSignedSteps)
		}
		if worst := slhv1.OpcodeCost(slhv1.MaxSignedSteps, false) + overlay; worst > ceilings[path] {
			t.Fatalf("path %d: the overlays cost %d, so the worst case is %d, above the declared %d", path, overlay, worst, ceilings[path])
		}
		t.Logf("path %d: %d chain steps, overlays %d, worst case %d of %d declared", path, stats.Chain, overlay, slhv1.OpcodeCost(slhv1.MaxSignedSteps, false)+overlay, ceilings[path])
	}
}

func TestCorridorLogicSigExecutionMatrixLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("corridor LogicSig execution matrix requires localnet")
	}

	testnet, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("failed to connect to localnet: %v", err)
	}
	funder, err := harness.NewFundTestAccount(testnet.Client)
	if err != nil {
		t.Fatalf("failed to load funding account: %v", err)
	}

	allowedAccount := algocrypto.GenerateAccount()
	allowed := allowedAccount.Address
	outside := algocrypto.GenerateAccount().Address
	funderAddress := mustDecodeAddress(t, funder.GetAddress())
	provider := plainHostProvider(t, testnet, plainFalconKeyType)
	// Each Corridor account lists a key the cleanup holds: the way out once the
	// matrix is done.
	transferExit := algocrypto.GenerateAccount()
	transferAccount := newCorridorExecutionAccount(t, provider, []types.Address{transferExit.Address}, allowed, funderAddress)
	funderProof := transferAccount.proofFor(t, funderAddress)
	if err := funder.FundMicroAlgosAndWait(transferAccount.address, 500_000); err != nil {
		t.Fatalf("failed to fund corridor transfer account %s: %v", transferAccount.address, err)
	}
	if err := funder.FundMicroAlgosAndWait(allowed.String(), 300_000); err != nil {
		t.Fatalf("failed to fund corridor allowed recipient %s: %v", allowed.String(), err)
	}

	assetID := corridorTestAssetID(t, testnet, funder)
	submitEd25519TxnExpectSuccess(t, testnet, allowedAccount.PrivateKey,
		corridorAssetTransferTxn(t, mustSuggestedParams(t, testnet), allowed.String(), allowed.String(), 0, assetID, "corridor-allowed-asset-optin"))
	bestEffortSubmitCorridorCase(t, testnet, transferAccount, func(sp types.SuggestedParams) types.Transaction {
		return corridorAssetTransferTxn(t, sp, transferAccount.address, transferAccount.address, 0, assetID, "corridor-self-asset-optin")
	}, nil)
	// Cleanups run last first, so every Corridor account pays out before the
	// allowed recipient closes to the funder.
	t.Cleanup(func() {
		bestEffortCloseBoundedAsset(t, testnet, allowed.String(), funder.GetAddress(), assetID, allowedAccount.PrivateKey)
		bestEffortCloseRekeyedAccount(t, testnet, allowed.String(), funder.GetAddress(), allowedAccount.PrivateKey)
	})
	// A Corridor account closes only through its listed key: its asset goes back
	// to the funder, a listed recipient, then the listed key takes it and closes it.
	t.Cleanup(func() {
		returnCorridorAsset(t, testnet, transferAccount, funder.GetAddress(), funderProof, assetID)
		handOver(t, testnet, transferAccount, transferExit.Address, "corridor-transfer-cleanup")
		bestEffortCloseBoundedAsset(t, testnet, transferAccount.address, funder.GetAddress(), assetID, transferExit.PrivateKey)
		bestEffortCloseRekeyedAccount(t, testnet, transferAccount.address, funder.GetAddress(), transferExit.PrivateKey)
	})
	sendAssetFromFunder(t, testnet, funder, transferAccount.address, assetID, 2)

	t.Run("payment to allowlisted recipient with proof succeeds", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, allowed.String(), 0, "corridor-allow")
		rawGroup, txid := transferAccount.signGroup(t, txn, transferAccount.proofFor(t, allowed), nil)
		submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
	})

	t.Run("payment to allowlisted recipient without proof fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, allowed.String(), 0, "corridor-deny-missing-proof")
		rawGroup, _ := transferAccount.signGroup(t, txn, nil, nil)
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})

	t.Run("self payment without proof succeeds", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, transferAccount.address, 0, "corridor-self")
		rawGroup, txid := transferAccount.signGroup(t, txn, nil, nil)
		submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
	})

	t.Run("asset transfer to allowlisted recipient with proof succeeds", func(t *testing.T) {
		txn := corridorAssetTransferTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, allowed.String(), 1, assetID, "corridor-asset-allow")
		rawGroup, txid := transferAccount.signGroup(t, txn, transferAccount.proofFor(t, allowed), nil)
		submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
	})

	t.Run("payment to non-allowlisted recipient fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, outside.String(), 0, "corridor-deny-outside")
		rawGroup, _ := transferAccount.signGroup(t, txn, transferAccount.proofFor(t, allowed), nil)
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})

	t.Run("corrupted proof fails", func(t *testing.T) {
		proof := transferAccount.proofFor(t, allowed)
		proof[17] ^= 0xff
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, allowed.String(), 0, "corridor-deny-proof")
		rawGroup, _ := transferAccount.signGroup(t, txn, proof, nil)
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})

	_, wrongCosignerPrivateKey, err := signerops.New().GenerateKeypair(randomFalconSeed(t))
	if err != nil {
		t.Fatalf("failed to generate wrong cosigner keypair: %v", err)
	}
	cosignerSlot := transferAccount.argumentIndex(t, hostmeta.ArgSourceCosigner)
	t.Run("empty cosigner slot fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, transferAccount.address, 0, "corridor-deny-empty-cosigner")
		rawGroup, _ := transferAccount.signGroup(t, txn, nil, func(_ types.Transaction, args [][]byte) [][]byte {
			args[cosignerSlot] = []byte{}
			return args
		})
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})
	t.Run("signature from wrong cosigner key fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, transferAccount.address, 0, "corridor-deny-wrong-cosigner")
		rawGroup, _ := transferAccount.signGroup(t, txn, nil, func(txn types.Transaction, args [][]byte) [][]byte {
			args[cosignerSlot] = transferAccount.signComponent(t, cosignerMessageFor(txn), wrongCosignerPrivateKey)
			return args
		})
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})
	t.Run("a cosigner signature under the retired per-transaction role fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, transferAccount.address, 0, "corridor-deny-wrong-role")
		rawGroup, _ := transferAccount.signGroup(t, txn, nil, func(txn types.Transaction, args [][]byte) [][]byte {
			args[cosignerSlot] = transferAccount.signComponent(t, retiredCosignerMessage(txn), transferAccount.cosignerPrivateKey)
			return args
		})
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})
	t.Run("cosigner signature over another transaction fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, transferAccount.address, 0, "corridor-deny-wrong-txid")
		rawGroup, _ := transferAccount.signGroup(t, txn, nil, func(txn types.Transaction, args [][]byte) [][]byte {
			args[cosignerSlot] = transferAccount.signComponent(t, cosignerMessageForAnotherTransaction(txn), transferAccount.cosignerPrivateKey)
			return args
		})
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})
	t.Run("cosigner signature over a follower mask the group disagrees with fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), transferAccount.address, transferAccount.address, 0, "corridor-deny-wrong-mask")
		rawGroup, _ := transferAccount.signGroup(t, txn, nil, func(txn types.Transaction, args [][]byte) [][]byte {
			args[cosignerSlot] = transferAccount.signComponent(t, cosignerMessageWithAFollower(txn), transferAccount.cosignerPrivateKey)
			return args
		})
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})

	rekeyTarget := algocrypto.GenerateAccount()
	rekeyAccount := newCorridorExecutionAccount(t, provider, []types.Address{rekeyTarget.Address}, allowed)
	if err := funder.FundMicroAlgosAndWait(rekeyAccount.address, 200_000); err != nil {
		t.Fatalf("failed to fund corridor rekey account %s: %v", rekeyAccount.address, err)
	}
	t.Cleanup(func() {
		bestEffortCloseRekeyedAccount(t, testnet, rekeyAccount.address, funder.GetAddress(), rekeyTarget.PrivateKey)
	})

	t.Run("malformed rekey with nonzero amount fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), rekeyAccount.address, rekeyAccount.address, 1, "corridor-deny-rekey-amount")
		txn.RekeyTo = rekeyTarget.Address
		rawGroup, _ := rekeyAccount.signGroup(t, txn, nil, nil)
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})

	t.Run("malformed rekey with non-self receiver fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), rekeyAccount.address, allowed.String(), 0, "corridor-deny-rekey-receiver")
		txn.RekeyTo = rekeyTarget.Address
		rawGroup, _ := rekeyAccount.signGroup(t, txn, nil, nil)
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})

	t.Run("malformed rekey with close remainder fails", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), rekeyAccount.address, rekeyAccount.address, 0, "corridor-deny-rekey-close")
		txn.RekeyTo = rekeyTarget.Address
		mustSetAddress(t, &txn.CloseRemainderTo, funder.GetAddress())
		rawGroup, _ := rekeyAccount.signGroup(t, txn, nil, nil)
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
	})

	// Only a listed target takes a rekey: a well-formed rekey elsewhere fails with
	// both signatures, since the cosigner opens no rekey path.
	t.Run("pure rekey to an unlisted address is refused", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), rekeyAccount.address, rekeyAccount.address, 0, "corridor-deny-unlisted-rekey")
		txn.RekeyTo = algocrypto.GenerateAccount().Address
		rawGroup, _ := rekeyAccount.signGroup(t, txn, nil, nil)
		submitCorridorGroupExpectFailure(t, testnet, rawGroup)
		if got := authAddress(t, testnet, rekeyAccount.address); got != "" {
			t.Fatalf("Corridor account was rekeyed to %s", got)
		}
	})

	// The listed rekey needs the spending key alone: no cosigner signature at all.
	t.Run("listed rekey without the cosigner succeeds", func(t *testing.T) {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), rekeyAccount.address, rekeyAccount.address, 0, "corridor-allow-listed-rekey")
		txn.RekeyTo = rekeyTarget.Address
		rawGroup, txid := rekeyAccount.signGroup(t, txn, nil, func(_ types.Transaction, args [][]byte) [][]byte {
			return withArg(args, rekeyAccount.argumentIndex(t, hostmeta.ArgSourceCosigner), nil)
		})
		submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
		if got := authAddress(t, testnet, rekeyAccount.address); got != rekeyTarget.Address.String() {
			t.Fatalf("Corridor authorizer = %q, want %s", got, rekeyTarget.Address)
		}
	})
}

type corridorExecutionAccount struct {
	address         string
	bytecode        []byte
	recipientsParam string
	// userPrivateKey is the spending key: Falcon-1024, a hash-based key on a
	// hash-based host or, with edKey set, Ed25519.
	userPrivateKey []byte
	edKey          stded25519.PrivateKey
	// spendingKeyType is the plain host the account is, which its spending
	// signature's encoding follows.
	spendingKeyType    string
	cosignerPrivateKey []byte
	// cosignerKeyType is the cosigner's key type, which its signature follows.
	cosignerKeyType string
	metadata        *hostmeta.Metadata
	// rekeyList is an only-these account's rekey-to list, rebuilt from its
	// spending key as the signer does.
	rekeyList *rekeylist.List
}

// corridorShapeFor is the plain host's Corridor preset
// (internal/boundary/preset.go), Corridor v2: every transfer kind, key
// registrations included, and no fee limit; a Merkle list, a cosigner
// of cosignerKeyType on every spend, and a rekey only to a listed address, with
// the spending key alone.
func corridorShapeFor(cosignerKeyType string) plainhost.Shape {
	return plainhost.Shape{
		Spend:    []txeffects.SpendEffect{txeffects.SpendEffectPay, txeffects.SpendEffectAxfer, txeffects.SpendEffectAssetOptIn, txeffects.SpendEffectKeyreg},
		Encoding: boundary.EncodingMerkle,
		Rekey:    boundary.RekeyOnlyThese,
		Cosigner: cosignerKeyType,
	}
}

// newTestCosignerKey generates a cosigner key of keyType, as a cosigner node
// would hold it.
func newTestCosignerKey(t *testing.T, keyType string) (publicKey, privateKey []byte) {
	t.Helper()
	if keyType == witness.Ed25519V1 {
		public, private, err := stded25519.GenerateKey(cryptorand.Reader)
		if err != nil {
			t.Fatalf("generate Ed25519 cosigner key: %v", err)
		}
		return public, private
	}
	public, private, err := signerops.New().GenerateKeypair(randomFalconSeed(t))
	if err != nil {
		t.Fatalf("generate Falcon cosigner key: %v", err)
	}
	return public, private
}

// cosignerMessageFor is the cosigner's message for txn
// (internal/cosigner/message) when txn is its sender's only transaction in the
// group, or ungrouped: it binds txn's own ID and no followers.
func cosignerMessageFor(txn types.Transaction) [32]byte {
	var txid [32]byte
	copy(txid[:], algocrypto.TransactionID(txn))
	return message.Message(txid, 0)
}

// cosignerMessageForAnotherTransaction is the cosigner's message for a
// leader whose ID is one byte away from txn's.
func cosignerMessageForAnotherTransaction(txn types.Transaction) [32]byte {
	var txid [32]byte
	copy(txid[:], algocrypto.TransactionID(txn))
	txid[0] ^= 0xff
	return message.Message(txid, 0)
}

// cosignerMessageWithAFollower is txn's cosigner message with a follower at
// position 1, which a group of txn and dummies lacks: what a cosigner whose
// mask disagreed with the group would sign.
func cosignerMessageWithAFollower(txn types.Transaction) [32]byte {
	var txid [32]byte
	copy(txid[:], algocrypto.TransactionID(txn))
	return message.Message(txid, 0b10)
}

// retiredCosignerMessage is the message the retired per-transaction cosigner
// check verified (role 0x02 over txn's ID), which no program accepts now.
func retiredCosignerMessage(txn types.Transaction) [32]byte {
	return sha512.Sum512_256(append(append([]byte(message.DomainTagV1), 0x02), algocrypto.TransactionID(txn)...))
}

// signCosignerMessage signs a cosigner message with a cosigner key of
// keyType.
func signCosignerMessage(t *testing.T, keyType string, msg [32]byte, privateKey []byte) []byte {
	t.Helper()
	if keyType == witness.Ed25519V1 {
		return stded25519.Sign(stded25519.PrivateKey(privateKey), msg[:])
	}
	signature, err := signerops.New().Sign(privateKey, msg[:])
	if err != nil {
		t.Fatalf("failed to sign the cosigner message: %v", err)
	}
	return signature
}

func newCorridorExecutionAccount(t *testing.T, provider *plainhost.Provider, rekeyTo []types.Address, recipients ...types.Address) corridorExecutionAccount {
	t.Helper()
	return newCorridorAccountFor(t, provider, witness.Falcon1024V1, rekeyTo, recipients...)
}

// newCorridorAccountFor is a Corridor account with a cosigner of cosignerKeyType.
func newCorridorAccountFor(t *testing.T, provider *plainhost.Provider, cosignerKeyType string, rekeyTo []types.Address, recipients ...types.Address) corridorExecutionAccount {
	t.Helper()
	if len(recipients) == 0 || len(rekeyTo) == 0 {
		t.Fatal("corridor execution account requires a recipient and a rekey-to address")
	}
	recipientStrings := make([]string, len(recipients))
	for i, recipient := range recipients {
		recipientStrings[i] = recipient.String()
	}
	rekeyToStrings := make([]string, len(rekeyTo))
	for i, target := range rekeyTo {
		rekeyToStrings[i] = target.String()
	}
	account := newBoundsAccount(t, provider, corridorShapeFor(cosignerKeyType), recipientStrings, rekeyToStrings)
	if account.metadata.Layer3Policy() != hostmeta.Layer3PolicyMerkleAllowlist || account.metadata.Cosigner == nil ||
		account.metadata.Rekey != hostmeta.RekeyRefused || account.metadata.RekeyList == nil {
		t.Fatalf("account is not a Corridor: layer3_policy=%q cosigner=%v rekey=%q list=%v",
			account.metadata.Layer3Policy(), account.metadata.Cosigner != nil, account.metadata.Rekey, account.metadata.RekeyList != nil)
	}
	return account
}

func (a corridorExecutionAccount) proofFor(t *testing.T, recipient types.Address) []byte {
	t.Helper()
	proof, err := merkleallowlist.ProofForAddressParam(a.recipientsParam, recipient)
	if err != nil {
		t.Fatalf("failed to build corridor proof for %s: %v", recipient, err)
	}
	return proof
}

func (a corridorExecutionAccount) signGroup(t *testing.T, targetTxn types.Transaction, proof []byte, mutateArgs func(types.Transaction, [][]byte) [][]byte) ([]byte, string) {
	t.Helper()
	signed, txid := a.signedGroup(t, targetTxn, proof, mutateArgs)
	rawGroup := make([]byte, 0)
	for _, stxn := range signed {
		rawGroup = append(rawGroup, msgpack.Encode(stxn)...)
	}
	return rawGroup, txid
}

func (a corridorExecutionAccount) signedGroup(t *testing.T, targetTxn types.Transaction, proof []byte, mutateArgs func(types.Transaction, [][]byte) [][]byte) ([]types.SignedTxn, string) {
	t.Helper()

	minFee := uint64(1_000)
	if targetTxn.Fee > 0 {
		minFee = uint64(targetTxn.Fee)
	}
	targetTxn.Fee = types.MicroAlgos(uint64(corridorExecutionGroupSize) * minFee)

	dummySP := types.SuggestedParams{
		Fee:             types.MicroAlgos(minFee),
		GenesisID:       targetTxn.GenesisID,
		GenesisHash:     targetTxn.GenesisHash[:],
		FirstRoundValid: targetTxn.FirstValid,
		LastRoundValid:  targetTxn.LastValid,
		FlatFee:         true,
	}
	dummies, err := signing.CreateDummyTransactions(corridorExecutionGroupSize-1, dummySP)
	if err != nil {
		t.Fatalf("failed to build corridor dummy transactions: %v", err)
	}
	allTxns := make([]types.Transaction, 0, 1+len(dummies))
	allTxns = append(allTxns, targetTxn)
	allTxns = append(allTxns, dummies...)
	groupID, err := algocrypto.ComputeGroupID(allTxns)
	if err != nil {
		t.Fatalf("failed to compute corridor group ID: %v", err)
	}
	targetTxn.Group = groupID
	for i := range dummies {
		dummies[i].Group = groupID
	}

	txidBytes := algocrypto.TransactionID(targetTxn)
	var txid types.Digest
	if len(txidBytes) != len(txid) {
		t.Fatalf("corridor transaction ID length %d, want %d", len(txidBytes), len(txid))
	}
	copy(txid[:], txidBytes)
	userSignature := a.signBase(t, txid[:])
	cosignerSignature := a.signComponent(t, cosignerMessageFor(targetTxn), a.cosignerPrivateKey)
	args := a.spendArgs(t, userSignature, proof, a.listProof(targetTxn.RekeyTo), cosignerSignature)
	if mutateArgs != nil {
		args = mutateArgs(targetTxn, args)
	}

	lsigAccount := algocrypto.LogicSigAccount{Lsig: types.LogicSig{
		Logic: append([]byte(nil), a.bytecode...),
		Args:  args,
	}}
	_, signedTarget, err := algocrypto.SignLogicSigAccountTransaction(lsigAccount, targetTxn)
	if err != nil {
		t.Fatalf("failed to sign corridor target transaction: %v", err)
	}
	signedDummies, err := signing.SignDummyTransactions(dummies)
	if err != nil {
		t.Fatalf("failed to sign corridor dummy transactions: %v", err)
	}

	group := make([]types.SignedTxn, 0, 1+len(signedDummies))
	var target types.SignedTxn
	if err := msgpack.Decode(signedTarget, &target); err != nil {
		t.Fatalf("decode signed corridor target: %v", err)
	}
	group = append(group, target)
	for _, signedDummy := range signedDummies {
		var dummy types.SignedTxn
		if err := msgpack.Decode(signedDummy, &dummy); err != nil {
			t.Fatalf("decode signed corridor dummy: %v", err)
		}
		group = append(group, dummy)
	}
	return group, algocrypto.GetTxID(targetTxn)
}

// signBase signs message with the spending key.
func (a corridorExecutionAccount) signBase(t *testing.T, message []byte) []byte {
	t.Helper()
	if a.edKey != nil {
		return stded25519.Sign(a.edKey, message)
	}
	if base, ok := hashBases[a.spendingKeyType]; ok {
		signature, err := base.sign(a.userPrivateKey, message)
		if err != nil {
			t.Fatalf("sign spending message: %v", err)
		}
		return signature
	}
	signature, err := signerops.New().Sign(a.userPrivateKey, message)
	if err != nil {
		t.Fatalf("sign spending message: %v", err)
	}
	return signature
}

func (a corridorExecutionAccount) argumentIndex(t *testing.T, source string) int {
	t.Helper()
	if a.metadata == nil {
		t.Fatal("Corridor bounded metadata is missing")
	}
	for _, slot := range a.metadata.ArgumentLayout {
		if slot.Source == source {
			return slot.Index
		}
	}
	t.Fatalf("Corridor argument layout has no %q source", source)
	return -1
}

// listProof is a rekey target's list proof, or nil when the target is not listed.
func (a corridorExecutionAccount) listProof(target types.Address) []byte {
	if a.rekeyList == nil || target.IsZero() {
		return nil
	}
	proof, listed := a.rekeyList.Proof(target)
	if !listed {
		return nil
	}
	return proof
}

// listProofIndex is the argument slot carrying a listed rekey's proof.
func (a corridorExecutionAccount) listProofIndex(t *testing.T) int {
	t.Helper()
	return a.derivedIndex(t, hostmeta.DerivedArgRekeyListProof)
}

func (a corridorExecutionAccount) derivedIndex(t *testing.T, kind string) int {
	t.Helper()
	if a.metadata == nil {
		t.Fatal("bounded metadata is missing")
	}
	for _, arg := range a.metadata.DerivedArgs {
		if arg.Kind != kind {
			continue
		}
		for _, slot := range a.metadata.ArgumentLayout {
			if slot.Source == hostmeta.ArgSourceDerived && slot.Name == arg.Name {
				return slot.Index
			}
		}
	}
	t.Fatalf("argument layout has no %q slot", kind)
	return -1
}

func (a corridorExecutionAccount) spendArgs(t *testing.T, baseSignature, proof, listProof, cosignerSignature []byte) [][]byte {
	t.Helper()
	if a.metadata == nil {
		t.Fatal("Corridor bounded metadata is missing")
	}
	derivedKinds := make(map[string]string, len(a.metadata.DerivedArgs))
	for _, arg := range a.metadata.DerivedArgs {
		derivedKinds[arg.Name] = arg.Kind
	}
	args := make([][]byte, len(a.metadata.ArgumentLayout))
	baseIndex := 0
	baseValues := [][]byte{baseSignature}
	if base, ok := hashBases[a.spendingKeyType]; ok {
		packed, err := base.construction.PackSignature(baseSignature)
		if err != nil {
			t.Fatalf("pack the spending signature: %v", err)
		}
		baseValues = packed
	}
	for _, slot := range a.metadata.ArgumentLayout {
		var value []byte
		switch slot.Source {
		case hostmeta.ArgSourceBaseSignature:
			if baseIndex >= len(baseValues) {
				t.Fatalf("Corridor base slot %q has no test value", slot.Name)
			}
			value = baseValues[baseIndex]
			baseIndex++
		case hostmeta.ArgSourceDerived:
			switch derivedKinds[slot.Name] {
			case hostmeta.DerivedArgMerkleProof:
				value = proof
			case hostmeta.DerivedArgRekeyListProof:
				value = listProof
			default:
				t.Fatalf("Corridor derived slot %q has no test value", slot.Name)
			}
		case hostmeta.ArgSourceCosigner:
			value = cosignerSignature
		default:
			t.Fatalf("Corridor test does not support argument source %q", slot.Source)
		}
		if value == nil {
			value = []byte{}
		}
		args[slot.Index] = append([]byte(nil), value...)
	}
	if baseIndex != len(baseValues) {
		t.Fatalf("Corridor argument layout consumed %d/%d base values", baseIndex, len(baseValues))
	}
	for len(args) > 0 && len(args[len(args)-1]) == 0 {
		args = args[:len(args)-1]
	}
	return args
}

// signComponent signs msg as the account's cosigner, in its key type's scheme.
func (a corridorExecutionAccount) signComponent(t *testing.T, msg [32]byte, privateKey []byte) []byte {
	t.Helper()
	return signCosignerMessage(t, cmp.Or(a.cosignerKeyType, witness.Falcon1024V1), msg, privateKey)
}

func corridorPaymentTxn(t *testing.T, sp types.SuggestedParams, from, to string, amount uint64, note string) types.Transaction {
	t.Helper()
	txn, err := transaction.MakePaymentTxn(from, to, amount, []byte(note), "", sp)
	if err != nil {
		t.Fatalf("failed to build corridor payment transaction: %v", err)
	}
	if txn.Fee == 0 {
		txn.Fee = types.MicroAlgos(sp.MinFee)
	}
	if txn.Fee == 0 {
		txn.Fee = 1_000
	}
	return txn
}

func corridorAssetTransferTxn(t *testing.T, sp types.SuggestedParams, from, to string, amount, assetID uint64, note string) types.Transaction {
	t.Helper()
	txn, err := transaction.MakeAssetTransferTxn(from, to, amount, []byte(note), sp, "", assetID)
	if err != nil {
		t.Fatalf("failed to build corridor asset transfer transaction: %v", err)
	}
	if txn.Fee == 0 {
		txn.Fee = types.MicroAlgos(sp.MinFee)
	}
	if txn.Fee == 0 {
		txn.Fee = 1_000
	}
	return txn
}

const (
	corridorTestAssetName  = "Corridor Test Asset"
	corridorTestAssetUnit  = "CORR"
	corridorTestAssetTotal = uint64(10)
)

var corridorTestAssetMu sync.Mutex

// corridorTestAssetID reuses a clean asset already created by the funding
// account. If no compatible asset exists, it creates one fixture on the
// selected network. An existing but depleted fixture is never replaced: that
// state signals failed cleanup and must be repaired rather than accumulating
// another durable asset.
func corridorTestAssetID(t *testing.T, testnet *harness.TestnetConfig, funder *harness.FundTestAccount) uint64 {
	t.Helper()
	corridorTestAssetMu.Lock()
	defer corridorTestAssetMu.Unlock()

	account, err := testnet.Client.AccountInformation(funder.GetAddress()).Do(context.Background())
	if err != nil {
		t.Fatalf("failed to inspect funding account for reusable corridor test asset: %v", err)
	}
	assetID, needsCreation, err := resolveCorridorTestAsset(testnet.Network, account)
	if err != nil {
		t.Fatal(err)
	}
	if !needsCreation {
		t.Logf("reusing corridor test asset %d", assetID)
		return assetID
	}

	txn, err := transaction.MakeAssetCreateTxn(
		funder.GetAddress(),
		[]byte("corridor-asset-create"),
		mustSuggestedParams(t, testnet),
		corridorTestAssetTotal,
		0,
		false,
		"",
		"",
		"",
		"",
		corridorTestAssetUnit,
		corridorTestAssetName,
		"",
		"",
	)
	if err != nil {
		t.Fatalf("failed to build corridor test asset creation transaction: %v", err)
	}
	txid := submitFundingTxnExpectSuccess(t, testnet, funder, txn)
	info, _, err := testnet.Client.PendingTransactionInformation(txid).Do(context.Background())
	if err != nil {
		t.Fatalf("failed to read corridor test asset creation transaction %s: %v", txid, err)
	}
	if info.AssetIndex == 0 {
		t.Fatalf("corridor test asset creation transaction %s did not return an asset index", txid)
	}
	return info.AssetIndex
}

func resolveCorridorTestAsset(network string, account models.Account) (assetID uint64, needsCreation bool, err error) {
	if assetID, ok := selectReusableCorridorTestAsset(account); ok {
		return assetID, false, nil
	}
	dirty := dirtyCorridorTestAssets(account)
	if len(dirty) > 0 {
		return 0, false, fmt.Errorf(
			"funding account has existing but depleted %q asset on %s (%s); refusing to create a replacement",
			corridorTestAssetName, network, strings.Join(dirty, ", "),
		)
	}
	return 0, true, nil
}

func selectReusableCorridorTestAsset(account models.Account) (uint64, bool) {
	holdings := make(map[uint64]uint64, len(account.Assets))
	for _, holding := range account.Assets {
		holdings[holding.AssetId] = holding.Amount
	}

	var selected uint64
	for _, asset := range account.CreatedAssets {
		if !isCorridorTestAsset(asset) || holdings[asset.Index] != asset.Params.Total {
			continue
		}
		if selected == 0 || asset.Index < selected {
			selected = asset.Index
		}
	}
	return selected, selected != 0
}

func dirtyCorridorTestAssets(account models.Account) []string {
	holdings := make(map[uint64]uint64, len(account.Assets))
	for _, holding := range account.Assets {
		holdings[holding.AssetId] = holding.Amount
	}
	dirty := make([]string, 0)
	for _, asset := range account.CreatedAssets {
		if !isCorridorTestAsset(asset) || holdings[asset.Index] == asset.Params.Total {
			continue
		}
		dirty = append(dirty, fmt.Sprintf("%d holds %d/%d", asset.Index, holdings[asset.Index], asset.Params.Total))
	}
	sort.Strings(dirty)
	return dirty
}

func isCorridorTestAsset(asset models.Asset) bool {
	return !asset.Deleted &&
		asset.Params.Name == corridorTestAssetName &&
		asset.Params.UnitName == corridorTestAssetUnit &&
		asset.Params.Total == corridorTestAssetTotal &&
		asset.Params.Decimals == 0
}

// An Ed25519-cosigned Corridor on chain: the program takes the cosigner's
// Ed25519 signature over its component message and nothing else in that slot,
// and a listed rekey still takes the spending key alone.
func TestCorridorEd25519CosignerLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("corridor LogicSig execution requires localnet")
	}
	testnet, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("failed to connect to localnet: %v", err)
	}
	funder, err := harness.NewFundTestAccount(testnet.Client)
	if err != nil {
		t.Fatalf("failed to load funding account: %v", err)
	}
	funderAddress := mustDecodeAddress(t, funder.GetAddress())
	provider := plainHostProvider(t, testnet, plainFalconKeyType)

	exit := algocrypto.GenerateAccount()
	account := newCorridorAccountFor(t, provider, witness.Ed25519V1, []types.Address{exit.Address}, funderAddress)
	if account.metadata.Cosigner == nil || account.metadata.Cosigner.ComponentKeyType != witness.Ed25519V1 {
		t.Fatalf("cosigner = %+v, want an Ed25519 one", account.metadata.Cosigner)
	}
	if err := funder.FundMicroAlgosAndWait(account.address, 500_000); err != nil {
		t.Fatalf("fund Corridor account: %v", err)
	}
	t.Cleanup(func() {
		handOver(t, testnet, account, exit.Address, "corridor-ed25519-cleanup")
		bestEffortCloseRekeyedAccount(t, testnet, account.address, funder.GetAddress(), exit.PrivateKey)
	})
	cosignerSlot := account.argumentIndex(t, hostmeta.ArgSourceCosigner)
	selfPayment := func(note string) types.Transaction {
		return corridorPaymentTxn(t, mustSuggestedParams(t, testnet), account.address, account.address, 0, note)
	}
	withCosigner := func(sign func(txn types.Transaction) []byte) func(types.Transaction, [][]byte) [][]byte {
		return func(txn types.Transaction, args [][]byte) [][]byte {
			args[cosignerSlot] = sign(txn)
			return args
		}
	}

	t.Run("a spend with the Ed25519 cosigner succeeds", func(t *testing.T) {
		rawGroup, txid := account.signGroup(t, selfPayment("corridor-ed25519-allow"), nil, nil)
		submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
	})
	_, otherEd25519 := newTestCosignerKey(t, witness.Ed25519V1)
	_, falconKey := newTestCosignerKey(t, witness.Falcon1024V1)
	for _, tc := range []struct {
		name string
		sign func(txn types.Transaction) []byte
	}{
		{"an empty cosigner slot", func(types.Transaction) []byte { return []byte{} }},
		{"another Ed25519 key's signature", func(txn types.Transaction) []byte {
			return signCosignerMessage(t, witness.Ed25519V1, cosignerMessageFor(txn), otherEd25519)
		}},
		{"a signature under the retired per-transaction role", func(txn types.Transaction) []byte {
			return account.signComponent(t, retiredCosignerMessage(txn), account.cosignerPrivateKey)
		}},
		{"a signature over another transaction", func(txn types.Transaction) []byte {
			return account.signComponent(t, cosignerMessageForAnotherTransaction(txn), account.cosignerPrivateKey)
		}},
		{"a signature over a follower the group lacks", func(txn types.Transaction) []byte {
			return account.signComponent(t, cosignerMessageWithAFollower(txn), account.cosignerPrivateKey)
		}},
		{"a Falcon-1024 signature", func(txn types.Transaction) []byte {
			return signCosignerMessage(t, witness.Falcon1024V1, cosignerMessageFor(txn), falconKey)
		}},
		{"a signature one byte short", func(txn types.Transaction) []byte {
			return account.signComponent(t, cosignerMessageFor(txn), account.cosignerPrivateKey)[:witness.Ed25519SignatureSize-1]
		}},
		{"a signature one byte long", func(txn types.Transaction) []byte {
			return append(account.signComponent(t, cosignerMessageFor(txn), account.cosignerPrivateKey), 0)
		}},
	} {
		t.Run(tc.name+" fails", func(t *testing.T) {
			rawGroup, _ := account.signGroup(t, selfPayment("corridor-ed25519-deny"), nil, withCosigner(tc.sign))
			submitCorridorGroupExpectFailure(t, testnet, rawGroup)
		})
	}

	rekeyTarget := algocrypto.GenerateAccount()
	rekeyAccount := newCorridorAccountFor(t, provider, witness.Ed25519V1, []types.Address{rekeyTarget.Address}, funderAddress)
	if err := funder.FundMicroAlgosAndWait(rekeyAccount.address, 200_000); err != nil {
		t.Fatalf("fund Corridor rekey account: %v", err)
	}
	t.Cleanup(func() {
		bestEffortCloseRekeyedAccount(t, testnet, rekeyAccount.address, funder.GetAddress(), rekeyTarget.PrivateKey)
	})
	listedRekey := func(note string) types.Transaction {
		txn := corridorPaymentTxn(t, mustSuggestedParams(t, testnet), rekeyAccount.address, rekeyAccount.address, 0, note)
		txn.RekeyTo = rekeyTarget.Address
		return txn
	}
	// A listed rekey never asks the cosigner: its program path doesn't read the
	// cosigner's slot, and the signer leaves it out.
	t.Run("a listed rekey without the cosigner succeeds", func(t *testing.T) {
		rawGroup, txid := rekeyAccount.signGroup(t, listedRekey("corridor-ed25519-allow-listed-rekey"), nil, func(_ types.Transaction, args [][]byte) [][]byte {
			return withArg(args, rekeyAccount.argumentIndex(t, hostmeta.ArgSourceCosigner), nil)
		})
		submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
		if got := authAddress(t, testnet, rekeyAccount.address); got != rekeyTarget.Address.String() {
			t.Fatalf("Corridor authorizer = %q, want %s", got, rekeyTarget.Address)
		}
	})
}

func TestSelectReusableCorridorTestAsset(t *testing.T) {
	matching := func(id, held uint64) (models.Asset, models.AssetHolding) {
		return models.Asset{
			Index: id,
			Params: models.AssetParams{
				Name: corridorTestAssetName, UnitName: corridorTestAssetUnit,
				Total: corridorTestAssetTotal,
			},
		}, models.AssetHolding{AssetId: id, Amount: held}
	}

	older, olderHolding := matching(41, corridorTestAssetTotal)
	newer, newerHolding := matching(42, corridorTestAssetTotal)
	partial, partialHolding := matching(40, corridorTestAssetTotal-1)
	wrongName, wrongNameHolding := matching(39, corridorTestAssetTotal)
	wrongName.Params.Name = "Unrelated Asset"

	account := models.Account{
		CreatedAssets: []models.Asset{newer, partial, wrongName, older},
		Assets:        []models.AssetHolding{newerHolding, partialHolding, wrongNameHolding, olderHolding},
	}
	if got, ok := selectReusableCorridorTestAsset(account); !ok || got != older.Index {
		t.Fatalf("selectReusableCorridorTestAsset() = (%d, %v), want (%d, true)", got, ok, older.Index)
	}

	account.Assets = []models.AssetHolding{partialHolding, wrongNameHolding}
	if got, ok := selectReusableCorridorTestAsset(account); ok || got != 0 {
		t.Fatalf("selectReusableCorridorTestAsset(no clean fixture) = (%d, %v), want (0, false)", got, ok)
	}
}

func TestResolveCorridorTestAssetCreatesOnlyWhenAbsent(t *testing.T) {
	matching := models.Asset{
		Index: 52,
		Params: models.AssetParams{
			Name: corridorTestAssetName, UnitName: corridorTestAssetUnit,
			Total: corridorTestAssetTotal,
		},
	}
	account := models.Account{
		CreatedAssets: []models.Asset{matching},
		Assets:        []models.AssetHolding{{AssetId: matching.Index, Amount: corridorTestAssetTotal}},
	}

	for _, network := range []string{
		harness.IntegrationNetworkTestnet,
		harness.IntegrationNetworkLocalnet,
	} {
		assetID, needsCreation, err := resolveCorridorTestAsset(network, account)
		if err != nil || needsCreation || assetID != matching.Index {
			t.Fatalf("resolveCorridorTestAsset(%q, reusable) = (%d, %v, %v), want (%d, false, nil)", network, assetID, needsCreation, err, matching.Index)
		}

		assetID, needsCreation, err = resolveCorridorTestAsset(network, models.Account{})
		if err != nil || !needsCreation || assetID != 0 {
			t.Fatalf("resolveCorridorTestAsset(%q, empty) = (%d, %v, %v), want creation", network, assetID, needsCreation, err)
		}
	}

	dirty := account
	dirty.Assets = []models.AssetHolding{{AssetId: matching.Index, Amount: corridorTestAssetTotal - 1}}
	assetID, needsCreation, err := resolveCorridorTestAsset(harness.IntegrationNetworkTestnet, dirty)
	if err == nil || needsCreation || assetID != 0 || !strings.Contains(err.Error(), "refusing to create a replacement") {
		t.Fatalf("resolveCorridorTestAsset(dirty) = (%d, %v, %v), want refusal without creation", assetID, needsCreation, err)
	}
}

func sendAssetFromFunder(t *testing.T, testnet *harness.TestnetConfig, funder *harness.FundTestAccount, to string, assetID, amount uint64) {
	t.Helper()
	txn := corridorAssetTransferTxn(t, mustSuggestedParams(t, testnet), funder.GetAddress(), to, amount, assetID, "corridor-asset-fund")
	submitFundingTxnExpectSuccess(t, testnet, funder, txn)
}

func submitFundingTxnExpectSuccess(t *testing.T, testnet *harness.TestnetConfig, funder *harness.FundTestAccount, txn types.Transaction) string {
	t.Helper()
	sp, err := testnet.GetSuggestedParams()
	if err != nil {
		t.Fatalf("failed to read suggested params for corridor setup transaction: %v", err)
	}
	txid, signedBytes, err := funder.PrepareAndSignTransaction(txn, sp.MinFee)
	if err != nil {
		t.Fatalf("failed to sign corridor setup transaction: %v", err)
	}
	if _, err := testnet.Client.SendRawTransaction(signedBytes).Do(context.Background()); err != nil {
		t.Fatalf("corridor setup transaction %s failed to submit: %v", txid, err)
	}
	if _, err := testnet.WaitForConfirmation(txid, 10); err != nil {
		t.Fatalf("corridor transaction %s failed to confirm: %v", txid, err)
	}
	return txid
}

func submitEd25519TxnExpectSuccess(t *testing.T, testnet *harness.TestnetConfig, privateKey stded25519.PrivateKey, txn types.Transaction) string {
	t.Helper()
	txid, signedBytes, err := signing.SignTransactionWithKey(privateKey, txn)
	if err != nil {
		t.Fatalf("failed to sign corridor setup transaction: %v", err)
	}
	if _, err := testnet.Client.SendRawTransaction(signedBytes).Do(context.Background()); err != nil {
		t.Fatalf("corridor setup transaction %s failed to submit: %v", txid, err)
	}
	if _, err := testnet.WaitForConfirmation(txid, 10); err != nil {
		t.Fatalf("corridor setup transaction %s failed to confirm: %v", txid, err)
	}
	return txid
}

func submitCorridorGroupExpectSuccess(t *testing.T, testnet *harness.TestnetConfig, rawGroup []byte, txid string) {
	t.Helper()
	if _, err := testnet.Client.SendRawTransaction(rawGroup).Do(context.Background()); err != nil {
		t.Fatalf("corridor group submission failed: %v", err)
	}
	if _, err := testnet.WaitForConfirmation(txid, 10); err != nil {
		t.Fatalf("corridor transaction %s failed to confirm: %v", txid, err)
	}
}

func submitCorridorGroupExpectFailure(t *testing.T, testnet *harness.TestnetConfig, rawGroup []byte) {
	t.Helper()
	_, err := testnet.Client.SendRawTransaction(rawGroup).Do(context.Background())
	if err == nil {
		t.Fatal("corridor group unexpectedly submitted successfully")
	}
	lower := strings.ToLower(err.Error())
	if !strings.Contains(lower, "rejected by logic") && !strings.Contains(lower, "logic eval") {
		t.Fatalf("corridor group failed for a non-LogicSig reason: %v", err)
	}
}

func bestEffortSubmitCorridorCase(
	t *testing.T,
	testnet *harness.TestnetConfig,
	account corridorExecutionAccount,
	buildTxn func(types.SuggestedParams) types.Transaction,
	proof []byte,
) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Logf("cleanup: corridor LogicSig close skipped after panic: %v", r)
		}
	}()
	txn := buildTxn(mustSuggestedParams(t, testnet))
	rawGroup, txid := account.signGroup(t, txn, proof, nil)
	if _, err := testnet.Client.SendRawTransaction(rawGroup).Do(context.Background()); err != nil {
		t.Logf("cleanup: corridor LogicSig close submit failed: %v", err)
		return
	}
	if _, err := testnet.WaitForConfirmation(txid, 10); err != nil {
		t.Logf("cleanup: corridor LogicSig close confirmation failed: %v", err)
	}
}

// returnCorridorAsset transfers what a Corridor account holds of the shared test
// asset to a listed recipient. The account can't close out the asset, but the
// fixture's supply must end back with the funder.
func returnCorridorAsset(t *testing.T, testnet *harness.TestnetConfig, account corridorExecutionAccount, to string, proof []byte, assetID uint64) {
	t.Helper()
	info, err := testnet.Client.AccountInformation(account.address).Do(context.Background())
	if err != nil {
		t.Fatalf("read %s: %v", account.address, err)
	}
	var held uint64
	for _, holding := range info.Assets {
		if holding.AssetId == assetID {
			held = holding.Amount
		}
	}
	if held == 0 {
		return
	}
	txn := corridorAssetTransferTxn(t, mustSuggestedParams(t, testnet), account.address, to, held, assetID, "corridor-cleanup-asset")
	rawGroup, txid := account.signGroup(t, txn, proof, nil)
	submitCorridorGroupExpectSuccess(t, testnet, rawGroup, txid)
}

func bestEffortCloseRekeyedAccount(t *testing.T, testnet *harness.TestnetConfig, account, destination string, authPrivateKey stded25519.PrivateKey) {
	t.Helper()
	sp := mustSuggestedParams(t, testnet)
	txn := corridorPaymentTxn(t, sp, account, destination, 0, "corridor-cleanup-rekeyed")
	mustSetAddress(t, &txn.CloseRemainderTo, destination)
	_, signedBytes, err := signing.SignTransactionWithKey(authPrivateKey, txn)
	if err != nil {
		t.Logf("cleanup: failed to sign rekeyed corridor close: %v", err)
		return
	}
	txid, err := testnet.Client.SendRawTransaction(signedBytes).Do(context.Background())
	if err != nil {
		t.Logf("cleanup: rekeyed corridor close submit failed: %v", err)
		return
	}
	if _, err := testnet.WaitForConfirmation(txid, 10); err != nil {
		t.Logf("cleanup: rekeyed corridor close confirmation failed: %v", err)
	}
}

func randomFalconSeed(t *testing.T) []byte {
	t.Helper()
	seed := make([]byte, 64)
	if _, err := cryptorand.Read(seed); err != nil {
		t.Fatalf("failed to read Falcon seed randomness: %v", err)
	}
	return seed
}

func mustSuggestedParams(t *testing.T, testnet *harness.TestnetConfig) types.SuggestedParams {
	t.Helper()
	sp, err := testnet.GetSuggestedParams()
	if err != nil {
		t.Fatalf("failed to get suggested params: %v", err)
	}
	return sp
}

func mustSetAddress(t *testing.T, dst *types.Address, address string) {
	t.Helper()
	decoded, err := types.DecodeAddress(address)
	if err != nil {
		t.Fatalf("failed to decode address %s: %v", address, err)
	}
	*dst = decoded
}

func mustDecodeAddress(t *testing.T, address string) types.Address {
	t.Helper()
	addr, err := types.DecodeAddress(address)
	if err != nil {
		t.Fatalf("failed to decode address %s: %v", address, err)
	}
	return addr
}
