// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	leansignerops "github.com/aplane-algo/aplane/lsig/leansphincsbeta/signerops"
	slhsignerops "github.com/aplane-algo/aplane/lsig/slhdsa128s/signerops"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The cosigned flow carries a cosigned account's spends, its cosigned rekeys and
// its listed rekeys; no other path and no uncosigned account.
func TestValidateHostComponentPlanAdmitsOnlyCosignedPaths(t *testing.T) {
	metadata := boundedCosignerTestMetadata(t, bytes.Repeat([]byte{0x41}, hostmeta.DefaultCosignerPublicKeySize))
	request := signerapi.ComponentRequest{
		GroupBytesHex: []string{"TX00"},
		Targets:       []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: "ACCOUNT"}},
	}
	for _, path := range []hostPath{hostPathPureSpend, hostPathSpendingKeyRekey, hostPathListedRekey} {
		plan := &PlanResult{AllTxns: []types.Transaction{{}}, HostItems: []*hostPlanItem{{Path: path, Metadata: metadata}}}
		indices, err := validateHostComponentPlan(request, plan)
		if err != nil || len(indices) != 1 || indices[0] != 0 {
			t.Fatalf("validateHostComponentPlan(%s) = %v, %#v", path, err, indices)
		}
	}
	plan := &PlanResult{AllTxns: []types.Transaction{{}}, HostItems: []*hostPlanItem{{Path: "admin_rekey", Metadata: metadata}}}
	if _, err := validateHostComponentPlan(request, plan); err == nil {
		t.Fatal("validateHostComponentPlan(unknown path) error = nil")
	}
	plan.HostItems[0] = &hostPlanItem{Path: hostPathPureSpend, Metadata: testBoundedMetadata(t, hostmeta.RekeyRefused)}
	if _, err := validateHostComponentPlan(request, plan); err == nil {
		t.Fatal("validateHostComponentPlan(non-cosigner) error = nil")
	}
	// The cosigner's signature covers every transaction from a target's
	// sender, so each must be a target too.
	pair := signerapi.ComponentRequest{GroupBytesHex: []string{"TX00", "TX01"}, Targets: request.Targets,
		ContextualPositions: []signerapi.ComponentContextPosition{{TargetIndex: 1}}}
	pairPlan := &PlanResult{
		AllTxns:   []types.Transaction{{Header: types.Header{Sender: types.Address{5}}}, {Header: types.Header{Sender: types.Address{5}}}},
		HostItems: []*hostPlanItem{{Path: hostPathPureSpend, Metadata: metadata}, nil},
	}
	if _, err := validateHostComponentPlan(pair, pairPlan); err == nil || !strings.Contains(err.Message, "sign them all as targets here") {
		t.Fatalf("validateHostComponentPlan(a sender's other transaction left out) error = %v", err)
	}
	pairPlan.AllTxns[1].Sender = types.Address{6}
	if _, err := validateHostComponentPlan(pair, pairPlan); err != nil {
		t.Fatalf("validateHostComponentPlan(another sender's transaction) error = %v", err)
	}
	if !hostPathNeedsCosigner(metadata, hostPathPureSpend) || hostPathNeedsCosigner(metadata, hostPathSpendingKeyRekey) || hostPathNeedsCosigner(metadata, hostPathListedRekey) {
		t.Fatal("spend-only cosigner metadata disagreed with hostPathNeedsCosigner")
	}
	allCosigned := hostmeta.Clone(metadata)
	allCosigned.Rekey = hostmeta.RekeySpendingKey
	allCosigned.Cosigner.RequiredOn = []string{hostmeta.PathSpend, hostmeta.PathSpendingRekey}
	if !hostPathNeedsCosigner(allCosigned, hostPathPureSpend) || !hostPathNeedsCosigner(allCosigned, hostPathSpendingKeyRekey) || hostPathNeedsCosigner(allCosigned, hostPathListedRekey) {
		t.Fatal("spend+rekey cosigner metadata disagreed with hostPathNeedsCosigner")
	}
	rekeyOnly := hostmeta.Clone(allCosigned)
	rekeyOnly.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	if hostPathNeedsCosigner(rekeyOnly, hostPathPureSpend) || !hostPathNeedsCosigner(rekeyOnly, hostPathSpendingKeyRekey) || hostPathNeedsCosigner(rekeyOnly, hostPathListedRekey) {
		t.Fatal("rekey-only cosigner metadata disagreed with hostPathNeedsCosigner")
	}
}

func TestPrepareHostComponentRejectsNilSessionBeforePlanning(t *testing.T) {
	svc := &Service{Planner: &Planner{}, Approval: &ApprovalService{}, Executor: &Executor{}}
	_, err := svc.PrepareHostComponentWithContext(
		t.Context(),

		signerapi.ComponentRequest{},
		nil,
	)
	if err == nil || err.Kind != ErrorInternal || err.Message != "key session is nil" {
		t.Fatalf("PrepareHostComponentWithContext() error = %#v, want immediate nil-session rejection", err)
	}
}

func TestLoadHostKeyMaterialMapsExpectedErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		kind ErrorKind
	}{
		{name: "locked", err: keystore.ErrStoreLocked, kind: ErrorLocked},
		{name: "not found", err: keystore.ErrKeyNotFound, kind: ErrorBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, got := loadHostKeyMaterial(t.Context(), &componentKeyTestSession{err: test.err}, "ACCOUNT", "host account key")
			if got == nil || got.Kind != test.kind {
				t.Fatalf("loadHostKeyMaterial() error = %#v, want kind %s", got, test.kind)
			}
		})
	}
}

func TestUnifiedAssemblyRejectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := (&Service{}).AssembleWithContext(ctx, signerapi.AssemblyRequest{}, nil)
	if err == nil || err.Kind != ErrorUnavailable {
		t.Fatalf("AssembleWithContext() error = %#v, want canceled request", err)
	}
}

func TestHostAssemblyReceiptBindsRuntimeAndMetadata(t *testing.T) {
	metadata := boundedCosignerTestMetadata(t, bytes.Repeat([]byte{0x42}, hostmeta.DefaultCosignerPublicKeySize))
	var txID [32]byte
	copy(txID[:], bytes.Repeat([]byte{0x43}, 32))
	targets := func(preimage byte) []receiptTarget {
		return []receiptTarget{{index: 0, txID: txID, runtimeArgs: map[string][]byte{"preimage": {preimage}}}, {index: 2, txID: [32]byte{9}}}
	}
	first, err := hostAssemblyReceiptMessage("ACCOUNT", metadata, targets(1))
	if err != nil {
		t.Fatal(err)
	}
	changedRuntime, _ := hostAssemblyReceiptMessage("ACCOUNT", metadata, targets(2))
	if first == changedRuntime {
		t.Fatal("receipt did not bind runtime arguments")
	}
	changedMetadata := hostmeta.Clone(metadata)
	changedMetadata.Bounds.MaxFee = new(*changedMetadata.FeeCeiling() + 1)
	changedProfile, _ := hostAssemblyReceiptMessage("ACCOUNT", changedMetadata, targets(1))
	if first == changedProfile {
		t.Fatal("receipt did not bind durable metadata")
	}
	// It binds every target the account has, each at its position.
	moved := targets(1)
	moved[1].index = 3
	dropped := targets(1)[:1]
	for name, changed := range map[string][]receiptTarget{"a moved target": moved, "a dropped target": dropped} {
		if other, _ := hostAssemblyReceiptMessage("ACCOUNT", metadata, changed); other == first {
			t.Fatalf("receipt did not bind %s", name)
		}
	}
}

func TestAssembleHostTargetVerifiesBothAuthorities(t *testing.T) {
	spendingPublicKey, spendingPrivateKey := testFalconComponentKeypair(t, 0x44)
	cosignerPublicKey, cosignerPrivateKey := testFalconComponentKeypair(t, 0x45)
	bytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x44, 0x55}
	account := logicSigAddressForTest(t, bytecode)
	txn := paymentTransaction(t, account, types.Address{0x46}.String(), 7)
	txn.Fee = 1_000
	group, err := canonical.DecodeGroupHex([]string{txnutil.EncodeWithPrefixHex(txn)})
	if err != nil {
		t.Fatal(err)
	}
	metadata := boundedCosignerTestMetadata(t, cosignerPublicKey)
	baseSignature, err := signerops.New().Sign(spendingPrivateKey, group.Entries[0].TxID[:])
	if err != nil {
		t.Fatal(err)
	}
	receiptMessage, err := hostAssemblyReceiptMessage(account, metadata, []receiptTarget{{txID: group.Entries[0].TxID}})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := signerops.New().Sign(spendingPrivateKey, receiptMessage[:])
	if err != nil {
		t.Fatal(err)
	}
	cosignerMessage := message.Message(message.Binding(group.GroupID, group.Entries[0].TxID), group.Entries[0].Txn.Sender)
	cosignerSignature, err := signerops.New().Sign(cosignerPrivateKey, cosignerMessage[:])
	if err != nil {
		t.Fatal(err)
	}
	newKeyMaterial := func() *coresigning.KeyMaterial {
		return &coresigning.KeyMaterial{
			Type: "test.bounded-cosigner.v1", Category: keys.CategoryDSALsig,
			BaseKeyType: "aplane.falcon1024.v1", PublicKey: append([]byte(nil), spendingPublicKey...),
			Bytecode: append([]byte(nil), bytecode...), Host: hostmeta.Clone(metadata),
		}
	}
	target := signerapi.AssemblyTarget{
		TargetIndex: 0, AuthAddress: account,
		BaseSignatures:  []string{hex.EncodeToString(baseSignature)},
		AssemblyReceipt: hex.EncodeToString(receipt), CosignerSignature: hex.EncodeToString(cosignerSignature),
	}
	badReceipt := target
	badReceipt.AssemblyReceipt = hex.EncodeToString(cosignerSignature)
	if _, svcErr := assembleOne(context.Background(), badReceipt, group, &componentKeyTestSession{key: newKeyMaterial()}); svcErr == nil {
		t.Fatal("assembleOne(wrong receipt) error = nil")
	}
	badBase := target
	badBase.BaseSignatures = []string{hex.EncodeToString(cosignerSignature)}
	if _, svcErr := assembleOne(context.Background(), badBase, group, &componentKeyTestSession{key: newKeyMaterial()}); svcErr == nil {
		t.Fatal("assembleOne(wrong base signature) error = nil")
	}
	signedHex, svcErr := assembleOne(context.Background(), target, group, &componentKeyTestSession{key: newKeyMaterial()})
	if svcErr != nil {
		t.Fatalf("assembleOne() error = %v", svcErr)
	}
	signedBytes, err := hex.DecodeString(signedHex)
	if err != nil {
		t.Fatal(err)
	}
	var signed types.SignedTxn
	if err := msgpack.Decode(signedBytes, &signed); err != nil {
		t.Fatal(err)
	}
	if len(signed.Lsig.Args) != 2 || !bytes.Equal(signed.Lsig.Args[0], baseSignature) || !bytes.Equal(signed.Lsig.Args[1], cosignerSignature) {
		t.Fatalf("assembled args = %#v", signed.Lsig.Args)
	}
}

// A base whose signature spans three slots, SLH-DSA-SHA2-128s or leanSPHINCS,
// assembles too: the base signature in its three slots and the receipt, a raw
// signature, in the same encoding.
func TestAssembleHostTargetVerifiesAThreeSlotBase(t *testing.T) {
	slh, lean := slhsignerops.New(), leansignerops.New()
	for _, base := range []struct {
		keyType      string
		seedSize     int
		keypair      func(seed []byte) ([]byte, []byte, error)
		sign         func(privateKey, message []byte) ([]byte, error)
		construction sigconstruction.Construction
	}{
		{"aplane.slhdsa128s.v1", 48, slh.GenerateKeypair, slh.Sign, sigconstruction.SLHDSASHA2128s()},
		{"aplane.leansphincs-beta.v1", 32, lean.GenerateKeypair, lean.Sign, sigconstruction.LeanSPHINCSKeccakBeta1()},
	} {
		t.Run(base.keyType, func(t *testing.T) {
			checkAssembleThreeSlotBase(t, base.keyType, base.construction, base.sign, func() ([]byte, []byte, error) {
				return base.keypair(bytes.Repeat([]byte{0x47}, base.seedSize))
			})
		})
	}
}

func checkAssembleThreeSlotBase(t *testing.T, keyType string, construction sigconstruction.Construction, signWith func(privateKey, message []byte) ([]byte, error), keypair func() ([]byte, []byte, error)) {
	spendingPublicKey, spendingPrivateKey, err := keypair()
	if err != nil {
		t.Fatal(err)
	}
	cosignerPublicKey, cosignerPrivateKey := testFalconComponentKeypair(t, 0x48)
	bytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x44, 0x56}
	account := logicSigAddressForTest(t, bytecode)
	txn := paymentTransaction(t, account, types.Address{0x49}.String(), 7)
	txn.Fee = 1_000
	group, err := canonical.DecodeGroupHex([]string{txnutil.EncodeWithPrefixHex(txn)})
	if err != nil {
		t.Fatal(err)
	}
	metadata := boundedCosignerTestMetadata(t, cosignerPublicKey)
	layout := construction.Layout()
	metadata.BaseSignatureArgLayout = hostmeta.SignatureArgLayout{Count: layout.Count(), MaxSizes: layout.MaxSizes()}
	metadata.ArgumentLayout = hostmeta.BaseArgumentLayout(metadata.BaseSignatureArgLayout)
	cosignerSlot := len(metadata.ArgumentLayout)
	metadata.ArgumentLayout = append(metadata.ArgumentLayout, hostmeta.ArgumentSlot{
		Index: cosignerSlot, Name: hostmeta.CosignerSignatureSlot, Source: hostmeta.ArgSourceCosigner, MaxSize: hostmeta.DefaultCosignerSignatureMaxSize,
		Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgForbidden},
	})
	if err := metadata.Validate(); err != nil {
		t.Fatalf("test metadata invalid: %v", err)
	}
	sign := func(message []byte) []byte {
		signature, err := signWith(spendingPrivateKey, message)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	txID := group.Entries[0].TxID
	baseSignature := sign(txID[:])
	baseSlots, err := construction.PackSignature(baseSignature)
	if err != nil {
		t.Fatal(err)
	}
	receiptMessage, err := hostAssemblyReceiptMessage(account, metadata, []receiptTarget{{txID: txID}})
	if err != nil {
		t.Fatal(err)
	}
	receipt := sign(receiptMessage[:])
	cosignerMessage := message.Message(message.Binding(group.GroupID, txID), group.Entries[0].Txn.Sender)
	cosignerSignature, err := signerops.New().Sign(cosignerPrivateKey, cosignerMessage[:])
	if err != nil {
		t.Fatal(err)
	}
	newKeyMaterial := func() *coresigning.KeyMaterial {
		return &coresigning.KeyMaterial{
			Type: keyType, Category: keys.CategoryDSALsig,
			BaseKeyType: keyType, PublicKey: append([]byte(nil), spendingPublicKey...),
			Bytecode: append([]byte(nil), bytecode...), Host: hostmeta.Clone(metadata),
		}
	}
	target := signerapi.AssemblyTarget{
		TargetIndex: 0, AuthAddress: account,
		AssemblyReceipt: hex.EncodeToString(receipt), CosignerSignature: hex.EncodeToString(cosignerSignature),
	}
	for _, slot := range baseSlots {
		target.BaseSignatures = append(target.BaseSignatures, hex.EncodeToString(slot))
	}
	assemble := func(target signerapi.AssemblyTarget) (string, *ServiceError) {
		return assembleOne(context.Background(), target, group, &componentKeyTestSession{key: newKeyMaterial()})
	}
	badReceipt := target
	badReceipt.AssemblyReceipt = hex.EncodeToString(baseSignature)
	if _, svcErr := assemble(badReceipt); svcErr == nil {
		t.Fatal("assembleOne(a receipt over another message) error = nil")
	}
	oneSlot := target
	oneSlot.BaseSignatures = []string{hex.EncodeToString(baseSignature)}
	if _, svcErr := assemble(oneSlot); svcErr == nil {
		t.Fatal("assembleOne(the base signature in one slot) error = nil")
	}
	signedHex, svcErr := assemble(target)
	if svcErr != nil {
		t.Fatalf("assembleOne() error = %v", svcErr)
	}
	signedBytes, err := hex.DecodeString(signedHex)
	if err != nil {
		t.Fatal(err)
	}
	var signed types.SignedTxn
	if err := msgpack.Decode(signedBytes, &signed); err != nil {
		t.Fatal(err)
	}
	if len(signed.Lsig.Args) != 4 || !bytes.Equal(bytes.Join(signed.Lsig.Args[:3], nil), baseSignature) || !bytes.Equal(signed.Lsig.Args[3], cosignerSignature) {
		t.Fatalf("assembled %d args", len(signed.Lsig.Args))
	}
}

// Assembly decides whether the cosigner signs from the canonical transaction and
// the stored contract, not from the client: a cosigned rekey and a spend need the
// cosigner's signature, and a listed rekey refuses one.
func TestAssembleHostTargetFollowsThePathForTheCosigner(t *testing.T) {
	spendingPublicKey, spendingPrivateKey := testFalconComponentKeypair(t, 0x54)
	cosignerPublicKey, cosignerPrivateKey := testFalconComponentKeypair(t, 0x55)
	bytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x44, 0x56}
	account := logicSigAddressForTest(t, bytecode)
	listedTarget, otherTarget := types.Address{0x61}, types.Address{0x62}

	cosignedRekey := boundedCosignerTestMetadata(t, cosignerPublicKey)
	cosignedRekey.Rekey = hostmeta.RekeySpendingKey
	cosignedRekey.Cosigner.RequiredOn = hostmeta.CosignerRequiredOn(hostmeta.RekeySpendingKey)
	cosignedRekey.ArgumentLayout[1].Paths = hostmeta.CosignerSlotPaths(cosignedRekey.Cosigner)

	// Only these on a cosigned account: the list proof sits between the base and
	// cosigner slots, and the root comes from the spending private key.
	list, err := rekeylist.FromSpendingKey(spendingPrivateKey, []types.Address{listedTarget})
	if err != nil {
		t.Fatal(err)
	}
	root := list.Root()
	list.Zero()
	onlyThese := boundedCosignerTestMetadata(t, cosignerPublicKey)
	onlyThese.Bounds.SpendEffects = []string{hostmeta.SpendEffectAxfer}
	onlyThese.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth, RootHex: hex.EncodeToString(root[:])}
	onlyThese.DerivedArgs = []hostmeta.DerivedArg{{Name: "rekey_list_proof", Kind: hostmeta.DerivedArgRekeyListProof, Parameter: hostmeta.RekeyListEntriesParameter, MaxSize: rekeylist.ProofSize}}
	cosignerSlot := onlyThese.ArgumentLayout[1]
	cosignerSlot.Index = 2
	onlyThese.ArgumentLayout = []hostmeta.ArgumentSlot{onlyThese.ArgumentLayout[0], {
		Index: 1, Name: "rekey_list_proof", Source: hostmeta.ArgSourceDerived, MaxSize: rekeylist.ProofSize,
		Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgForbidden, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgRequired},
	}, cosignerSlot}
	if err := onlyThese.Validate(); err != nil {
		t.Fatal(err)
	}

	// Rekey-only cosigning: spending_key rekey requires the cosigner, spends do not.
	rekeyOnly := hostmeta.Clone(cosignedRekey)
	rekeyOnly.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	rekeyOnly.ArgumentLayout[1].Paths = hostmeta.CosignerSlotPaths(rekeyOnly.Cosigner)
	if err := rekeyOnly.Validate(); err != nil {
		t.Fatal(err)
	}

	// Plus-cosigned with rekey-only cosigning: spend alone, listed rekey with proof
	// alone, unlisted rekey with cosigner.
	plusRekeyOnly := hostmeta.Clone(onlyThese)
	plusRekeyOnly.Bounds.SpendEffects = []string{hostmeta.SpendEffectPay}
	plusRekeyOnly.Rekey = hostmeta.RekeySpendingKey
	plusRekeyOnly.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	plusRekeyOnly.ArgumentLayout[2].Paths = hostmeta.CosignerSlotPaths(plusRekeyOnly.Cosigner)
	if err := plusRekeyOnly.Validate(); err != nil {
		t.Fatal(err)
	}

	payment := func(receiver string, amount uint64) types.Transaction {
		txn := paymentTransaction(t, account, receiver, amount)
		txn.Fee = 1_000
		return txn
	}
	rekey := func(to types.Address) types.Transaction {
		txn := payment(account, 0)
		txn.RekeyTo = to
		return txn
	}
	for _, test := range []struct {
		name     string
		metadata *hostmeta.Metadata
		txn      types.Transaction
		cosigner bool
		want     string
		args     int
	}{
		{"a cosigned rekey with the cosigner", cosignedRekey, rekey(otherTarget), true, "", 2},
		{"a cosigned rekey without the cosigner", cosignedRekey, rekey(otherTarget), false, "needs a cosigner_signature on spending_rekey", 0},
		{"a spend without the cosigner", cosignedRekey, payment(otherTarget.String(), 7), false, "needs a cosigner_signature on spend", 0},
		{"a listed rekey alone", onlyThese, rekey(listedTarget), false, "", 2},
		{"a listed rekey with the cosigner", onlyThese, rekey(listedTarget), true, "takes no cosigner_signature", 0},
		{"an unlisted rekey", onlyThese, rekey(otherTarget), false, "not on this account's rekey-to list", 0},
		{"rekey-only spend alone", rekeyOnly, payment(otherTarget.String(), 7), false, "", 1},
		{"rekey-only spend with cosigner", rekeyOnly, payment(otherTarget.String(), 7), true, "takes no cosigner_signature on spend", 0},
		{"rekey-only rekey without cosigner", rekeyOnly, rekey(otherTarget), false, "needs a cosigner_signature on spending_rekey", 0},
		{"rekey-only rekey with cosigner", rekeyOnly, rekey(otherTarget), true, "", 2},
		{"plus-cosigned rekey-only spend alone", plusRekeyOnly, payment(otherTarget.String(), 7), false, "", 1},
		{"plus-cosigned rekey-only listed rekey alone", plusRekeyOnly, rekey(listedTarget), false, "", 2},
		{"plus-cosigned rekey-only listed rekey with cosigner", plusRekeyOnly, rekey(listedTarget), true, "takes no cosigner_signature on listed_rekey", 0},
		{"plus-cosigned rekey-only unlisted rekey without cosigner", plusRekeyOnly, rekey(otherTarget), false, "needs a cosigner_signature on spending_rekey", 0},
		{"plus-cosigned rekey-only unlisted rekey with cosigner", plusRekeyOnly, rekey(otherTarget), true, "", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			group, err := canonical.DecodeGroupHex([]string{txnutil.EncodeWithPrefixHex(test.txn)})
			if err != nil {
				t.Fatal(err)
			}
			txID := group.Entries[0].TxID
			sign := func(key, message []byte) string {
				signature, err := signerops.New().Sign(key, message)
				if err != nil {
					t.Fatal(err)
				}
				return hex.EncodeToString(signature)
			}
			receiptMessage, err := hostAssemblyReceiptMessage(account, test.metadata, []receiptTarget{{txID: txID}})
			if err != nil {
				t.Fatal(err)
			}
			target := signerapi.AssemblyTarget{
				TargetIndex: 0, AuthAddress: account,
				BaseSignatures: []string{sign(spendingPrivateKey, txID[:])}, AssemblyReceipt: sign(spendingPrivateKey, receiptMessage[:]),
			}
			if test.cosigner {
				cosignerMessage := message.Message(message.Binding(group.GroupID, txID), group.Entries[0].Txn.Sender)
				target.CosignerSignature = sign(cosignerPrivateKey, cosignerMessage[:])
			}
			keyMaterial := &coresigning.KeyMaterial{
				Type: "test.bounded-cosigner.v1", Category: keys.CategoryDSALsig,
				BaseKeyType: "aplane.falcon1024.v1", PublicKey: append([]byte(nil), spendingPublicKey...),
				Value:    &coresigning.LsigKeyMaterial{PrivateKey: append([]byte(nil), spendingPrivateKey...)},
				Bytecode: append([]byte(nil), bytecode...), Host: hostmeta.Clone(test.metadata),
				Parameters: map[string]string{hostmeta.RekeyListEntriesParameter: listedTarget.String()},
			}
			signedHex, svcErr := assembleOne(context.Background(), target, group, &componentKeyTestSession{key: keyMaterial})
			if test.want != "" {
				if svcErr == nil || !strings.Contains(svcErr.Message, test.want) {
					t.Fatalf("assembleOne() error = %v, want %q", svcErr, test.want)
				}
				return
			}
			if svcErr != nil {
				t.Fatalf("assembleOne() error = %v", svcErr)
			}
			signedBytes, err := hex.DecodeString(signedHex)
			if err != nil {
				t.Fatal(err)
			}
			var signed types.SignedTxn
			if err := msgpack.Decode(signedBytes, &signed); err != nil {
				t.Fatal(err)
			}
			if len(signed.Lsig.Args) != test.args {
				t.Fatalf("assembled %d args, want %d", len(signed.Lsig.Args), test.args)
			}
			if test.metadata == onlyThese && len(signed.Lsig.Args[1]) != rekeylist.ProofSize {
				t.Fatalf("the listed rekey's second argument is %d bytes, want the list proof", len(signed.Lsig.Args[1]))
			}
		})
	}
}

func boundedCosignerTestMetadata(t *testing.T, cosignerPublicKey []byte) *hostmeta.Metadata {
	t.Helper()
	componentKeyID, err := witness.ID(witness.Falcon1024V1, cosignerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	metadata := &hostmeta.Metadata{
		Contract:               hostmeta.BoundedContract,
		BaseSignatureArgLayout: hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{hostmeta.DefaultCosignerSignatureMaxSize}},
		Bounds:                 &hostmeta.Bounds{SpendEffects: []string{hostmeta.SpendEffectPay}, MaxFee: new(uint64(10_000)), Layer3Policy: hostmeta.Layer3PolicyCustom},
		Rekey:                  hostmeta.RekeyRefused,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV2, ComponentKeyType: witness.Falcon1024V1,
			PublicKeyHex: hex.EncodeToString(cosignerPublicKey), ComponentKeyID: componentKeyID,
			SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
		},
		ArgumentLayout: []hostmeta.ArgumentSlot{
			{Index: 0, Name: "base_signature_0", Source: hostmeta.ArgSourceBaseSignature, MaxSize: hostmeta.DefaultCosignerSignatureMaxSize, Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgRequired, ListedRekey: hostmeta.ArgRequired}},
			{Index: 1, Name: hostmeta.CosignerSignatureSlot, Source: hostmeta.ArgSourceCosigner, MaxSize: hostmeta.DefaultCosignerSignatureMaxSize, Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgForbidden}},
		},
	}
	if err := metadata.Validate(); err != nil {
		t.Fatalf("test metadata invalid: %v", err)
	}
	return metadata
}

// The bounded cosigner flow is reviewed for Falcon spending only. A valid signature on
// any other base stays refused at the point it always was, because resolving the base
// alone would let Ed25519 through to a ceremony it can't finish.
func TestHostSpendingProofRequiresSupportedConstruction(t *testing.T) {
	seed := make([]byte, 48)
	seed[0] = 1
	falconPublicKey, falconPrivateKey, err := signerops.New().GenerateKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	message := bytes.Repeat([]byte{5}, 32)
	falconSignature, err := signerops.New().Sign(falconPrivateKey, message)
	if err != nil {
		t.Fatal(err)
	}
	edPublicKey, edPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSignature := ed25519.Sign(edPrivateKey, message)
	slhPublicKey, slhPrivateKey, err := slhsignerops.New().GenerateKeypair(bytes.Repeat([]byte{7}, 48))
	if err != nil {
		t.Fatal(err)
	}
	slhSignature, err := slhsignerops.New().Sign(slhPrivateKey, message)
	if err != nil {
		t.Fatal(err)
	}
	slhProof, err := sigconstruction.SLHDSASHA2128s().PackSignature(slhSignature)
	if err != nil {
		t.Fatal(err)
	}
	slhLayout := layoutOf(sigconstruction.SLHDSASHA2128s())
	leanPublicKey, leanPrivateKey, err := leansignerops.New().GenerateKeypair(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	leanSignature, err := leansignerops.New().Sign(leanPrivateKey, message)
	if err != nil {
		t.Fatal(err)
	}
	leanProof, err := sigconstruction.LeanSPHINCSKeccakBeta1().PackSignature(leanSignature)
	if err != nil {
		t.Fatal(err)
	}
	leanLayout := layoutOf(sigconstruction.LeanSPHINCSKeccakBeta1())

	for name, workflow := range map[string]hostSigningWorkflow{
		"cosigner": hostWorkflowCosigner,
	} {
		t.Run(name, func(t *testing.T) {
			falconLayout := layoutOf(sigconstruction.Falcon1024())
			for label, test := range map[string]struct {
				base      string
				contract  string
				layout    hostmeta.SignatureArgLayout
				publicKey []byte
				message   []byte
				proof     [][]byte
				want      bool
			}{
				"Falcon":          {"aplane.falcon1024.v1", hostmeta.BoundedContract, falconLayout, falconPublicKey, message, [][]byte{falconSignature}, true},
				"wrong message":   {"aplane.falcon1024.v1", hostmeta.BoundedContract, falconLayout, falconPublicKey, []byte("other"), [][]byte{falconSignature}, false},
				"no proof":        {"aplane.falcon1024.v1", hostmeta.BoundedContract, falconLayout, falconPublicKey, message, nil, false},
				"two proof slots": {"aplane.falcon1024.v1", hostmeta.BoundedContract, falconLayout, falconPublicKey, message, [][]byte{falconSignature, falconSignature}, false},
				// A bounded host is cosigned on either base too (phase 6.5).
				"valid on Ed25519":       {"aplane.ed25519.v1", hostmeta.BoundedContract, layoutOf(sigconstruction.Ed25519()), edPublicKey, message, [][]byte{edSignature}, true},
				"Ed25519, wrong message": {"aplane.ed25519.v1", hostmeta.BoundedContract, layoutOf(sigconstruction.Ed25519()), edPublicKey, []byte("other"), [][]byte{edSignature}, false},
				// A plain host is cosigned on either base.
				"plain host on Falcon":      {"aplane.falcon1024.v1", hostmeta.PlainContract, falconLayout, falconPublicKey, message, [][]byte{falconSignature}, true},
				"plain host on Ed25519":     {"aplane.ed25519.v1", hostmeta.PlainContract, layoutOf(sigconstruction.Ed25519()), edPublicKey, message, [][]byte{edSignature}, true},
				"plain host, wrong message": {"aplane.ed25519.v1", hostmeta.PlainContract, layoutOf(sigconstruction.Ed25519()), edPublicKey, []byte("other"), [][]byte{edSignature}, false},
				// The SLH-DSA-SHA2-128s host under both contracts, over its three slots.
				"valid on SLH-DSA":       {"aplane.slhdsa128s.v1", hostmeta.BoundedContract, slhLayout, slhPublicKey, message, slhProof, true},
				"plain host on SLH-DSA":  {"aplane.slhdsa128s.v1", hostmeta.PlainContract, slhLayout, slhPublicKey, message, slhProof, true},
				"SLH-DSA, wrong message": {"aplane.slhdsa128s.v1", hostmeta.PlainContract, slhLayout, slhPublicKey, []byte("other"), slhProof, false},
				"SLH-DSA, one slot":      {"aplane.slhdsa128s.v1", hostmeta.BoundedContract, slhLayout, slhPublicKey, message, [][]byte{slhSignature}, false},
				"SLH-DSA, stored as one": {"aplane.slhdsa128s.v1", hostmeta.BoundedContract, hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{7856}}, slhPublicKey, message, [][]byte{slhSignature}, false},
				// The leanSPHINCS host likewise, over its own three slots.
				"valid on leanSPHINCS":          {"aplane.leansphincs-beta.v1", hostmeta.BoundedContract, leanLayout, leanPublicKey, message, leanProof, true},
				"plain host on leanSPHINCS":     {"aplane.leansphincs-beta.v1", hostmeta.PlainContract, leanLayout, leanPublicKey, message, leanProof, true},
				"leanSPHINCS, wrong message":    {"aplane.leansphincs-beta.v1", hostmeta.PlainContract, leanLayout, leanPublicKey, bytes.Repeat([]byte{6}, 32), leanProof, false},
				"leanSPHINCS, SLH-DSA's layout": {"aplane.leansphincs-beta.v1", hostmeta.BoundedContract, slhLayout, leanPublicKey, message, leanProof, false},
				"SLH-DSA, leanSPHINCS's proof":  {"aplane.slhdsa128s.v1", hostmeta.BoundedContract, slhLayout, slhPublicKey, message, leanProof, false},
				"unknown contract":              {"aplane.falcon1024.v1", "bounded-unknown", falconLayout, falconPublicKey, message, [][]byte{falconSignature}, false},
				"witness as a base":             {witness.Falcon1024V1, hostmeta.BoundedContract, falconLayout, falconPublicKey, message, [][]byte{falconSignature}, false},
				// Stored metadata that disagrees with the construction is refused, even
				// with a valid signature, rather than trusted on either side.
				"stored max size differs":   {"aplane.falcon1024.v1", hostmeta.BoundedContract, hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{1280}}, falconPublicKey, message, [][]byte{falconSignature}, false},
				"stored slot count differs": {"aplane.falcon1024.v1", hostmeta.BoundedContract, hostmeta.SignatureArgLayout{Count: 2, MaxSizes: []int{1423, 1423}}, falconPublicKey, message, [][]byte{falconSignature}, false},
				"no stored layout":          {"aplane.falcon1024.v1", hostmeta.BoundedContract, hostmeta.SignatureArgLayout{}, falconPublicKey, message, [][]byte{falconSignature}, false},
			} {
				keyMaterial := &coresigning.KeyMaterial{BaseKeyType: test.base, PublicKey: test.publicKey, Host: &hostmeta.Metadata{Contract: test.contract, BaseSignatureArgLayout: test.layout}}
				if got := hostSpendingProofVerifies(keyMaterial, workflow, test.message, test.proof...); got != test.want {
					t.Errorf("%s: hostSpendingProofVerifies() = %v, want %v", label, got, test.want)
				}
			}
		})
	}
}

func TestCosignerAssemblySignatureRequiresAWitnessKeyType(t *testing.T) {
	seed := make([]byte, 48)
	seed[0] = 2
	publicKey, privateKey, err := signerops.New().GenerateKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("message")
	signature, err := signerops.New().Sign(privateKey, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCosignerAssemblySignature(witness.Falcon1024V1, publicKey, message, signature); err != nil {
		t.Fatalf("verifyCosignerAssemblySignature() error = %v", err)
	}
	err = verifyCosignerAssemblySignature("aplane.falcon1024.v1", publicKey, message, signature)
	if err == nil || !strings.Contains(err.Error(), "is not a cosigner key type") {
		t.Fatalf("spending key type: error = %v", err)
	}
}

// layoutOf is the durable layout generation writes for a construction.
func layoutOf(construction sigconstruction.Construction) hostmeta.SignatureArgLayout {
	layout := construction.Layout()
	return hostmeta.SignatureArgLayout{Count: layout.Count(), MaxSizes: layout.MaxSizes()}
}

func TestHostPathNeedsCosignerFailsClosedOnUnmappedPath(t *testing.T) {
	cosignerPub, _ := testFalconComponentKeypair(t, 0x71)
	cosigned := boundedCosignerTestMetadata(t, cosignerPub)
	uncosigned := &hostmeta.Metadata{Contract: hostmeta.PlainContract}
	if !hostPathNeedsCosigner(cosigned, hostPath("future_path")) {
		t.Fatal("hostPathNeedsCosigner(cosigned, unmapped) = false, want true (fail closed)")
	}
	if hostPathNeedsCosigner(uncosigned, hostPath("future_path")) {
		t.Fatal("hostPathNeedsCosigner(uncosigned, unmapped) = true, want false")
	}
	if hostPathNeedsCosigner(nil, hostPath("future_path")) {
		t.Fatal("hostPathNeedsCosigner(nil, unmapped) = true, want false")
	}
}

func TestBoundedCosignerRequiredEmitsContractedCode(t *testing.T) {
	err := cosignerRequired()
	if err.Code() != signerapi.ErrCodeCosignerRequired {
		t.Fatalf("Code() = %q, want %q", err.Code(), signerapi.ErrCodeCosignerRequired)
	}
	if err.HTTPStatus() != 400 {
		t.Fatalf("HTTPStatus() = %d, want 400", err.HTTPStatus())
	}
}

// A plain host's spends carry what the dedicated cosigned account's did: a close,
// an app call, any type. Assembly takes each down the spend path, with both
// signatures, and the program, not the client, decides that.
func TestAssembleHostTargetCarriesPlainHostSpends(t *testing.T) {
	spendingPublicKey, spendingPrivateKey := testFalconComponentKeypair(t, 0x64)
	cosignerPublicKey, cosignerPrivateKey := testFalconComponentKeypair(t, 0x65)
	bytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x44, 0x57}
	account := logicSigAddressForTest(t, bytecode)
	metadata := boundedCosignerTestMetadata(t, cosignerPublicKey)
	metadata.Contract, metadata.Bounds = hostmeta.PlainContract, nil
	if err := metadata.Validate(); err != nil {
		t.Fatal(err)
	}

	closing := paymentTransaction(t, account, types.Address{0x66}.String(), 7)
	closing.CloseRemainderTo, closing.Fee = types.Address{0x66}, 50_000
	sender, err := types.DecodeAddress(account)
	if err != nil {
		t.Fatal(err)
	}
	appCall := types.Transaction{Type: types.ApplicationCallTx}
	appCall.Sender, appCall.ApplicationID, appCall.Fee = sender, 7, 1_000
	appCall.FirstValid, appCall.LastValid, appCall.GenesisHash = closing.FirstValid, closing.LastValid, closing.GenesisHash

	for name, txn := range map[string]types.Transaction{"close": closing, "app call": appCall} {
		t.Run(name, func(t *testing.T) {
			group, err := canonical.DecodeGroupHex([]string{txnutil.EncodeWithPrefixHex(txn)})
			if err != nil {
				t.Fatal(err)
			}
			txID := group.Entries[0].TxID
			baseSignature, err := signerops.New().Sign(spendingPrivateKey, txID[:])
			if err != nil {
				t.Fatal(err)
			}
			receiptMessage, err := hostAssemblyReceiptMessage(account, metadata, []receiptTarget{{txID: txID}})
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := signerops.New().Sign(spendingPrivateKey, receiptMessage[:])
			if err != nil {
				t.Fatal(err)
			}
			cosignerMessage := message.Message(message.Binding(group.GroupID, txID), group.Entries[0].Txn.Sender)
			cosignerSignature, err := signerops.New().Sign(cosignerPrivateKey, cosignerMessage[:])
			if err != nil {
				t.Fatal(err)
			}
			keyMaterial := func() *coresigning.KeyMaterial {
				return &coresigning.KeyMaterial{
					Type: "aplane.falcon1024.v1", Category: keys.CategoryDSALsig,
					BaseKeyType: "aplane.falcon1024.v1", PublicKey: append([]byte(nil), spendingPublicKey...),
					Bytecode: append([]byte(nil), bytecode...), Host: hostmeta.Clone(metadata),
				}
			}
			target := signerapi.AssemblyTarget{
				TargetIndex: 0, AuthAddress: account,
				BaseSignatures:  []string{hex.EncodeToString(baseSignature)},
				AssemblyReceipt: hex.EncodeToString(receipt), CosignerSignature: hex.EncodeToString(cosignerSignature),
			}
			signedHex, svcErr := assembleOne(context.Background(), target, group, &componentKeyTestSession{key: keyMaterial()})
			if svcErr != nil {
				t.Fatalf("assembleOne() error = %v", svcErr)
			}
			signedBytes, err := hex.DecodeString(signedHex)
			if err != nil {
				t.Fatal(err)
			}
			var signed types.SignedTxn
			if err := msgpack.Decode(signedBytes, &signed); err != nil {
				t.Fatal(err)
			}
			if len(signed.Lsig.Args) != 2 || !bytes.Equal(signed.Lsig.Args[1], cosignerSignature) {
				t.Fatalf("assembled args = %#v", signed.Lsig.Args)
			}
			// Without the cosigner's signature the spend is refused.
			missing := target
			missing.CosignerSignature = ""
			if _, svcErr := assembleOne(context.Background(), missing, group, &componentKeyTestSession{key: keyMaterial()}); svcErr == nil {
				t.Fatal("assembleOne() without the cosigner signature succeeded")
			}
		})
	}
}

// A2: plain /sign refuses any plan with a host target whose path requires the
// cosigner (in host.cosigner.required_on), and signs paths outside required_on
// (rekey-only spends, listed rekeys, and accounts without a cosigner).
func TestPlainSignRefusesCosignedPaths(t *testing.T) {
	cosignerKey := bytes.Repeat([]byte{0x47}, hostmeta.DefaultCosignerPublicKeySize)
	bounded := boundedCosignerTestMetadata(t, cosignerKey)
	corridor := hostmeta.Clone(bounded)
	corridor.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth, RootHex: strings.Repeat("aa", 32)}
	corridor.DerivedArgs = []hostmeta.DerivedArg{{Name: "rekey_list_proof", Kind: hostmeta.DerivedArgRekeyListProof, Parameter: hostmeta.RekeyListEntriesParameter, MaxSize: rekeylist.ProofSize}}
	cosignerSlot := corridor.ArgumentLayout[1]
	cosignerSlot.Index = 2
	corridor.ArgumentLayout = []hostmeta.ArgumentSlot{corridor.ArgumentLayout[0], {
		Index: 1, Name: "rekey_list_proof", Source: hostmeta.ArgSourceDerived, MaxSize: rekeylist.ProofSize,
		Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgForbidden, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgRequired},
	}, cosignerSlot}
	plain := hostmeta.Clone(bounded)
	plain.Contract, plain.Bounds = hostmeta.PlainContract, nil
	rekeyOnly := hostmeta.Clone(bounded)
	rekeyOnly.Rekey = hostmeta.RekeySpendingKey
	rekeyOnly.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	rekeyOnly.ArgumentLayout[1].Paths = hostmeta.CosignerSlotPaths(rekeyOnly.Cosigner)
	rekeyOnlyPlain := hostmeta.Clone(rekeyOnly)
	rekeyOnlyPlain.Contract, rekeyOnlyPlain.Bounds = hostmeta.PlainContract, nil
	uncosigned := hostmeta.Clone(plain)
	uncosigned.Cosigner = nil
	for name, test := range map[string]struct {
		metadata *hostmeta.Metadata
		path     hostPath
		refused  bool
	}{
		"spend-cosigned bounded spend":         {bounded, hostPathPureSpend, true},
		"spend-cosigned plain spend":           {plain, hostPathPureSpend, true},
		"spend-cosigned Corridor listed rekey": {corridor, hostPathListedRekey, false},
		"rekey-only bounded spend":             {rekeyOnly, hostPathPureSpend, false},
		"rekey-only plain spend":               {rekeyOnlyPlain, hostPathPureSpend, false},
		"rekey-only bounded spending rekey":    {rekeyOnly, hostPathSpendingKeyRekey, true},
		"rekey-only plain spending rekey":      {rekeyOnlyPlain, hostPathSpendingKeyRekey, true},
		"rekey-only listed rekey":              {rekeyOnly, hostPathListedRekey, false},
		"plain host without a cosigner":        {uncosigned, hostPathPureSpend, false},
	} {
		plan := &PlanResult{HostItems: []*hostPlanItem{nil, {Metadata: test.metadata, Path: test.path}}}
		if got := planHasCosignedHostTarget(plan); got != test.refused {
			t.Fatalf("%s: planHasCosignedHostTarget() = %v, want %v", name, got, test.refused)
		}
	}
	if err := cosignerRequired(); err.Code() != signerapi.ErrCodeCosignerRequired {
		t.Fatalf("refusal code = %q", err.Code())
	}
}

// A2 end-to-end: SignGroupWithContext refuses a cosigned path with
// cosigner_required before policy approval or key use, while admitting
// uncosigned paths (rekey-only spend, Corridor listed rekey) through approval.
func TestSignGroupWithContextRefusesCosignedPathBeforeApproval(t *testing.T) {
	cosignerKey := bytes.Repeat([]byte{0x47}, hostmeta.DefaultCosignerPublicKeySize)
	bytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x44, 0x56}
	corridorAddr := logicSigAddressForTest(t, bytecode)
	rekeyOnlyBytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x44, 0x57}
	rekeyOnlyAddr := logicSigAddressForTest(t, rekeyOnlyBytecode)
	listedTarget := types.Address{0x72}
	unlistedTarget := types.Address{0x73}
	recipient := types.Address{0x74}

	corridorMeta := boundedCosignerTestMetadata(t, cosignerKey)
	corridorMeta.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth, RootHex: strings.Repeat("aa", 32)}
	corridorMeta.DerivedArgs = []hostmeta.DerivedArg{{Name: "rekey_list_proof", Kind: hostmeta.DerivedArgRekeyListProof, Parameter: hostmeta.RekeyListEntriesParameter, MaxSize: rekeylist.ProofSize}}
	cosignerSlot := corridorMeta.ArgumentLayout[1]
	cosignerSlot.Index = 2
	corridorMeta.ArgumentLayout = []hostmeta.ArgumentSlot{corridorMeta.ArgumentLayout[0], {
		Index: 1, Name: "rekey_list_proof", Source: hostmeta.ArgSourceDerived, MaxSize: rekeylist.ProofSize,
		Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgForbidden, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgRequired},
	}, cosignerSlot}
	if err := corridorMeta.Validate(); err != nil {
		t.Fatal(err)
	}

	rekeyOnlyMeta := boundedCosignerTestMetadata(t, cosignerKey)
	rekeyOnlyMeta.Rekey = hostmeta.RekeySpendingKey
	rekeyOnlyMeta.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	rekeyOnlyMeta.ArgumentLayout[1].Paths = hostmeta.CosignerSlotPaths(rekeyOnlyMeta.Cosigner)
	if err := rekeyOnlyMeta.Validate(); err != nil {
		t.Fatal(err)
	}

	const keyType = "aplane.falcon1024.v1"
	spendingPubHex := hex.EncodeToString(bytes.Repeat([]byte{0x46}, hostmeta.DefaultCosignerPublicKeySize))
	profile := &lsigresource.Profile{
		ProgramBytes:  3_000,
		Spend:         &lsigresource.PathProfile{MaxOpcodeCost: 1},
		SpendingRekey: &lsigresource.PathProfile{MaxOpcodeCost: 1},
		ListedRekey:   &lsigresource.PathProfile{MaxOpcodeCost: 1},
	}
	snapshot := PlannerRuntimeSnapshot{
		KeyTypes: map[string]string{
			corridorAddr:  keyType,
			rekeyOnlyAddr: keyType,
		},
		KeyFiles: map[string]string{
			corridorAddr:  corridorAddr + ".key",
			rekeyOnlyAddr: rekeyOnlyAddr + ".key",
		},
		KeyMetadata: map[string]PlannerKeyMetadata{
			corridorAddr: {
				Category:          keys.CategoryDSALsig,
				BaseKeyType:       keyType,
				PublicKeyHex:      spendingPubHex,
				Host:              corridorMeta,
				LogicSigResources: profile,
				Parameters: map[string]string{
					boundary.ParameterRecipients: recipient.String(),
					boundary.ParameterRekeyTo:    listedTarget.String(),
				},
			},
			rekeyOnlyAddr: {
				Category:          keys.CategoryDSALsig,
				BaseKeyType:       keyType,
				PublicKeyHex:      spendingPubHex,
				Host:              rekeyOnlyMeta,
				LogicSigResources: profile,
				Parameters: map[string]string{
					boundary.ParameterRecipients: recipient.String(),
				},
			},
		},
	}

	makeReq := func(sender, receiver string, amount uint64, rekeyTo types.Address) signerapi.GroupSignRequest {
		txn := testnetPaymentTransaction(t, sender, receiver, amount)
		txn.Fee = 1_000
		txn.RekeyTo = rekeyTo
		return signerapi.GroupSignRequest{
			Requests: []signerapi.SignRequest{{
				AuthAddress: sender,
				TxnBytesHex: txnutil.EncodeWithPrefixHex(txn),
			}},
		}
	}

	for _, tc := range []struct {
		name    string
		req     signerapi.GroupSignRequest
		refused bool
	}{
		{"spend-cosigned spend refused before approval", makeReq(corridorAddr, recipient.String(), 1_000, types.Address{}), true},
		{"rekey-only spending rekey refused before approval", makeReq(rekeyOnlyAddr, rekeyOnlyAddr, 0, unlistedTarget), true},
		{"rekey-only spend passes up-front gate to approval", makeReq(rekeyOnlyAddr, recipient.String(), 1_000, types.Address{}), false},
		{"Corridor listed rekey passes up-front gate to approval", makeReq(corridorAddr, corridorAddr, 0, listedTarget), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &rekeyGateHarness{}
			svc := rekeyTargetSignService(snapshot)
			h.configure(t, svc, policy.RekeysAllow, false)
			_, err := svc.SignGroupWithContext(context.Background(), tc.req, nil)
			if tc.refused {
				if err == nil || err.Code() != signerapi.ErrCodeCosignerRequired {
					t.Fatalf("SignGroupWithContext() err = %v, want %s", err, signerapi.ErrCodeCosignerRequired)
				}
				if h.prompts != 0 || h.approval.Len() != 0 || h.executes != 0 {
					t.Fatalf("prompts=%d approval=%q executes=%d; want refusal before approval", h.prompts, h.approval.String(), h.executes)
				}
				return
			}
			if err == nil || err.Kind != ErrorLocked || h.prompts != 1 || h.executes != 1 {
				t.Fatalf("SignGroupWithContext() err=%v prompts=%d executes=%d; want approval + KeyUse reached", err, h.prompts, h.executes)
			}
		})
	}
}

// Executor directly signs uncosigned paths of a cosigned account (rekey-only
// spend and Corridor listed rekey) with the cosigner slot omitted, and refuses
// cosigned paths with ErrorCosignerRequired.
func TestExecutorSignsUncosignedHostPathsAndRefusesCosignedPaths(t *testing.T) {
	spendingPub, spendingPriv := testFalconComponentKeypair(t, 0x67)
	cosignerPub, _ := testFalconComponentKeypair(t, 0x68)
	bytecode := []byte{0x06, 0x20, 0x01, 0x01, 0x22, 0x44, 0x56}
	account := logicSigAddressForTest(t, bytecode)
	listedTarget := types.Address{0x71}

	baseType := uniqueSigningTestFamily("test-optionb-base")
	coresigning.Register(&testNativeSigningProvider{family: baseType})
	lsigprovider.RegisterIfAbsent(&testBaseSignatureProvider{keyType: baseType, family: baseType})

	rekeyOnly := boundedCosignerTestMetadata(t, cosignerPub)
	rekeyOnly.Rekey = hostmeta.RekeySpendingKey
	rekeyOnly.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	rekeyOnly.ArgumentLayout[1].Paths = hostmeta.CosignerSlotPaths(rekeyOnly.Cosigner)
	if err := rekeyOnly.Validate(); err != nil {
		t.Fatal(err)
	}

	list, err := rekeylist.FromSpendingKey(spendingPriv, []types.Address{listedTarget})
	if err != nil {
		t.Fatal(err)
	}
	root := list.Root()
	list.Zero()
	corridor := boundedCosignerTestMetadata(t, cosignerPub)
	corridor.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: rekeylist.Depth, RootHex: hex.EncodeToString(root[:])}
	corridor.DerivedArgs = []hostmeta.DerivedArg{{Name: "rekey_list_proof", Kind: hostmeta.DerivedArgRekeyListProof, Parameter: hostmeta.RekeyListEntriesParameter, MaxSize: rekeylist.ProofSize}}
	cosignerSlot := corridor.ArgumentLayout[1]
	cosignerSlot.Index = 2
	corridor.ArgumentLayout = []hostmeta.ArgumentSlot{corridor.ArgumentLayout[0], {
		Index: 1, Name: "rekey_list_proof", Source: hostmeta.ArgSourceDerived, MaxSize: rekeylist.ProofSize,
		Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgForbidden, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgRequired},
	}, cosignerSlot}
	if err := corridor.Validate(); err != nil {
		t.Fatal(err)
	}

	spendTxn := paymentTransaction(t, account, types.Address{0x72}.String(), 10)
	spendTxn.Fee = 1_000
	rekeyTxn := paymentTransaction(t, account, account, 0)
	rekeyTxn.Fee = 1_000
	rekeyTxn.RekeyTo = listedTarget

	makeSession := func(meta *hostmeta.Metadata, params map[string]string) *keystore.KeySession {
		session := keystore.NewKeySession(cancelAfterGetKeyStore{key: &coresigning.KeyMaterial{
			Type:        baseType,
			BaseKeyType: baseType,
			Category:    keys.CategoryDSALsig,
			PublicKey:   append([]byte(nil), spendingPub...),
			Value:       &coresigning.LsigKeyMaterial{PrivateKey: append([]byte(nil), spendingPriv...)},
			Bytecode:    append([]byte(nil), bytecode...),
			Host:        hostmeta.Clone(meta),
			Parameters:  params,
		}})
		session.InitializeSession()
		return session
	}

	exec := &Executor{}
	// The planner gives every slot of a cosigned account a group role; each
	// below is its account's only transaction, its leader.
	// 1. Rekey-only spend signs directly with 1 arg (base sig only; cosigner slot trimmed).
	signedSpend, _, svcErr := exec.signSingleTransaction(spendTxn, account, account, nil,
		&hostPlanItem{Path: hostPathPureSpend, Metadata: hostmeta.Clone(rekeyOnly)}, groupLeader, makeSession(rekeyOnly, nil), t.Context())
	if svcErr != nil {
		t.Fatalf("rekey-only spend signSingleTransaction() error = %#v", svcErr)
	}
	var stxn types.SignedTxn
	if err := msgpack.Decode(signedSpend, &stxn); err != nil {
		t.Fatalf("decode signed spend: %v", err)
	}
	if len(stxn.Lsig.Args) != 1 {
		t.Fatalf("rekey-only spend lsig args = %d, want 1", len(stxn.Lsig.Args))
	}

	// 2. Rekey-only spending_rekey is refused with ErrorCosignerRequired.
	if _, _, svcErr := exec.signSingleTransaction(rekeyTxn, account, account, nil,
		&hostPlanItem{Path: hostPathSpendingKeyRekey, Metadata: hostmeta.Clone(rekeyOnly)}, groupLeader, makeSession(rekeyOnly, nil), t.Context()); svcErr == nil || svcErr.Kind != ErrorCosignerRequired {
		t.Fatalf("rekey-only spending_rekey error = %#v, want ErrorCosignerRequired", svcErr)
	}

	// 3. Corridor listed_rekey signs directly with 2 args (base sig + list proof; cosigner slot trimmed).
	params := map[string]string{hostmeta.RekeyListEntriesParameter: listedTarget.String()}
	signedRekey, _, svcErr := exec.signSingleTransaction(rekeyTxn, account, account, nil,
		&hostPlanItem{Path: hostPathListedRekey, Metadata: hostmeta.Clone(corridor)}, groupLeader, makeSession(corridor, params), t.Context())
	if svcErr != nil {
		t.Fatalf("Corridor listed_rekey signSingleTransaction() error = %#v", svcErr)
	}
	var stxnRekey types.SignedTxn
	if err := msgpack.Decode(signedRekey, &stxnRekey); err != nil {
		t.Fatalf("decode signed listed rekey: %v", err)
	}
	if len(stxnRekey.Lsig.Args) != 2 {
		t.Fatalf("Corridor listed_rekey lsig args = %d, want 2", len(stxnRekey.Lsig.Args))
	}

	// 4. Corridor spend is refused with ErrorCosignerRequired.
	if _, _, svcErr := exec.signSingleTransaction(spendTxn, account, account, nil,
		&hostPlanItem{Path: hostPathPureSpend, Metadata: hostmeta.Clone(corridor)}, groupLeader, makeSession(corridor, params), t.Context()); svcErr == nil || svcErr.Kind != ErrorCosignerRequired {
		t.Fatalf("Corridor spend error = %#v, want ErrorCosignerRequired", svcErr)
	}
}

// assembleOne assembles a target that is its account's only one.
func assembleOne(ctx context.Context, target signerapi.AssemblyTarget, group *canonical.Group, session componentKeyGetter) (string, *ServiceError) {
	signed, err := assembleAccountTargets(ctx, target.AuthAddress, []signerapi.AssemblyTarget{target}, group, session)
	if err != nil {
		return "", err
	}
	return signed[target.TargetIndex], nil
}
