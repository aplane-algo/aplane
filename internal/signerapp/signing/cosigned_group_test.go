// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	stded25519 "crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/boundary"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	sigverify "github.com/aplane-algo/aplane/internal/sigconstruction/verify"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/internal/witness"
	falcon1024signerops "github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	leanfamily "github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// verifyingHooks check every signature the interpreter meets for real.
var verifyingHooks = avmsim.Hooks{
	Falcon1024: func(data, sig, key []byte) bool {
		return sigverify.Verify(sigconstruction.Falcon1024(), key, data, sig) == nil
	},
	Ed25519: func(data, sig, key []byte) bool {
		return len(key) == stded25519.PublicKeySize && stded25519.Verify(key, data, sig)
	},
}

// cosignedAccount is a cosigned account on one base, made from a generation
// request, with an Ed25519 cosigner whose key this test holds: its program in
// the interpreter, and a planner holding its stored metadata.
type cosignedAccount struct {
	t        *testing.T
	address  types.Address
	keyType  string
	host     *hostmeta.Metadata
	params   map[string]string
	program  *avmsim.Program
	planner  *Planner
	genesis  types.Digest
	material func() *coresigning.KeyMaterial
	// cosigner loads a fresh copy of the cosigner's key, which the node
	// zeroes after use.
	cosigner        func() *coresigning.KeyMaterial
	witnessID       string
	cosignerPrivate stded25519.PrivateKey
}

type cosignedBase struct {
	name    string
	keyType string
	// keypair returns the base's public and private keys.
	keypair func(t *testing.T) ([]byte, []byte)
}

var cosignedBases = []cosignedBase{
	{name: "falcon1024 v1", keyType: "aplane.falcon1024.v1", keypair: func(t *testing.T) ([]byte, []byte) {
		public, private, err := falcon1024signerops.New().GenerateKeypair(bytes.Repeat([]byte{0x51}, 64))
		if err != nil {
			t.Fatal(err)
		}
		return public, private
	}},
	{name: "leansphincs v2", keyType: leanfamily.KeyTypeV2, keypair: func(t *testing.T) ([]byte, []byte) {
		key, _ := groupKey(t)
		return key.PublicKey, key.Value.(*coresigning.LsigKeyMaterial).PrivateKey
	}},
}

func newCosignedAccount(t *testing.T, base cosignedBase, request map[string]string) *cosignedAccount {
	t.Helper()
	groupSnapshot(t)
	cosignerSeed := bytes.Repeat([]byte{0x6c}, stded25519.SeedSize)
	cosignerPrivate := stded25519.NewKeyFromSeed(cosignerSeed)
	cosignerPublic := cosignerPrivate.Public().(stded25519.PublicKey)
	witnessID, err := witness.ID(witness.Ed25519V1, cosignerPublic)
	if err != nil {
		t.Fatal(err)
	}
	request = maps.Clone(request)
	request[hostmeta.CosignerPublicKeyParameter] = hex.EncodeToString(cosignerPublic)
	request[hostmeta.CosignerKeyTypeParameter] = witness.Ed25519V1

	provider := lsigprovider.Get(base.keyType)
	instance, err := lsigprovider.ResolveInstance(provider, request)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	public, private := base.keypair(t)
	params, err := provider.(rekeyListPreparer).PrepareRekeyList(private, instance.Values)
	if err != nil {
		t.Fatalf("prepare the rekey list: %v", err)
	}
	teal, err := provider.(logicsigdsa.TEALGenerator).GenerateTEAL(public, params)
	if err != nil {
		t.Fatal(err)
	}
	program, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}
	// The interpreter runs the program from its TEAL; the stored bytecode
	// only names the account, which assembly checks.
	bytecode := append([]byte{0x0a, 0x81, 0x01, 0x43}, base.keyType...)
	address, err := types.DecodeAddress(logicSigAddressForTest(t, bytecode))
	if err != nil {
		t.Fatal(err)
	}
	host, err := provider.(hostMetadataBuilder).BuildHostMetadata(public, params, bytecode)
	if err != nil {
		t.Fatal(err)
	}
	arguments := map[lsigresource.AuthorizationPath]uint64{}
	for path, name := range map[lsigresource.AuthorizationPath]string{
		lsigresource.PathSpend: hostmeta.PathSpend, lsigresource.PathSpendingRekey: hostmeta.PathSpendingRekey, lsigresource.PathListedRekey: hostmeta.PathListedRekey,
	} {
		arguments[path] = uint64(host.ArgumentBytesForPath(name))
	}
	opcodes, err := lsigprovider.ResolveOpcodeProfile(provider, true)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := lsigresource.Materialize(uint64(len(bytecode)), nil, arguments, opcodes)
	if err != nil {
		t.Fatal(err)
	}
	genesis := types.Digest{9}
	resolver, err := apconfig.NewGenesisHashNetworkResolver(map[string]string{base64.StdEncoding.EncodeToString(genesis[:]): "group_auth_test"})
	if err != nil {
		t.Fatal(err)
	}
	key := address.String()
	planner := NewPlanner(stubPlannerDeps{
		keyTypes: map[string]string{key: base.keyType},
		keyMetadata: map[string]PlannerKeyMetadata{key: {
			Category: keys.CategoryDSALsig, BaseKeyType: base.keyType, Parameters: params,
			PublicKeyHex: hex.EncodeToString(public),
			Host:         host, LogicSigResources: &profile, ValidRekeyTarget: true,
		}},
	}, PlannerOptions{GenesisHashResolver: resolver})
	return &cosignedAccount{
		t: t, address: address, keyType: base.keyType, host: host, params: params, program: program, planner: planner, genesis: genesis,
		material: func() *coresigning.KeyMaterial {
			return &coresigning.KeyMaterial{
				Type: base.keyType, BaseKeyType: base.keyType, Category: keys.CategoryDSALsig,
				PublicKey: bytes.Clone(public), Value: &coresigning.LsigKeyMaterial{PrivateKey: bytes.Clone(private)},
				Bytecode: bytes.Clone(bytecode), Host: hostmeta.Clone(host), Parameters: maps.Clone(params),
			}
		},
		cosigner: func() *coresigning.KeyMaterial {
			return &coresigning.KeyMaterial{
				Type: witness.Ed25519V1, Category: keys.CategoryWitness,
				Value: &coresigning.WitnessKeyMaterial{
					WitnessKeyID: witnessID, PublicKey: bytes.Clone(cosignerPublic), PrivateKey: bytes.Clone(cosignerPrivate),
				},
			}
		},
		witnessID: witnessID, cosignerPrivate: cosignerPrivate,
	}
}

func (a *cosignedAccount) header(note int) types.Header {
	return types.Header{Sender: a.address, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: a.genesis, Note: []byte{byte(note)}}
}

func (a *cosignedAccount) pay(note int, to types.Address) types.Transaction {
	return types.Transaction{Type: types.PaymentTx, Header: a.header(note), PaymentTxnFields: types.PaymentTxnFields{Receiver: to, Amount: 1}}
}

func (a *cosignedAccount) payFrom(sender types.Address, note int, to types.Address) types.Transaction {
	h := a.header(note)
	h.Sender = sender
	return types.Transaction{Type: types.PaymentTx, Header: h, PaymentTxnFields: types.PaymentTxnFields{Receiver: to, Amount: 1}}
}

func (a *cosignedAccount) rekey(note int, to types.Address) types.Transaction {
	txn := types.Transaction{Type: types.PaymentTx, Header: a.header(note), PaymentTxnFields: types.PaymentTxnFields{Receiver: a.address}}
	txn.RekeyTo = to
	return txn
}

// cosignedGroup is a group the cosigned flow signed: the finalized
// transactions, the account's signed ones, and every transaction's fields.
type cosignedGroup struct {
	plan   *PlanResult
	group  *canonical.Group
	signed []types.SignedTxn
	fields []avmsim.Txn
	// planned is what each base component reports the signer planned.
	planned map[int]*signerapi.LogicSigResourceUsage
	// targets are what assembly took, and session gives it a fresh key.
	targets []signerapi.AssemblyTarget
	session func() *keystore.KeySession
}

// sign runs the cosigned flow's signer side over txns, every one the
// account's: plan, base components, the cosigner's components for the
// targets whose path needs it, and assembly.
func (a *cosignedAccount) sign(txns ...types.Transaction) (*cosignedGroup, *ServiceError) {
	a.t.Helper()
	req := signerapi.GroupSignRequest{}
	for _, txn := range txns {
		req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: a.address.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)})
	}
	plan, planErr := a.planner.PlanGroup(req)
	if planErr != nil {
		return nil, planErr
	}
	groupHex := make([]string, len(plan.AllTxns))
	for i, txn := range plan.AllTxns {
		groupHex[i] = txnutil.EncodeWithPrefixHex(txn)
	}
	group, err := canonical.DecodeGroupHex(groupHex)
	if err != nil {
		a.t.Fatal(err)
	}
	targets := make([]int, len(txns))
	for i := range txns {
		targets[i] = i
	}
	// Each step loads the key afresh, as the keystore hands out a copy that
	// the step zeroes.
	session := func() *keystore.KeySession {
		s := keystore.NewKeySession(freshKeyStore{a.material})
		s.InitializeSession()
		return s
	}
	masks := approveAsGates(a.t, req, plan)
	components, baseErr := signBaseComponents(context.Background(), plan, a.address.String(), targets, masks, session())
	if baseErr != nil {
		return nil, baseErr
	}
	var cosigned []int
	for _, component := range components {
		if hostPathNeedsCosigner(a.host, plan.HostItems[component.TargetIndex].Path) {
			cosigned = append(cosigned, component.TargetIndex)
		}
	}
	cosignatures := map[int]string{}
	if len(cosigned) > 0 {
		componentPlan, prepareErr := prepareComponentSigning(componentPlanRequest{ComponentKey: a.witnessID, Group: group, TargetIndices: cosigned})
		if prepareErr != nil {
			return nil, prepareErr
		}
		if bindErr := (&Service{}).bindCosignerMessages(componentPlan, judgedByAll(componentPlan.Covered)); bindErr != nil {
			return nil, bindErr
		}
		result, cosignErr := signPreparedCosignerComponents(context.Background(), componentPlan, &componentKeyTestSession{key: a.cosigner()})
		if cosignErr != nil {
			return nil, cosignErr
		}
		for _, signature := range result.Signatures {
			cosignatures[signature.TargetIndex] = signature.Signature
		}
	}
	assemblyTargets := make([]signerapi.AssemblyTarget, len(components))
	for i, component := range components {
		assemblyTargets[i] = signerapi.AssemblyTarget{
			TargetIndex: component.TargetIndex, AuthAddress: component.AuthAddress, RuntimeArgs: component.RuntimeArgs,
			BaseSignatures: component.BaseSignatures, AssemblyReceipt: component.AssemblyReceipt,
			CosignerSignature: cosignatures[component.TargetIndex],
		}
	}
	signedHex, assembleErr := assembleAccountTargets(context.Background(), a.address.String(), assemblyTargets, group, session())
	if assembleErr != nil {
		return nil, assembleErr
	}
	planned, plannedErr := plannedTargetUsages(plan, targets)
	if plannedErr != nil {
		return nil, plannedErr
	}
	out := &cosignedGroup{plan: plan, group: group, planned: planned, targets: assemblyTargets, session: session}
	for i := range plan.AllTxns {
		out.fields = append(out.fields, agFields(plan.AllTxns[i], algocryptoTxID(plan.AllTxns[i])))
	}
	groupSigning := lsigprovider.AuthorizesGroups(a.keyType)
	for i := range txns {
		var stxn types.SignedTxn
		if err := msgpack.Decode(mustDecodeHex(a.t, signedHex[i]), &stxn); err != nil {
			a.t.Fatal(err)
		}
		out.signed = append(out.signed, stxn)
		// Nothing carries more argument bytes than the planner sized it for.
		path, pathErr := logicSigAuthorizationPath(plan.HostItems[i].Path)
		if pathErr != nil {
			a.t.Fatal(pathErr)
		}
		usage, usageErr := logicSigUsage(a.planner.Snapshot().KeyMetadata[a.address.String()], path, plan.GroupRoles[i], groupSigning)
		if usageErr != nil {
			a.t.Fatalf("transaction %d usage: %v", i+1, usageErr)
		}
		var carried uint64
		for _, arg := range stxn.Lsig.Args {
			carried += uint64(len(arg))
		}
		if carried > usage.ArgumentBytes {
			a.t.Errorf("transaction %d carries %d argument bytes, sized for %d", i+1, carried, usage.ArgumentBytes)
		}
		if got := planned[i]; got == nil || got.ArgumentBytes != usage.ArgumentBytes || got.MaxOpcodeCost != usage.MaxOpcodeCost {
			a.t.Errorf("transaction %d's base component reports %+v, the planner sized %+v", i+1, got, usage)
		}
	}
	return out, nil
}

func (a *cosignedAccount) mustSign(txns ...types.Transaction) *cosignedGroup {
	a.t.Helper()
	g, err := a.sign(txns...)
	if err != nil {
		a.t.Fatalf("sign: %v", err)
	}
	return g
}

// accepts runs the program on the group's transaction at index with args,
// after change edits a copy of the group's fields.
func (a *cosignedAccount) accepts(g *cosignedGroup, index int, args [][]byte, change func(group []avmsim.Txn)) bool {
	a.t.Helper()
	fields := make([]avmsim.Txn, len(g.fields))
	for i := range g.fields {
		fields[i] = maps.Clone(g.fields[i])
	}
	if change != nil {
		change(fields)
	}
	ok, err := a.program.RunGroup(avmsim.Group{Txns: fields, Index: index, ID: g.plan.AllTxns[0].Group[:]}, args, verifyingHooks)
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		a.t.Fatalf("the program reached something the interpreter cannot run: %v", err)
	}
	return ok
}

func (a *cosignedAccount) cosignerSlot() int {
	for _, slot := range a.host.ArgumentLayout {
		if slot.Source == hostmeta.ArgSourceCosigner {
			return slot.Index
		}
	}
	a.t.Fatal("no cosigner slot")
	return -1
}

// withSlot is args with slot set to value, padded as the signer pads.
func withSlot(args [][]byte, slot int, value []byte) [][]byte {
	out := make([][]byte, max(len(args), slot+1))
	for i := range out {
		out[i] = []byte{}
		if i < len(args) {
			out[i] = args[i]
		}
	}
	out[slot] = value
	return out
}

// A cosigned account's spends and its cosigned rekey, signed as one group
// through the cosigned flow, on a base that signs each transaction and on one
// that signs once per group: the cosigner signs once, its signature rides on
// the first transaction only, and the program accepts every one. A follower
// needs no cosigner signature but relies on its leader: without the leader's,
// or with one over another group, or after an earlier rekey, it fails.
func TestCosignedGroupsRestOnTheLeader(t *testing.T) {
	first, second, target := types.Address{0x31}, types.Address{0x32}, types.Address{0x41}
	requests := map[string]map[string]string{
		"plain1": {boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey},
		"Merkle with a rekey-to list": {
			boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipients: first.String() + "," + second.String(),
			boundary.ParameterListEncoding: boundary.EncodingMerkle, boundary.ParameterRekeyAuthority: boundary.RekeyPlusCosigned,
			boundary.ParameterRekeyTo: types.Address{0x42}.String() + "," + types.Address{0x43}.String(),
		},
	}
	for _, base := range cosignedBases {
		for name, request := range requests {
			t.Run(base.name+" "+name, func(t *testing.T) {
				a := newCosignedAccount(t, base, request)
				g := a.mustSign(a.pay(0, first), a.pay(1, second), a.pay(2, first), a.rekey(3, target))
				slot := a.cosignerSlot()
				for i, stxn := range g.signed {
					args := stxn.Lsig.Args
					carries := slot < len(args) && len(args[slot]) > 0
					if carries != (i == 0) {
						t.Errorf("transaction %d carries a cosigner signature: %v", i+1, carries)
					}
					if !a.accepts(g, i, args, nil) {
						t.Errorf("the program refuses transaction %d", i+1)
					}
				}
				// A follower plans less than its leader on the same path: the
				// cosigner's signature, which only the leader carries.
				if g.planned[1].ArgumentBytes >= g.planned[0].ArgumentBytes {
					t.Errorf("follower planned %d argument bytes, leader %d", g.planned[1].ArgumentBytes, g.planned[0].ArgumentBytes)
				}
				leader := g.signed[0].Lsig.Args
				// The leader's followers are the sender's three later
				// transactions.
				otherGroup := message64(t, a, [32]byte{0xee}, 0b1110)
				// The cosigner's signature over a later transaction's ID, as a
				// cosigner that judged only that one would sign, fails on the
				// sender's first transaction, which checks it.
				laterTarget := message64(t, a, g.group.Entries[1].TxID, 0b1100)
				// So does one whose mask leaves out the rekey, as a cosigner
				// whose gates never judged it would sign.
				skippedFollower := message64(t, a, g.group.Entries[0].TxID, 0b0110)
				for refusal, args := range map[string][][]byte{
					"the leader without the cosigner's signature":               withSlot(leader, slot, []byte{}),
					"the leader with a signature over another group":            withSlot(leader, slot, otherGroup),
					"the leader with a signature over a later transaction's ID": withSlot(leader, slot, laterTarget),
					"the leader with a signature that leaves out a follower":    withSlot(leader, slot, skippedFollower),
				} {
					if a.accepts(g, 0, args, nil) {
						t.Errorf("the program accepted %s", refusal)
					}
				}
				if a.accepts(g, 2, g.signed[2].Lsig.Args, func(f []avmsim.Txn) { f[1]["RekeyTo"] = avmsim.B(target[:]) }) {
					t.Error("the program accepted a follower after an earlier rekey")
				}
				if a.accepts(g, 2, g.signed[2].Lsig.Args, func(f []avmsim.Txn) { f[1]["CloseRemainderTo"] = avmsim.B(target[:]) }) {
					t.Error("the program accepted a follower after an earlier close-out")
				}
				// Assembly takes every one of the sender's transactions or
				// none: the cosigner judged them together.
				if _, err := assembleAccountTargets(context.Background(), a.address.String(), g.targets[:2], g.group, g.session()); err == nil || !strings.Contains(err.Message, "assemble every one of them") {
					t.Errorf("assembling two of the sender's four transactions: error = %v", err)
				}
				// A follower whose sender has no earlier transaction is a
				// leader, and must carry the signature itself.
				if a.accepts(g, 1, g.signed[1].Lsig.Args, func(f []avmsim.Txn) { f[0]["Sender"] = avmsim.B(bytes.Repeat([]byte{0x66}, 32)) }) {
					t.Error("the program accepted a transaction with no earlier one from its sender and no cosigner signature")
				}
			})
		}
	}
}

// A cosigned leader refuses a group of more than groupauth.MaxGroupSize: the
// cosigner's mask is a uint64, so the program bounds the group rather than
// leaving it to consensus. The group is padded with another sender's
// transactions, which leave the leader's TxID and the sender's mask as they
// were, so its signatures still verify and only the size can refuse it. On
// the Falcon base only the cosigner check can refuse it; a group-signing
// base's own group authorization refuses it too, and TestGroupSizeLimit tests that one
// alone.
func TestCosignedLeaderRefusesALargerGroup(t *testing.T) {
	receiver := types.Address{0x31}
	for _, base := range cosignedBases {
		t.Run(base.name, func(t *testing.T) {
			a := newCosignedAccount(t, base, map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey})
			g := a.mustSign(a.pay(0, receiver), a.pay(1, receiver))
			leaderRuns := func(size int) bool {
				t.Helper()
				fields := make([]avmsim.Txn, 0, size)
				for _, f := range g.fields {
					fields = append(fields, maps.Clone(f))
				}
				for len(fields) < size {
					other := maps.Clone(g.fields[len(g.fields)-1])
					other["Sender"] = avmsim.B(bytes.Repeat([]byte{0x66}, 32))
					other["TxID"] = avmsim.B(bytes.Repeat([]byte{byte(len(fields))}, 32))
					fields = append(fields, other)
				}
				ok, err := a.program.RunGroup(avmsim.Group{Txns: fields, Index: 0, ID: g.plan.AllTxns[0].Group[:]}, g.signed[0].Lsig.Args, verifyingHooks)
				var unsupported *avmsim.UnsupportedError
				if errors.As(err, &unsupported) {
					t.Fatalf("the program reached something the interpreter cannot run: %v", err)
				}
				return ok
			}
			if !leaderRuns(groupauth.MaxGroupSize) {
				t.Fatalf("the leader was refused in a group of %d", groupauth.MaxGroupSize)
			}
			if leaderRuns(groupauth.MaxGroupSize + 1) {
				t.Errorf("the leader was accepted in a group of %d", groupauth.MaxGroupSize+1)
			}
		})
	}
}

// Two senders under one cosigned group-signing account (the account itself and
// another account rekeyed to it): each sender leads its own transactions, gets
// its own base signature over its leader's TxID and its own cosigner signature,
// and assembly verifies each target against its own sender's leader.
func TestCosignedGroupSigningTwoSenders(t *testing.T) {
	rekeyed := types.Address{0x77}
	receiver := types.Address{0x31}
	a := newCosignedAccount(t, cosignedBases[1], map[string]string{
		boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
	})
	g := a.mustSign(
		a.pay(0, receiver),
		a.payFrom(rekeyed, 1, receiver),
		a.pay(2, receiver),
		a.payFrom(rekeyed, 3, receiver),
	)
	cosignerSlot := a.cosignerSlot()
	for i, stxn := range g.signed {
		args := stxn.Lsig.Args
		isLeader := i < 2
		hasBase := len(args) > 0 && len(args[0]) > 0
		hasCosigner := cosignerSlot < len(args) && len(args[cosignerSlot]) > 0
		if hasBase != isLeader || hasCosigner != isLeader {
			t.Errorf("transaction %d: base=%v cosigner=%v, want %v", i+1, hasBase, hasCosigner, isLeader)
		}
		if stxn.Txn.Sender == rekeyed && stxn.AuthAddr != a.address {
			t.Errorf("rekeyed transaction %d: AuthAddr=%s, want %s", i+1, stxn.AuthAddr, a.address)
		}
		if !a.accepts(g, i, args, nil) {
			t.Errorf("the program refuses transaction %d", i+1)
		}
	}
	// Each sender's leader verifies over its own leader TxID, not the other's.
	if bytes.Equal(g.signed[0].Lsig.Args[0], g.signed[1].Lsig.Args[0]) {
		t.Fatal("both senders' leaders carried the same base signature")
	}
	// Swapping sender 0's base signature onto sender 1's leader fails on chain
	// and at assembly.
	swappedArgs := slices.Clone(g.signed[1].Lsig.Args)
	for slot := 0; slot < a.host.BaseSignatureArgLayout.Count; slot++ {
		swappedArgs[slot] = g.signed[0].Lsig.Args[slot]
	}
	if a.accepts(g, 1, swappedArgs, nil) {
		t.Error("the program accepted sender 0's base signature on sender 1's leader")
	}
	swappedTargets := slices.Clone(g.targets)
	swappedTargets[1].BaseSignatures = g.targets[0].BaseSignatures
	if _, err := assembleAccountTargets(context.Background(), a.address.String(), swappedTargets, g.group, g.session()); err == nil || !strings.Contains(err.Message, "base signatures are invalid") {
		t.Errorf("assembling sender 1's leader with sender 0's base signature: error = %v", err)
	}
	// Swapping sender 0's base signature onto sender 1's follower also fails
	// assembly: followers are verified against their own sender's leader TxID.
	swappedFollower := slices.Clone(g.targets)
	swappedFollower[3].BaseSignatures = g.targets[0].BaseSignatures
	if _, err := assembleAccountTargets(context.Background(), a.address.String(), swappedFollower, g.group, g.session()); err == nil || !strings.Contains(err.Message, "base signatures are invalid") {
		t.Errorf("assembling sender 1's follower with sender 0's base signature: error = %v", err)
	}
	// Pin directly that each leader's base signature verifies over
	// groupauth.Message(leaderTxID, mask): each sender's follower comes two
	// positions after its leader.
	material := a.material()
	defer zeroLoadedKeyMaterial(material)
	for _, i := range []int{0, 1} {
		msg := groupauth.Message(g.group.Entries[i].TxID, 1<<(i+2))
		baseSlots := g.signed[i].Lsig.Args[:a.host.BaseSignatureArgLayout.Count]
		if err := validateBaseArgs(material, msg[:], baseSlots); err != nil {
			t.Errorf("leader %d base signature failed verification against its own leader TxID: %v", i+1, err)
		}
	}
}

// message64 is the cosigner's Ed25519 signature over the message for a
// leader's transaction ID and follower mask.
func message64(t *testing.T, a *cosignedAccount, leaderTxID [32]byte, followerMask uint64) []byte {
	t.Helper()
	msg := message.Message(leaderTxID, followerMask)
	return stded25519.Sign(a.cosignerPrivate, msg[:])
}

// Under a cosigner of rekeys only, a cosigned rekey must be the account's only
// transaction in the group: the planner refuses one after a spend, and so does
// the program, since the spend before it checked no cosigner signature. Alone,
// it signs and lands.
func TestRekeysOnlyCosignedRekeyStandsAlone(t *testing.T) {
	target := types.Address{0x41}
	for _, base := range cosignedBases {
		t.Run(base.name, func(t *testing.T) {
			a := newCosignedAccount(t, base, map[string]string{
				boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
				boundary.ParameterCosignerScope:  boundary.CosignerScopeRekeyOnly,
			})
			req := signerapi.GroupSignRequest{}
			for _, txn := range []types.Transaction{a.pay(0, types.Address{0x31}), a.rekey(1, target)} {
				req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: a.address.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)})
			}
			if _, err := a.planner.PlanGroup(req); err == nil || !strings.Contains(err.Message, "must be the account's only transaction") {
				t.Fatalf("planning a cosigned rekey after a spend: error = %v", err)
			}
			alone := a.mustSign(a.rekey(1, target))
			if !a.accepts(alone, 0, alone.signed[0].Lsig.Args, nil) {
				t.Fatal("the program refuses a lone cosigned rekey")
			}
			// Assembly refuses it too, as a follower, whatever the planner
			// let through.
			material := a.material()
			defer zeroLoadedKeyMaterial(material)
			cosignerPublicKey, err := hex.DecodeString(a.host.Cosigner.PublicKeyHex)
			if err != nil {
				t.Fatal(err)
			}
			_, assembleErr := assembleCosignedTarget(cosignedTarget{
				target: alone.targets[0], entry: alone.group.Entries[0], path: alone.plan.HostItems[0].Path,
				follower: true, groupSigning: lsigprovider.AuthorizesGroups(a.keyType),
				leaderTxID:        alone.group.Entries[0].TxID,
				cosignerPublicKey: cosignerPublicKey,
			}, material)
			if assembleErr == nil || !strings.Contains(assembleErr.Message, "must be the account's only transaction") {
				t.Fatalf("assembling a cosigned rekey as a follower: error = %v", assembleErr)
			}
			// The same rekey after a spend, carrying its own signature, as a
			// follower: refused.
			pair := a.mustSign(a.pay(0, types.Address{0x31}), a.pay(1, types.Address{0x32}))
			fields := append([]avmsim.Txn{pair.fields[0]}, alone.fields[0])
			ok, err := a.program.RunGroup(avmsim.Group{Txns: fields, Index: 1, ID: pair.plan.AllTxns[0].Group[:]}, alone.signed[0].Lsig.Args, verifyingHooks)
			var unsupported *avmsim.UnsupportedError
			if ok || errors.As(err, &unsupported) {
				t.Fatalf("a cosigned rekey after a spend under a cosigner of rekeys only: accepted %v, error %v", ok, err)
			}
		})
	}
}

// The cosigner signs once per sender and judges every transaction its
// signature reaches: each from a target's sender, named or not.
func TestCosignerCoversEverySenderTransaction(t *testing.T) {
	sender, other := types.Address{0x51}, types.Address{0x52}
	txn := func(from types.Address, note byte) types.Transaction {
		return types.Transaction{Type: types.PaymentTx, Header: types.Header{Sender: from, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: types.Digest{9}, Note: []byte{note}}}
	}
	txns := []types.Transaction{txn(sender, 0), txn(other, 1), txn(sender, 2)}
	groupID, err := algocrypto.ComputeGroupID(txns)
	if err != nil {
		t.Fatal(err)
	}
	groupHex := make([]string, len(txns))
	for i := range txns {
		txns[i].Group = groupID
		groupHex[i] = txnutil.EncodeWithPrefixHex(txns[i])
	}
	group, err := canonical.DecodeGroupHex(groupHex)
	if err != nil {
		t.Fatal(err)
	}
	witnessID, err := witness.ID(witness.Ed25519V1, bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	plan, prepareErr := prepareComponentSigning(componentPlanRequest{ComponentKey: witnessID, Group: group, TargetIndices: []int{0}})
	if prepareErr != nil {
		t.Fatal(prepareErr)
	}
	if len(plan.Covered) != 2 || plan.Covered[0] != 0 || plan.Covered[1] != 2 {
		t.Fatalf("covered positions %v, want the sender's 0 and 2", plan.Covered)
	}
	judgeComponentPlan(t, plan)
	if plan.Targets[0].Leader != 0 || plan.Targets[0].Message != message.Message(group.Entries[0].TxID, 0b100) {
		t.Fatal("the target's message is not over its sender's first transaction and its follower at position 2")
	}
	// Naming only the sender's later transaction leaves out its first, which
	// checks the signature on chain: refused before any gate.
	if _, laterErr := prepareComponentSigning(componentPlanRequest{ComponentKey: witnessID, Group: group, TargetIndices: []int{2}}); laterErr == nil || laterErr.Kind != ErrorBadRequest || !strings.Contains(laterErr.Message, "comes before the first target from it, transaction 3") {
		t.Fatalf("naming only the sender's later transaction: error = %v", laterErr)
	}
	// Naming both of the sender's transactions is accepted, with the other
	// sender's unnamed between them.
	if _, otherErr := prepareComponentSigning(componentPlanRequest{ComponentKey: witnessID, Group: group, TargetIndices: []int{0, 2}}); otherErr != nil {
		t.Fatalf("naming both of the sender's transactions: error = %v", otherErr)
	}
}

// A Corridor-style account (the cosigner on spends, rekeys only to listed
// addresses) spends and rekeys to a listed address in one group, both as
// targets: the spend leads and carries the cosigner's signature, and the
// listed rekey after it takes no cosigner and carries none.
func TestCorridorSpendsAndRekeysInOneGroup(t *testing.T) {
	first, second, listed := types.Address{0x31}, types.Address{0x32}, types.Address{0x42}
	for _, base := range cosignedBases {
		t.Run(base.name, func(t *testing.T) {
			a := newCosignedAccount(t, base, map[string]string{
				boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipients: first.String() + "," + second.String(),
				boundary.ParameterListEncoding: boundary.EncodingMerkle, boundary.ParameterRekeyAuthority: boundary.RekeyOnlyThese,
				boundary.ParameterRekeyTo: listed.String() + "," + types.Address{0x43}.String(),
			})
			if !slices.Equal(a.host.Cosigner.RequiredOn, []string{hostmeta.PathSpend}) {
				t.Fatalf("required_on = %v, want spends only", a.host.Cosigner.RequiredOn)
			}
			g := a.mustSign(a.pay(0, first), a.rekey(1, listed))
			slot := a.cosignerSlot()
			for i, stxn := range g.signed {
				args := stxn.Lsig.Args
				if carries := slot < len(args) && len(args[slot]) > 0; carries != (i == 0) {
					t.Errorf("transaction %d carries a cosigner signature: %v", i+1, carries)
				}
				if !a.accepts(g, i, args, nil) {
					t.Errorf("the program refuses transaction %d", i+1)
				}
			}
		})
	}
}
