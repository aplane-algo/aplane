// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/boundary"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	"github.com/aplane-algo/aplane/internal/txnutil"
	leanfamily "github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	leansignerops "github.com/aplane-algo/aplane/lsig/leansphincsbeta/signerops"
	leanv2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	lsigsignerreg "github.com/aplane-algo/aplane/lsig/signerreg"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

var registerGroupSigners sync.Once

// The group-signing key's account, another account rekeyed to that key, an
// account with an ordinary key, and that key.
var (
	groupKeyAddress = types.Address{7}
	rekeyedToGroup  = types.Address{9}
	ordinarySender  = types.Address{8}
	ordinaryKey     = types.Address{8}.String()
	secondGroupKey  = types.Address{6}.String()
)

func groupSnapshot(t *testing.T) PlannerRuntimeSnapshot {
	t.Helper()
	registerGroupSigners.Do(func() {
		ed25519signerreg.RegisterSigner()
		lsigsignerreg.RegisterSigner()
	})
	return PlannerRuntimeSnapshot{KeyTypes: map[string]string{
		groupKeyAddress.String(): leanfamily.KeyTypeV2,
		secondGroupKey:           leanfamily.KeyTypeV2,
		ordinaryKey:              "ed25519",
	}}
}

// slot is one transaction of a planned group: its sender, the key the request
// names (empty for foreign or passthrough), and its rekey and close fields.
type slot struct {
	sender      types.Address
	auth        string
	foreign     bool
	passthrough bool
	rekeyTo     types.Address
	closeTo     types.Address
	lsigArgs    map[string]string
}

func planSlots(t *testing.T, slots []slot) (map[int]groupRole, *ServiceError) {
	t.Helper()
	requests := make([]signerapi.SignRequest, len(slots))
	txns := make([]types.Transaction, len(slots))
	foreign, passthrough := map[int]bool{}, map[int]bool{}
	for i, s := range slots {
		requests[i] = signerapi.SignRequest{AuthAddress: s.auth, LsigArgs: s.lsigArgs}
		txns[i] = types.Transaction{Type: types.PaymentTx, Header: types.Header{Sender: s.sender, RekeyTo: s.rekeyTo}}
		txns[i].CloseRemainderTo = s.closeTo
		foreign[i], passthrough[i] = s.foreign, s.passthrough
	}
	return planGroupAuthorization(groupSnapshot(t), requests, txns, passthrough, foreign)
}

// The account's first transaction leads and the rest follow; another account
// rekeyed to the key leads its own; an ordinary key's slot has no role.
func TestGroupAuthorizationRoles(t *testing.T) {
	key := groupKeyAddress.String()
	roles, err := planSlots(t, []slot{
		{sender: ordinarySender, auth: ordinaryKey},
		{sender: groupKeyAddress, auth: key},
		{sender: rekeyedToGroup, auth: key},
		{sender: groupKeyAddress, auth: key},
		{sender: rekeyedToGroup, auth: key, rekeyTo: types.Address{3}},
		{sender: groupKeyAddress, auth: key, closeTo: types.Address{3}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]groupRole{1: groupLeader, 2: groupLeader, 3: groupFollower, 4: groupFollower, 5: groupFollower}
	if len(roles) != len(want) {
		t.Fatalf("roles = %v, want %v", roles, want)
	}
	for i, role := range want {
		if roles[i] != role {
			t.Fatalf("roles = %v, want %v", roles, want)
		}
	}
	if roles, err := planSlots(t, []slot{{sender: ordinarySender, auth: ordinaryKey}}); err != nil || roles != nil {
		t.Fatalf("a group with no group-signing key: roles %v, error %v", roles, err)
	}
}

// Every refusal of the same-sender rule: the leader's signature would
// authorize the transaction, so the request must sign it with the same key.
func TestGroupAuthorizationRefusals(t *testing.T) {
	key := groupKeyAddress.String()
	leader := slot{sender: groupKeyAddress, auth: key}
	for name, tc := range map[string]struct {
		slots []slot
		want  string
	}{
		"a foreign transaction from the account":     {[]slot{leader, {sender: groupKeyAddress, foreign: true}}, "sign every transaction from it here"},
		"a foreign transaction before the leader":    {[]slot{{sender: groupKeyAddress, foreign: true}, leader}, "sign every transaction from it here"},
		"a passthrough transaction from the account": {[]slot{leader, {sender: groupKeyAddress, passthrough: true}}, "sign every transaction from it here"},
		"another key for the account":                {[]slot{leader, {sender: groupKeyAddress, auth: ordinaryKey}}, "names authorizer"},
		"another key before the leader":              {[]slot{{sender: groupKeyAddress, auth: ordinaryKey}, leader}, "names authorizer"},
		"two group-signing keys for the account":     {[]slot{leader, {sender: groupKeyAddress, auth: secondGroupKey}}, "names authorizer"},
		"LogicSig arguments":                         {[]slot{{sender: groupKeyAddress, auth: key, lsigArgs: map[string]string{"x": "00"}}}, "takes no LogicSig arguments"},
		"a rekey before the account's last":          {[]slot{{sender: groupKeyAddress, auth: key, rekeyTo: types.Address{3}}, leader}, "rekeys or closes"},
		"a close-out before the account's last":      {[]slot{{sender: groupKeyAddress, auth: key, closeTo: types.Address{3}}, leader}, "rekeys or closes"},
	} {
		if _, err := planSlots(t, tc.slots); err == nil || err.Kind != ErrorBadRequest || !strings.Contains(err.Message, tc.want) {
			t.Errorf("%s: error = %v, want a bad request naming %q", name, err, tc.want)
		}
	}
}

// groupKey is a real leanSPHINCS v2 key with a stand-in program: the
// executor attaches the stored bytecode without reading it.
func groupKey(t *testing.T) (*coresigning.KeyMaterial, *leansphincs.PublicKey) {
	t.Helper()
	public, private, err := leansignerops.New().GenerateKeypair(bytes.Repeat([]byte{0x3c}, leanfamily.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := leansphincs.ParsePublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return &coresigning.KeyMaterial{
		Type: leanfamily.KeyTypeV2, BaseKeyType: leanfamily.KeyTypeV2, Category: keys.CategoryDSALsig,
		PublicKey: public, Value: &coresigning.LsigKeyMaterial{PrivateKey: private},
		Bytecode: bytes.Repeat([]byte{0x0d}, 1_014),
	}, pk
}

// freshKeyStore loads a new copy of the key each time, as the keystore does:
// the executor zeroes every key it loads.
type freshKeyStore struct {
	load func() *coresigning.KeyMaterial
}

func (s freshKeyStore) Get(context.Context, string) (*coresigning.KeyMaterial, error) {
	return s.load(), nil
}

// The planner sizes one signature for three of the account's transactions, and
// the executor signs the group message on the first and gives the others the
// bare program.
func TestGroupSigningPlansAndSigns(t *testing.T) {
	snapshot := groupSnapshot(t)
	key := groupKeyAddress.String()
	profile := &lsigresource.Profile{
		ProgramBytes: 1_014,
		Default:      &lsigresource.PathProfile{ArgumentBytes: leansphincs.SignatureSize, MaxOpcodeCost: leanv2.MaxOpcodeCost},
		Follower:     &lsigresource.PathProfile{MaxOpcodeCost: leanv2.FollowerOpcodeCost},
	}
	genesisHash := types.Digest{9}
	resolver, err := apconfig.NewGenesisHashNetworkResolver(map[string]string{base64.StdEncoding.EncodeToString(genesisHash[:]): "group_auth_test"})
	if err != nil {
		t.Fatal(err)
	}
	planner := NewPlanner(stubPlannerDeps{
		keyTypes:    snapshot.KeyTypes,
		keyMetadata: map[string]PlannerKeyMetadata{key: {Category: keys.CategoryDSALsig, BaseKeyType: leanfamily.KeyTypeV2, LogicSigResources: profile, ValidRekeyTarget: true}},
	}, PlannerOptions{GenesisHashResolver: resolver})

	req := signerapi.GroupSignRequest{}
	for i := range 3 {
		txn := types.Transaction{
			Type:             types.PaymentTx,
			Header:           types.Header{Sender: groupKeyAddress, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: genesisHash, Note: []byte{byte(i)}},
			PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{3}},
		}
		req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: key, TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)})
	}
	plan, planErr := planner.PlanGroup(req)
	if planErr != nil {
		t.Fatalf("PlanGroup() error = %v", planErr)
	}
	if plan.GroupRoles[0] != groupLeader || plan.GroupRoles[1] != groupFollower || plan.GroupRoles[2] != groupFollower {
		t.Fatalf("roles = %v, want a leader and two followers", plan.GroupRoles)
	}
	if rp := plan.LogicSigResourcePlan; rp.GroupSize != 8 || rp.DummyCount != 5 || rp.TotalArgumentBytes != leansphincs.SignatureSize {
		t.Fatalf("resource plan = %+v, want one signature's arguments in eight transactions", rp)
	}

	keyMaterial, pk := groupKey(t)
	session := keystore.NewKeySession(freshKeyStore{func() *coresigning.KeyMaterial {
		key, _ := groupKey(t)
		return key
	}})
	session.InitializeSession()
	result, _, signErr := (&Executor{}).executeGroupSigning(context.Background(), plan, req, session)
	if signErr != nil {
		t.Fatalf("executeGroupSigning() error = %v", signErr)
	}
	signed := make([]types.SignedTxn, len(result.SignedTxns))
	for i, encoded := range result.SignedTxns {
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if err := msgpack.Decode(raw, &signed[i]); err != nil {
			t.Fatal(err)
		}
	}
	message, err := groupauth.Message(plan.AllTxns[0].Group, groupKeyAddress)
	if err != nil {
		t.Fatal(err)
	}
	if err := leansphincs.Verify(pk, message[:], bytes.Join(signed[0].Lsig.Args, nil)); err != nil {
		t.Fatalf("the leader's signature does not verify over the group message: %v", err)
	}
	for _, i := range []int{1, 2} {
		if !bytes.Equal(signed[i].Lsig.Logic, keyMaterial.Bytecode) || len(signed[i].Lsig.Args) != 0 {
			t.Fatalf("follower %d carries %d arguments, program %v", i, len(signed[i].Lsig.Args), bytes.Equal(signed[i].Lsig.Logic, keyMaterial.Bytecode))
		}
	}
}

// The executor refuses a group-signing key without a planned role and an
// ordinary key with one: a group-signing key never signs a transaction ID.
func TestExecutorRequiresTheGroupRole(t *testing.T) {
	groupSnapshot(t)
	txn := types.Transaction{Header: types.Header{Sender: groupKeyAddress, Group: types.Digest{1}}}
	for name, tc := range map[string]struct {
		keyType string
		role    groupRole
	}{
		"a group-signing key without a role": {leanfamily.KeyTypeV2, groupRoleNone},
		"an ordinary key with a role":        {"aplane.leansphincs-beta.v1", groupLeader},
	} {
		keyMaterial, _ := groupKey(t)
		keyMaterial.Type, keyMaterial.BaseKeyType = tc.keyType, tc.keyType
		session := keystore.NewKeySession(cancelAfterGetKeyStore{key: keyMaterial})
		session.InitializeSession()
		_, _, err := (&Executor{}).signSingleTransaction(txn, groupKeyAddress.String(), groupKeyAddress.String(), nil, nil, tc.role, session, context.Background())
		if err == nil || !strings.Contains(err.Message, "group signing changed after planning") {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

// A cosigned account's group holding three of a v2 account's transactions:
// /plan sizes the later two as followers, and the frozen-component check
// sizes the held positions the same way, so it reaches /plan's dummies.
// Sized as leaders, three signatures would not fit one group.
func TestFrozenComponentSizesHeldGroupSigningPositions(t *testing.T) {
	groupSnapshot(t)
	service, authorizer, txn := frozenBoundedTestServiceWith(t, 4_500, map[string]string{groupKeyAddress.String(): leanfamily.KeyTypeV2})
	base := service.Planner.Snapshot
	service.Planner.Snapshot = func() PlannerRuntimeSnapshot {
		snapshot := base()
		snapshot.KeyMetadata = maps.Clone(snapshot.KeyMetadata)
		snapshot.KeyMetadata[groupKeyAddress.String()] = PlannerKeyMetadata{
			Category: keys.CategoryDSALsig, BaseKeyType: leanfamily.KeyTypeV2, ValidRekeyTarget: true,
			LogicSigResources: &lsigresource.Profile{
				ProgramBytes: 1_014,
				Default:      &lsigresource.PathProfile{ArgumentBytes: leansphincs.SignatureSize, MaxOpcodeCost: leanv2.MaxOpcodeCost},
				Follower:     &lsigresource.PathProfile{MaxOpcodeCost: leanv2.FollowerOpcodeCost},
			},
		}
		return snapshot
	}
	requests := []signerapi.SignRequest{{AuthAddress: authorizer, TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)}}
	for i := range 3 {
		held := types.Transaction{
			Type:             types.PaymentTx,
			Header:           types.Header{Sender: groupKeyAddress, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: txn.GenesisHash, Note: []byte{byte(i)}},
			PaymentTxnFields: types.PaymentTxnFields{Receiver: types.Address{3}},
		}
		requests = append(requests, signerapi.SignRequest{AuthAddress: groupKeyAddress.String(), TxnBytesHex: txnutil.EncodeWithPrefixHex(held)})
	}
	planned, planErr := service.Planner.PlanGroup(signerapi.GroupSignRequest{Requests: requests})
	if planErr != nil {
		t.Fatalf("PlanGroup() error = %v", planErr)
	}

	componentRequest := signerapi.ComponentRequest{
		Targets: []signerapi.ComponentTarget{{TargetIndex: 0, Kind: signerapi.ComponentTargetKindBase, AuthAddress: authorizer}},
	}
	for i, plannedTxn := range planned.AllTxns {
		componentRequest.GroupBytesHex = append(componentRequest.GroupBytesHex, txnutil.EncodeWithPrefixHex(plannedTxn))
		switch {
		case i == 0:
		case i < len(requests):
			componentRequest.ContextualPositions = append(componentRequest.ContextualPositions,
				signerapi.ComponentContextPosition{TargetIndex: i, AuthAddress: groupKeyAddress.String()})
		default:
			componentRequest.DummyPositions = append(componentRequest.DummyPositions, signerapi.ComponentDummyPosition{TargetIndex: i})
		}
	}
	if _, _, err := service.ValidateFrozenComponentContext(componentRequest); err != nil {
		t.Fatalf("ValidateFrozenComponentContext() error = %v, after /plan's %d dummies", err, planned.DummiesNeeded)
	}
}

// A bounded v2 account with a Merkle recipient list: the planner and executor
// give the leader the signature and its proof and each follower its own proof,
// and the real program accepts every one of the account's transactions as a
// group. A follower runs its own checks: paying a recipient off the list with
// another's proof, it is refused though the leader signed the group.
func TestGroupSigningBoundedFollowersCarryTheirProofs(t *testing.T) {
	groupSnapshot(t)
	provider := lsigprovider.Get(leanfamily.KeyTypeV2)
	listed, other := types.Address{0x31}, types.Address{0x32}
	params := map[string]string{
		boundary.ParameterSpendEffects:   "pay",
		boundary.ParameterRecipients:     listed.String() + "," + other.String(),
		boundary.ParameterListEncoding:   boundary.EncodingMerkle,
		boundary.ParameterRekeyAuthority: boundary.RekeyRefused,
	}
	instance, err := lsigprovider.ResolveInstance(provider, params)
	if err != nil {
		t.Fatal(err)
	}
	keyMaterial, _ := groupKey(t)
	teal, err := provider.(logicsigdsa.TEALGenerator).GenerateTEAL(keyMaterial.PublicKey, instance.Values)
	if err != nil {
		t.Fatal(err)
	}
	program, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}
	arguments := map[lsigresource.AuthorizationPath]uint64{}
	for path, name := range map[lsigresource.AuthorizationPath]string{
		lsigresource.PathSpend: hostmeta.PathSpend, lsigresource.PathSpendingRekey: hostmeta.PathSpendingRekey, lsigresource.PathListedRekey: hostmeta.PathListedRekey,
	} {
		arguments[path] = uint64(instance.Host.ArgumentBytesForPath(name))
	}
	opcodes, err := lsigprovider.ResolveOpcodeProfile(provider, true)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := lsigresource.Materialize(uint64(len(keyMaterial.Bytecode)), nil, arguments, opcodes)
	if err != nil {
		t.Fatal(err)
	}
	genesisHash := types.Digest{9}
	resolver, err := apconfig.NewGenesisHashNetworkResolver(map[string]string{base64.StdEncoding.EncodeToString(genesisHash[:]): "group_auth_test"})
	if err != nil {
		t.Fatal(err)
	}
	key := groupKeyAddress.String()
	planner := NewPlanner(stubPlannerDeps{
		keyTypes: map[string]string{key: leanfamily.KeyTypeV2},
		keyMetadata: map[string]PlannerKeyMetadata{key: {
			Category: keys.CategoryDSALsig, BaseKeyType: leanfamily.KeyTypeV2, Parameters: instance.Values,
			PublicKeyHex: hex.EncodeToString(keyMaterial.PublicKey),
			Host:         instance.Host, LogicSigResources: &profile, ValidRekeyTarget: true,
		}},
	}, PlannerOptions{GenesisHashResolver: resolver})
	req := signerapi.GroupSignRequest{}
	for i, receiver := range []types.Address{listed, other, listed} {
		txn := types.Transaction{
			Type:             types.PaymentTx,
			Header:           types.Header{Sender: groupKeyAddress, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: genesisHash, Note: []byte{byte(i)}},
			PaymentTxnFields: types.PaymentTxnFields{Receiver: receiver, Amount: 1},
		}
		req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: key, TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)})
	}
	plan, planErr := planner.PlanGroup(req)
	if planErr != nil {
		t.Fatalf("PlanGroup() error = %v", planErr)
	}
	keyMaterial.Host, keyMaterial.Parameters = instance.Host, instance.Values
	session := keystore.NewKeySession(freshKeyStore{func() *coresigning.KeyMaterial {
		key, _ := groupKey(t)
		key.Host, key.Parameters = hostmeta.Clone(instance.Host), maps.Clone(instance.Values)
		return key
	}})
	session.InitializeSession()
	result, _, signErr := (&Executor{}).executeGroupSigning(context.Background(), plan, req, session)
	if signErr != nil {
		t.Fatalf("executeGroupSigning() error = %v", signErr)
	}

	group := make([]avmsim.Txn, len(plan.AllTxns))
	for i, txn := range plan.AllTxns {
		group[i] = agFields(txn, algocryptoTxID(txn))
	}
	run := func(fields []avmsim.Txn, index int, args [][]byte) bool {
		t.Helper()
		ok, err := program.RunGroup(avmsim.Group{Txns: fields, Index: index, ID: plan.AllTxns[0].Group[:]}, args, agHooks)
		var unsupported *avmsim.UnsupportedError
		if errors.As(err, &unsupported) {
			t.Fatalf("the program reached something the interpreter cannot run: %v", err)
		}
		return ok
	}
	for i := range req.Requests {
		var stxn types.SignedTxn
		if err := msgpack.Decode(mustDecodeHex(t, result.SignedTxns[i]), &stxn); err != nil {
			t.Fatal(err)
		}
		if leader := i == 0; leader != (len(stxn.Lsig.Args) > 0 && len(stxn.Lsig.Args[0]) > 0) {
			t.Fatalf("transaction %d: base signature slot holds %d bytes", i+1, len(stxn.Lsig.Args[0]))
		}
		if !run(group, i, stxn.Lsig.Args) {
			t.Fatalf("the program refuses transaction %d of the account's group", i+1)
		}
		if i == 1 {
			// The same follower paying a recipient off the list.
			moved := slices.Clone(group)
			moved[1] = maps.Clone(group[1])
			moved[1]["Receiver"] = avmsim.B(bytes.Repeat([]byte{0x33}, 32))
			if run(moved, 1, stxn.Lsig.Args) {
				t.Fatal("a follower paying a recipient off the list was accepted")
			}
		}
	}
}

func algocryptoTxID(txn types.Transaction) [32]byte {
	var id [32]byte
	copy(id[:], algocrypto.TransactionID(txn))
	return id
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
