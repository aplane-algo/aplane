// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/boundary"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	leanfamily "github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// groupHostAccount is a leanSPHINCS v2 overlay or bounded account made from one
// generation request: its program in the interpreter, and a planner holding its
// stored metadata.
type groupHostAccount struct {
	t       *testing.T
	key     string
	host    *hostmeta.Metadata
	params  map[string]string
	program *avmsim.Program
	planner *Planner
	genesis types.Digest
}

type rekeyListPreparer interface {
	PrepareRekeyList(privateKey []byte, params map[string]string) (map[string]string, error)
}

type hostMetadataBuilder interface {
	BuildHostMetadata(publicKey []byte, params map[string]string, bytecode []byte) (*hostmeta.Metadata, error)
}

func newGroupHostAccount(t *testing.T, request map[string]string) *groupHostAccount {
	t.Helper()
	groupSnapshot(t)
	provider := lsigprovider.Get(leanfamily.KeyTypeV2)
	instance, err := lsigprovider.ResolveInstance(provider, request)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	keyMaterial, _ := groupKey(t)
	params, err := provider.(rekeyListPreparer).PrepareRekeyList(keyMaterial.Value.(*coresigning.LsigKeyMaterial).PrivateKey, instance.Values)
	if err != nil {
		t.Fatalf("prepare the rekey list: %v", err)
	}
	teal, err := provider.(logicsigdsa.TEALGenerator).GenerateTEAL(keyMaterial.PublicKey, params)
	if err != nil {
		t.Fatal(err)
	}
	program, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}
	host, err := provider.(hostMetadataBuilder).BuildHostMetadata(keyMaterial.PublicKey, params, keyMaterial.Bytecode)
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
	profile, err := lsigresource.Materialize(uint64(len(keyMaterial.Bytecode)), nil, arguments, opcodes)
	if err != nil {
		t.Fatal(err)
	}
	genesis := types.Digest{9}
	resolver, err := apconfig.NewGenesisHashNetworkResolver(map[string]string{base64.StdEncoding.EncodeToString(genesis[:]): "group_auth_test"})
	if err != nil {
		t.Fatal(err)
	}
	key := groupKeyAddress.String()
	planner := NewPlanner(stubPlannerDeps{
		keyTypes: map[string]string{key: leanfamily.KeyTypeV2},
		keyMetadata: map[string]PlannerKeyMetadata{key: {
			Category: keys.CategoryDSALsig, BaseKeyType: leanfamily.KeyTypeV2, Parameters: params,
			PublicKeyHex: hex.EncodeToString(keyMaterial.PublicKey),
			Host:         host, LogicSigResources: &profile, ValidRekeyTarget: true,
		}},
	}, PlannerOptions{GenesisHashResolver: resolver})
	return &groupHostAccount{t: t, key: key, host: host, params: params, program: program, planner: planner, genesis: genesis}
}

func (a *groupHostAccount) header(note int) types.Header {
	return types.Header{Sender: groupKeyAddress, Fee: 1_000, FirstValid: 1, LastValid: 10, GenesisHash: a.genesis, Note: []byte{byte(note)}}
}

func (a *groupHostAccount) pay(note int, to types.Address, amount uint64) types.Transaction {
	return types.Transaction{Type: types.PaymentTx, Header: a.header(note), PaymentTxnFields: types.PaymentTxnFields{Receiver: to, Amount: types.MicroAlgos(amount)}}
}

func (a *groupHostAccount) axfer(note int, to types.Address, amount uint64) types.Transaction {
	return types.Transaction{Type: types.AssetTransferTx, Header: a.header(note), AssetTransferTxnFields: types.AssetTransferTxnFields{XferAsset: 77, AssetReceiver: to, AssetAmount: amount}}
}

func (a *groupHostAccount) rekey(note int, to types.Address) types.Transaction {
	txn := a.pay(note, groupKeyAddress, 0)
	txn.RekeyTo = to
	return txn
}

func (a *groupHostAccount) request(txns ...types.Transaction) signerapi.GroupSignRequest {
	req := signerapi.GroupSignRequest{}
	for _, txn := range txns {
		req.Requests = append(req.Requests, signerapi.SignRequest{AuthAddress: a.key, TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)})
	}
	return req
}

// signedGroupHost is a signed group: its plan, the account's signed
// transactions, and every transaction's fields for the interpreter.
type signedGroupHost struct {
	plan   *PlanResult
	signed []types.SignedTxn
	fields []avmsim.Txn
}

// sign plans and signs txns, and checks that none of the account's
// transactions carries more argument bytes than the planner sized it for.
func (a *groupHostAccount) sign(txns ...types.Transaction) (*signedGroupHost, *ServiceError) {
	a.t.Helper()
	req := a.request(txns...)
	plan, planErr := a.planner.PlanGroup(req)
	if planErr != nil {
		return nil, planErr
	}
	session := keystore.NewKeySession(freshKeyStore{func() *coresigning.KeyMaterial {
		key, _ := groupKey(a.t)
		key.Host, key.Parameters = hostmeta.Clone(a.host), maps.Clone(a.params)
		return key
	}})
	session.InitializeSession()
	masks := approveAsGates(a.t, req, plan)
	result, _, signErr := (&Executor{}).executeGroupSigning(context.Background(), plan, req, masks, session)
	if signErr != nil {
		return nil, signErr
	}
	s := &signedGroupHost{plan: plan}
	for i, encoded := range result.SignedTxns {
		var stxn types.SignedTxn
		if err := msgpack.Decode(mustDecodeHex(a.t, encoded), &stxn); err != nil {
			a.t.Fatal(err)
		}
		s.signed = append(s.signed, stxn)
		s.fields = append(s.fields, agFields(plan.AllTxns[i], algocryptoTxID(plan.AllTxns[i])))
	}
	for i := range txns {
		path, err := logicSigAuthorizationPath(plan.HostItems[i].Path)
		if err != nil {
			a.t.Fatal(err)
		}
		usage, err := logicSigUsage(a.planner.Snapshot().KeyMetadata[a.key], path, plan.GroupRoles[i], true)
		if err != nil {
			a.t.Fatalf("transaction %d usage: %v", i+1, err)
		}
		var carried uint64
		for _, arg := range s.signed[i].Lsig.Args {
			carried += uint64(len(arg))
		}
		if carried > usage.ArgumentBytes {
			a.t.Errorf("transaction %d carries %d argument bytes, sized for %d", i+1, carried, usage.ArgumentBytes)
		}
	}
	return s, nil
}

func (a *groupHostAccount) mustSign(txns ...types.Transaction) *signedGroupHost {
	a.t.Helper()
	s, err := a.sign(txns...)
	if err != nil {
		a.t.Fatalf("sign: %v", err)
	}
	return s
}

// accepts runs the program on the group's transaction at index with args,
// after change edits a copy of the group's fields.
func (a *groupHostAccount) accepts(s *signedGroupHost, index int, args [][]byte, change func(group []avmsim.Txn)) bool {
	a.t.Helper()
	fields := make([]avmsim.Txn, len(s.fields))
	for i := range s.fields {
		fields[i] = maps.Clone(s.fields[i])
	}
	if change != nil {
		change(fields)
	}
	ok, err := a.program.RunGroup(avmsim.Group{Txns: fields, Index: index, ID: s.plan.AllTxns[0].Group[:]}, args, agHooks)
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		a.t.Fatalf("the program reached something the interpreter cannot run: %v", err)
	}
	return ok
}

func address32(b byte) avmsim.Value {
	var address types.Address
	for i := range address {
		address[i] = b
	}
	return avmsim.B(address[:])
}

// A bounded account with a Merkle recipient list and a rekey-to list signs a
// payment, an asset transfer, an opt-in, a self payment and a listed rekey as
// one group: the first carries the signature, and every transaction its own
// proofs, which the program checks on each. A follower that breaks the
// account's rules, or carries another's proof, is refused, as is one after an
// earlier rekey or close; the planner refuses what the program would.
func TestGroupHostFollowersKeepTheirOwnRules(t *testing.T) {
	first, second, target, other, off := types.Address{0x31}, types.Address{0x32}, types.Address{0x41}, types.Address{0x42}, types.Address{0x55}
	a := newGroupHostAccount(t, map[string]string{
		boundary.ParameterSpendEffects:   "pay,axfer,asset_opt_in",
		boundary.ParameterRecipients:     first.String() + "," + second.String(),
		boundary.ParameterListEncoding:   boundary.EncodingMerkle,
		boundary.ParameterRekeyAuthority: boundary.RekeyOnlyThese,
		boundary.ParameterRekeyTo:        target.String() + "," + other.String(),
	})
	s := a.mustSign(a.pay(0, first, 5), a.axfer(1, second, 7), a.axfer(2, groupKeyAddress, 0), a.pay(3, groupKeyAddress, 9), a.rekey(4, target))
	argsOf := func(i int) [][]byte { return s.signed[i].Lsig.Args }
	for i := range 5 {
		// A follower with no proof to carry has its empty slots trimmed away.
		if signed := len(argsOf(i)) > 0 && len(argsOf(i)[0]) > 0; signed != (i == 0) {
			t.Errorf("transaction %d: signed %v", i+1, signed)
		}
		if !a.accepts(s, i, argsOf(i), nil) {
			t.Errorf("the program refuses transaction %d", i+1)
		}
	}
	refused := []struct {
		name   string
		index  int
		args   [][]byte
		change func(group []avmsim.Txn)
	}{
		{"an asset transfer moved off the list", 1, argsOf(1), func(g []avmsim.Txn) { g[1]["AssetReceiver"] = address32(0x55) }},
		{"an asset transfer over the fee ceiling", 1, argsOf(1), func(g []avmsim.Txn) { g[1]["Fee"] = avmsim.U(50_001) }},
		{"an asset transfer that closes the holding", 1, argsOf(1), func(g []avmsim.Txn) { g[1]["AssetCloseTo"] = address32(0x55) }},
		{"a clawback", 1, argsOf(1), func(g []avmsim.Txn) { g[1]["AssetSender"] = address32(0x55) }},
		{"a payment that closes the account", 3, argsOf(3), func(g []avmsim.Txn) { g[3]["CloseRemainderTo"] = address32(0x55) }},
		{"a self payment moved off the list", 3, argsOf(3), func(g []avmsim.Txn) { g[3]["Receiver"] = address32(0x55) }},
		{"a payment off the list with another's proof", 3, argsOf(1), func(g []avmsim.Txn) { g[3]["Receiver"] = address32(0x55) }},
		{"the first recipient's proof on a payment to the second", 1, argsOf(0), nil},
		{"an opt-in turned into a key registration", 2, argsOf(2), func(g []avmsim.Txn) { g[2]["TypeEnum"] = avmsim.U(2) }},
		{"an opt-in turned into an app call", 2, argsOf(2), func(g []avmsim.Txn) { g[2]["TypeEnum"] = avmsim.U(6) }},
		{"a rekey off the list", 4, argsOf(4), func(g []avmsim.Txn) { g[4]["RekeyTo"] = address32(0x55) }},
		{"a rekey that also pays", 4, argsOf(4), func(g []avmsim.Txn) { g[4]["Amount"] = avmsim.U(1) }},
		{"a rekey with no list proof", 4, nil, nil},
		{"a rekey carrying a recipient proof in the list slot", 4, [][]byte{{}, {}, {}, {}, argsOf(1)[3]}, nil},
		{"a payment that also rekeys", 3, argsOf(4), func(g []avmsim.Txn) {
			g[3]["RekeyTo"], g[3]["Receiver"], g[3]["Amount"] = g[4]["RekeyTo"], address32(0x31), avmsim.U(5)
		}},
		{"the leader without its signature", 0, [][]byte{{}, {}, {}, argsOf(0)[3]}, nil},
		{"the leader with no arguments", 0, nil, nil},
		{"a follower with no earlier transaction from the account", 1, argsOf(1), func(g []avmsim.Txn) { g[0]["Sender"] = address32(0x66) }},
		{"a follower after an earlier rekey", 3, argsOf(3), func(g []avmsim.Txn) { g[1]["RekeyTo"] = address32(0x41) }},
		{"a follower after an earlier close", 3, argsOf(3), func(g []avmsim.Txn) { g[1]["CloseRemainderTo"] = address32(0x41) }},
	}
	for _, r := range refused {
		if a.accepts(s, r.index, r.args, r.change) {
			t.Errorf("the program accepted %s", r.name)
		}
	}
	// A follower's program ignores whatever its base signature slots hold.
	if !a.accepts(s, 3, argsOf(0), nil) {
		t.Error("a self payment carrying the leader's arguments was refused")
	}

	withFee := func(txn types.Transaction, fee uint64) types.Transaction { txn.Fee = types.MicroAlgos(fee); return txn }
	closing := a.pay(1, second, 1)
	closing.CloseRemainderTo = second
	for name, group := range map[string][]types.Transaction{
		"a rekey before the account's last transaction": {a.pay(0, first, 5), a.rekey(1, target), a.pay(2, second, 1)},
		"a rekey off the list":                          {a.pay(0, first, 5), a.rekey(1, off)},
		"a follower paying off the list":                {a.pay(0, first, 5), a.pay(1, off, 1)},
		"a follower over the fee ceiling":               {a.pay(0, first, 5), withFee(a.pay(1, second, 1), 60_000)},
		"a follower that closes the account":            {a.pay(0, first, 5), closing},
		"a follower key registration":                   {a.pay(0, first, 5), {Type: types.KeyRegistrationTx, Header: a.header(1)}},
	} {
		if _, err := a.sign(group...); err == nil {
			t.Errorf("the signer signed %s", name)
		}
	}
}

// A limits-only account under a low fee ceiling signs sixteen payments as one
// group, the signer's charge spread under the ceiling on each, and the program
// accepts every one. A follower over the ceiling, or of a kind the account
// refuses, is refused.
func TestGroupHostLimitsOnlyFeeCeiling(t *testing.T) {
	a := newGroupHostAccount(t, map[string]string{
		boundary.ParameterSpendEffects:   "pay",
		boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
		boundary.ParameterRekeyAuthority: boundary.RekeyRefused,
		boundary.ParameterMaxFee:         "9000",
	})
	var payments []types.Transaction
	for i := range 16 {
		payments = append(payments, a.pay(i, types.Address{byte(i + 1)}, 1))
	}
	s := a.mustSign(payments...)
	for i := range payments {
		if fee := uint64(s.plan.AllTxns[i].Fee); fee > 9_000 {
			t.Errorf("transaction %d pays %d, over the ceiling", i+1, fee)
		}
		if !a.accepts(s, i, s.signed[i].Lsig.Args, nil) {
			t.Errorf("the program refuses transaction %d of sixteen", i+1)
		}
	}
	for name, change := range map[string]func(g []avmsim.Txn){
		"over the fee ceiling": func(g []avmsim.Txn) { g[1]["Fee"] = avmsim.U(9_001) },
		"an asset transfer":    func(g []avmsim.Txn) { g[1]["TypeEnum"] = avmsim.U(4) },
		"a rekey": func(g []avmsim.Txn) {
			g[1]["RekeyTo"], g[1]["Amount"], g[1]["Receiver"] = address32(9), avmsim.U(0), g[1]["Sender"]
		},
		"a close": func(g []avmsim.Txn) { g[1]["CloseRemainderTo"] = address32(9) },
	} {
		if a.accepts(s, 1, s.signed[1].Lsig.Args, change) {
			t.Errorf("the program accepted a follower %s", name)
		}
	}
}

// groupCandidate is a transaction tried as an account's second in a group.
type groupCandidate struct {
	name string
	txn  types.Transaction
	// terminal rekeys or closes, so it can only be the account's last.
	terminal bool
	// unlisted pays an address off the account's recipient list.
	unlisted bool
}

// On overlay and bounded programs of each kind, the signer and the program
// agree on every follower: each one the signer assembles is accepted, and each
// one it refuses is refused whichever follower's arguments it carries. The one
// difference is v1's too: the signer leaves a payment off an inline list to the
// program, which refuses it.
func TestGroupHostFollowersAgreeWithTheProgram(t *testing.T) {
	listed, target, off := types.Address{0x31}, types.Address{0x41}, types.Address{0x55}
	recipients := listed.String() + "," + types.Address{0x32}.String()
	rekeyTo := target.String() + "," + types.Address{0x42}.String()
	overlay := func(rekey string) map[string]string {
		request := map[string]string{boundary.ParameterRekeyAuthority: rekey}
		if rekey == boundary.RekeyOnlyThese {
			request[boundary.ParameterRekeyTo] = rekeyTo
		}
		return request
	}
	bounded := func(encoding, rekey string) map[string]string {
		request := overlay(rekey)
		request[boundary.ParameterSpendEffects] = "pay,axfer,asset_opt_in"
		if encoding == "" {
			request[boundary.ParameterRecipientScope] = boundary.RecipientScopeAny
		} else {
			request[boundary.ParameterListEncoding], request[boundary.ParameterRecipients] = encoding, recipients
		}
		return request
	}
	programs := []struct {
		name     string
		request  map[string]string
		encoding string
	}{
		{"plain1, rekey refused", overlay(boundary.RekeyRefused), ""},
		{"plain1, spending-key rekey", overlay(boundary.RekeySpendingKey), ""},
		{"plain1, rekey-to list", overlay(boundary.RekeyOnlyThese), ""},
		{"Merkle, rekey refused", bounded(boundary.EncodingMerkle, boundary.RekeyRefused), boundary.EncodingMerkle},
		{"Merkle, spending-key rekey", bounded(boundary.EncodingMerkle, boundary.RekeySpendingKey), boundary.EncodingMerkle},
		{"Merkle, rekey-to list", bounded(boundary.EncodingMerkle, boundary.RekeyOnlyThese), boundary.EncodingMerkle},
		{"inline, rekey-to list", bounded(boundary.EncodingInline, boundary.RekeyOnlyThese), boundary.EncodingInline},
		{"limits only", bounded("", boundary.RekeyRefused), ""},
	}
	for _, program := range programs {
		t.Run(program.name, func(t *testing.T) {
			a := newGroupHostAccount(t, program.request)
			with := func(txn types.Transaction, change func(*types.Transaction)) types.Transaction {
				change(&txn)
				return txn
			}
			candidates := []groupCandidate{
				{name: "a listed payment", txn: a.pay(1, listed, 5)},
				{name: "an unlisted payment", txn: a.pay(2, off, 5), unlisted: true},
				{name: "a self payment", txn: a.pay(3, groupKeyAddress, 5)},
				{name: "a listed asset transfer", txn: a.axfer(4, listed, 5)},
				{name: "an unlisted asset transfer", txn: a.axfer(5, off, 5), unlisted: true},
				{name: "an opt-in", txn: a.axfer(6, groupKeyAddress, 0)},
				{name: "a key registration", txn: types.Transaction{Type: types.KeyRegistrationTx, Header: a.header(7)}},
				{name: "an app call", txn: types.Transaction{Type: types.ApplicationCallTx, Header: a.header(8),
					ApplicationFields: types.ApplicationFields{ApplicationCallTxnFields: types.ApplicationCallTxnFields{ApplicationID: 5}}}},
				{name: "an asset freeze", txn: types.Transaction{Type: types.AssetFreezeTx, Header: a.header(9),
					AssetFreezeTxnFields: types.AssetFreezeTxnFields{FreezeAccount: listed, FreezeAsset: 5}}},
				{name: "a payment over the fee ceiling", txn: with(a.pay(10, listed, 5), func(x *types.Transaction) { x.Fee = 50_001 })},
				{name: "an asset transfer that closes the holding", txn: with(a.axfer(11, listed, 5), func(x *types.Transaction) { x.AssetCloseTo = listed })},
				{name: "a clawback", txn: with(a.axfer(12, listed, 5), func(x *types.Transaction) { x.AssetSender = off })},
				{name: "a listed rekey", txn: a.rekey(13, target), terminal: true},
				{name: "an unlisted rekey", txn: a.rekey(14, off), terminal: true},
				{name: "a payment that rekeys", txn: with(a.pay(15, listed, 5), func(x *types.Transaction) { x.RekeyTo = target }), terminal: true},
				{name: "a payment that closes", txn: with(a.pay(16, listed, 5), func(x *types.Transaction) { x.CloseRemainderTo = listed }), terminal: true},
				{name: "a rekey that closes", txn: with(a.rekey(17, target), func(x *types.Transaction) { x.CloseRemainderTo = listed }), terminal: true},
			}
			leader := a.pay(0, groupKeyAddress, 0)
			// The signer's verdict on each as the account's second transaction.
			// A Merkle proof for an unlisted recipient fails at signing.
			admitted := make([]bool, len(candidates))
			for i, c := range candidates {
				_, err := a.planner.PlanGroup(a.request(leader, c.txn))
				admitted[i] = err == nil && (program.encoding != boundary.EncodingMerkle || !c.unlisted)
			}
			// Sign the leader with every admitted candidate, the first that
			// rekeys or closes last.
			group, positions := []types.Transaction{leader}, map[int]int{}
			last := -1
			for i, c := range candidates {
				switch {
				case !admitted[i]:
				case !c.terminal:
					positions[i] = len(group)
					group = append(group, c.txn)
				case last < 0:
					last = i
				}
			}
			if last >= 0 {
				positions[last] = len(group)
				group = append(group, candidates[last].txn)
			}
			s := a.mustSign(group...)
			if !a.accepts(s, 0, s.signed[0].Lsig.Args, nil) {
				t.Fatal("the program refuses the leader")
			}
			var everyArgs [][][]byte
			for i, c := range candidates {
				position, signed := positions[i]
				if !signed {
					continue
				}
				everyArgs = append(everyArgs, s.signed[position].Lsig.Args)
				want := program.encoding != boundary.EncodingInline || !c.unlisted
				if got := a.accepts(s, position, s.signed[position].Lsig.Args, nil); got != want {
					t.Errorf("%s as follower %d: the program accepts it %v, want %v", c.name, position, got, want)
				}
			}
			// Every other candidate straight behind the leader, with each
			// follower's arguments in turn and none.
			everyArgs = append(everyArgs, nil)
			pair := &signedGroupHost{plan: s.plan, fields: []avmsim.Txn{s.fields[0], nil}}
			for i, c := range candidates {
				if _, signed := positions[i]; signed {
					continue
				}
				pair.fields[1] = agFields(c.txn, algocryptoTxID(c.txn))
				accepted := false
				for _, args := range everyArgs {
					accepted = accepted || a.accepts(pair, 1, args, nil)
				}
				if accepted != admitted[i] {
					t.Errorf("%s: the signer admits it %v, the program accepts it %v", c.name, admitted[i], accepted)
				}
			}
		})
	}
}
