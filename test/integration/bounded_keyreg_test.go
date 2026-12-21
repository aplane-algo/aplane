// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	slhfamily "github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

const (
	// keyregTransferFee and keyregFee are the bounded3 accounts' ceilings where
	// they have them: the default transfer ceiling, and an incentive-eligible
	// registration's 2,000,000 over it.
	keyregTransferFee = boundary.DefaultMaxFee
	keyregFee         = 2_000_000 + boundary.DefaultMaxFee
)

// keyregFeeForm is a bounded3 account's fee ceilings, each "" for none.
type keyregFeeForm struct {
	name, maxFee, keyregMaxFee string
}

var keyregFeeForms = []keyregFeeForm{
	{name: "no fee limit"},
	{name: "transfer fee limit", maxFee: fmt.Sprint(keyregTransferFee)},
	{name: "keyreg fee limit", keyregMaxFee: fmt.Sprint(keyregFee)},
	{name: "both fee limits", maxFee: fmt.Sprint(keyregTransferFee), keyregMaxFee: fmt.Sprint(keyregFee)},
}

// params are the form's ceilings as creation parameters.
func (form keyregFeeForm) params() map[string]string {
	params := map[string]string{}
	if form.maxFee != "" {
		params[boundary.ParameterMaxFee] = form.maxFee
	}
	if form.keyregMaxFee != "" {
		params[boundary.ParameterKeyregMaxFee] = form.keyregMaxFee
	}
	return params
}

// keyregTxn is a key registration from account: online with random
// participation keys, offline, or giving up participation.
func keyregTxn(t *testing.T, sp types.SuggestedParams, account, mode, note string) types.Transaction {
	t.Helper()
	var txn types.Transaction
	var err error
	switch mode {
	case "online":
		first := uint64(sp.FirstRoundValid)
		txn, err = transaction.MakeKeyRegTxnWithStateProofKey(account, []byte(note), sp,
			randomBase64(t, 32), randomBase64(t, 32), randomBase64(t, 64), first, first+100_000, 10_000, false)
	case "offline":
		txn, err = transaction.MakeKeyRegTxnWithStateProofKey(account, []byte(note), sp, "", "", "", 0, 0, 0, false)
	case "nonparticipating":
		txn, err = transaction.MakeKeyRegTxnWithStateProofKey(account, []byte(note), sp, "", "", "", 0, 0, 0, true)
	default:
		t.Fatalf("unknown keyreg mode %q", mode)
	}
	if err != nil {
		t.Fatalf("build %s keyreg: %v", mode, err)
	}
	return txn
}

// TestBoundedKeyregThroughSigner registers an uncosigned bounded3 account
// online, with and without incentive eligibility, and offline, from apshell,
// as an operator would. Through the signer, a key registration that gives up
// participation, one that also rekeys, and one over its ceiling are refused,
// under each fee form that has a ceiling, and the form without one admits any
// fee. A bounded2 account's key registration is still refused.
func TestBoundedKeyregThroughSigner(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("bounded3 key registrations pay 2 ALGO each: localnet only")
	}
	if os.Getenv("TEST_FUNDING_MNEMONIC") == "" {
		t.Skip("TEST_FUNDING_MNEMONIC not set")
	}
	network, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	funder, err := harness.NewFundTestAccount(network.Client)
	if err != nil {
		t.Fatalf("funding account: %v", err)
	}
	signerd := harness.NewSignerHarness(t)
	if err := signerd.Start(); err != nil {
		t.Fatalf("start signer: %v", err)
	}
	defer func() { _ = signerd.Stop() }()
	apadmin := harness.NewApAdminHarness(t, signerd.GetWorkDir())
	defer apadmin.Cleanup()
	if err := apadmin.UnlockSigner(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	client := signerclient.NewSignerClient(signerd.GetURL())

	generate := func(spend string, form keyregFeeForm, fund uint64) string {
		t.Helper()
		params := form.params()
		params[boundary.ParameterSpendEffects] = spend
		params[boundary.ParameterRecipientScope] = boundary.RecipientScopeAny
		params[boundary.ParameterRekeyAuthority] = boundary.RekeySpendingKey
		account := mustAdminGenerateKeyNoCleanup(t, client, signerd, plainFalconKeyType, params)
		if err := funder.FundMicroAlgosAndWait(account, fund); err != nil {
			t.Fatalf("fund %s: %v", account, err)
		}
		return account
	}
	accounts := map[string]string{}
	for _, form := range keyregFeeForms {
		accounts[form.name] = generate("pay,keyreg", form, 3_000_000)
	}
	bounded2 := generate("pay", keyregFeeForm{}, 1_000_000)

	// /keys reports each account's contract and exactly the ceilings it has.
	keys, err := client.GetKeysWithContext(context.Background())
	if err != nil {
		t.Fatalf("list keys: %v", err)
	}
	reported := map[string]*signerapi.HostInfo{}
	for _, key := range keys.Keys {
		reported[key.Address] = key.Host
	}
	ceiling := func(fee *uint64) string {
		if fee == nil {
			return ""
		}
		return fmt.Sprint(*fee)
	}
	for _, form := range keyregFeeForms {
		host := reported[accounts[form.name]]
		if host == nil || host.Contract != signerapi.HostContractBounded3 || host.Bounds == nil ||
			ceiling(host.Bounds.MaxFee) != form.maxFee || ceiling(host.Bounds.KeyregMaxFee) != form.keyregMaxFee {
			t.Fatalf("%s: /keys host %+v", form.name, host)
		}
	}
	if host := reported[bounded2]; host == nil || host.Contract != signerapi.HostContractBounded2 || host.Bounds == nil || host.Bounds.MaxFee == nil {
		t.Fatalf("bounded2: /keys host %+v", host)
	}

	if err := apadmin.StartUnlockBackground(); err != nil {
		t.Fatalf("background unlock: %v", err)
	}
	defer apadmin.StopUnlockBackground()
	apshell := harness.NewApshellHarness(t)
	balance := func(account string) uint64 {
		t.Helper()
		info, err := network.Client.AccountInformation(account).Do(context.Background())
		if err != nil {
			t.Fatalf("read %s: %v", account, err)
		}
		return info.Amount
	}
	register := func(t *testing.T, account, mode, extra string) string {
		t.Helper()
		command := fmt.Sprintf("keyreg %s %s", account, mode)
		if mode == "online" {
			first := mustSuggestedParams(t, network).FirstRoundValid
			command += fmt.Sprintf(" votekey=%s selkey=%s sproofkey=%s votefirst=%d votelast=%d keydilution=10000",
				randomBase64(t, 32), randomBase64(t, 32), randomBase64(t, 64), first, first+100_000)
		}
		out := runApshellScript(t, apshell, strings.TrimSpace(command+" "+extra))
		if !strings.Contains(out, "Confirmed in round") {
			t.Fatalf("%s: not confirmed:\n%s", command, out)
		}
		return out
	}

	t.Run("online and incentive eligible", func(t *testing.T) {
		account := accounts["keyreg fee limit"]
		before := balance(account)
		register(t, account, "online", "eligible=true")
		info, err := network.Client.AccountInformation(account).Do(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.Status != "Online" || !info.IncentiveEligible {
			t.Fatalf("status %q, incentive eligible %v", info.Status, info.IncentiveEligible)
		}
		// The registration keeps its 2 ALGO, and the signer's charge goes on
		// top, within the keyreg ceiling.
		if fee := before - info.Amount; fee < 2_000_000 || fee > keyregFee {
			t.Fatalf("the registration paid %d, want 2000000 to %d", fee, keyregFee)
		}
	})
	t.Run("online at the suggested fee, then offline", func(t *testing.T) {
		account := accounts["no fee limit"]
		register(t, account, "online", "")
		info, err := network.Client.AccountInformation(account).Do(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if info.Status != "Online" || info.IncentiveEligible {
			t.Fatalf("status %q, incentive eligible %v", info.Status, info.IncentiveEligible)
		}
		register(t, account, "offline", "")
		if status := accountStatus(t, network, account); status != "Offline" {
			t.Fatalf("status after offline keyreg = %q", status)
		}
	})

	// sign posts one transaction for the signer to plan and sign, without
	// submitting it.
	sign := func(account string, txn types.Transaction) (int, string) {
		t.Helper()
		status, body := postSignRequest(t, signerd.GetURL(), signerapi.GroupSignRequest{Requests: []signerapi.SignRequest{
			{AuthAddress: account, TxnBytesHex: txnHexForMatrix(txn)},
		}})
		return status, string(body)
	}
	refused := func(t *testing.T, account string, txn types.Transaction, reason string) {
		t.Helper()
		if status, body := sign(account, txn); status != http.StatusBadRequest || !strings.Contains(body, reason) {
			t.Fatalf("status %d, want %d naming %q:\n%s", status, http.StatusBadRequest, reason, body)
		}
	}
	signed := func(t *testing.T, account string, txn types.Transaction) {
		t.Helper()
		if status, body := sign(account, txn); status != http.StatusOK {
			t.Fatalf("status %d, want %d:\n%s", status, http.StatusOK, body)
		}
	}
	withFee := func(txn types.Transaction, fee uint64) types.Transaction {
		txn.Fee = types.MicroAlgos(fee)
		return txn
	}
	pay := func(account, note string) types.Transaction {
		return corridorPaymentTxn(t, mustSuggestedParams(t, network), account, account, 0, note)
	}
	keyreg := func(account, mode, note string) types.Transaction {
		return keyregTxn(t, mustSuggestedParams(t, network), account, mode, note)
	}

	t.Run("nonparticipation is refused", func(t *testing.T) {
		account := accounts["no fee limit"]
		refused(t, account, keyreg(account, "nonparticipating", "keyreg-nonpart"), "nonparticipating key registration")
	})
	t.Run("a key registration that rekeys is refused", func(t *testing.T) {
		account := accounts["no fee limit"]
		txn := keyreg(account, "offline", "keyreg-hybrid")
		mustSetAddress(t, &txn.RekeyTo, funder.GetAddress())
		refused(t, account, txn, "hybrid")
	})
	for _, form := range keyregFeeForms {
		t.Run("fee ceilings, "+form.name, func(t *testing.T) {
			account := accounts[form.name]
			over := "exceeds account maximum"
			if form.maxFee != "" {
				refused(t, account, withFee(pay(account, "pay-over"), keyregTransferFee+1), over)
			} else {
				signed(t, account, withFee(pay(account, "pay-over"), keyregFee+1))
			}
			if form.keyregMaxFee != "" {
				refused(t, account, withFee(keyreg(account, "offline", "keyreg-over"), keyregFee+1), over)
				// A key registration is held to its own ceiling, not max_fee.
				signed(t, account, withFee(keyreg(account, "offline", "keyreg-at"), keyregFee-boundary.DefaultMaxFee))
			} else {
				signed(t, account, withFee(keyreg(account, "offline", "keyreg-over"), keyregFee+1))
			}
		})
	}
	t.Run("bounded2 refuses a key registration", func(t *testing.T) {
		// The body is JSON, so its quotes are escaped.
		refused(t, bounded2, keyreg(bounded2, "offline", "bounded2-keyreg"), `bounded2 rejects transaction type \"keyreg\"`)
	})
}

// TestBoundedKeyregFeeGatesOnChainLocalnet runs each bounded3 fee form's own
// program on the network, signed here and sent straight to algod, so each
// refusal is the program's: a fee over a ceiling is refused, a fee the form
// does not cap passes, and a key registration that gives up participation is
// refused whatever its fee. Ed25519 and Falcon-1024 render the same gate.
func TestBoundedKeyregFeeGatesOnChainLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("bounded LogicSig execution requires localnet")
	}
	network, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect to localnet: %v", err)
	}
	funder, err := harness.NewFundTestAccount(network.Client)
	if err != nil {
		t.Fatalf("load funding account: %v", err)
	}
	shape := plainhost.Shape{
		Arrangement:  plainhost.Arrangement{Rekey: boundary.RekeyRefused},
		Spend:        []txeffects.SpendEffect{txeffects.SpendEffectPay, txeffects.SpendEffectKeyreg},
		AnyRecipient: true,
	}
	// signGroup puts the group's ten fees on the target: base is a tenth of
	// the target's fee.
	const groupSize = corridorExecutionGroupSize
	for _, keyType := range []string{plainEd25519KeyType, plainFalconKeyType} {
		provider := plainHostProvider(t, network, keyType)
		for _, form := range keyregFeeForms {
			t.Run(keyType+" "+form.name, func(t *testing.T) {
				account := newBoundsAccountWith(t, provider, shape, nil, nil, form.params())
				if account.metadata.Contract != hostmeta.Bounded3Contract {
					t.Fatalf("contract %s", account.metadata.Contract)
				}
				if err := funder.FundMicroAlgosAndWait(account.address, 5_000_000); err != nil {
					t.Fatalf("fund: %v", err)
				}
				submit := func(t *testing.T, accept bool, txn types.Transaction, fee uint64) {
					t.Helper()
					if fee%groupSize != 0 {
						t.Fatalf("fee %d is not a multiple of the group size", fee)
					}
					txn.Fee = types.MicroAlgos(fee / groupSize)
					raw, txid := account.signGroup(t, txn, nil, nil)
					if accept {
						submitCorridorGroupExpectSuccess(t, network, raw, txid)
					} else {
						submitCorridorGroupExpectFailure(t, network, raw)
					}
				}
				sp := func() types.SuggestedParams { return mustSuggestedParams(t, network) }
				pay := func(note string) types.Transaction {
					return corridorPaymentTxn(t, sp(), account.address, account.address, 0, note)
				}
				keyreg := func(mode, note string) types.Transaction { return keyregTxn(t, sp(), account.address, mode, note) }

				// Fees in steps of the group size: over a ceiling is ten more.
				payOver, keyregOver := keyregTransferFee+groupSize, keyregFee+groupSize
				submit(t, false, keyreg("nonparticipating", "nonpart"), keyregTransferFee)
				submit(t, true, keyreg("online", "online"), keyregTransferFee)
				submit(t, form.maxFee == "", pay("pay-over"), payOver)
				submit(t, true, pay("pay-at"), keyregTransferFee)
				submit(t, form.keyregMaxFee == "", keyreg("offline", "keyreg-over"), keyregOver)
				if form.keyregMaxFee != "" {
					submit(t, true, keyreg("offline", "keyreg-at"), keyregFee)
				}
			})
		}
	}
}

// TestBounded3PathFeesAgainstBounded2Localnet measures what keyreg costs the
// paths every account takes: each bounded3 shape without a cosigner, under each
// fee form, and each cosigned one under one form, the forms taking turns, is
// generated at its longest lists on Falcon-1024 and Ed25519, and each of its
// paths is solved as a transaction on its own, its fee by the host's own
// PathFees, beside its bounded2 twin, the same shape without keyreg. A path's group
// may gain at most the one transaction a pooling boundary adds; the test logs
// every path that grows, and the bytes each form adds.
func TestBounded3PathFeesAgainstBounded2Localnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("compiles hundreds of programs: localnet only")
	}
	network, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect to localnet: %v", err)
	}
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	type cost struct{ group, fee uint64 }
	measure := func(account corridorExecutionAccount, opcodes lsigresource.OpcodeProfile) map[string]cost {
		t.Helper()
		fees, err := plainhost.PathFees(account.metadata, opcodes, len(account.bytecode))
		if err != nil {
			t.Fatal(err)
		}
		paths := map[string]uint64{hostmeta.PathSpend: opcodes.Spend}
		if account.metadata.Rekey == hostmeta.RekeySpendingKey {
			paths[hostmeta.PathSpendingRekey] = opcodes.SpendingRekey
		}
		if account.metadata.RekeyList != nil {
			paths[hostmeta.PathListedRekey] = opcodes.ListedRekey
		}
		costs := map[string]cost{}
		for path, opcode := range paths {
			plan, err := lsigresource.Solve(consensus, lsigresource.PlanInput{
				TransactionCount: 1,
				LogicSigs: []lsigresource.Usage{{
					ProgramBytes:  uint64(len(account.bytecode)),
					ArgumentBytes: uint64(account.metadata.ArgumentBytesForPath(path)),
					MaxOpcodeCost: opcode,
				}},
				Dummy: lsigresource.Usage{ProgramBytes: uint64(len(signing.EmbeddedDummyTealTok)), MaxOpcodeCost: signing.DummyOpcodeCost},
			})
			if err != nil {
				t.Fatalf("%s path does not fit: %v", path, err)
			}
			costs[path] = cost{group: plan.GroupSize}
		}
		for _, fee := range fees {
			entry, ok := costs[fee.Name]
			if !ok {
				t.Fatalf("PathFees names a %s path the account does not take", fee.Name)
			}
			entry.fee = fee.Fee
			costs[fee.Name] = entry
		}
		if len(fees) != len(costs) {
			t.Fatalf("PathFees solved %d paths of %d", len(fees), len(costs))
		}
		return costs
	}
	recipients := func(count int) []string {
		list := make([]string, count)
		for i := range list {
			list[i] = algocrypto.GenerateAccount().Address.String()
		}
		return list
	}
	longest := map[string][]string{boundary.EncodingInline: recipients(plainhost.InlineMax), boundary.EncodingMerkle: recipients(plainhost.RecipientsMax)}
	rekeyTo := recipients(rekeylist.MaxEntries)
	for _, keyType := range []string{plainFalconKeyType, plainEd25519KeyType} {
		provider := plainHostProvider(t, network, keyType)
		provider.SetAlgodClient(matrixCompileAlgod(t, network))
		opcodes := provider.HostLogicSigOpcodeProfile()
		twins := map[string]struct {
			bytes int
			costs map[string]cost
		}{}
		for formIndex, form := range keyregFeeForms {
			grown, added, cosigned := 0, map[int]int{}, 0
			for _, shape := range plainhost.Shapes() {
				if shape.Contract() != hostmeta.Bounded3Contract {
					continue
				}
				if shape.Cosigner != "" {
					// The shapes come in runs of the eight spend sets, so the
					// form also turns with each run.
					turn := cosigned + cosigned/8
					if cosigned++; turn%len(keyregFeeForms) != formIndex {
						continue
					}
				}
				account := newBoundsAccountWith(t, provider, shape, longest[shape.Encoding], rekeyTo, form.params())
				costs := measure(account, opcodes)
				twin := shape
				twin.Spend = slices.DeleteFunc(slices.Clone(shape.Spend), func(effect txeffects.SpendEffect) bool { return effect == txeffects.SpendEffectKeyreg })
				if len(twin.Spend) == 0 {
					continue // keyreg alone has no bounded2 twin
				}
				before, ok := twins[twin.Descriptor()]
				if !ok {
					account := newBoundsAccount(t, provider, twin, longest[twin.Encoding], rekeyTo)
					before.bytes, before.costs = len(account.bytecode), measure(account, opcodes)
					twins[twin.Descriptor()] = before
				}
				added[len(account.bytecode)-before.bytes]++
				for path, after := range costs {
					if after.group > before.costs[path].group+1 {
						t.Fatalf("%s %s %s: the %s path's group grows from %d to %d", keyType, form.name, shape.Descriptor(), path, before.costs[path].group, after.group)
					}
					if after.group > before.costs[path].group {
						grown++
						t.Logf("%s %s %s: the %s path's group grows from %d to %d, its fee from %d to %d", keyType, form.name, shape.Descriptor(), path, before.costs[path].group, after.group, before.costs[path].fee, after.fee)
					}
				}
			}
			t.Logf("%s %s: bytes added over the bounded2 twin %v; %d paths' groups grow", keyType, form.name, added, grown)
		}
	}
}

// TestCosignedBoundedKeyregLocalnet registers cosigned bounded3 accounts
// through the cosigned flow. On a spend-cosigned account, with a Falcon
// cosigner and with an Ed25519 one, a key registration takes the spend path
// and asks the cosigner once; the account has both ceilings, so the client
// holds the eligible registration's 2 ALGO fee to keyreg_max_fee, not to the
// transfer ceiling it would overrun. On an account whose cosigner signs only
// rekeys, a key registration never asks it. The mock cosigner applies no
// policy: a cosigner node's shipped default refusing the keyreg, and a per-key
// document allowing it, are TestSignComponentCosignerJudgesAKeyRegistration.
func TestCosignedBoundedKeyregLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("bounded3 key registrations pay 2 ALGO each: localnet only")
	}
	ceilings := keyregFeeForms[3].params()
	bounded3 := func(extra map[string]string) map[string]string {
		params := maps.Clone(ceilings)
		params[boundary.ParameterSpendEffects] = "pay,keyreg"
		params[boundary.ParameterRecipientScope] = boundary.RecipientScopeAny
		params[cosignerrefs.ParamCosignerName] = cosignedReferenceName
		maps.Copy(params, extra)
		return params
	}
	// register signs and submits a key registration from account through the
	// cosigned flow, and returns how many times it asked the cosigner.
	register := func(t *testing.T, n *cosignedNode, account string, eligible bool) int32 {
		t.Helper()
		params := engine.KeyRegParams{Account: account, Mode: "offline"}
		if eligible {
			first := uint64(mustSuggestedParams(t, n.network).FirstRoundValid)
			params = engine.KeyRegParams{
				Account: account, Mode: "online", IncentiveEligible: true,
				VoteKey: randomBase64(t, 32), SelectionKey: randomBase64(t, 32), StateProofKey: randomBase64(t, 64),
				VoteFirst: first, VoteLast: first + 100_000, KeyDilution: 10_000,
			}
		}
		prepared, err := n.eng.PrepareKeyReg(context.Background(), params)
		if err != nil {
			t.Fatalf("prepare %s keyreg: %v", params.Mode, err)
		}
		before := n.cosignerCalls.Load()
		if err := n.submit(t, prepared.Transaction); err != nil {
			t.Fatalf("%s keyreg: %v", params.Mode, err)
		}
		return n.cosignerCalls.Load() - before
	}
	reported := func(t *testing.T, n *cosignedNode, account string) {
		t.Helper()
		keys, err := n.client.GetKeysWithContext(context.Background())
		if err != nil {
			t.Fatalf("list keys: %v", err)
		}
		for _, key := range keys.Keys {
			if key.Address == account {
				if key.SigningFlow != signerapi.SigningFlowCosigned2 || key.Host == nil || key.Host.Contract != signerapi.HostContractBounded3 {
					t.Fatalf("%s: flow %q, host %+v", account, key.SigningFlow, key.Host)
				}
				return
			}
		}
		t.Fatalf("/keys does not list %s", account)
	}

	for _, tc := range []struct{ cosigner, keyType string }{
		{witness.Falcon1024V1, plainFalconKeyType},
		{witness.Ed25519V1, plainEd25519KeyType},
	} {
		t.Run(tc.cosigner+" cosigner", func(t *testing.T) {
			n := newCosignedNode(t, tc.cosigner)
			activatePlainHosts(t, n)
			account := generatePlainHost(t, n, tc.keyType, bounded3(map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyRefused}))
			if err := n.funder.FundMicroAlgosAndWait(account, 3_000_000); err != nil {
				t.Fatalf("fund: %v", err)
			}
			reported(t, n, account)
			if err := n.eng.EnsureSignerCache(context.Background()); err != nil {
				t.Fatalf("refresh signer cache: %v", err)
			}
			if asked := register(t, n, account, true); asked != 1 {
				t.Fatalf("the eligible keyreg asked the cosigner %d times, want once", asked)
			}
			info, err := n.network.Client.AccountInformation(account).Do(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if info.Status != "Online" || !info.IncentiveEligible {
				t.Fatalf("status %q, incentive eligible %v", info.Status, info.IncentiveEligible)
			}
			if asked := register(t, n, account, false); asked != 1 {
				t.Fatalf("the offline keyreg asked the cosigner %d times, want once", asked)
			}
		})
	}
	t.Run("rekey-only cosigner", func(t *testing.T) {
		n := newCosignedNode(t, witness.Falcon1024V1)
		account := generatePlainHost(t, n, plainFalconKeyType, bounded3(map[string]string{
			boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
			boundary.ParameterCosignerScope:  boundary.CosignerScopeRekeyOnly,
		}))
		reported(t, n, account)
		if err := n.eng.EnsureSignerCache(context.Background()); err != nil {
			t.Fatalf("refresh signer cache: %v", err)
		}
		if asked := register(t, n, account, false); asked != 0 {
			t.Fatalf("the keyreg asked a rekey-only cosigner %d times", asked)
		}
		if status := accountStatus(t, n.network, account); status != "Offline" {
			t.Fatalf("status = %q", status)
		}
	})
}

// TestBoundedKeyregGroupLocalnet signs a key registration and a payment from
// one SLH-DSA-SHA2-128s v2 bounded3 account as one group, in each order, with
// one /sign request each, and lands them: the leader carries the signature
// and the other is a follower, so each transaction type takes both roles.
func TestBoundedKeyregGroupLocalnet(t *testing.T) {
	if harness.IntegrationNetwork() != harness.IntegrationNetworkLocalnet {
		t.Skip("localnet only")
	}
	if os.Getenv("TEST_FUNDING_MNEMONIC") == "" {
		t.Skip("TEST_FUNDING_MNEMONIC not set")
	}
	lockOnDisconnect := false
	harness.CloneSharedTestEnv(t, harness.TestEnvCloneOptions{LockOnDisconnect: &lockOnDisconnect})
	network, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	funder, err := harness.NewFundTestAccount(network.Client)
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
	client := signerclient.NewSignerClient(signerd.GetURL())
	if err := apadmin.ActivateKeyType(slhfamily.KeyTypeV2); err != nil {
		t.Fatalf("activate %s: %v", slhfamily.KeyTypeV2, err)
	}
	account := mustAdminGenerateKey(t, client, signerd, slhfamily.KeyTypeV2, map[string]string{
		boundary.ParameterSpendEffects:   "pay,keyreg",
		boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
		boundary.ParameterRekeyAuthority: boundary.RekeyRefused,
		boundary.ParameterKeyregMaxFee:   fmt.Sprint(keyregFee),
	})
	if err := funder.FundMicroAlgosAndWait(account, 2_000_000); err != nil {
		t.Fatalf("fund: %v", err)
	}

	land := func(t *testing.T, txns ...types.Transaction) {
		t.Helper()
		requests := make([]signerapi.SignRequest, len(txns))
		for i, txn := range txns {
			requests[i] = signerapi.SignRequest{AuthAddress: account, TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)}
		}
		resp, err := client.RequestGroupSignWithContext(context.Background(), requests)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		var raw bytes.Buffer
		var lead types.SignedTxn
		for i, encoded := range resp.Signed {
			decoded := mustHexDecode(t, encoded)
			raw.Write(decoded)
			if i >= len(txns) {
				continue
			}
			var stxn types.SignedTxn
			if err := msgpack.Decode(decoded, &stxn); err != nil {
				t.Fatal(err)
			}
			if stxn.Txn.Type != txns[i].Type {
				t.Fatalf("transaction %d is a %s, want %s", i+1, stxn.Txn.Type, txns[i].Type)
			}
			if leader := i == 0; leader != (len(stxn.Lsig.Args) > 0 && len(stxn.Lsig.Args[0]) > 0) {
				t.Fatalf("transaction %d: only the leader should carry the signature", i+1)
			}
			if i == 0 {
				lead = stxn
			}
		}
		if _, err := network.Client.SendRawTransaction(raw.Bytes()).Do(context.Background()); err != nil {
			t.Fatalf("submit: %v", err)
		}
		if _, err := network.WaitForConfirmation(algocrypto.GetTxID(lead.Txn), 10); err != nil {
			t.Fatalf("confirm: %v", err)
		}
	}
	pay := func(note string) types.Transaction {
		return corridorPaymentTxn(t, mustSuggestedParams(t, network), account, funder.GetAddress(), 1, note)
	}
	keyreg := func(mode, note string) types.Transaction {
		return keyregTxn(t, mustSuggestedParams(t, network), account, mode, note)
	}

	t.Run("a key registration leads", func(t *testing.T) {
		land(t, keyreg("online", "keyreg-leads"), pay("pay-follows"))
		if status := accountStatus(t, network, account); status != "Online" {
			t.Fatalf("status = %q", status)
		}
	})
	t.Run("a key registration follows", func(t *testing.T) {
		land(t, pay("pay-leads"), keyreg("offline", "keyreg-follows"))
		if status := accountStatus(t, network, account); status != "Offline" {
			t.Fatalf("status = %q", status)
		}
	})
}
