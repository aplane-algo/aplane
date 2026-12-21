// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package txeffects_test

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

// refusalRules and allowRules are every rule ClassifyFor may report. A rule outside
// both would be a branch the O12 test can't account for.
var (
	refusalRules = map[txeffects.Rule]bool{
		txeffects.RuleFeeCeiling: true, txeffects.RuleSpendNotDeclared: true, txeffects.RuleRekeyRefused: true,
		txeffects.RuleHybridRekey: true, txeffects.RuleDeniedEffect: true, txeffects.RuleDeniedType: true,
		txeffects.RuleKeyregNonparticipation: true,
	}
	allowRules = map[txeffects.Rule]txeffects.Path{
		txeffects.RuleSpendAllowed: txeffects.PathSpend,
		txeffects.RuleOpenSpend:    txeffects.PathSpend,
		txeffects.RuleRekeyAllowed: txeffects.PathSpendingRekey,
		txeffects.RuleRekeyListed:  txeffects.PathListedRekey,
	}
)

// grammarDeclarations is every declaration the plain host's bounded shapes
// produce, read from each shape's resolved metadata.
func grammarDeclarations(t *testing.T) map[string]hostmeta.PathDeclaration {
	t.Helper()
	falcon1024.RegisterClient()
	provider, ok := logicsigdsa.Get("aplane.falcon1024.v1").(*plainhost.Provider)
	if !ok {
		t.Fatal("the Falcon plain host is not registered")
	}
	declarations := make(map[string]hostmeta.PathDeclaration)
	for _, shape := range plainhost.Shapes() {
		if shape.Contract() == hostmeta.Bounded3Contract && shape.Cosigner != "" {
			continue // refused before it resolves, so it has no declaration yet
		}
		params := map[string]string{
			boundary.ParameterSpendEffects:   joinSpend(shape.Spend),
			boundary.ParameterRekeyAuthority: shape.Rekey,
		}
		if shape.Encoding != "" {
			params[boundary.ParameterListEncoding] = shape.Encoding
			params[boundary.ParameterRecipients] = types.Address{1}.String() + "," + types.Address{2}.String()
		}
		if shape.AnyRecipient {
			params[boundary.ParameterRecipientScope] = boundary.RecipientScopeAny
		}
		if shape.HasRekeyList() {
			params[boundary.ParameterRekeyTo] = types.Address{3}.String()
		}
		addTestCosigner(params, shape.Cosigner)
		instance, err := provider.ResolveInstance(params)
		if err != nil {
			t.Fatalf("%s: %v", shape.Descriptor(), err)
		}
		declaration, err := instance.Host.Declaration()
		if err != nil {
			t.Fatalf("%s: %v", shape.Descriptor(), err)
		}
		declarations[shape.Descriptor()] = declaration
	}
	return declarations
}

// plainDeclarations is every plain host arrangement, read from the registered
// plain Falcon host's resolved metadata: each rekey setting, with and without a
// cosigner.
func plainDeclarations(t *testing.T) map[string]hostmeta.PathDeclaration {
	t.Helper()
	falcon1024.RegisterClient()
	resolver, ok := lsigprovider.Get("aplane.falcon1024.v1").(lsigprovider.InstanceResolver)
	if !ok {
		t.Fatal("aplane.falcon1024.v1 is not a plain host")
	}
	declarations := make(map[string]hostmeta.PathDeclaration)
	for _, arrangement := range plainhost.Arrangements() {
		params := map[string]string{boundary.ParameterRekeyAuthority: arrangement.Rekey}
		addTestCosigner(params, arrangement.Cosigner)
		if arrangement.Rekey == boundary.RekeyOnlyThese || arrangement.Rekey == boundary.RekeyPlusCosigned {
			params[boundary.ParameterRekeyTo] = types.Address{3}.String()
		}
		instance, err := resolver.ResolveInstance(params)
		if err != nil {
			t.Fatalf("%+v: %v", arrangement, err)
		}
		declaration, err := instance.Host.Declaration()
		if err != nil {
			t.Fatalf("%+v: %v", arrangement, err)
		}
		declarations[fmt.Sprintf("plain %s cosigner=%v", arrangement.Rekey, arrangement.Cosigner)] = declaration
	}
	return declarations
}

func joinSpend(spend []txeffects.SpendEffect) string {
	names := make([]string, len(spend))
	for i, effect := range spend {
		names[i] = string(effect)
	}
	return strings.Join(names, ",")
}

// surfaceCorpus exercises every transaction type the protocol surface lists, with
// every combination of the authority- and value-moving address fields, a
// self-directed zero-value and an outward form, and a fee on each side of the
// default bounded ceiling. A key registration comes also nonparticipating.
func surfaceCorpus(t *testing.T) map[string]types.Transaction {
	t.Helper()
	surface := readProtocolSurface(t)
	var sender, other types.Address
	sender[0], other[0] = 0x51, 0x52
	corpus := make(map[string]types.Transaction)
	for _, entry := range surface.TransactionTypes {
		for _, self := range []bool{true, false} {
			for mask := 0; mask < 16; mask++ {
				for _, fee := range []uint64{1_000, 10_001} {
					txn := types.Transaction{Type: types.TxType(entry.Wire)}
					txn.Sender, txn.Fee = sender, types.MicroAlgos(fee)
					if self {
						txn.Receiver, txn.AssetReceiver = sender, sender
					} else {
						txn.Receiver, txn.AssetReceiver = other, other
						txn.Amount, txn.AssetAmount = 1_000, 1
					}
					if mask&1 != 0 {
						txn.RekeyTo = other
					}
					if mask&2 != 0 {
						txn.CloseRemainderTo = other
					}
					if mask&4 != 0 {
						txn.AssetCloseTo = other
					}
					if mask&8 != 0 {
						txn.AssetSender = other
					}
					name := entry.Name
					if self {
						name += "/self"
					} else {
						name += "/outward"
					}
					corpus[fmt.Sprintf("%s/effects=%04b/fee=%d", name, mask, fee)] = txn
					if txn.Type == types.KeyRegistrationTx {
						txn.Nonparticipation = true
						corpus[fmt.Sprintf("%s/nonparticipating/effects=%04b/fee=%d", name, mask, fee)] = txn
					}
				}
			}
		}
	}
	return corpus
}

// O12: for every declaration the grammar can produce, every effect in the protocol
// surface reaches a named allow or deny rule, never a default branch, and an allow
// is only ever what the declaration states.
func TestClassifyForReachesAnExplicitRuleForEveryEffect(t *testing.T) {
	declarations := grammarDeclarations(t)
	// The general type never refuses every rekey, but an expert template may: its
	// declaration is the grammar's with neither a spending-key rekey nor a list.
	for descriptor, declaration := range declarations {
		if declaration.Rekey == hostmeta.RekeyRefused && declaration.RekeyList {
			declaration.RekeyList = false
			declarations["expert refused, from "+descriptor] = declaration
			break
		}
	}
	maps.Copy(declarations, plainDeclarations(t))
	corpus := surfaceCorpus(t)
	reached := make(map[txeffects.Rule]bool)
	for descriptor, declaration := range declarations {
		plain := declaration.Contract == hostmeta.PlainContract
		for name, txn := range corpus {
			decision, err := txeffects.ClassifyFor(txn, declaration)
			if err != nil {
				t.Fatalf("%s / %s: %v", descriptor, name, err)
			}
			reached[decision.Rule] = true
			// A plain host has no host rules: every transaction that doesn't
			// rekey is a spend, and nothing else is.
			if plain && txn.RekeyTo.IsZero() != (decision.Rule == txeffects.RuleOpenSpend) {
				t.Fatalf("%s / %s: rule %s on a plain host", descriptor, name, decision.Rule)
			}
			if !plain && decision.Rule == txeffects.RuleOpenSpend {
				t.Fatalf("%s / %s: a bounded host took an open spend", descriptor, name)
			}
			if path, allowed := allowRules[decision.Rule]; allowed {
				if decision.Path != path {
					t.Fatalf("%s / %s: rule %s took path %s", descriptor, name, decision.Rule, decision.Path)
				}
			} else if !refusalRules[decision.Rule] {
				t.Fatalf("%s / %s: unaccounted rule %q", descriptor, name, decision.Rule)
			} else if decision.Path != txeffects.PathRefused || decision.Reason == "" {
				t.Fatalf("%s / %s: refusal rule %s gave path %q and reason %q", descriptor, name, decision.Rule, decision.Path, decision.Reason)
			}
			switch decision.Path {
			case txeffects.PathSpend:
				if plain {
					break
				}
				if !declaration.AllowsSpendEffect(string(decision.SpendEffect)) || len(decision.Facts.Effects()) != 0 {
					t.Fatalf("%s / %s: allowed an undeclared spend %q", descriptor, name, decision.SpendEffect)
				}
				if txn.Type == types.KeyRegistrationTx && (declaration.Contract != hostmeta.Bounded3Contract || txn.Nonparticipation) {
					t.Fatalf("%s / %s: allowed a key registration that %s refuses", descriptor, name, declaration.Contract)
				}
			case txeffects.PathSpendingRekey:
				if declaration.Rekey != hostmeta.RekeySpendingKey || txn.Type != types.PaymentTx || txn.Amount != 0 || txn.Receiver != txn.Sender {
					t.Fatalf("%s / %s: allowed a rekey the declaration refuses", descriptor, name)
				}
			case txeffects.PathListedRekey:
				if !declaration.RekeyList || txn.Type != types.PaymentTx || txn.Amount != 0 || txn.Receiver != txn.Sender || len(decision.Facts.Effects()) != 1 {
					t.Fatalf("%s / %s: sent a rekey that is not pure to the listed path", descriptor, name)
				}
			}
		}
	}
	for rule := range refusalRules {
		if !reached[rule] {
			t.Errorf("no transaction in the corpus reached %s", rule)
		}
	}
	for rule := range allowRules {
		if !reached[rule] {
			t.Errorf("no transaction in the corpus reached %s", rule)
		}
	}
}

func TestClassifyForRefusesAnInvalidDeclaration(t *testing.T) {
	ceiling := uint64(1_000)
	for _, tc := range []struct {
		name        string
		declaration hostmeta.PathDeclaration
		want        string
	}{
		{"rekey setting", hostmeta.PathDeclaration{Contract: hostmeta.Bounded2Contract, Rekey: "admin_key"}, "unsupported rekey setting"},
		{"contract", hostmeta.PathDeclaration{Contract: "bounded1", Rekey: hostmeta.RekeyRefused}, "unsupported host contract"},
		{"plain host with bounds", hostmeta.PathDeclaration{Contract: hostmeta.PlainContract, Bounds: &hostmeta.Bounds{SpendEffects: []string{"pay"}, MaxFee: &ceiling}, Rekey: hostmeta.RekeyRefused}, "plain1 has no host rules: bounds must be absent"},
		// Without its bounds a bounded host would be classified as an open
		// spend, with no fee ceiling and no spend-effect list.
		{"bounded host without bounds", hostmeta.PathDeclaration{Contract: hostmeta.Bounded2Contract, Rekey: hostmeta.RekeyRefused}, "bounded2 requires bounds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := txeffects.ClassifyFor(types.Transaction{Type: types.PaymentTx}, tc.declaration)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ClassifyFor() error = %v, want %q", err, tc.want)
			}
		})
	}
}

// A plain host's spend may carry a close or clawback, but a rekey still passes
// only as a pure rekey.
func TestClassifyForPlainHost(t *testing.T) {
	declaration := plainDeclarations(t)["plain plus_cosigned cosigner="+hostmeta.DefaultCosignerComponentKeyType]
	var sender, other types.Address
	sender[0], other[0] = 1, 2
	closing := types.Transaction{Type: types.PaymentTx}
	closing.Sender, closing.Receiver, closing.CloseRemainderTo, closing.Fee = sender, other, other, 1_000_000
	clawback := types.Transaction{Type: types.AssetTransferTx}
	clawback.Sender, clawback.AssetSender, clawback.AssetReceiver = sender, other, sender
	appCall := types.Transaction{Type: types.ApplicationCallTx}
	appCall.Sender = sender
	pureRekey := types.Transaction{Type: types.PaymentTx}
	pureRekey.Sender, pureRekey.Receiver, pureRekey.RekeyTo = sender, sender, other
	closingRekey := closing
	closingRekey.RekeyTo = other
	rekeyingAppCall := appCall
	rekeyingAppCall.RekeyTo = other
	for _, tc := range []struct {
		name string
		txn  types.Transaction
		rule txeffects.Rule
	}{
		{"close with a high fee", closing, txeffects.RuleOpenSpend},
		{"clawback", clawback, txeffects.RuleOpenSpend},
		{"app call", appCall, txeffects.RuleOpenSpend},
		{"pure rekey", pureRekey, txeffects.RuleRekeyAllowed},
		{"rekey with a close", closingRekey, txeffects.RuleHybridRekey},
		{"app call that rekeys", rekeyingAppCall, txeffects.RuleHybridRekey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := txeffects.ClassifyFor(tc.txn, declaration)
			if err != nil || decision.Rule != tc.rule {
				t.Fatalf("decision = %+v, %v; want rule %s", decision, err, tc.rule)
			}
		})
	}
}

func TestClassifyForChecksTheFeeCeilingFirst(t *testing.T) {
	ceiling := uint64(2_000)
	declaration := hostmeta.PathDeclaration{Contract: hostmeta.Bounded2Contract, Bounds: &hostmeta.Bounds{SpendEffects: []string{"pay"}, MaxFee: &ceiling}, Rekey: hostmeta.RekeySpendingKey}
	var sender types.Address
	sender[0] = 1
	txn := types.Transaction{Type: types.PaymentTx}
	txn.Sender, txn.Receiver, txn.Fee = sender, sender, 2_001
	decision, err := txeffects.ClassifyFor(txn, declaration)
	if err != nil || decision.Rule != txeffects.RuleFeeCeiling || !strings.Contains(decision.Reason, "exceeds account maximum 2000") {
		t.Fatalf("decision = %+v, %v", decision, err)
	}
	// Bounds without a ceiling are a corrupt declaration, never a host that
	// may pay any fee.
	declaration.Bounds.MaxFee = nil
	if decision, err := txeffects.ClassifyFor(txn, declaration); err == nil || !strings.Contains(err.Error(), "bounded2 requires max_fee") {
		t.Fatalf("no ceiling: decision = %+v, %v, want the declaration refused", decision, err)
	}
}

// bounded3's fee gate takes one of four forms, one for each combination of
// its optional ceilings: the transfer ceiling caps every type but a key
// registration, and the keyreg ceiling a key registration. A fee over a
// ceiling is refused before anything else, as on bounded2.
func TestClassifyForBounded3FeeGates(t *testing.T) {
	const transfer, keyreg = uint64(1_000), uint64(2_001_000)
	var sender types.Address
	sender[0] = 1
	pay := types.Transaction{Type: types.PaymentTx}
	pay.Sender, pay.Receiver = sender, sender
	register := types.Transaction{Type: types.KeyRegistrationTx}
	register.Sender = sender
	for _, gate := range []struct {
		name                 string
		maxFee, keyregMaxFee *uint64
	}{
		{"neither", nil, nil},
		{"transfer only", new(transfer), nil},
		{"keyreg only", nil, new(keyreg)},
		{"both", new(transfer), new(keyreg)},
	} {
		declaration := hostmeta.PathDeclaration{Contract: hostmeta.Bounded3Contract, Rekey: hostmeta.RekeyRefused,
			Bounds: &hostmeta.Bounds{SpendEffects: []string{"pay", "keyreg"}, MaxFee: gate.maxFee, KeyregMaxFee: gate.keyregMaxFee}}
		for _, fee := range []uint64{0, transfer, transfer + 1, keyreg, keyreg + 1, hostmeta.MaxFeeLimit} {
			for _, txn := range []types.Transaction{pay, register} {
				txn.Fee = types.MicroAlgos(fee)
				ceiling := gate.maxFee
				if txn.Type == types.KeyRegistrationTx {
					ceiling = gate.keyregMaxFee
				}
				want := txeffects.RuleSpendAllowed
				if ceiling != nil && fee > *ceiling {
					want = txeffects.RuleFeeCeiling
				}
				decision, err := txeffects.ClassifyFor(txn, declaration)
				if err != nil || decision.Rule != want {
					t.Errorf("%s, %s at fee %d: decision = %+v, %v; want %s", gate.name, txn.Type, fee, decision, err, want)
				}
			}
		}
	}
}

// A bounded3 key registration is a spend unless it is nonparticipating, which
// is permanent; bounded2 refuses the type. The node's own invariant refuses a
// nonparticipating registration on every key too: the two are layered.
func TestClassifyForKeyRegistration(t *testing.T) {
	var sender, other types.Address
	sender[0], other[0] = 1, 2
	online := types.Transaction{Type: types.KeyRegistrationTx}
	online.Sender, online.VoteFirst, online.VoteLast, online.VoteKeyDilution = sender, 1, 1_000, 100
	online.VotePK[0], online.SelectionPK[0], online.StateProofPK[0] = 1, 2, 3
	offline := types.Transaction{Type: types.KeyRegistrationTx}
	offline.Sender = sender
	nonparticipating := offline
	nonparticipating.Nonparticipation = true
	rekeying := offline
	rekeying.RekeyTo = other
	bounded3 := hostmeta.PathDeclaration{Contract: hostmeta.Bounded3Contract, Rekey: hostmeta.RekeySpendingKey,
		Bounds: &hostmeta.Bounds{SpendEffects: []string{"keyreg"}}}
	bounded2 := hostmeta.PathDeclaration{Contract: hostmeta.Bounded2Contract, Rekey: hostmeta.RekeySpendingKey,
		Bounds: &hostmeta.Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(10_000))}}
	for _, tc := range []struct {
		name        string
		declaration hostmeta.PathDeclaration
		txn         types.Transaction
		rule        txeffects.Rule
	}{
		{"online", bounded3, online, txeffects.RuleSpendAllowed},
		{"offline", bounded3, offline, txeffects.RuleSpendAllowed},
		{"nonparticipating", bounded3, nonparticipating, txeffects.RuleKeyregNonparticipation},
		{"with a rekey", bounded3, rekeying, txeffects.RuleHybridRekey},
		{"on bounded2", bounded2, offline, txeffects.RuleDeniedType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := txeffects.ClassifyFor(tc.txn, tc.declaration)
			if err != nil || decision.Rule != tc.rule {
				t.Fatalf("decision = %+v, %v; want rule %s", decision, err, tc.rule)
			}
			if tc.rule == txeffects.RuleSpendAllowed && (decision.Path != txeffects.PathSpend || decision.SpendEffect != txeffects.SpendEffectKeyreg) {
				t.Fatalf("decision = %+v, want the spend path as keyreg", decision)
			}
		})
	}
	// A pay on a bounded3 account that may only register keys is undeclared.
	pay := types.Transaction{Type: types.PaymentTx}
	pay.Sender, pay.Receiver = sender, sender
	if decision, err := txeffects.ClassifyFor(pay, bounded3); err != nil || decision.Rule != txeffects.RuleSpendNotDeclared {
		t.Fatalf("pay on keyreg-only: decision = %+v, %v", decision, err)
	}
}

// addTestCosigner adds a cosigner of componentKeyType, of its size, and its
// type when it is not the default.
func addTestCosigner(params map[string]string, componentKeyType string) {
	if componentKeyType == "" {
		return
	}
	size, _, _ := hostmeta.CosignerSizes(componentKeyType)
	params[hostmeta.CosignerPublicKeyParameter] = strings.Repeat("41", size)
	if componentKeyType != hostmeta.DefaultCosignerComponentKeyType {
		params[hostmeta.CosignerKeyTypeParameter] = componentKeyType
	}
}
