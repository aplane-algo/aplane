// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policytext

import (
	"bytes"
	"encoding/base64"
	"sort"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/santhosh-tekuri/jsonschema/v6"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
	"github.com/aplane-algo/aplane/pkg/policyschema"
)

const presetTestKey = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"

var (
	presetSender = types.Address{0x11}
	presetListed = types.Address{0x22}
	presetOther  = types.Address{0x33}
)

// presetCap is the mainnet ALGO cap capped-any ships with: 100 ALGO.
const presetCap = 100_000_000

// listDestination adds presetListed to a listed-destinations preset's empty
// set, as an operator does before the key sends anywhere. Other presets
// come back unchanged.
func listDestination(text string) string {
	return strings.Replace(text, `"destinations": []`, `"destinations": ["`+presetListed.String()+`"]`, 1)
}

func decodePreset(t *testing.T, text, key string) (*policy.PolicyV1, error) {
	t.Helper()
	stripped, err := StripComments([]byte(text))
	if err != nil {
		t.Fatalf("StripComments: %v", err)
	}
	return policy.DecodePolicyV1(stripped, key, noderole.RoleCosigner)
}

// Every preset, as shipped, decodes for the key it was rendered for and for
// the node default, passes the published JSON Schema, and draws no
// advisory: each carries a fee cap, and no reject_* flag contradicts a
// route.
func TestCosignerPresetsDecodeAsShipped(t *testing.T) {
	schema := compilePresetSchema(t)
	presets := Presets(noderole.RoleCosigner)
	if len(presets) == 0 {
		t.Fatal("no cosigner presets")
	}
	for _, preset := range presets {
		for _, key := range []string{presetTestKey, policy.DefaultKey} {
			text, err := PresetTemplate(noderole.RoleCosigner, preset.Name, key)
			if err != nil {
				t.Fatalf("%s/%s: %v", preset.Name, key, err)
			}
			doc, err := decodePreset(t, text, key)
			if err != nil {
				t.Fatalf("%s/%s: %v", preset.Name, key, err)
			}
			stripped, err := StripComments([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(stripped))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(instance); err != nil {
				t.Errorf("%s/%s: schema: %v", preset.Name, key, err)
			}
			if doc.Key != key {
				t.Errorf("%s: key = %q, want %q", preset.Name, doc.Key, key)
			}
			if got := doc.Advisories(); len(got) != 0 {
				t.Errorf("%s: advisories %v", preset.Name, got)
			}
		}
	}
}

// listed-destinations applied before any address is added refuses every
// transfer: its set is empty and matches nothing.
func TestCosignerListedDestinationsAsShippedRefusesEveryTransfer(t *testing.T) {
	text, err := PresetTemplate(noderole.RoleCosigner, "listed-destinations", presetTestKey)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := decodePreset(t, text, presetTestKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := doc.Compile(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	mainnet := presetGenesis(t, apconfig.AlgorandMainnetGenesisHash)
	for _, to := range []types.Address{presetSender, presetListed, presetOther} {
		for _, txn := range []types.Transaction{
			{Type: types.PaymentTx, Header: types.Header{Sender: presetSender, Fee: 1000, GenesisHash: mainnet},
				PaymentTxnFields: types.PaymentTxnFields{Receiver: to, Amount: 1}},
			{Type: types.AssetTransferTx, Header: types.Header{Sender: presetSender, Fee: 1000, GenesisHash: mainnet},
				AssetTransferTxnFields: types.AssetTransferTxnFields{XferAsset: 777, AssetReceiver: to}},
		} {
			if presetViolations(txn, cfg) == "" {
				t.Errorf("%s to %s passes an empty listed-destinations", txn.Type, to)
			}
		}
	}
}

// rekeyPresets are the cosigner presets that leave reject_rekey off, so their
// rekey_policy decides; every other preset refuses rekeys through the flag.
var rekeyPresets = map[string]bool{"rekey-guard": true}

// Each preset allows what its name says and nothing more. Every preset but
// those in rekeyPresets refuses rekeys through reject_rekey, checked on the
// compiled config; TestCosignerRekeyGuardRekeys covers rekey-guard's rekeys.
func TestCosignerPresetVerdicts(t *testing.T) {
	mainnet := presetGenesis(t, apconfig.AlgorandMainnetGenesisHash)
	testnet := presetGenesis(t, apconfig.AlgorandTestnetGenesisHash)
	pay := func(genesis types.Digest, to types.Address, amount uint64) types.Transaction {
		return types.Transaction{Type: types.PaymentTx, Header: types.Header{Sender: presetSender, Fee: 1000, GenesisHash: genesis},
			PaymentTxnFields: types.PaymentTxnFields{Receiver: to, Amount: types.MicroAlgos(amount)}}
	}
	axfer := func(to types.Address) types.Transaction {
		return types.Transaction{Type: types.AssetTransferTx, Header: types.Header{Sender: presetSender, Fee: 1000, GenesisHash: mainnet},
			AssetTransferTxnFields: types.AssetTransferTxnFields{XferAsset: 777, AssetAmount: 1, AssetReceiver: to}}
	}
	closeOut := pay(mainnet, presetListed, 1)
	closeOut.CloseRemainderTo = presetListed
	highFee := pay(mainnet, presetSender, 1)
	highFee.Fee = 20_000
	txns := map[string]types.Transaction{
		"self payment":        pay(mainnet, presetSender, 1),
		"payment to listed":   pay(mainnet, presetListed, 1),
		"payment to other":    pay(mainnet, presetOther, 1),
		"asset to listed":     axfer(presetListed),
		"asset to self":       axfer(presetSender),
		"mainnet at cap":      pay(mainnet, presetOther, presetCap),
		"mainnet over cap":    pay(mainnet, presetOther, presetCap+1),
		"testnet over cap":    pay(testnet, presetOther, presetCap+1),
		"close-out":           closeOut,
		"fee over cap":        highFee,
		"application call":    {Type: types.ApplicationCallTx, Header: types.Header{Sender: presetSender, Fee: 1000, GenesisHash: mainnet}},
		"key registration":    {Type: types.KeyRegistrationTx, Header: types.Header{Sender: presetSender, Fee: 1000, GenesisHash: mainnet}},
		"unknown network pay": pay(types.Digest{0xee}, presetSender, 1),
	}
	// Every preset refuses these, whatever its routes.
	alwaysRefused := []string{"close-out", "fee over cap", "application call", "key registration", "unknown network pay"}
	allowed := map[string][]string{
		"deny-all":            nil,
		"rekey-guard":         nil,
		"self-only":           {"self payment", "asset to self"},
		"listed-destinations": {"payment to listed", "asset to listed"},
		"capped-any":          {"self payment", "payment to listed", "payment to other", "asset to listed", "asset to self", "mainnet at cap", "testnet over cap"},
		"any-transfer":        {"self payment", "payment to listed", "payment to other", "asset to listed", "asset to self", "mainnet at cap", "mainnet over cap", "testnet over cap"},
	}
	for _, preset := range Presets(noderole.RoleCosigner) {
		want, ok := allowed[preset.Name]
		if !ok {
			t.Fatalf("preset %s has no verdict expectations", preset.Name)
		}
		text, err := PresetTemplate(noderole.RoleCosigner, preset.Name, presetTestKey)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := decodePreset(t, listDestination(text), presetTestKey)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := doc.Compile(policy.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		// The cosigner signing path refuses rekeys from this flag before
		// any rule below runs.
		if cfg.RejectRekey == rekeyPresets[preset.Name] {
			t.Errorf("%s: reject_rekey = %v", preset.Name, cfg.RejectRekey)
		}
		allows := map[string]bool{}
		for _, name := range want {
			allows[name] = true
		}
		names := make([]string, 0, len(txns))
		for name := range txns {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			violations := presetViolations(txns[name], cfg)
			if allows[name] != (violations == "") {
				t.Errorf("%s: %s allowed = %v (violations %q), want %v", preset.Name, name, violations == "", violations, allows[name])
			}
		}
		for _, name := range alwaysRefused {
			if allows[name] {
				t.Errorf("%s: expectations allow %s, which every preset refuses", preset.Name, name)
			}
		}
	}
}

// rekey-guard cosigns a rekey only to an address its operator lists in
// @rekey_targets, and only as a 0 ALGO self-payment; as shipped it cosigns
// nothing, and it never cosigns a spend.
func TestCosignerRekeyGuardRekeys(t *testing.T) {
	mainnet := presetGenesis(t, apconfig.AlgorandMainnetGenesisHash)
	rekey := func(to types.Address, receiver types.Address, amount uint64) types.Transaction {
		return types.Transaction{Type: types.PaymentTx,
			Header:           types.Header{Sender: presetSender, Fee: 1000, GenesisHash: mainnet, RekeyTo: to},
			PaymentTxnFields: types.PaymentTxnFields{Receiver: receiver, Amount: types.MicroAlgos(amount)}}
	}
	closing := rekey(presetListed, presetSender, 0)
	closing.CloseRemainderTo = presetListed
	axferRekey := types.Transaction{Type: types.AssetTransferTx,
		Header:                 types.Header{Sender: presetSender, Fee: 1000, GenesisHash: mainnet, RekeyTo: presetListed},
		AssetTransferTxnFields: types.AssetTransferTxnFields{XferAsset: 777, AssetReceiver: presetSender}}
	highFee := rekey(presetListed, presetSender, 0)
	highFee.Fee = 20_000
	txns := map[string]types.Transaction{
		"rekey to listed":            rekey(presetListed, presetSender, 0),
		"rekey to other":             rekey(presetOther, presetSender, 0),
		"rekey back to self":         rekey(presetSender, presetSender, 0),
		"rekey with amount":          rekey(presetListed, presetSender, 1),
		"rekey paying another":       rekey(presetListed, presetListed, 0),
		"rekey closing out":          closing,
		"rekey as asset transfer":    axferRekey,
		"rekey over fee cap":         highFee,
		"self payment without rekey": rekey(types.Address{}, presetSender, 0),
		"payment to listed":          rekey(types.Address{}, presetListed, 1),
	}
	for _, listed := range []bool{false, true} {
		text, err := PresetTemplate(noderole.RoleCosigner, "rekey-guard", presetTestKey)
		if err != nil {
			t.Fatal(err)
		}
		if listed {
			text = strings.Replace(text, `"rekey_targets": []`, `"rekey_targets": ["`+presetListed.String()+`"]`, 1)
		}
		doc, err := decodePreset(t, text, presetTestKey)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := doc.Compile(policy.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		for name, txn := range txns {
			verdict, err := policyeval.Evaluate(policyeval.Input{
				Role:  policyeval.RoleCosigner,
				Group: []types.Transaction{txn},
				Slots: []policyeval.Slot{{Index: 0, Policy: cfg}},
			})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			want := policyeval.Reject
			if listed && name == "rekey to listed" {
				want = policyeval.Approve
			}
			if verdict.Outcome != want {
				t.Errorf("listed=%v: %s outcome = %v (violations %v), want %v", listed, name, verdict.Outcome, verdict.Violations, want)
			}
		}
	}
}

func TestPresetTemplateRejectsUnknownNamesAndRoles(t *testing.T) {
	if _, err := PresetTemplate(noderole.RoleCosigner, "nope", presetTestKey); err == nil || !strings.Contains(err.Error(), "listed-destinations") {
		t.Fatalf("unknown preset error = %v, want the list of presets", err)
	}
	// The catalogs are separate: a cosigner-only name is not a signer preset.
	if _, err := PresetTemplate(noderole.RoleSigner, "capped-any", presetTestKey); err == nil || !strings.Contains(err.Error(), "unknown signer policy preset") {
		t.Fatalf("a cosigner preset rendered as a signer one: %v", err)
	}
	if _, err := PresetTemplate(noderole.RoleCosigner, "transfers-only", presetTestKey); err == nil {
		t.Fatal("a signer preset rendered as a cosigner one")
	}
	if Presets("") != nil {
		t.Fatal("a role with no presets has some")
	}
}

// presetViolations is every rule a cosigner applies to txn: the deny and
// routing phases. A cosigner has no review phase.
func presetViolations(txn types.Transaction, cfg *policy.Config) string {
	var ids []string
	for _, phase := range [][]policy.LintViolation{
		policy.CheckTxnPolicyLints(txn, cfg, nil),
		policy.CheckTxnTransferRoutingPolicyLints(txn, cfg),
	} {
		for _, v := range phase {
			ids = append(ids, v.RuleID)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

func presetGenesis(t *testing.T, encoded string) types.Digest {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var out types.Digest
	copy(out[:], decoded)
	return out
}

func compilePresetSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(policyschema.SchemaV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("urn:aplane:policy:v1", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("urn:aplane:policy:v1")
	if err != nil {
		t.Fatal(err)
	}
	return schema
}
