// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
)

// An expert template whose only rekey is to a listed address. It spends ALGO
// and assets under author TEAL that admits everything, so the program's rules
// are the envelope and the rekey path.
const onlyTheseTemplateYAML = `schema_version: 2
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: strict
publisher: test
family: only-these
version: 1
display_name: "Only These"
valid_rekey_target: true
max_opcode_cost: 20000

bounded:
  contract: bounded2
  spend_effects: [pay, axfer, asset_opt_in]
  max_fee: 10000
  rekey: only_these

template_variables: []

teal: |
  pushint 1
  assert
`

var (
	rekeyListSpendingKey  = bytes.Repeat([]byte{0x21}, falcon1024family.PublicKeySize)
	rekeyListPrivateKey   = bytes.Repeat([]byte{0x77}, 64)
	rekeyListListedA      = rekeyListAddress(1)
	rekeyListListedB      = rekeyListAddress(2)
	rekeyListUnlisted     = rekeyListAddress(3)
	rekeyListAccount      = rekeyListAddress(9)
	rekeyListEntriesParam = rekeyListListedA.String() + "," + rekeyListListedB.String()
)

func rekeyListAddress(b byte) types.Address {
	var a types.Address
	a[0], a[31] = b, 1
	return a
}

func onlyTheseProvider(t *testing.T) *composeddsa.ComposedDSA {
	t.Helper()
	return authorAllowlistProvider(t, onlyTheseTemplateYAML)
}

func TestOnlyTheseTemplateDeclaresTheListContract(t *testing.T) {
	provider := onlyTheseProvider(t)
	var injected bool
	for _, def := range provider.CreationParams() {
		if def.Name == hostmeta.RekeyListEntriesParameter {
			injected = def.Required && def.Type == "address[]" && def.MaxItems == rekeylist.MaxEntries
		}
		if def.Name == hostmeta.RekeyListRootParameter {
			t.Fatal("the generator's root is offered as a creation parameter")
		}
	}
	if !injected {
		t.Fatalf("the framework did not inject %s", hostmeta.RekeyListEntriesParameter)
	}
	metadata := provider.HostMetadata()
	if metadata == nil || metadata.Rekey != hostmeta.RekeyRefused || metadata.RekeyList == nil ||
		metadata.RekeyList.Contract != hostmeta.RekeyListContractV1 || metadata.RekeyList.Depth != rekeylist.Depth || metadata.RekeyList.RootHex != "" {
		t.Fatalf("metadata = %+v, rekey list %+v", metadata, metadata.RekeyList)
	}
	var proofSlot *hostmeta.ArgumentSlot
	for i, slot := range metadata.ArgumentLayout {
		if slot.Source == hostmeta.ArgSourceDerived {
			proofSlot = &metadata.ArgumentLayout[i]
		}
	}
	want := hostmeta.ArgumentPathMask{Spend: hostmeta.ArgForbidden, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgRequired}
	if proofSlot == nil || proofSlot.MaxSize != rekeylist.ProofSize || proofSlot.Paths != want {
		t.Fatalf("list proof slot = %+v", proofSlot)
	}
	if got := metadata.ArgumentBytesForPath(hostmeta.PathListedRekey); got != 1423+rekeylist.ProofSize {
		t.Fatalf("listed rekey argument bytes = %d", got)
	}
}

// A listed address is a way out, so "only these" doesn't need the transfers a
// bare refused account must keep.
func TestOnlyTheseRules(t *testing.T) {
	assetsOnly := strings.Replace(onlyTheseTemplateYAML, "spend_effects: [pay, axfer, asset_opt_in]", "spend_effects: [axfer]", 1)
	if _, err := noneComposer(assetsOnly); err != nil {
		t.Fatalf("an assets-only list account was refused: %v", err)
	}
	mismatched := onlyTheseTemplateYAML + "\nparameters:\n  - name: rekey_to\n    type: address[]\n    required: true\n    min_items: 1\n    max_items: 3\n"
	// The injected contract is enforced at admission, so a mismatched template
	// can't be installed.
	mismatchedSpec, err := composeddsa.ParseTemplateSpec([]byte(mismatched))
	if err != nil {
		t.Fatal(err)
	}
	if err := composeddsa.ValidateTemplateAdmission(mismatchedSpec); err == nil ||
		!strings.Contains(err.Error(), "invalid bounded template contract: ") || !strings.Contains(err.Error(), "framework-injected contract") {
		t.Fatalf("installing a template with its own rekey_to: error = %v", err)
	}
	// One already in a store still loads. Like the cosigner key, the contract is
	// then enforced when the account is generated.
	ownList, err := noneComposer(mismatched)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ownList.GenerateTEAL(rekeyListSpendingKey, map[string]string{
		hostmeta.RekeyListEntriesParameter: rekeyListListedA.String(), hostmeta.RekeyListRootParameter: strings.Repeat("00", 32),
	}); err == nil || !strings.Contains(err.Error(), "framework-injected contract") {
		t.Fatalf("a template's own rekey_to: error = %v", err)
	}
	// The unmodified template passes admission.
	goodSpec, err := composeddsa.ParseTemplateSpec([]byte(onlyTheseTemplateYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := composeddsa.ValidateTemplateAdmission(goodSpec); err != nil {
		t.Fatalf("ValidateTemplateAdmission() error = %v", err)
	}
	// Plus cosigned needs a cosigner, and names the cosigned rekey among the
	// cosigner's paths; only these on a cosigned account keeps it on spends.
	plusAlone := strings.Replace(onlyTheseTemplateYAML, "  rekey: only_these\n", "  rekey: plus_cosigned\n", 1)
	if _, err := noneComposer(plusAlone); err == nil || !strings.Contains(err.Error(), "(plus_cosigned) needs a cosigner") {
		t.Fatalf("plus cosigned without a cosigner: error = %v", err)
	}
	for _, test := range []struct{ rekey, requiredOn, want string }{
		{"only_these", "[spend]", ""},
		{"only_these", "[spend, spending_rekey]", "exactly [spend] with rekey refused"},
		{"only_these", "[spending_rekey]", "exactly [spend] with rekey refused"},
		{"plus_cosigned", "[spend, spending_rekey]", ""},
		{"plus_cosigned", "[spending_rekey]", ""},
		{"plus_cosigned", "[spend]", "[spend, spending_rekey] or [spending_rekey] with rekey spending_key"},
	} {
		yaml := strings.Replace(onlyTheseTemplateYAML, "  rekey: only_these\n",
			"  rekey: "+test.rekey+"\n  cosigner:\n    contract: cosigner2\n    required_on: "+test.requiredOn+"\n", 1)
		_, err := noneComposer(yaml)
		if test.want == "" && err != nil {
			t.Fatalf("%s with cosigner required_on %s: %v", test.rekey, test.requiredOn, err)
		}
		if test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Fatalf("%s with cosigner required_on %s: error = %v, want %q", test.rekey, test.requiredOn, err, test.want)
		}
	}
}

// The program's root and the stored one follow one canonicality rule, so an
// upper-case root can't be compiled while the metadata would refuse it.
func TestRekeyListRootMustBeCanonicalHex(t *testing.T) {
	provider := onlyTheseProvider(t)
	prepared, err := provider.PrepareRekeyList(rekeyListPrivateKey, map[string]string{hostmeta.RekeyListEntriesParameter: rekeyListEntriesParam})
	if err != nil {
		t.Fatal(err)
	}
	prepared[hostmeta.RekeyListRootParameter] = strings.ToUpper(prepared[hostmeta.RekeyListRootParameter])
	if _, err := provider.GenerateTEAL(rekeyListSpendingKey, prepared); err == nil || !strings.Contains(err.Error(), "lowercase hex") {
		t.Fatalf("GenerateTEAL() with an upper-case root: error = %v", err)
	}
}

func TestRekeyListRootComesOnlyFromGeneration(t *testing.T) {
	provider := onlyTheseProvider(t)
	request := map[string]string{hostmeta.RekeyListEntriesParameter: rekeyListEntriesParam}
	if err := provider.ValidateCreationParams(request); err != nil {
		t.Fatalf("a request with the list: %v", err)
	}
	withRoot := map[string]string{hostmeta.RekeyListEntriesParameter: rekeyListEntriesParam, hostmeta.RekeyListRootParameter: strings.Repeat("00", 32)}
	if err := provider.ValidateCreationParams(withRoot); err == nil || !strings.Contains(err.Error(), "unknown parameter") {
		t.Fatalf("a request that sets the root: error = %v", err)
	}
	if _, err := provider.PrepareRekeyList(rekeyListPrivateKey, withRoot); err == nil || !strings.Contains(err.Error(), "set by key generation") {
		t.Fatalf("PrepareRekeyList kept a request's root: %v", err)
	}
	if _, err := provider.GenerateTEAL(rekeyListSpendingKey, request); err == nil || !strings.Contains(err.Error(), "computed at key generation") {
		t.Fatalf("GenerateTEAL rendered without a root: %v", err)
	}
	prepared, err := provider.PrepareRekeyList(rekeyListPrivateKey, request)
	if err != nil {
		t.Fatal(err)
	}
	root, err := composeddsa.RekeyListRootFor(rekeyListPrivateKey, request)
	if err != nil {
		t.Fatal(err)
	}
	if prepared[hostmeta.RekeyListRootParameter] != hex.EncodeToString(root[:]) {
		t.Fatal("the prepared root is not the list's root")
	}
	otherKey, err := composeddsa.RekeyListRootFor(bytes.Repeat([]byte{0x78}, 64), request)
	if err != nil || otherKey == root {
		t.Fatal("two spending keys give the same root")
	}
	metadata, err := provider.BuildHostMetadata(rekeyListSpendingKey, prepared, make([]byte, 3000))
	if err != nil {
		t.Fatal(err)
	}
	if metadata.RekeyList.RootHex != hex.EncodeToString(root[:]) {
		t.Fatalf("stored root %s", metadata.RekeyList.RootHex)
	}
}

// The program, run in the interpreter: a pure rekey reaches a listed address
// with its own proof and nothing else does.
func TestOnlyTheseProgramAdmitsOnlyListedRekeys(t *testing.T) {
	provider := onlyTheseProvider(t)
	request := map[string]string{hostmeta.RekeyListEntriesParameter: rekeyListEntriesParam}
	prepared, err := provider.PrepareRekeyList(rekeyListPrivateKey, request)
	if err != nil {
		t.Fatal(err)
	}
	teal, err := provider.GenerateTEAL(rekeyListSpendingKey, prepared)
	if err != nil {
		t.Fatal(err)
	}
	program, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}
	list, err := composeddsa.RekeyListFor(rekeyListPrivateKey, request)
	if err != nil {
		t.Fatal(err)
	}
	defer list.Zero()
	proofA, _ := list.Proof(rekeyListListedA)
	proofB, _ := list.Proof(rekeyListListedB)
	hooks := avmsim.Hooks{Falcon1024: func(data, sig, key []byte) bool { return bytes.Equal(sig, rekeyListTag(key, data)) }}
	txid := sha256.Sum256([]byte("rekey"))
	rekey := func(target types.Address, amount uint64) avmsim.Txn {
		zero := avmsim.B(make([]byte, 32))
		return avmsim.Txn{
			"TxID": avmsim.B(txid[:]), "Sender": avmsim.B(rekeyListAccount[:]), "Fee": avmsim.U(1000),
			"FirstValid": avmsim.U(1), "LastValid": avmsim.U(100), "TypeEnum": avmsim.U(1),
			"RekeyTo": avmsim.B(bytes.Clone(target[:])), "Receiver": avmsim.B(rekeyListAccount[:]), "Amount": avmsim.U(amount),
			"CloseRemainderTo": zero, "AssetCloseTo": zero, "AssetSender": zero,
			"XferAsset": avmsim.U(0), "AssetAmount": avmsim.U(0), "AssetReceiver": zero,
		}
	}
	signature := rekeyListTag(rekeyListSpendingKey, txid[:])
	for _, test := range []struct {
		name   string
		txn    avmsim.Txn
		proof  []byte
		accept bool
	}{
		{"listed address, its proof", rekey(rekeyListListedA, 0), proofA, true},
		{"second listed address, its proof", rekey(rekeyListListedB, 0), proofB, true},
		{"listed address, the other entry's proof", rekey(rekeyListListedA, 0), proofB, false},
		{"unlisted address", rekey(rekeyListUnlisted, 0), proofA, false},
		{"no proof", rekey(rekeyListListedA, 0), nil, false},
		{"short proof", rekey(rekeyListListedA, 0), proofA[:rekeylist.ProofSize-1], false},
		{"a rekey that also pays", rekey(rekeyListListedA, 1), proofA, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			accepted, err := program.Run(test.txn, [][]byte{signature, test.proof}, hooks)
			if _, unsupported := err.(*avmsim.UnsupportedError); unsupported {
				t.Fatal(err)
			}
			if accepted != test.accept {
				t.Fatalf("accepted = %v (%v), want %v", accepted, err, test.accept)
			}
		})
	}
	root := list.Root()
	if strings.Count(teal, hex.EncodeToString(root[:])) != 1 {
		t.Fatal("the program does not compile the list's root exactly once")
	}
}

// Plus cosigned, run in the interpreter: a pure rekey with a proof must be to a
// listed address and needs no cosigner; one without a proof needs the cosigner,
// to any address. A proof, once sent, never falls through to the cosigner.
func TestPlusCosignedProgramTakesTheListOrTheCosigner(t *testing.T) {
	yaml := strings.Replace(onlyTheseTemplateYAML, "  rekey: only_these\n",
		"  rekey: plus_cosigned\n  cosigner:\n    contract: cosigner2\n    required_on: [spend, spending_rekey]\n", 1)
	provider := authorAllowlistProvider(t, yaml)
	cosignerKey := bytes.Repeat([]byte{0x42}, hostmeta.DefaultCosignerPublicKeySize)
	request := map[string]string{
		hostmeta.RekeyListEntriesParameter:  rekeyListEntriesParam,
		hostmeta.CosignerPublicKeyParameter: hex.EncodeToString(cosignerKey),
	}
	prepared, err := provider.PrepareRekeyList(rekeyListPrivateKey, request)
	if err != nil {
		t.Fatal(err)
	}
	teal, err := provider.GenerateTEAL(rekeyListSpendingKey, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(teal, hex.EncodeToString(cosignerKey)); n != 1 {
		t.Fatalf("the cosigner key compiles %d times, want once", n)
	}
	metadata := provider.HostMetadata()
	if metadata.Rekey != hostmeta.RekeySpendingKey || metadata.RekeyList == nil || metadata.Cosigner == nil {
		t.Fatalf("plus cosigned metadata = %+v", metadata)
	}
	program, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}
	list, err := composeddsa.RekeyListFor(rekeyListPrivateKey, request)
	if err != nil {
		t.Fatal(err)
	}
	defer list.Zero()
	proofA, _ := list.Proof(rekeyListListedA)
	hooks := avmsim.Hooks{Falcon1024: func(data, sig, key []byte) bool { return bytes.Equal(sig, rekeyListTag(key, data)) }}
	txid := sha256.Sum256([]byte("plus cosigned"))
	rekey := func(target types.Address) avmsim.Txn {
		zero := avmsim.B(make([]byte, 32))
		return avmsim.Txn{
			"TxID": avmsim.B(txid[:]), "Sender": avmsim.B(rekeyListAccount[:]), "Fee": avmsim.U(1000),
			"FirstValid": avmsim.U(1), "LastValid": avmsim.U(100), "TypeEnum": avmsim.U(1),
			"RekeyTo": avmsim.B(bytes.Clone(target[:])), "Receiver": avmsim.B(rekeyListAccount[:]), "Amount": avmsim.U(0),
			"CloseRemainderTo": zero, "AssetCloseTo": zero, "AssetSender": zero,
			"XferAsset": avmsim.U(0), "AssetAmount": avmsim.U(0), "AssetReceiver": zero,
		}
	}
	signature := rekeyListTag(rekeyListSpendingKey, txid[:])
	// An ungrouped transaction has no followers: its mask is 0.
	cosignerMessage := message.Message(txid, 0)
	cosigned := rekeyListTag(cosignerKey, cosignerMessage[:])
	withFollower := message.Message(txid, 0b10)
	for _, test := range []struct {
		name   string
		target types.Address
		args   [][]byte
		accept bool
	}{
		{"listed address, its proof, no cosigner", rekeyListListedA, [][]byte{signature, proofA}, true},
		{"unlisted address, the cosigner", rekeyListUnlisted, [][]byte{signature, {}, cosigned}, true},
		{"listed address, the cosigner", rekeyListListedA, [][]byte{signature, {}, cosigned}, true},
		{"unlisted address, no cosigner", rekeyListUnlisted, [][]byte{signature, {}, {}}, false},
		{"unlisted address, a proof and the cosigner", rekeyListUnlisted, [][]byte{signature, proofA, cosigned}, false},
		{"a bad proof beside the cosigner", rekeyListListedA, [][]byte{signature, proofA[:rekeylist.ProofSize-1], cosigned}, false},
		{"the cosigner's signature over the transaction ID", rekeyListUnlisted, [][]byte{signature, {}, rekeyListTag(cosignerKey, txid[:])}, false},
		{"the cosigner's signature over a follower it doesn't have", rekeyListUnlisted, [][]byte{signature, {}, rekeyListTag(cosignerKey, withFollower[:])}, false},
		// The proof slot precedes the cosigner's; a call without it can't reach
		// either branch.
		{"no proof slot", rekeyListUnlisted, [][]byte{signature}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			accepted, err := program.Run(rekey(test.target), test.args, hooks)
			if _, unsupported := err.(*avmsim.UnsupportedError); unsupported {
				t.Fatal(err)
			}
			if accepted != test.accept {
				t.Fatalf("accepted = %v (%v), want %v", accepted, err, test.accept)
			}
		})
	}
}

func rekeyListTag(key, data []byte) []byte {
	sum := sha256.Sum256(append(append([]byte("rekey-list-test/"), key...), data...))
	return sum[:]
}

// A framework policy with no author TEAL accounts for every parameter it is
// given; the injected rekey_to is the envelope's, not Layer 3's, so it must not
// count as unused.
func TestOnlyTheseWithAFrameworkPolicy(t *testing.T) {
	const yaml = `schema_version: 2
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: strict
publisher: test
family: only-these-allowlist
version: 1
display_name: "Only These Allowlist"
valid_rekey_target: true
max_opcode_cost: 20000

bounded:
  contract: bounded2
  spend_effects: [pay]
  max_fee: 10000
  rekey: only_these
  layer3:
    policy: fixed_allowlist
    recipients_parameter: recipients

parameters:
  - name: recipients
    type: address[]
    required: true
    min_items: 1
    max_items: 30
`
	provider := authorAllowlistProvider(t, yaml)
	if provider.HostMetadata() == nil {
		t.Fatal("the framework-policy list account has no metadata")
	}
	request := map[string]string{"recipients": rekeyListListedB.String(), hostmeta.RekeyListEntriesParameter: rekeyListListedA.String()}
	prepared, err := provider.PrepareRekeyList(rekeyListPrivateKey, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.GenerateTEAL(rekeyListSpendingKey, prepared); err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}
}

// The program commits only to the list's salted root, so no author TEAL may read
// the entries: not a strict variable, which would compile their unsalted Merkle
// root, nor a generated template's substitution or range.
func TestAuthorTEALCannotReadTheRekeyToList(t *testing.T) {
	// A template may declare the injected parameter itself, so it can name it.
	declared := strings.Replace(onlyTheseTemplateYAML, "template_variables: []\n", `parameters:
  - name: rekey_to
    type: address[]
    required: true
    min_items: 1
    max_items: 16
template_variables: []
`, 1)
	strictVariable := strings.Replace(declared, "template_variables: []\n", `template_variables:
  - name: listed
    source: parameter
    parameter: rekey_to
    type: address[]
    constant: byte
`, 1)
	strictVariable = strings.Replace(strictVariable, "  pushint 1\n  assert\n", "  $listed\n  pop\n  pushint 1\n  assert\n", 1)
	generated := strings.Replace(declared, "template_mode: strict", "template_mode: generated", 1)
	generated = strings.Replace(generated, "template_variables: []\n", "", 1)
	substituted := strings.Replace(generated, "  pushint 1\n  assert\n", "  txn Receiver\n  addr @rekey_to\n  ==\n  assert\n", 1)
	ranged := strings.Replace(generated, "  pushint 1\n  assert\n", "  {{range @rekey_to}}\n  txn Receiver\n  addr {{.}}\n  ==\n  assert\n  {{end}}\n", 1)
	// Nor may a derived argument prove an entry: each spend would publish an
	// unsalted recipient-tree proof over the list.
	derived := strings.Replace(declared, "  rekey: only_these\n", `  rekey: only_these
  derived_args:
    - name: listed_proof
      kind: merkle_allowlist_proof
      parameter: rekey_to
      max_size: 512
`, 1)
	params := map[string]string{hostmeta.RekeyListEntriesParameter: rekeyListEntriesParam, hostmeta.RekeyListRootParameter: strings.Repeat("00", 32)}
	for name, yaml := range map[string]string{"strict variable": strictVariable, "substitution": substituted, "range": ranged, "derived argument": derived} {
		t.Run(name, func(t *testing.T) {
			composer, err := noneComposer(yaml)
			if err == nil {
				var teal string
				teal, err = composer.GenerateTEAL(rekeyListSpendingKey, params)
				if err == nil && (strings.Contains(teal, rekeyListListedA.String()) || strings.Contains(teal, rekeyListListedB.String())) {
					t.Fatal("the program carries a listed address")
				}
			}
			if err == nil || !strings.Contains(err.Error(), "private rekey-to list") {
				t.Fatalf("error = %v, want a refusal naming the private list", err)
			}
		})
	}
}

// The injected rekey_to says what the rest of the rekeys need: only these
// refuses them, plus cosigned takes them with the spending key and the cosigner.
func TestInjectedRekeyToDescribesTheOtherRekeys(t *testing.T) {
	plusCosigned := strings.Replace(onlyTheseTemplateYAML, "  rekey: only_these\n",
		"  rekey: plus_cosigned\n  cosigner:\n    contract: cosigner2\n    required_on: [spend, spending_rekey]\n", 1)
	for yaml, want := range map[string]string{
		onlyTheseTemplateYAML: "Every other rekey is refused.",
		plusCosigned:          "Any other rekey needs the spending key and the cosigner.",
	} {
		var description string
		for _, def := range authorAllowlistProvider(t, yaml).CreationParams() {
			if def.Name == hostmeta.RekeyListEntriesParameter {
				description = def.Description
			}
		}
		if !strings.HasSuffix(description, want) {
			t.Fatalf("rekey_to description = %q, want it to end %q", description, want)
		}
	}
}
