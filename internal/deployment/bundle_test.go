// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployment

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/witness"
)

var (
	vaultHot      = KeyID{Node: "vault", Label: "hot"}
	vaultTreasury = KeyID{Node: "vault", Label: "treasury"}
	controlOps    = KeyID{Node: "control", Label: "ops"}
)

// exampleFiles are the files the example names.
func exampleFiles(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		"policies/signer-default.json": []byte(policytest.Signer(t, "default", "")),
		"policies/treasury.json": []byte(policytest.Signer(t, "@vault.treasury", `{"transfer_policy": {"routes": [
			{"id": "to-hot", "description": "@vault.hot stays text here", "networks": ["localnet"], "sources": ["@vault.treasury"],
			 "assets": ["algo"], "destinations": ["@vault.hot", "self"]}]}}`)),
		"policies/witness.json": []byte(policytest.Cosigner(t, "@control.ops", `{"address_sets": {"hot": ["@vault.hot"]},
			"transfer_policy": {"routes": [{"id": "to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"],
			"assets": ["algo"], "destinations": ["@hot"]}]}}`)),
	}
}

func bind(t *testing.T, text string, files map[string][]byte) *Bundle {
	t.Helper()
	b, err := Bind(parse(t, text), files)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	return b
}

func bindRefusal(t *testing.T, text string, files map[string][]byte) []Problem {
	t.Helper()
	_, err := Bind(parse(t, text), files)
	var invalid *Error
	if !errors.As(err, &invalid) {
		t.Fatalf("Bind() = %v, want an *Error", err)
	}
	return invalid.Problems
}

func TestBindTheExample(t *testing.T) {
	b := bind(t, example, exampleFiles(t))
	needs := b.Needs(vaultTreasury)
	if !slices.Equal(needs.Accounts, []KeyID{vaultHot}) || needs.Witness == nil || *needs.Witness != controlOps {
		t.Fatalf("treasury needs %+v", needs)
	}
	if !slices.Equal(b.Order, []KeyID{controlOps, vaultHot, vaultTreasury}) {
		t.Fatalf("order = %v", b.Order)
	}
	if len(b.Warnings) != 0 {
		t.Fatalf("warnings = %+v", b.Warnings)
	}
}

// A witness comes before the account that embeds it, whatever their names.
func TestBindOrdersAWitnessFirst(t *testing.T) {
	text := strings.NewReplacer("vault:", "a:", "vault.", "a.", "@vault", "@a", "node: vault", "node: a").Replace(example)
	text = strings.NewReplacer("control:", "z:", "control.", "z.").Replace(text)
	files := map[string][]byte{}
	for path, content := range exampleFiles(t) {
		files[path] = []byte(strings.NewReplacer("@vault", "@a", "@control", "@z").Replace(string(content)))
	}
	b := bind(t, text, files)
	if want := []KeyID{{"a", "hot"}, {"z", "ops"}, {"a", "treasury"}}; !slices.Equal(b.Order, want) {
		t.Fatalf("order = %v, want %v", b.Order, want)
	}
}

const boundaryExample = `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: e, role: signer}
  control: {endpoint: c, role: cosigner}
keys:
  vault.hot: {key_type: native.ed25519, policy: inherit}
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: inherit}
  vault.guard: {key_type: aplane.falcon1024.v1, boundary: guard.yaml, policy: inherit}
`

func TestBindChecksBoundaryFiles(t *testing.T) {
	good := "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@vault.hot\", " + addressA + "]\nrekey: {authority: only_these, to: [\"@vault.hot\"]}\ncosigner: \"@control.ops\"\n"
	b := bind(t, boundaryExample, map[string][]byte{"guard.yaml": []byte(good)})
	needs := b.Needs(KeyID{"vault", "guard"})
	if !slices.Equal(needs.Accounts, []KeyID{vaultHot}) || needs.Witness == nil || *needs.Witness != controlOps {
		t.Fatalf("guard needs %+v", needs)
	}

	for name, tc := range map[string]struct {
		file string
		code Code
	}{
		"grammar":            {"schema: aplane.boundary.v1\nspend: [pay]\n", CodeBoundary},
		"witness recipient":  {"schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@control.ops\"]\nrekey: {authority: refused}\n", CodeWitnessNotAccount},
		"account cosigner":   {"schema: aplane.boundary.v1\nrekey: {authority: refused}\ncosigner: \"@vault.hot\"\n", CodeAccountNotWitness},
		"cosigner by name":   {"schema: aplane.boundary.v1\nrekey: {authority: refused}\ncosigner: ops\n", CodeCosigner},
		"undeclared rekeyto": {"schema: aplane.boundary.v1\nrekey: {authority: only_these, to: [\"@vault.nope\"]}\n", CodeUndeclaredKey},
	} {
		t.Run(name, func(t *testing.T) {
			problems := bindRefusal(t, boundaryExample, map[string][]byte{"guard.yaml": []byte(tc.file)})
			if len(problems) != 1 || problems[0].Code != tc.code {
				t.Fatalf("problems = %+v, want %s", problems, tc.code)
			}
		})
	}
}

func TestBindChecksPolicyReferences(t *testing.T) {
	text := `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: e, role: signer}
  control: {endpoint: c, role: cosigner}
keys:
  vault.hot: {key_type: native.ed25519, policy: hot.json}
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: ops.json}
`
	ops := []byte(policytest.Cosigner(t, "@control.ops", ""))
	for name, tc := range map[string]struct {
		doc  string
		code Code
		path string
	}{
		"witness as a source": {policytest.Signer(t, "@vault.hot", `{"transfer_policy": {"routes": [{"id": "r", "networks": ["*"], "sources": ["@control.ops"], "assets": ["*"], "destinations": ["*"]}]}}`),
			CodeWitnessNotAccount, "hot.json#/transfer_policy/routes/0/sources/0"},
		"undeclared": {policytest.Signer(t, "@vault.hot", `{"address_sets": {"s": ["@vault.cold"]}}`), CodeUndeclaredKey, "hot.json#/address_sets/s/0"},
	} {
		t.Run(name, func(t *testing.T) {
			requireCode(t, bindRefusal(t, text, map[string][]byte{"hot.json": []byte(tc.doc), "ops.json": ops}), tc.code, tc.path)
		})
	}
	// A document that is no strict JSON is left for the local check, and
	// returned as it was read.
	b := bind(t, text, map[string][]byte{"hot.json": []byte("{not json"), "ops.json": ops})
	doc, pending, err := b.Policy("hot.json", func(KeyID) (string, bool) { return "", false })
	if err != nil || string(doc) != "{not json" || pending != nil {
		t.Fatalf("Policy = %q, %v, %v", doc, pending, err)
	}
}

// The addendum's target network: A and B rekeyed to guards that list each
// other's account. The guards name the accounts, so there is no cycle.
const targetNetwork = `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: native.ed25519, policy: inherit}
  vault.a-guard:
    key_type: aplane.slhdsa128s.v2
    parameters: {spend_effects: "pay,axfer,asset_opt_in", recipients: ["@vault.b"], rekey_authority: only_these, rekey_to: [%[1]s]}
    policy: inherit
  vault.b-guard:
    key_type: aplane.slhdsa128s.v2
    parameters: {spend_effects: "pay,axfer,asset_opt_in", recipients: ["@vault.a"], rekey_authority: only_these, rekey_to: [%[1]s]}
    policy: inherit
rekeys:
  - {network: mainnet, account: "@vault.a", to: "@vault.a-guard"}
  - {network: mainnet, account: "@vault.b", to: "@vault.b-guard"}
`

func TestBindTheTargetNetwork(t *testing.T) {
	b := bind(t, fmt.Sprintf(targetNetwork, addressB), nil)
	want := []KeyID{{"vault", "a"}, {"vault", "b"}, {"vault", "a-guard"}, {"vault", "b-guard"}}
	if !slices.Equal(b.Order, want) {
		t.Fatalf("order = %v, want %v", b.Order, want)
	}
	if len(b.Warnings) != 0 {
		t.Fatalf("warnings = %+v", b.Warnings)
	}
}

// Guards that name each other's guard, not its account, form a cycle; the
// error gives the label path and the account each guard stands for.
func TestBindReportsACycleWithItsPath(t *testing.T) {
	text := strings.ReplaceAll(fmt.Sprintf(targetNetwork, addressB), `recipients: ["@vault.b"]`, `recipients: ["@vault.b-guard"]`)
	text = strings.ReplaceAll(text, `recipients: ["@vault.a"]`, `recipients: ["@vault.a-guard"]`)
	problems := bindRefusal(t, text, nil)
	if len(problems) != 1 || problems[0].Code != CodeCycle || problems[0].Path != "keys.vault.a-guard" {
		t.Fatalf("problems = %+v", problems)
	}
	want := "generation parameters form a cycle: vault.a-guard → vault.b-guard → vault.a-guard; " +
		"vault.b-guard guards @vault.b: name @vault.b; vault.a-guard guards @vault.a: name @vault.a"
	if problems[0].Detail != want {
		t.Fatalf("detail = %q\nwant      %q", problems[0].Detail, want)
	}
}

// A cycle of accounts that no rekey guards has another way out than naming
// the accounts: there are none yet.
func TestBindPointsACycleToAnchorAccounts(t *testing.T) {
	text := `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.a: {key_type: aplane.falcon1024.v1, parameters: {recipients: ["@vault.b"]}, policy: inherit}
  vault.b: {key_type: aplane.falcon1024.v1, parameters: {recipients: ["@vault.a"]}, policy: inherit}
`
	problems := bindRefusal(t, text, nil)
	if len(problems) != 1 || problems[0].Code != CodeCycle || !strings.HasPrefix(problems[0].Detail, "generation parameters form a cycle: vault.a → vault.b → vault.a; ") {
		t.Fatalf("problems = %+v", problems)
	}
	for _, step := range []string{"an ordinary account for each", "name those accounts", "rekey each", "anchor accounts"} {
		if !strings.Contains(problems[0].Detail, step) {
			t.Errorf("detail lacks %q: %s", step, problems[0].Detail)
		}
	}

	// Nor is every key on it a rekey's target when the last is.
	guarded := text + "rekeys:\n  - {network: mainnet, account: " + addressB + ", to: \"@vault.a\"}\n"
	if problems := bindRefusal(t, guarded, nil); len(problems) != 1 || !strings.Contains(problems[0].Detail, "anchor accounts") || !strings.Contains(problems[0].Detail, "vault.a guards") {
		t.Errorf("problems = %+v", problems)
	}
	// Recipients a boundary file names count as a key's own.
	bounded := strings.Replace(text, `parameters: {recipients: ["@vault.b"]}`, `boundary: a.yaml`, 1)
	file := map[string][]byte{"a.yaml": []byte("schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@vault.b\"]\nrekey: {authority: refused}\n")}
	if problems := bindRefusal(t, bounded, file); len(problems) != 1 || problems[0].Code != CodeCycle || !strings.Contains(problems[0].Detail, "anchor accounts") {
		t.Errorf("boundary file: problems = %+v", problems)
	}
	// Anchors help where accounts name each other as recipients, and not
	// with rekey-to lists, nor a key that names itself.
	for name, cycle := range map[string]string{
		"rekey-to lists":        strings.ReplaceAll(text, `{recipients: ["@vault.b"]}`, `{rekey_authority: only_these, rekey_to: ["@vault.b"]}`),
		"itself":                strings.Replace(text, `{recipients: ["@vault.b"]}`, `{recipients: ["@vault.a"]}`, 1),
		"partly":                strings.Replace(text, `{recipients: ["@vault.b"]}`, `{rekey_authority: only_these, rekey_to: ["@vault.b"]}`, 1),
		"partly, the other way": strings.Replace(text, `{recipients: ["@vault.a"]}`, `{rekey_authority: only_these, rekey_to: ["@vault.a"]}`, 1),
	} {
		if problems := bindRefusal(t, cycle, nil); len(problems) != 1 || problems[0].Code != CodeCycle || strings.Contains(problems[0].Detail, "anchor") {
			t.Errorf("%s: problems = %+v", name, problems)
		}
	}
}

// A position that names a rekey's target, which on chain is no account, is
// advised against, wherever it is: a parameter, a rekey-to list, a policy
// route. A document's own key is not.
func TestBindWarnsOfANamedAuthorizer(t *testing.T) {
	text := fmt.Sprintf(targetNetwork, addressB)
	text = strings.Replace(text, "rekey_to: ["+addressB+"]}\n    policy: inherit\n  vault.b-guard", "rekey_to: [\"@vault.b-guard\"]}\n    policy: inherit\n  vault.b-guard", 1)
	text = strings.Replace(text, "    policy: inherit\nrekeys:", "    policy: b-guard.json\nrekeys:", 1)
	doc := policytest.Signer(t, "@vault.b-guard", `{"transfer_policy": {"routes": [{"id": "r", "networks": ["mainnet"], "sources": ["@vault.b-guard"], "assets": ["*"], "destinations": ["@vault.a"]}]}}`)
	b := bind(t, text, map[string][]byte{"b-guard.json": []byte(doc)})
	var paths []string
	for _, w := range b.Warnings {
		if w.Code != WarningNamesAuthorizer {
			t.Fatalf("warning %+v", w)
		}
		paths = append(paths, w.Path)
	}
	want := []string{
		"keys.vault.a-guard.parameters.rekey_to[0]",
		"b-guard.json#/transfer_policy/routes/0/sources/0",
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("warnings at %q, want %q", paths, want)
	}
}

// A boundary file's position warns as a parameter does, and a key that
// authorizes several accounts is advised about with all of them.
func TestBindWarnsWithEveryAccountATargetAuthorizes(t *testing.T) {
	text := `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: native.ed25519, policy: inherit}
  vault.guard: {key_type: native.ed25519, policy: inherit}
  vault.c: {key_type: aplane.falcon1024.v1, boundary: c.yaml, policy: inherit}
rekeys:
  - {network: mainnet, account: "@vault.a", to: "@vault.guard"}
  - {network: testnet, account: "@vault.a", to: "@vault.guard"}
  - {network: mainnet, account: "@vault.b", to: "@vault.guard"}
`
	b := bind(t, text, map[string][]byte{"c.yaml": []byte("schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@vault.guard\"]\nrekey: {authority: refused}\n")})
	want := []Warning{{Path: "c.yaml", Code: WarningNamesAuthorizer,
		Detail: "@vault.guard authorizes @vault.a, @vault.b; on chain each of them is the account, so name the one meant here"}}
	if !slices.Equal(b.Warnings, want) {
		t.Fatalf("warnings = %+v", b.Warnings)
	}
}

// The places that let a payment reach an account: a key's recipients inline
// or in a boundary file, any other inline address parameter but a rekey-to
// list, and a policy's route destinations, directly or through an address
// set they name. Sources, asset sources, blocked destinations, rekey
// targets, and a set no destination names do not pay it; e.json names the
// account only in those, and a file that is no document is skipped.
func TestPayers(t *testing.T) {
	text := fmt.Sprintf(targetNetwork, addressB) + "  - {network: mainnet, account: " + addressB + ", to: \"@vault.a-guard\"}\n"
	text = strings.Replace(text, "nodes:\n", "nodes:\n  control: {endpoint: c, role: cosigner}\n", 1)
	text = strings.Replace(text, "keys:\n", `keys:
  vault.c: {key_type: aplane.falcon1024.v1, boundary: c.yaml, policy: c.json}
  vault.d: {key_type: native.ed25519, policy: d.json}
  vault.e: {key_type: native.ed25519, policy: e.json}
  vault.f: {key_type: native.ed25519, policy: f.json}
  vault.swap: {key_type: aplane.htlc.v1, parameters: {recipient: "@vault.b", refund_address: "@vault.a"}, policy: inherit}
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: ops.json}
`, 1)
	b := bind(t, text, map[string][]byte{
		"f.json": []byte(`{"destinations": ["@vault.a"]`),
		"c.yaml": []byte("schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@vault.a\", " + addressB + "]\nrekey: {authority: refused}\n"),
		"c.json": []byte(policytest.Signer(t, "@vault.c", `{"transfer_policy": {"routes": [
			{"id": "r", "networks": ["mainnet"], "sources": ["@vault.c"], "assets": ["*"], "destinations": ["@vault.a"]}]}}`)),
		"d.json": []byte(policytest.Signer(t, "@vault.d", fmt.Sprintf(`{"address_sets": {"exits": {"mainnet": ["@vault.a"]}}, "transfer_policy": {"routes": [{"id": "r", "networks": ["mainnet"], "sources": ["@vault.d"],
			"assets": ["*"], "destinations": ["self", "@exits", %q]}]}}`, addressB))),
		"e.json": []byte(policytest.Signer(t, "@vault.e", `{"address_sets": {"senders": ["@vault.a"], "unused": ["@vault.a"]}, "transfer_policy": {"blocked_destinations": ["@vault.a"], "routes": [
			{"id": "r", "networks": ["mainnet"], "sources": ["@vault.a", "@senders"], "assets": ["*"], "destinations": ["self"]},
			{"id": "c", "networks": ["mainnet"], "sources": ["@vault.e"], "assets": ["*"], "destinations": ["self"], "asset_sources": ["@vault.a"], "allow_clawback": true}]}}`)),
		"ops.json": []byte(policytest.Cosigner(t, "@control.ops", `{"rekey_policy": {"allowed": [{"sender": "*", "targets": ["@vault.a"]}]}}`)),
	})
	keys, files := b.Payers([]string{"@vault.a"})
	if want := []KeyID{{"vault", "b-guard"}, {"vault", "c"}, {"vault", "swap"}}; !slices.Equal(keys, want) {
		t.Errorf("keys paying @vault.a = %v, want %v", keys, want)
	}
	if want := []string{"c.json", "d.json"}; !slices.Equal(files, want) {
		t.Errorf("files paying @vault.a = %v, want %v", files, want)
	}
	// The guards name addressB only in their rekey-to lists.
	keys, files = b.Payers([]string{"@vault.d", addressB})
	if want := []KeyID{{"vault", "c"}}; !slices.Equal(keys, want) || !slices.Equal(files, []string{"d.json"}) {
		t.Errorf("payers of %s = %v, %v", addressB, keys, files)
	}
	if keys, files := b.Payers([]string{"@vault.d"}); keys != nil || files != nil {
		t.Errorf("payers of @vault.d = %v, %v", keys, files)
	}
}

// resolver resolves the keys in selectors and no others.
func resolver(selectors map[KeyID]string) Resolver {
	return func(id KeyID) (string, bool) {
		s, ok := selectors[id]
		return s, ok
	}
}

func TestParametersExpandTypedPositions(t *testing.T) {
	witnessID := witness.DeriveID(witness.Ed25519V1, make([]byte, 32))
	b := bind(t, example, exampleFiles(t))
	addresses := func(name string) bool { return name == "recipients" }

	params, pending, err := b.Parameters(vaultTreasury, addresses, resolver(map[KeyID]string{controlOps: witnessID}))
	if err != nil || params != nil || !slices.Equal(pending, []KeyID{vaultHot}) {
		t.Fatalf("Parameters before hot = %v, %v, %v", params, pending, err)
	}
	params, pending, err = b.Parameters(vaultTreasury, addresses, resolver(map[KeyID]string{controlOps: witnessID, vaultHot: addressA}))
	if err != nil || pending != nil {
		t.Fatalf("Parameters = %v, %v", pending, err)
	}
	want := map[string]string{"spend_effects": "pay", "recipients": addressA, "rekey_authority": "refused", "cosigner": witnessID}
	if fmt.Sprint(params) != fmt.Sprint(want) {
		t.Fatalf("Parameters = %v, want %v", params, want)
	}

	// A list is one value, its items joined as a boundary file's are.
	b = bind(t, strings.Replace(example, `recipients: ["@vault.hot"]`, `recipients: ["@vault.hot", `+addressB+`]`, 1), exampleFiles(t))
	params, _, err = b.Parameters(vaultTreasury, addresses, resolver(map[KeyID]string{controlOps: witnessID, vaultHot: addressA}))
	if err != nil || params["recipients"] != addressA+","+addressB {
		t.Fatalf("recipients = %q, %v", params["recipients"], err)
	}

	// A reference where the key type takes no address is refused, not sent
	// as text.
	_, _, err = b.Parameters(vaultTreasury, func(string) bool { return false }, resolver(map[KeyID]string{controlOps: witnessID, vaultHot: addressA}))
	if !errors.Is(err, ErrUntypedReference) {
		t.Fatalf("untyped reference: %v", err)
	}

	// A boundary file's lists and cosigner are expanded, then joined.
	file := "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [\"@vault.hot\", " + addressB + "]\nrekey: {authority: only_these, to: [\"@vault.hot\"]}\ncosigner: \"@control.ops\"\n"
	b = bind(t, boundaryExample, map[string][]byte{"guard.yaml": []byte(file)})
	params, _, err = b.Parameters(KeyID{"vault", "guard"}, addresses, resolver(map[KeyID]string{controlOps: witnessID, vaultHot: addressA}))
	if err != nil {
		t.Fatal(err)
	}
	if params["recipients"] != addressA+","+addressB || params["rekey_to"] != addressA || params["cosigner"] != witnessID {
		t.Fatalf("boundary parameters = %v", params)
	}
}

// A document is copied once however many references it has: a copy for each
// would take four times the work for twice the references.
func TestPolicyCopiesADocumentOnce(t *testing.T) {
	work := func(references int) float64 {
		list := strings.TrimSuffix(strings.Repeat(`"@vault.a",`, references), ",")
		b := bind(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer, default: d.json}}\nkeys:\n  vault.a: {key_type: native.ed25519, policy: inherit}\n",
			map[string][]byte{"d.json": []byte(`{"key": "default", "transfer_policy": {"blocked_destinations": [` + list + `]}}`)})
		return testing.AllocsPerRun(1, func() {
			if _, pending, err := b.Policy("d.json", resolver(nil)); err != nil || len(pending) != 1 {
				t.Fatal(pending, err)
			}
		})
	}
	if once, twice := work(500), work(1000); twice > 3*once {
		t.Fatalf("%v allocations for 500 references, %v for 1000", once, twice)
	}
}

func TestPolicyExpandsAddressPositionsOnly(t *testing.T) {
	b := bind(t, example, exampleFiles(t))
	treasury := types.Address{9}.String()
	doc, pending, err := b.Policy("policies/treasury.json", resolver(map[KeyID]string{vaultTreasury: treasury}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pending, []KeyID{vaultHot}) {
		t.Fatalf("pending = %v", pending)
	}
	decoded, err := policy.DecodePolicyV1(doc, treasury, noderole.RoleSigner)
	if err != nil {
		t.Fatalf("expanded document does not decode: %v\n%s", err, doc)
	}
	route := decoded.Routes[0]
	if route.Sources[0] != treasury || route.Destinations[0] != b.Placeholder(vaultHot) || route.Destinations[1] != "self" {
		t.Fatalf("route = %+v", route)
	}
	if route.Description != "@vault.hot stays text here" {
		t.Fatalf("description = %q", route.Description)
	}
	canonical, _ := mustDraft(t, doc).Canonical()
	if string(canonical) != string(doc) {
		t.Fatal("the expanded document is not canonical")
	}

	// A cosigner document's key is the witness's Witness Key ID, and its
	// set reference stays a set reference.
	witnessID := witness.DeriveID(witness.Ed25519V1, make([]byte, 32))
	doc, pending, err = b.Policy("policies/witness.json", resolver(map[KeyID]string{controlOps: witnessID, vaultHot: addressA, vaultTreasury: treasury}))
	if err != nil || pending != nil {
		t.Fatal(pending, err)
	}
	decoded, err = policy.DecodePolicyV1(doc, witnessID, noderole.RoleCosigner)
	if err != nil {
		t.Fatalf("expanded document does not decode: %v\n%s", err, doc)
	}
	if decoded.Routes[0].Destinations[0] != "@hot" || decoded.AddressSets["hot"].Flat[0].String() != addressA {
		t.Fatalf("witness document = %+v", decoded)
	}
}

func mustDraft(t *testing.T, doc []byte) *policy.Draft {
	t.Helper()
	draft, err := policy.ParseDraft(doc)
	if err != nil {
		t.Fatal(err)
	}
	return draft
}

func TestPlaceholders(t *testing.T) {
	b := bind(t, example, exampleFiles(t))
	hot, treasury, ops := b.Placeholder(vaultHot), b.Placeholder(vaultTreasury), b.Placeholder(controlOps)
	if hot == treasury || hot != b.Placeholder(vaultHot) {
		t.Fatal("placeholders are not distinct and stable")
	}
	if addr, err := types.DecodeAddress(hot); err != nil || addr.String() != hot {
		t.Fatalf("account placeholder %q is no address", hot)
	}
	if !witness.IsID(ops) {
		t.Fatalf("witness placeholder %q is no Witness Key ID", ops)
	}
}
