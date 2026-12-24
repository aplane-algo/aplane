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

	"github.com/aplane-algo/aplane/internal/witness"
)

// example is the proposal's deployment: a signer, a cosigner whose witness
// the signer's treasury embeds, and the reference that brings it there.
const example = `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer, default: policies/signer-default.json}
  control: {endpoint: finance-cosigner, role: cosigner}
keys:
  control.ops: {key_type: aplane.witness-falcon1024.v1, policy: policies/witness.json}
  vault.hot: {key_type: aplane.falcon1024.v1, policy: inherit}
  vault.treasury:
    key_type: aplane.falcon1024.v1
    parameters:
      spend_effects: pay
      recipients: ["@vault.hot"]
      rekey_authority: refused
      cosigner: "@control.ops"
    policy: policies/treasury.json
references:
  - {node: vault, name: ops-cosigner, witness: "@control.ops"}
assets:
  - {node: vault, network: mainnet, asset_id: 1234567}
`

var (
	addressA = types.Address{1}.String()
	addressB = types.Address{2}.String()
)

func parse(t *testing.T, text string) *Deployment {
	t.Helper()
	d, err := Parse([]byte(text))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return d
}

// refusal parses text and returns its problems, failing unless the error
// is an *Error that wraps ErrInvalid.
func refusal(t *testing.T, text string) []Problem {
	t.Helper()
	_, err := Parse([]byte(text))
	var invalid *Error
	if !errors.As(err, &invalid) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse() = %v, want an *Error", err)
	}
	return invalid.Problems
}

func requireCode(t *testing.T, problems []Problem, code Code, path string) {
	t.Helper()
	for _, p := range problems {
		if p.Code == code && p.Path == path {
			return
		}
	}
	t.Fatalf("problems %+v lack %s at %q", problems, code, path)
}

func TestParseTheExample(t *testing.T) {
	d := parse(t, example)
	if len(d.Nodes) != 2 || d.Nodes[0].Name != "control" || d.Nodes[1].Default != "policies/signer-default.json" {
		t.Fatalf("nodes = %+v", d.Nodes)
	}
	treasury, ok := d.Key(KeyID{Node: "vault", Label: "treasury"})
	if !ok || treasury.Inherits() || treasury.Parameters["recipients"].Items[0] != "@vault.hot" || !treasury.Parameters["recipients"].List {
		t.Fatalf("treasury = %+v", treasury)
	}
	hot, _ := d.Key(KeyID{Node: "vault", Label: "hot"})
	if !hot.Inherits() {
		t.Fatal("hot does not inherit")
	}
	ops, _ := d.Key(KeyID{Node: "control", Label: "ops"})
	if !ops.Witness() || hot.Witness() {
		t.Fatal("witness kinds are wrong")
	}
	if want := []string{"policies/signer-default.json", "policies/treasury.json", "policies/witness.json"}; !slices.Equal(d.PolicyFiles(), want) {
		t.Fatalf("PolicyFiles = %q", d.PolicyFiles())
	}
	if len(d.References) != 1 || d.References[0].Witness != (KeyID{Node: "control", Label: "ops"}) {
		t.Fatalf("references = %+v", d.References)
	}
	if len(d.Assets) != 1 || d.Assets[0].AssetID != 1234567 {
		t.Fatalf("assets = %+v", d.Assets)
	}
}

// Every form strict YAML refuses is refused, before any rule is checked.
func TestParseRefusesLooseYAML(t *testing.T) {
	for name, text := range map[string]string{
		"unknown field":     example + "extra: 1\n",
		"unknown key field": strings.Replace(example, "policy: inherit", "policy: inherit, comment: x", 1),
		"duplicate key":     example + "schema: aplane.deployment.v1\n",
		"alias":             strings.Replace(example, "  vault.hot: {key_type: aplane.falcon1024.v1, policy: inherit}", "  vault.hot: &hot {key_type: aplane.falcon1024.v1, policy: inherit}\n  vault.hot2: *hot", 1),
		"merge key":         strings.Replace(example, "  vault.hot: {key_type: aplane.falcon1024.v1, policy: inherit}", "  vault.hot: {<<: {key_type: x}, policy: inherit}", 1),
		"second document":   example + "---\nschema: aplane.deployment.v1\n",
		"number parameter":  strings.Replace(example, "spend_effects: pay", "spend_effects: 5", 1),
		"boolean":           strings.Replace(example, "rekey_authority: refused", "rekey_authority: true", 1),
		"not a mapping":     "- a\n- b\n",
		"nested parameter":  strings.Replace(example, "spend_effects: pay", "spend_effects: {a: b}", 1),
		"nested list":       strings.Replace(example, "spend_effects: pay", "spend_effects: [[pay]]", 1),
		"number pin":        strings.Replace(example, "policy: inherit", "policy: inherit, expected_selector: 5", 1),
		"asset ID quoted":   strings.Replace(example, "1234567", `"1234567"`, 1),
		"asset ID hex":      strings.Replace(example, "1234567", "0x10", 1),
		"asset ID octal":    strings.Replace(example, "1234567", "010", 1),
		"asset ID spaced":   strings.Replace(example, "1234567", "1_000", 1),
		"asset ID float":    strings.Replace(example, "1234567", "1e3", 1),
		"asset ID negative": strings.Replace(example, "1234567", "-1", 1),
	} {
		t.Run(name, func(t *testing.T) {
			requireCode(t, refusal(t, text), CodeYAML, "")
		})
	}
	atLimit := example + "#" + strings.Repeat("x", MaxFileBytes-len(example)-1)
	parse(t, atLimit)
	requireCode(t, refusal(t, atLimit+"x"), CodeTooLarge, "")
}

// A node confirms no more rekeys than it answers chain reads, so a file with
// more of them for one node could never converge.
func TestParseBoundsTheRekeysOfANode(t *testing.T) {
	file := func(a, b int) string {
		text := "schema: aplane.deployment.v1\nnodes: {v: {endpoint: v, role: signer}, w: {endpoint: w, role: signer}}\n" +
			"keys: {v.k: {key_type: t, policy: inherit}, w.k: {key_type: t, policy: inherit}}\nrekeys:\n"
		for i := range a + b {
			to, network := "v.k", "mainnet"
			if i >= a {
				to = "w.k"
			}
			// The bound is the node's, whatever network an account is on.
			if i%2 == 1 {
				network = "testnet"
			}
			text += fmt.Sprintf("  - {network: %s, account: %s, to: \"@%s\"}\n", network, types.Address{byte(i + 1)}, to)
		}
		return text
	}
	parse(t, file(MaxNodeRekeys, MaxNodeRekeys))
	problems := refusal(t, file(1, MaxNodeRekeys+1))
	if requireCode(t, problems, CodeTooManyRekeys, "rekeys"); len(problems) != 1 || !strings.Contains(problems[0].Detail, "21 accounts are rekeyed to keys on w, more than 20") || !strings.Contains(problems[0].Detail, "split the deployment") {
		t.Fatalf("problems = %+v", problems)
	}
}

func TestParseTakesIntegerAssetIDsAndFees(t *testing.T) {
	d := parse(t, strings.Replace(example, "spend_effects: pay", "spend_effects: pay\n      max_fee: 50000", 1))
	treasury, _ := d.Key(KeyID{Node: "vault", Label: "treasury"})
	if got := treasury.Parameters["max_fee"].Items[0]; got != "50000" {
		t.Fatalf("max_fee = %q", got)
	}
}

// Each rule of the file refuses its own way, at its own path.
func TestParseRefusals(t *testing.T) {
	base := `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer}
  control: {endpoint: finance-cosigner, role: cosigner}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: native.ed25519, policy: inherit}
  control.w: {key_type: aplane.witness-ed25519.v1, policy: inherit}
`
	for _, tc := range []struct {
		name, text string
		code       Code
		path       string
	}{
		{"schema", strings.Replace(base, "aplane.deployment.v1", "aplane.deployment.v2", 1), CodeSchema, "schema"},
		{"node name", base + "  Vault.c: {key_type: x, policy: inherit}\n", CodeName, "keys.Vault.c"},
		{"node name grammar", strings.Replace(base, "  control: {", "  Control: {", 1), CodeName, "nodes.Control"},
		{"endpoint grammar", strings.Replace(base, "finance-signer", "finance/1", 1), CodeEndpoint, "nodes.vault.endpoint"},
		{"endpoint missing", strings.Replace(base, "endpoint: finance-signer, ", "", 1), CodeEndpoint, "nodes.vault.endpoint"},
		{"endpoint bound twice", strings.Replace(base, "finance-cosigner", "finance-signer", 1), CodeEndpointBoundTwice, "nodes.vault.endpoint"},
		{"role", strings.Replace(base, "role: cosigner", "role: approver", 1), CodeRole, "nodes.control.role"},
		{"key name", base + "  vault: {key_type: x, policy: inherit}\n", CodeName, "keys.vault"},
		{"key label", base + "  vault.a.b: {key_type: x, policy: inherit}\n", CodeName, "keys.vault.a.b"},
		{"undeclared node", base + "  other.a: {key_type: x, policy: inherit}\n", CodeUndeclaredNode, "keys.other.a"},
		{"key type", base + "  vault.c: {policy: inherit}\n", CodeKeyType, "keys.vault.c.key_type"},
		{"account type on a cosigner", base + "  control.x: {key_type: native.ed25519, policy: inherit}\n", CodeKeyTypeRole, "keys.control.x.key_type"},
		{"witness type on a signer", base + "  vault.w: {key_type: aplane.witness-ed25519.v1, policy: inherit}\n", CodeKeyTypeRole, "keys.vault.w.key_type"},
		{"references in one string", base + "  vault.c: {key_type: x, policy: inherit, parameters: {recipients: \"@vault.a,@vault.b\"}}\n", CodeReference, "keys.vault.c.parameters.recipients"},
		{"reference in a literal list", base + "  vault.c: {key_type: x, policy: inherit, parameters: {recipients: \"" + addressA + ", @vault.b\"}}\n", CodeReference, "keys.vault.c.parameters.recipients"},
		{"reference with a space", base + "  vault.c: {key_type: x, policy: inherit, parameters: {recipients: [\" @vault.a\"]}}\n", CodeReference, "keys.vault.c.parameters.recipients[0]"},
		{"reference without a label", base + "  vault.c: {key_type: x, policy: inherit, parameters: {cosigner: \"@control\"}}\n", CodeReference, "keys.vault.c.parameters.cosigner"},
		{"witness pin not canonical", base + "  control.v: {key_type: aplane.witness-ed25519.v1, policy: inherit, expected_selector: \" " + witness.DeriveID(witness.Ed25519V1, make([]byte, 32)) + "\"}\n", CodeExpectedSelector, "keys.control.v.expected_selector"},
		{"two references to a witness", base + "references: [{node: vault, name: w, witness: \"@control.w\"}, {node: vault, name: v, witness: \"@control.w\"}]\n", CodeDuplicate, "references[1].witness"},
		{"parameters and boundary", base + "  vault.c: {key_type: x, parameters: {a: b}, boundary: b.yaml, policy: inherit}\n", CodeParametersAndBoundary, "keys.vault.c"},
		{"policy", base + "  vault.c: {key_type: x}\n", CodePolicy, "keys.vault.c.policy"},
		{"pin not an address", base + "  vault.c: {key_type: x, policy: inherit, expected_selector: abc}\n", CodeExpectedSelector, "keys.vault.c.expected_selector"},
		{"witness pinned to an address", base + "  control.v: {key_type: aplane.witness-ed25519.v1, policy: inherit, expected_selector: " + addressA + "}\n", CodeExpectedSelector, "keys.control.v.expected_selector"},
		{"inline undeclared", base + "  vault.c: {key_type: x, policy: inherit, parameters: {recipients: [\"@vault.z\"]}}\n", CodeUndeclaredKey, "keys.vault.c.parameters.recipients[0]"},
		{"inline witness as account", base + "  vault.c: {key_type: x, policy: inherit, parameters: {recipients: \"@control.w\"}}\n", CodeWitnessNotAccount, "keys.vault.c.parameters.recipients"},
		{"inline account as cosigner", base + "  vault.c: {key_type: x, policy: inherit, parameters: {cosigner: \"@vault.a\"}}\n", CodeAccountNotWitness, "keys.vault.c.parameters.cosigner"},
		{"cosigner by name", base + "  vault.c: {key_type: x, policy: inherit, parameters: {cosigner: ops}}\n", CodeCosigner, "keys.vault.c.parameters.cosigner"},
		{"cosigner by public key", base + "  vault.c: {key_type: x, policy: inherit, parameters: {cosigner_public_key: \"00ff\"}}\n", CodeCosigner, "keys.vault.c.parameters.cosigner_public_key"},
		{"reference node", base + "references: [{node: other, name: w, witness: \"@control.w\"}]\n", CodeUndeclaredNode, "references[0].node"},
		{"reference name", base + "references: [{node: vault, name: Ops, witness: \"@control.w\"}]\n", CodeReferenceName, "references[0].name"},
		{"reference name length", base + "references: [{node: vault, name: " + strings.Repeat("a", 65) + ", witness: \"@control.w\"}]\n", CodeReferenceName, "references[0].name"},
		{"reference twice", base + "references: [{node: vault, name: w, witness: \"@control.w\"}, {node: vault, name: w, witness: \"@control.w\"}]\n", CodeDuplicate, "references[1].name"},
		{"reference literal", base + "references: [{node: vault, name: w, witness: ABC}]\n", CodeAccountNotWitness, "references[0].witness"},
		{"reference account", base + "references: [{node: vault, name: w, witness: \"@vault.a\"}]\n", CodeAccountNotWitness, "references[0].witness"},
		{"reference undeclared", base + "references: [{node: vault, name: w, witness: \"@control.z\"}]\n", CodeUndeclaredKey, "references[0].witness"},
		{"asset node", base + "assets: [{node: other, network: mainnet, asset_id: 5}]\n", CodeUndeclaredNode, "assets[0].node"},
		{"asset network", base + "assets: [{node: vault, network: Main, asset_id: 5}]\n", CodeNetwork, "assets[0].network"},
		{"asset id", base + "assets: [{node: vault, network: mainnet, asset_id: 0}]\n", CodeAssetID, "assets[0].asset_id"},
		{"asset twice", base + "assets: [{node: vault, network: mainnet, asset_id: 5}, {node: vault, network: mainnet, asset_id: 5}]\n", CodeDuplicate, "assets[1]"},
		{"rekey network", base + "rekeys: [{account: \"@vault.a\", to: \"@vault.b\"}]\n", CodeNetwork, "rekeys[0].network"},
		{"rekey account", base + "rekeys: [{network: mainnet, account: nope, to: \"@vault.b\"}]\n", CodeRekeyAccount, "rekeys[0].account"},
		{"rekey zero account", base + "rekeys: [{network: mainnet, account: " + types.Address{}.String() + ", to: \"@vault.b\"}]\n", CodeRekeyAccount, "rekeys[0].account"},
		{"rekey witness account", base + "rekeys: [{network: mainnet, account: \"@control.w\", to: \"@vault.b\"}]\n", CodeWitnessNotAccount, "rekeys[0].account"},
		{"rekey undeclared account", base + "rekeys: [{network: mainnet, account: \"@vault.z\", to: \"@vault.b\"}]\n", CodeUndeclaredKey, "rekeys[0].account"},
		{"rekey literal target", base + "rekeys: [{network: mainnet, account: \"@vault.a\", to: " + addressA + "}]\n", CodeRekeyTarget, "rekeys[0].to"},
		{"rekey undeclared target", base + "rekeys: [{network: mainnet, account: \"@vault.a\", to: \"@vault.z\"}]\n", CodeUndeclaredKey, "rekeys[0].to"},
		{"rekey witness target", base + "rekeys: [{network: mainnet, account: \"@vault.a\", to: \"@control.w\"}]\n", CodeWitnessNotAccount, "rekeys[0].to"},
		{"rekey self", base + "rekeys: [{network: mainnet, account: \"@vault.a\", to: \"@vault.a\"}]\n", CodeRekeySelf, "rekeys[0]"},
		{"rekey twice", base + "rekeys: [{network: mainnet, account: \"@vault.a\", to: \"@vault.b\"}, {network: mainnet, account: \"@vault.a\", to: \"@vault.b\"}]\n", CodeDuplicate, "rekeys[1].account"},
		{"rekey chain", base + "  vault.c: {key_type: native.ed25519, policy: inherit}\nrekeys: [{network: mainnet, account: \"@vault.a\", to: \"@vault.b\"}, {network: mainnet, account: \"@vault.b\", to: \"@vault.c\"}]\n", CodeRekeyChain, "rekeys[0].to"},
		{"rekey chain after an invalid rekey", base + "  vault.c: {key_type: native.ed25519, policy: inherit}\nrekeys: [{network: mainnet, account: nope, to: \"@vault.b\"}, {network: mainnet, account: \"@vault.a\", to: \"@vault.b\"}, {network: mainnet, account: \"@vault.b\", to: \"@vault.c\"}]\n", CodeRekeyChain, "rekeys[1].to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireCode(t, refusal(t, tc.text), tc.code, tc.path)
		})
	}
}

// Two nodes may each reference one witness, under any names.
func TestParseReferencesOneWitnessOnTwoNodes(t *testing.T) {
	text := strings.Replace(example, "keys:\n", "  hold: {endpoint: h, role: signer}\nkeys:\n", 1)
	text = strings.Replace(text, "references:\n", "references:\n  - {node: hold, name: ops, witness: \"@control.ops\"}\n", 1)
	if d := parse(t, text); len(d.References) != 2 {
		t.Fatalf("references = %+v", d.References)
	}
}

// A cosigner may be a literal Witness Key ID: one no declared key holds.
func TestParseTakesALiteralCosigner(t *testing.T) {
	id := witness.DeriveID(witness.Ed25519V1, make([]byte, 32))
	parse(t, strings.Replace(example, `"@control.ops"`, id, 1))
}

// One account may be rekeyed on two networks, a target on one may be
// rekeyed on another, and a literal account is kept.
func TestParseRekeys(t *testing.T) {
	d := parse(t, `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.g: {key_type: native.ed25519, policy: inherit}
rekeys:
  - {network: mainnet, account: "@vault.a", to: "@vault.g"}
  - {network: testnet, account: "@vault.a", to: "@vault.g"}
  - {network: mainnet, account: `+addressA+`, to: "@vault.g"}
  - {network: betanet, account: "@vault.g", to: "@vault.a"}
`)
	if len(d.Rekeys) != 4 || d.Rekeys[0].AccountKey == nil || *d.Rekeys[0].AccountKey != (KeyID{"vault", "a"}) {
		t.Fatalf("rekeys = %+v", d.Rekeys)
	}
	if literal := d.Rekeys[2]; literal.AccountKey != nil || literal.Account != addressA || literal.To != (KeyID{"vault", "g"}) {
		t.Fatalf("literal rekey = %+v", literal)
	}
}

// Every problem is reported, not only the first.
func TestParseReportsEveryProblem(t *testing.T) {
	problems := refusal(t, `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: nope}}
keys:
  vault.a: {policy: inherit}
assets: [{node: vault, network: mainnet, asset_id: 0}]
`)
	if len(problems) < 2 {
		t.Fatalf("problems = %+v", problems)
	}
}

func TestParseRef(t *testing.T) {
	for text, want := range map[string]bool{
		"@vault.hot": true, "@vault.hot-1": true, "@ops": false, "vault.hot": false, "@vault.hot.x": false,
		"@Vault.hot": false, "@vault.": false, " @vault.hot": false, "@vault.hot ": false,
	} {
		if _, got := ParseRef(text); got != want {
			t.Errorf("ParseRef(%q) = %v, want %v", text, got, want)
		}
	}
	if id, _ := ParseRef("@vault.hot"); id.String() != "vault.hot" || id.Ref() != "@vault.hot" {
		t.Fatalf("ParseRef = %+v", id)
	}
}
