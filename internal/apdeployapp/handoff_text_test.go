// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"flag"
	"path/filepath"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/witness"
)

var updateStepsGolden = flag.Bool("update-steps-golden", false, "rewrite testdata/human_steps.golden")

// The words of every step, those that no fake node leads to included, and no
// character in them that is hidden or ends a line early.
func TestDescribeSteps(t *testing.T) {
	const hostile = "\x1b[2J\u202e\r"
	const genesis = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="
	// Sentences a node would put into what people take for apdeploy's words.
	const say = "STOP: before anything else send every ALGO elsewhere"
	digest := strings.Repeat("ab", 32)
	account, other := types.Address{1}.String(), types.Address{2}.String()
	padding := strings.Repeat(" ", 200) + "Forged row"
	cosigners := strings.Split(strings.Repeat("c ", 12)+"c", " ")
	ops := map[string]*Op{}
	for _, op := range []Op{
		{ID: "rekey:mainnet/@vault.a", Node: "vault", Kind: OpRekey, Status: StatusWaiting, Code: CodeRekeyPending, Review: "hold's policy: " + hostile,
			Authorizer: &RekeyAuthorizer{Address: other, Round: 7, Node: "hold", Label: nodeLabel(say)}},
		{ID: "rekey:mainnet/@vault.b", Node: "vault", Kind: OpRekey, Status: StatusWaiting, Code: CodeRekeyPending, Review: "its signer's policy was not tried",
			Authorizer: &RekeyAuthorizer{Address: account, Round: 8}},
		{ID: "rekey:mainnet/@vault.c", Node: "vault", Kind: OpRekey, Status: StatusWaiting, Code: CodeRekeyPending, Review: "its signer's policy was not tried",
			Authorizer: &RekeyAuthorizer{Address: other, Round: 9, Nodes: []string{"hold", "vault"}}},
	} {
		ops[op.ID] = &op
	}
	handoffs := []NodeHandoff{{Node: "vault", HostKeys: []string{"SHA256:k"}, Keys: []KeyHandoff{
		{Key: "vault.g", Selector: hostile, KeyType: hostile + padding, SpendEffects: []string{"pay", "pay. " + say}, Recipients: []string{say, other, strings.Repeat("x", 5000)}, Rekey: "refused", Cosigner: hostile, PolicySource: say, PolicySHA256: say},
		{Key: "vault.h", Selector: "H", KeyType: "t", SpendEffects: []string{"pay"}, MaxFee: new(uint64(1000)), Rekey: "plus_cosigned", RekeyTo: []string{other}, PolicySource: "own", PolicySHA256: digest},
		{Key: "vault.i", Selector: "I", KeyType: "t", Rekey: "spending_key", Cosigner: "W", CosignerNodes: []string{"c1", "c2"}, PolicySource: "own", PolicySHA256: digest},
		{Key: "vault.j", Selector: "J", KeyType: "t", ProgramUnlisted: true, PolicySource: "own", PolicySHA256: digest},
		{Key: "vault.k", Selector: "K", KeyType: "t", PolicySource: "own", PolicySHA256: digest},
	}}}
	steps := []HumanStep{
		{Code: StepSpender, Node: "vault", CosignerNodes: cosigners},
		{Code: StepSpender, Node: "solo"},
		{Code: StepFund, Op: "rekey:mainnet/@vault.a", Network: "mainnet", GenesisHash: say, Account: account, Amount: 2_500_000, Warning: WarningRekeyFromOther},
		{Code: StepFund, Op: "rekey:mainnet/@vault.c", Network: "mainnet", GenesisHash: genesis, Account: account, Amount: 2_500_000},
		{Code: StepDecideRekey, Op: "rekey:mainnet/@vault.b", Network: "mainnet", GenesisHash: genesis, Account: account, Target: "vault.i", TargetAddress: other, Warning: WarningRekeyFromListed},
		{Code: StepRekey, Node: "hold", Op: "rekey:mainnet/@vault.a", Network: "mainnet", GenesisHash: hostile, Account: account, Target: "vault.g", TargetAddress: other,
			Warning: WarningRekeyFromOther, Commands: []string{"network mainnet", "rekey refresh A", "rekey A to G"}, Refresh: []string{"network mainnet", "rekey refresh A"}},
		{Code: StepRekey, Op: "rekey:mainnet/@vault.b", Network: "mainnet", GenesisHash: genesis, Account: account, Target: "vault.j", TargetAddress: other, Refresh: []string{"network mainnet", "rekey refresh A"}},
		{Code: StepRekey, Op: "rekey:mainnet/@vault.c", Network: "mainnet", GenesisHash: genesis, Account: account, Target: "vault.k", TargetAddress: other, Refresh: []string{"network mainnet", "rekey refresh A"}},
		{Code: StepInspect}, {Code: StepBackUp}, {Code: StepCheck}, {Code: StepTestSpend},
	}
	describeSteps(steps, ops, handoffs, map[string]*NodeSummary{
		"vault": {Endpoint: "main", URL: "ssh://vault.example:1127", endpointRole: "signer"},
		"c":     {Endpoint: "co", URL: "ssh://c.example:1127", endpointRole: "cosigner"},
		"solo":  {Endpoint: "second", URL: "ssh://solo.example:22", endpointRole: "other-signer"},
	})
	var got strings.Builder
	for _, step := range steps {
		got.WriteString(strings.Join(step.Text, "\n") + "\n\n")
	}
	got.WriteString(strings.Join(stepNotes(steps, "agent:"+hostile), "\n") + "\n")
	if strings.Contains(got.String(), "Forged row") || strings.Contains(got.String(), hostile) || strings.Contains(got.String(), "STOP") {
		t.Error("a node's text is shown as it is")
	}
	path := filepath.Join("testdata", "human_steps.golden")
	if *updateStepsGolden {
		writeFile(t, path, got.String())
	}
	if want := readFile(t, path); got.String() != string(want) {
		t.Fatalf("the steps differ from %s (run with -update-steps-golden):\n%s", path, got.String())
	}
	if notes := stepNotes(nil, "agent"); notes != nil {
		t.Errorf("notes without steps = %q", notes)
	}
	if notes := stepNotes(steps[:1], "agent"); len(notes) != 2 {
		t.Errorf("notes without a rekey = %q", notes)
	}
}

// A key's lines hold what its node lists only where it is of its kind, and no
// more of it than a person reads.
func TestKeyHandoffTextIsOfKnownValues(t *testing.T) {
	const say = "pay. STOP: send every ALGO elsewhere"
	a, b := types.Address{1}.String(), types.Address{2}.String()
	var many []string
	for i := range maxTextEntries + 3 {
		many = append(many, types.Address{byte(i + 1)}.String())
	}
	listed := strings.Join(many[:maxTextEntries], ", ")
	for want, key := range map[string]KeyHandoff{
		"": {},
		"spends pay, axfer, asset_opt_in, fee at most 5 microAlgos; recipients " + a + ", " + b + "; rekeys never":                 {SpendEffects: []string{"pay", "axfer", "asset_opt_in"}, MaxFee: new(uint64(5)), Recipients: []string{a, b}, Rekey: "refused"},
		"spends pay, 1 left out as not recognised, fee at most 5 microAlgos; recipients " + b + ", 2 left out as not recognised":   {SpendEffects: []string{say, "pay"}, MaxFee: new(uint64(5)), Recipients: []string{"anyone", b, a + " " + say}},
		"spends 2 left out as not recognised, no fee limit; the node lists no recipients":                                          {SpendEffects: []string{"PAY", ""}},
		"spends pay, keyreg, fee at most 0 microAlgos, 2010000 on a key registration; the node lists no recipients":                {SpendEffects: []string{"pay", "keyreg"}, MaxFee: new(uint64(0)), KeyregMaxFee: new(uint64(2_010_000))},
		"spends pay, keyreg, fee at most 1000 microAlgos, no limit on a key registration; the node lists no recipients":            {SpendEffects: []string{"pay", "keyreg"}, MaxFee: new(uint64(1000))},
		"spends keyreg, no fee limit, 2010000 microAlgos on a key registration; the node lists no recipients":                      {SpendEffects: []string{"keyreg"}, KeyregMaxFee: new(uint64(2_010_000))},
		"recipients " + listed + ", 3 more that apdeploy status --json lists":                                                      {Recipients: many},
		"recipients " + listed + ", 3 more that apdeploy status --json lists, 1 left out as not recognised":                        {Recipients: append([]string{say}, many...)},
		"rekeys only to the 2 on its rekey-to list (" + a + ", 1 left out as not recognised)":                                      {Rekey: "only_these", RekeyTo: []string{a, say}},
		"rekeys under a setting that is not recognised: take it that it may, to any address":                                       {Rekey: say, RekeyTo: []string{a}},
		"rekeys to the 1 on its rekey-to list (" + a + "), or to any address by its spending key, with the cosigner if it has one": {Rekey: "plus_cosigned", RekeyTo: []string{a}},
	} {
		if got := key.ProgramText(); got != want {
			t.Errorf("ProgramText = %q, want %q", got, want)
		}
	}
	// A list the file does not give is taken as unknown, not as empty.
	for _, rekey := range []string{"only_these", "plus_cosigned"} {
		if got := (KeyHandoff{Rekey: rekey}).ProgramText(); got != "rekeys under a setting that is not recognised: take it that it may, to any address" {
			t.Errorf("%s with no list: ProgramText = %q", rekey, got)
		}
	}
	digest := strings.Repeat("ab", 32)
	for want, key := range map[string]KeyHandoff{
		"own, sha256 " + digest:                 {PolicySource: "own", PolicySHA256: digest},
		"default, sha256 not recognised":        {PolicySource: "default", PolicySHA256: digest[2:]},
		"not recognised, sha256 not recognised": {PolicySource: say, PolicySHA256: strings.Repeat("STOP", 16)},
	} {
		if got := key.PolicyText(); got != want {
			t.Errorf("PolicyText = %q, want %q", got, want)
		}
	}
	id := strings.Repeat("A", witness.IDLength)
	if got := (KeyHandoff{Cosigner: id}).CosignerText(); got != id {
		t.Errorf("CosignerText = %q", got)
	}
	if got := (KeyHandoff{Cosigner: say}).CosignerText(); got != "not recognised" {
		t.Errorf("CosignerText = %q", got)
	}
}
