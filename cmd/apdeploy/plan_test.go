// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/apdeployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/sshtunnel/sshtest"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

var updatePlanGolden = flag.Bool("update-plan-golden", false, "rewrite testdata/plan*.golden")

func requireGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updatePlanGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update-plan-golden)", err)
	}
	if got != string(want) {
		t.Fatalf("%s differs:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

const planDeployment = `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: vault, role: signer, default: policies/signer-default.json}
  control: {endpoint: control, role: cosigner}
keys:
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: inherit}
  vault.hot: {key_type: native.ed25519, policy: inherit}
  vault.treasury:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: pay, recipients: ["@vault.hot"], rekey_authority: refused, cosigner: "@control.ops"}
    policy: policies/treasury.json
references:
  - {node: vault, name: ops-cosigner, witness: "@control.ops"}
assets:
  - {node: vault, network: mainnet, asset_id: 1234567}
`

// planWorkspace writes the deployment and its policies to a workspace
// beside the credential directory and returns the deployment's path.
func planWorkspace(t *testing.T, deployment string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ws")
	files := map[string]string{
		"deployment.yaml":              deployment,
		"policies/signer-default.json": policytest.Signer(t, "default", ""),
		"policies/treasury.json": "// the treasury\n" + policytest.Signer(t, "@vault.treasury", `{"transfer_policy": {"routes": [
			{"id": "to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@vault.hot"]}]}}`),
	}
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "deployment.yaml")
}

// fakeNodes serves a fake signer as vault and a fake cosigner as control,
// adds them to dir and enrolls the agent on both.
func fakeNodes(t *testing.T, dir string) (vault, control *fakenode.Node, urls map[string]string) {
	t.Helper()
	vault, control, served := serveFakeNodes(t, dir)
	urls = map[string]string{}
	for name, node := range served {
		urls[name] = node.URL
	}
	return vault, control, urls
}

// serveFakeNodes is fakeNodes, with the SSH servers the nodes are behind.
func serveFakeNodes(t *testing.T, dir string) (vault, control *fakenode.Node, served map[string]*sshtest.Node) {
	t.Helper()
	vault, control = fakenode.New(noderole.RoleSigner), fakenode.New(noderole.RoleCosigner)
	vault.AddKeyType(signerapi.KeyTypeInfo{KeyType: "native.ed25519", ValidRekeyTarget: true})
	vault.AddKeyType(signerapi.KeyTypeInfo{KeyType: "aplane.falcon1024.v1", ValidRekeyTarget: true, CreationParams: []signerapi.CreationParamInfo{
		{Name: "spend_effects", Type: "string"}, {Name: "recipients", Type: "address[]"},
		{Name: "rekey_authority", Type: "string"}, {Name: "rekey_to", Type: "address[]"}, {Name: "cosigner", Type: "string"},
	}})
	vault.SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 1234567, Name: "Example", UnitName: "EX", Decimals: 6, Creator: "CREATOR"})
	control.AddKeyType(signerapi.KeyTypeInfo{KeyType: witness.Ed25519V1})
	served = map[string]*sshtest.Node{}
	for name, node := range map[string]*fakenode.Node{"vault": vault, "control": control} {
		served[name] = sshtest.ServeWithOptions(t, node, sshtest.Options{Unenrolled: true})
		if got := runApdeploy(t, "y\n", "-d", dir, "node", "add", name, served[name].URL); got.code != exitOK {
			t.Fatalf("node add %s = %+v", name, got)
		}
		if got := runApdeploy(t, "", "-d", dir, "enroll", name); got.code != exitOK {
			t.Fatalf("enroll %s = %+v", name, got)
		}
	}
	return vault, control, served
}

func TestDeploymentPlan(t *testing.T) {
	dir, _ := initDir(t)
	vault, control, urls := fakeNodes(t, dir)
	file := planWorkspace(t, planDeployment)

	got := runApdeploy(t, "", "-d", dir, "deployment", "plan", file)
	if got.code != exitOK || got.stderr != "" {
		t.Fatalf("deployment plan = %+v", got)
	}
	text := got.stdout
	for name, url := range urls {
		text = strings.ReplaceAll(text, url, "ssh://"+name+":PORT")
	}
	requireGolden(t, "plan.golden", text)
	if unanswered := append(vault.Unanswered(), control.Unanswered()...); len(unanswered) > 0 {
		t.Fatalf("the plan asked for %q", unanswered)
	}

	asJSON := runApdeploy(t, "", "-d", dir, "deployment", "plan", file, "--json")
	var plan apdeployapp.Plan
	if asJSON.code != exitOK || json.Unmarshal([]byte(asJSON.stdout), &plan) != nil || len(plan.Ops) != 7 || plan.Ops[0].ID != "gen:control.ops" {
		t.Fatalf("deployment plan --json = %+v", asJSON)
	}

	// A key the agent holds there is compared as its own: the plan knows the
	// agent by the key it connects with.
	key, err := sshtunnel.ReadIdentityPublicKey(filepath.Join(dir, credentialDir, "id_ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	vault.AddKey(auth.RoleAgent.PrincipalID(key.Fingerprint), signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	if got := runApdeploy(t, "", "-d", dir, "deployment", "plan", file); got.code != exitOK || !strings.Contains(got.stdout, "\nMatched\n  gen:vault.hot ") {
		t.Fatalf("deployment plan with a held key = %+v", got)
	}

	// A conflict exits 1.
	vault.AddKey("agent:SHA256:someone-else", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "treasury"})
	if got := runApdeploy(t, "", "-d", dir, "deployment", "plan", file); got.code != exitFailed || !strings.Contains(got.stdout, "label_held_by_other") {
		t.Fatalf("deployment plan with a conflict = %+v", got)
	}
}

// Node text in a JSON plan cannot act on the terminal it is printed to, and
// decodes to what the node sent.
func TestDeploymentPlanJSONIsSafeToPrint(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	hostile := "\x1b[2J\u009b2J\u202e\x7f\U000e0001\""
	vault.SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 1234567, Name: hostile, UnitName: "EX"})
	got := runApdeploy(t, "", "-d", dir, "deployment", "plan", planWorkspace(t, planDeployment), "--json")
	if strings.ContainsFunc(got.stdout, func(r rune) bool { return r != '\n' && !unicode.IsPrint(r) }) {
		t.Fatalf("output = %q", got.stdout)
	}
	var plan apdeployapp.Plan
	if err := json.Unmarshal([]byte(got.stdout), &plan); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(plan.Ops, func(op apdeployapp.Op) bool { return strings.HasPrefix(op.Detail, "add "+hostile+" (EX)") }) {
		t.Fatalf("ops = %+v", plan.Ops)
	}
}

// A plan with nothing but a blocked operation, or a change to withdraw, to
// stop it exits 1, as JSON too.
func TestDeploymentPlanExitsOneWhenNotSettled(t *testing.T) {
	dir, _ := initDir(t)
	vault, _, _ := fakeNodes(t, dir)
	requireExit := func(file string, want int, text string) {
		t.Helper()
		for _, flags := range [][]string{nil, {"--json"}} {
			got := runApdeploy(t, "", append([]string{"-d", dir, "deployment", "plan", file}, flags...)...)
			if got.code != want || got.stderr != "" || !strings.Contains(got.stdout, text) {
				t.Fatalf("deployment plan %v = %+v", flags, got)
			}
		}
	}
	empty := planWorkspace(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: vault, role: signer}}\n")
	requireExit(empty, exitOK, "pol:vault")
	blocked := planWorkspace(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: vault, role: signer}}\nkeys:\n  vault.a: {key_type: aplane.gone.v1, policy: inherit}\n")
	requireExit(blocked, exitFailed, "key_type_unavailable")
	vault.AddChange(signerapi.Change{ID: "c1", Kind: signerapi.ChangeKindPolicies, State: signerapi.ChangeStatePending, Selectors: []string{"default"}})
	requireExit(empty, exitFailed, "change_unwanted")
}

// A node that cannot be reached is reported, and the others are planned.
func TestDeploymentPlanWithANodeOutOfReach(t *testing.T) {
	dir, _ := initDir(t)
	_, _, urls := fakeNodes(t, dir)
	nodes := filepath.Join(dir, credentialDir, "nodes.yaml")
	data, err := os.ReadFile(nodes)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nodes, bytes.Replace(data, []byte(urls["vault"]), []byte("ssh://127.0.0.1:1"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runApdeploy(t, "", "-d", dir, "deployment", "plan", planWorkspace(t, planDeployment))
	if got.code != exitFailed || !strings.Contains(got.stdout, "node_unreadable") || !strings.Contains(got.stdout, "Create now\n  gen:control.ops") {
		t.Fatalf("deployment plan = %+v", got)
	}
}

// The rekeys of two accounts to guards that list each other's account, on
// an empty node: the rekeys wait for the keys and the node's policies.
func TestDeploymentPlanRekeys(t *testing.T) {
	dir, _ := initDir(t)
	_, _, urls := fakeNodes(t, dir)
	recovery := types.Address{5}.String()
	guard := func(recipient string) string {
		return `{key_type: aplane.falcon1024.v1, policy: inherit, parameters: {spend_effects: "pay,axfer,asset_opt_in", recipients: ["@vault.` +
			recipient + `"], rekey_authority: only_these, rekey_to: [` + recovery + "]}}\n"
	}
	file := planWorkspace(t, `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: vault, role: signer}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: native.ed25519, policy: inherit}
  vault.a-guard: `+guard("b")+"  vault.b-guard: "+guard("a")+`rekeys:
  - {network: mainnet, account: "@vault.a", to: "@vault.a-guard"}
  - {network: mainnet, account: "@vault.b", to: "@vault.b-guard"}
`)
	got := runApdeploy(t, "", "-d", dir, "deployment", "plan", file)
	if got.code != exitOK || got.stderr != "" {
		t.Fatalf("deployment plan = %+v", got)
	}
	requireGolden(t, "plan_rekeys.golden", strings.ReplaceAll(got.stdout, urls["vault"], "ssh://vault:PORT"))
}

// An invalid deployment, a path out of the workspace and an endpoint
// apdeploy does not know are usage errors, each problem on its own line.
func TestDeploymentPlanRefusals(t *testing.T) {
	dir, _ := initDir(t)
	fakeNodes(t, dir)
	invalid := planWorkspace(t, strings.Replace(planDeployment, "asset_id: 1234567", "asset_id: 0", 1)+"rekeys: [{account: \"@vault.hot\", to: \"@vault.treasury\"}]\n")
	got := runApdeploy(t, "", "-d", dir, "deployment", "plan", invalid)
	if got.code != exitUsage || got.stdout != "" ||
		got.stderr != "apdeploy: invalid deployment:\n"+
			"  assets[0].asset_id: asset_id must be above 0 (asset_id)\n"+
			"  rekeys[0].network: network id is required (network)\n" {
		t.Fatalf("invalid deployment = %+v", got)
	}

	escaping := planWorkspace(t, strings.Replace(planDeployment, "policies/treasury.json", "../treasury.json", 1))
	if got := runApdeploy(t, "", "-d", dir, "deployment", "plan", escaping); got.code != exitUsage || !strings.Contains(got.stderr, "workspace refused") {
		t.Fatalf("a path out of the workspace = %+v", got)
	}

	unknown := planWorkspace(t, strings.Replace(planDeployment, "endpoint: control", "endpoint: elsewhere", 1))
	if got := runApdeploy(t, "", "-d", dir, "deployment", "plan", unknown); got.code != exitUsage || !strings.Contains(got.stderr, "nodes.control.endpoint") {
		t.Fatalf("an unknown endpoint = %+v", got)
	}

	// A workspace inside the credential directory is refused.
	inside := filepath.Join(dir, credentialDir, "deployment.yaml")
	if err := os.WriteFile(inside, []byte(planDeployment), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runApdeploy(t, "", "-d", dir, "deployment", "plan", inside); got.code != exitUsage || !strings.Contains(got.stderr, "workspace refused") {
		t.Fatalf("a workspace in the credential directory = %+v", got)
	}
}

// hostile is text a node or a file may send, which would clear a terminal
// and reverse what follows it.
const hostile = "\x1b[2J\u202e\r"

// Every section of a plan, with the text a node or a file sent escaped,
// wherever it appears.
func TestRenderPlan(t *testing.T) {
	plan := apdeployapp.Plan{
		Nodes: []apdeployapp.NodeSummary{
			{DefaultEffect: "Signer default document\n\nset " + hostile + "\n", Name: "control", Endpoint: "control", URL: "ssh://c:22", Role: "cosigner", Read: apdeployapp.NodeOK, NodeRole: "cosigner", State: "un" + hostile + "locked", AgentChanges: "di" + hostile + "rect"},
			{Name: "vault", Endpoint: "vault", URL: "ssh://v:22", Role: "signer", Read: apdeployapp.NodeLocked, Detail: "the node is " + hostile + "locked", NodeRole: "signer", State: "locked", AgentChanges: "review", Rounds: 2},
		},
		Networks: []apdeployapp.NetworkSummary{{Name: "mainnet", GenesisHash: "wGHE2Pwdvd7S" + hostile, Nodes: []string{"control", "vault"}}},
		Ops: []apdeployapp.Op{
			{ID: "net:localnet", Kind: apdeployapp.OpNetwork, Status: apdeployapp.StatusConflict, Code: apdeployapp.CodeNetworkGenesisDiffers, Detail: "localnet names different chains"},
			{ID: "gen:control.ops", Kind: apdeployapp.OpGenerate, Status: apdeployapp.StatusCreate, Code: apdeployapp.CodeUnpinned, Detail: "unpinned: creates a new key"},
			{ID: "gen:vault.hot", Kind: apdeployapp.OpGenerate, Status: apdeployapp.StatusMatched, Selector: "HOT" + hostile + "ADDRESS"},
			{ID: "gen:vault.treasury", Kind: apdeployapp.OpGenerate, Status: apdeployapp.StatusWaiting, Code: apdeployapp.CodeDependency, DependsOn: []string{"gen:control.ops", "ref:vault/ops"}},
			{ID: "asset:vault/mainnet/5", Kind: apdeployapp.OpAsset, Status: apdeployapp.StatusPropose, Detail: "add Ex" + hostile + "ample (EX), 6 decimals", Change: &apdeployapp.OpChange{RequestID: "ag1:abc:-:1"}, Ends: []string{"c5" + hostile}},
			{ID: "ref:vault/ops", Kind: apdeployapp.OpReference, Status: apdeployapp.StatusBlocked, Code: apdeployapp.CodeChangeFailed, Detail: "change c1 failed",
				Change: &apdeployapp.OpChange{ID: "c1" + hostile, RequestID: "ag1:def:-:1", State: "failed" + hostile, Reason: "not" + hostile + "now"}},
			{ID: "change:vault/c2" + hostile, Kind: apdeployapp.OpOpenChange, Status: apdeployapp.StatusBlocked, Code: apdeployapp.CodeChangeUnwanted, Detail: "a change of kind " + hostile + " is open",
				Change: &apdeployapp.OpChange{ID: "c2", State: "pending"}},
			{ID: "pol:control", Kind: apdeployapp.OpPolicies, Status: apdeployapp.StatusWithdraw, Code: apdeployapp.CodeChangeUnwanted, Detail: "every document is in place", Supersedes: []string{"c8"}},
			{ID: "pol:vault", Kind: apdeployapp.OpPolicies, Status: apdeployapp.StatusPropose, Detail: "replace 1 documents: default", Documents: []string{"default"},
				Change: &apdeployapp.OpChange{RequestID: "ag1:123:456:1"}, Supersedes: []string{"c9" + hostile},
				Problems: []policyauthor.Problem{
					{Path: "treasury.json" + hostile, Pointer: "/max_fee_microalgos" + hostile, Severity: policyauthor.SeverityWarning, Message: "no fee " + hostile + "ceiling"},
					{Path: "treasury.json", Pointer: "/key", Severity: policyauthor.SeverityError, Message: "an error comes first"},
				}},
			{ID: "rekey:mainnet/@vault.hot", Kind: apdeployapp.OpRekey, Status: apdeployapp.StatusWaiting, Code: apdeployapp.CodeRekeyPending,
				Detail: "@vault.hot's holder rekeys it"},
		},
		Warnings:   []apdeployapp.Warning{{Subject: "keys.vault.a" + hostile, Code: apdeployapp.WarningNamesAuthorizer, Detail: "names @vault.g, an authorizer" + hostile}},
		Unresolved: []apdeployapp.Unresolved{{Op: "pol:vault", Code: apdeployapp.UnresolvedPlaceholders, Detail: "checked with " + hostile + "placeholders"}},
	}
	var out bytes.Buffer
	renderPlan(&out, plan)
	if strings.ContainsAny(out.String(), hostile[:1]+"\r\u202e") {
		t.Fatalf("hostile text printed: %q", out.String())
	}
	requireGolden(t, "plan_sections.golden", out.String())
}

// A problem quotes the file, whose author may not be the reader.
func TestInvalidDeploymentIsEscaped(t *testing.T) {
	var out bytes.Buffer
	code := fail(&out, &deployment.Error{Problems: []deployment.Problem{{Path: "a" + hostile, Code: deployment.CodeBoundary, Detail: "b" + hostile}}})
	if code != exitUsage || strings.ContainsAny(out.String(), hostile[:1]+"\r\u202e") {
		t.Fatalf("code %d, %q", code, out.String())
	}
}
