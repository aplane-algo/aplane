// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// The acceptance tests build networks as their users do: an assistant with
// nothing but apdeploy's tools takes empty nodes to a deployment, operators
// approve with apadmin, and clients spend with apshell. They prove that what
// was built can spend what its policies permit, and nothing they refuse.

var approveLine = regexp.MustCompile(`approve with: apadmin (changes approve \S+ --sha256 \S+)`)

// operatorApproves approves what an apply's next steps ask each node's
// operator to review, with the command apadmin's own review ends with.
// apadmin takes the node's one admin session, so the node's ipc is of no use
// after this.
func (w *planWorld) operatorApproves(next []apdeployapp.NextStep) {
	w.t.Helper()
	for _, step := range next {
		if step.Code != apdeployapp.NextReviewChanges {
			w.t.Fatalf("next = %+v, want reviews only", next)
		}
		apadmin := harness.NewApAdminHarness(w.t, w.nodes[step.Node].dataDir)
		passphrase := os.Getenv("TEST_PASSPHRASE") + "\n"
		for _, id := range step.Changes {
			shown, err := apadmin.RunWithInput(passphrase, "changes", "show", id)
			line := approveLine.FindStringSubmatch(shown)
			if err != nil || line == nil {
				w.t.Fatalf("show %s: %v\n%s", id, err, shown)
			}
			if output, err := apadmin.RunWithInput(passphrase, strings.Fields(line[1])...); err != nil {
				w.t.Fatalf("approve %s: %v\n%s", id, err, output)
			}
		}
	}
}

// files are the workspace's files and text, the deployment file, as
// write_files takes them.
func (w *planWorld) files(text string) []map[string]any {
	w.t.Helper()
	entries, err := os.ReadDir(w.workspace)
	if err != nil {
		w.t.Fatal(err)
	}
	files := []map[string]any{{"path": "deployment.yaml", "content": text}}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(w.workspace, entry.Name()))
		if err != nil {
			w.t.Fatal(err)
		}
		files = append(files, map[string]any{"path": entry.Name(), "content": string(data)})
	}
	return files
}

// deploy has an assistant take the world's empty nodes to the deployment of
// text and the workspace's files, which it writes itself to a workspace of its
// own. In direct mode no one approves anything after the agent's enrollment.
func (w *planWorld) deploy(text string, direct bool) mcpClient {
	w.t.Helper()
	files := w.files(text)
	w.workspace = w.t.TempDir()
	assistant := w.assistant()

	var nodes apdeployapp.StatusResult
	assistant.do("node_status", nil, &nodes)
	if len(nodes.Nodes) != len(w.nodes) {
		w.t.Fatalf("the agent knows %+v", nodes.Nodes)
	}
	for _, node := range nodes.Nodes {
		if node.Code != apdeployapp.NodeNotEnrolled {
			w.t.Fatalf("%s before its operator approves the agent = %+v", node.Node, node)
		}
	}
	for name := range w.nodes {
		w.approveAgent(name)
		if direct {
			w.setDirect(name)
		}
	}

	var written apdeployapp.WriteFilesResult
	assistant.do("write_files", map[string]any{"files": files}, &written)
	if len(written.Written) != len(files) {
		w.t.Fatalf("written = %+v", written)
	}
	rounds := 0
	for {
		var applied apdeployapp.ApplyResult
		assistant.do("deployment_apply", map[string]any{"file": "deployment.yaml"}, &applied)
		if len(applied.Next) == 0 || applied.Next[0].Code == apdeployapp.NextStatus {
			return assistant
		}
		if rounds++; direct || rounds > 3 {
			w.t.Fatalf("after %d rounds of review, next = %+v", rounds-1, applied.Next)
		}
		w.operatorApproves(applied.Next)
	}
}

// deploymentStatus asks the assistant where the deployment stands, and
// requires the state. It returns the answer as it came too.
func (c mcpClient) deploymentStatus(want apdeployapp.DeploymentState, writeResolved string) (apdeployapp.DeploymentStatus, string) {
	c.t.Helper()
	arguments := map[string]any{"file": "deployment.yaml"}
	if writeResolved != "" {
		arguments["write_resolved"] = writeResolved
	}
	var raw json.RawMessage
	c.do("deployment_status", arguments, &raw)
	var status apdeployapp.DeploymentStatus
	if err := json.Unmarshal(raw, &status); err != nil || status.State != want || (writeResolved != "") != (status.Resolved != nil) {
		c.t.Fatalf("status, %v, want %s: %s", err, want, raw)
	}
	return status, string(raw)
}

// witnessLimit is the most microAlgos control's policy lets a payment move.
const witnessLimit = 500_000

// selfRoute lets an account make the payment to itself that a rekey is.
func (w *planWorld) selfRoute() string {
	return fmt.Sprintf(`{"id": "self", "networks": [%q], "sources": ["*"], "assets": ["algo"], "destinations": ["self"]}`, w.network)
}

// startPair is startPlanWorld with a treasury whose funds can come back, by
// a rekey to the funder, and nodes that each refuse what the other allows: the
// treasury's program lets it pay the hot key and the reserve, of which vault's
// policy has the hot key alone, and control's only payments up to witnessLimit.
func startPair(t *testing.T) (*planWorld, string) {
	t.Helper()
	w, text := startPlanWorld(t)
	w.write("default.json", openDefault(t))
	w.write("treasury.json", policytest.Signer(t, "@vault.treasury", fmt.Sprintf(`{"transfer_policy": {"routes": [%s,
		{"id": "to-hot", "networks": [%q], "sources": ["@vault.treasury"], "assets": ["algo", "asa:%d"], "destinations": ["@vault.hot"]}]}}`,
		w.selfRoute(), w.network, w.assetID)))
	w.write("witness.json", policytest.Cosigner(t, "@control.ops", fmt.Sprintf(`{"address_sets": {"own": ["@vault.hot", "@vault.reserve"]},
		"transfer_policy": {"routes": [{"id": "own", "networks": [%[1]q], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@own"],
			"limits": {%[1]q: {"algo": {"reject_above": "%[2]d"}}}}]}}`, w.network, witnessLimit)))
	const program = `recipients: ["@vault.hot"], rekey_authority: refused`
	if strings.Count(text, program) != 1 {
		t.Fatalf("the deployment's treasury is not as expected:\n%s", text)
	}
	return w, strings.Replace(text, program,
		fmt.Sprintf(`recipients: ["@vault.hot", "@vault.reserve"], rekey_authority: only_these, rekey_to: [%s]`, w.funder.GetAddress()), 1)
}

// openDefault is a signer's default that leaves every transfer to the
// operator default, which signs in these tests.
func openDefault(t *testing.T) string {
	return policytest.Signer(t, "default", `{"transfer_policy": {"on_no_route": "operator_default", "close_on_no_route": "operator_default"}}`)
}

// An assistant with nothing but the built apdeploy's tools takes an empty
// signer and an empty cosigner to a deployment in place, with the operators
// approving what it hands them. One client then spends from the cosigned
// account. Another cannot spend what either node's policy refuses, though the
// account's program and the other node allow it.
func TestAcceptancePairUnderReview(t *testing.T) {
	w, text := startPair(t)
	assistant := w.deploy(text, false)
	w.requireKeys(map[string]int{"vault": 3, "control": 1})
	assistant.deploymentStatus(apdeployapp.StateConverged, "deployment.resolved.yaml")
	// The command line agrees, of the manifest too.
	w.status(apdeployapp.StateConverged, "deployment.yaml", "")
	w.status(apdeployapp.StateConverged, "deployment.resolved.yaml", "")

	treasury, hot, reserve := w.heldSelector("vault", "treasury"), w.heldSelector("vault", "hot"), w.heldSelector("vault", "reserve")
	var policy apdeployapp.PolicyResult
	assistant.do("get_policy", map[string]any{"node": "vault-node", "selector": treasury}, &policy)
	if policy.Source != signerapi.PolicySourceOwn || !strings.Contains(policy.Document, "to-hot") {
		t.Fatalf("the treasury's policy = %+v", policy)
	}
	var refusal apdeployapp.ToolError
	if !assistant.call("generate_key", map[string]any{"node": "vault-node", "key_type": "native.ed25519", "label": "hot"}, &refusal) ||
		refusal.Code != apdeployapp.ToolNodeRefused || refusal.NodeCode != signerapi.ErrCodeLabelInUse {
		t.Fatalf("a label in use = %+v", refusal)
	}

	first, second := w.newSpendingClient("vault", "control"), w.newSpendingClient("vault", "control")
	first.ownsListed(treasury)
	first.owns(hot)
	w.fund(2_000_000, treasury)
	first.pays(payment{treasury, hot, witnessLimit, "control"})
	second.refused(payment{treasury, hot, witnessLimit + 1, "control"}, "control", "transfer_policy:own:reject_above")
	second.refused(payment{treasury, reserve, 200_000, "control"}, "vault", "transfer_policy:route_miss")
}

// With agent_changes direct on both nodes the same deployment takes no
// approval after the agent's enrollment, and spends as well.
func TestAcceptancePairDirect(t *testing.T) {
	w, text := startPair(t)
	assistant := w.deploy(text, true)
	assistant.deploymentStatus(apdeployapp.StateConverged, "")
	w.requireKeys(map[string]int{"vault": 3, "control": 1})

	treasury, hot := w.heldSelector("vault", "treasury"), w.heldSelector("vault", "hot")
	client := w.newSpendingClient("vault", "control")
	client.ownsListed(treasury)
	client.owns(hot)
	w.fund(2_000_000, treasury)
	client.pays(payment{treasury, hot, 200_000, "control"})
}

// Two signers and two cosigners: an account on each signer names control's one
// witness, and one more on west names second's. Each spends with its own
// cosigner alone, and control's signature does not stand in for second's.
func TestAcceptanceTwoSignersTwoCosigners(t *testing.T) {
	w := newPlanWorld(t)
	for _, node := range []string{"east", "west"} {
		w.addNode(node, "signer")
	}
	for _, node := range []string{"control", "second"} {
		w.addNode(node, "cosigner")
	}

	// Every program, signer and control let the accounts pay the funder and
	// outside. Second's policy names the funder only.
	home, outside := w.funder.GetAddress(), algocrypto.GenerateAccount().Address.String()
	route := func(sources string, destinations ...string) string {
		return fmt.Sprintf(`{"id": "out", "networks": [%q], "sources": [%s], "assets": ["algo"], "destinations": ["%s"]}`,
			w.network, sources, strings.Join(destinations, `", "`))
	}
	routes := func(routes ...string) string {
		return `{"transfer_policy": {"routes": [` + strings.Join(routes, ", ") + `]}}`
	}
	accounts := map[string]string{}
	var keys string
	for _, account := range []struct{ id, cosigner string }{{"east.ops", "control"}, {"west.ops", "control"}, {"west.vault", "second"}} {
		file := strings.ReplaceAll(account.id, ".", "-") + ".json"
		w.write(file, policytest.Signer(t, "@"+account.id, routes(w.selfRoute(), route(`"@`+account.id+`"`, home, outside))))
		keys += fmt.Sprintf("  %s:\n    key_type: aplane.falcon1024.v1\n    parameters: {spend_effects: pay, recipients: [%s, %s], rekey_authority: only_these, rekey_to: [%s], cosigner: \"@%s.ops\"}\n    policy: %s\n",
			account.id, home, outside, home, account.cosigner, file)
		accounts[account.id] = ""
	}
	w.write("control.json", policytest.Cosigner(t, "@control.ops", routes(route(`"@east.ops", "@west.ops", "@west.vault"`, home, outside))))
	w.write("second.json", policytest.Cosigner(t, "@second.ops", routes(route(`"@west.vault"`, home))))
	w.deploy(`schema: aplane.deployment.v1
nodes:
  east: {endpoint: east-node, role: signer}
  west: {endpoint: west-node, role: signer}
  control: {endpoint: control-node, role: cosigner}
  second: {endpoint: second-node, role: cosigner}
keys:
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: control.json}
  second.ops: {key_type: aplane.witness-ed25519.v1, policy: second.json}
`+keys+`references:
  - {node: east, name: control, witness: "@control.ops"}
  - {node: west, name: control, witness: "@control.ops"}
  - {node: west, name: second, witness: "@second.ops"}
`, true).deploymentStatus(apdeployapp.StateConverged, "")
	for id := range accounts {
		node, label, _ := strings.Cut(id, ".")
		accounts[id] = w.heldSelector(node, label)
	}

	east, west := w.newSpendingClient("east", "control"), w.newSpendingClient("west", "control", "second")
	east.ownsListed(accounts["east.ops"])
	west.ownsListed(accounts["west.ops"], accounts["west.vault"])
	w.fund(1_000_000, accounts["east.ops"], accounts["west.ops"], accounts["west.vault"])
	east.pays(payment{accounts["east.ops"], home, 100_000, "control"})
	west.pays(payment{accounts["west.ops"], home, 100_000, "control"})
	west.pays(payment{accounts["west.vault"], home, 100_000, "second"})

	stopped := payment{accounts["west.vault"], outside, 100_000, "second"}
	west.refused(stopped, "second", "transfer_policy:route_miss")
	// Control signs the same payment, and west has signed it, but the two
	// make no transaction: the program names second's witness. Nor do they for
	// a payment that second allows, which its own signature completes.
	allowed := payment{accounts["west.vault"], home, 100_000, "second"}
	if _, err := west.assemble(allowed, "second"); err != nil {
		t.Fatalf("west does not assemble a payment both its nodes sign: %v", err)
	}
	for _, p := range []payment{stopped, allowed} {
		var status *signerclient.HTTPStatusError
		if signed, err := west.assemble(p, "control"); !errors.As(err, &status) || !strings.Contains(status.Message, "cosigner") {
			t.Fatalf("west assembles %+v with control's signature: %+v, %v", p, signed, err)
		}
	}
}

// assemble has the client's signer and the cosigner given sign a payment,
// and returns what the signer makes of the two signatures. Nothing is sent.
func (c *spendingClient) assemble(p payment, cosigner string) (*signerapi.AssemblyResponse, error) {
	c.w.t.Helper()
	group := c.freeze(p)
	base, err := c.alone(c.signer, group, p.from)
	if err != nil {
		c.w.t.Fatalf("%s does not sign %+v: %v", c.signer, p, err)
	}
	witness, err := c.alone(cosigner, group, p.from)
	if err != nil {
		c.w.t.Fatalf("%s does not sign %+v: %v", cosigner, p, err)
	}
	request := signerapi.AssemblyRequest{GroupBytesHex: group, Targets: []signerapi.AssemblyTarget{{
		AuthAddress: base.AuthAddress, BaseSignatures: base.BaseSignatures, RuntimeArgs: base.RuntimeArgs,
		AssemblyReceipt: base.AssemblyReceipt, CosignerSignature: witness.Signature,
	}}}
	frozen, err := canonical.DecodeGroupHex(group)
	if err != nil {
		c.w.t.Fatal(err)
	}
	for i, entry := range frozen.Entries[1:] {
		dummy, err := signing.SignDummyTransaction(entry.Txn)
		if err != nil {
			c.w.t.Fatal(err)
		}
		request.Passthrough = append(request.Passthrough, signerapi.AssemblyPassthroughItem{TargetIndex: i + 1, SignedTxnHex: hex.EncodeToString(msgpack.Encode(dummy))})
	}
	return c.clients[c.signer].RequestAssembleWithContext(c.w.t.Context(), request)
}

// Three accounts that were rekeyed before are declared with the key they are
// to answer to, guard. The status says of each what algod says, and offers no
// more than it knows: nothing that would undo a recovery, a refresh before the
// rekey of one that answers to another key, and no signer of its own choice
// where two nodes hold the authorizer.
func TestAcceptanceAccountsWithAHistory(t *testing.T) {
	w := newPlanWorld(t)
	w.addNode("vault", "signer")
	w.addNode("spare", "signer")
	recovery := algocrypto.GenerateAccount()
	w.write("default.json", openDefault(t))
	w.write("guard.yaml", fmt.Sprintf("schema: aplane.boundary.v1\nrekey: {authority: only_these, to: [%s]}\n", recovery.Address))
	head := `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: vault-node, role: signer, default: default.json}
  spare: {endpoint: spare-node, role: signer}
keys:
  vault.saved: {key_type: native.ed25519, policy: inherit}
  vault.moved: {key_type: native.ed25519, policy: inherit}
  vault.shared: {key_type: native.ed25519, policy: inherit}
  vault.earlier: {key_type: native.ed25519, policy: inherit}
  vault.guard: {key_type: aplane.falcon1024.v1, boundary: guard.yaml, policy: inherit}
rekeys:
`
	rekey := func(label string) string {
		return fmt.Sprintf("  - {network: %s, account: \"@vault.%s\", to: \"@vault.guard\"}\n", w.network, label)
	}
	assistant := w.deploy(head+rekey("saved")+rekey("moved")+rekey("shared"), true)

	saved, moved, shared := w.heldSelector("vault", "saved"), w.heldSelector("vault", "moved"), w.heldSelector("vault", "shared")
	earlier, guard := w.heldSelector("vault", "earlier"), w.heldSelector("vault", "guard")
	accounts := map[string]string{"saved": saved, "moved": moved, "shared": shared}

	// New accounts answer to themselves. Their holder funds them as told.
	status, _ := assistant.deploymentStatus(apdeployapp.StatePending, "")
	w.requireAuthorizers(status, accounts, map[string]string{"saved": saved, "moved": moved, "shared": shared})
	holder, another := w.newSpendingClient("vault"), w.newSpendingClient("vault")
	holder.owns(moved, shared)
	w.atEnd(saved, func() error {
		return w.closeSigned(saved, func(txn types.Transaction) (string, []byte, error) {
			return signing.SignTransactionWithKey(recovery.PrivateKey, txn)
		})
	})
	for label, account := range accounts {
		w.fund(w.humanStep(status, apdeployapp.StepFund, label).Amount, account)
	}

	// The history. A key that the file does not declare is on both nodes.
	both := algocrypto.GenerateAccount()
	words, err := mnemonic.FromPrivateKey(both.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"vault", "spare"} {
		if imported, err := harness.NewApAdminHarness(t, w.nodes[node].dataDir).ImportKeyWithType("native.ed25519", words); err != nil || imported != both.Address.String() {
			t.Fatalf("import the shared authorizer on %s: %s, %v", node, imported, err)
		}
	}
	// saved is rekeyed as the status says, and then recovered.
	holder.run(append(w.humanStep(status, apdeployapp.StepRekey, "saved").Commands, "rekey "+saved+" to "+recovery.Address.String())...)
	another.run("rekey "+moved+" to "+earlier, "rekey "+shared+" to "+both.Address.String())

	status, raw := assistant.deploymentStatus(apdeployapp.StatePending, "")
	ops := w.requireAuthorizers(status, accounts, map[string]string{"saved": recovery.Address.String(), "moved": earlier, "shared": both.Address.String()})

	// saved: a decision, and no command anywhere in the answer.
	decide := w.humanStep(status, apdeployapp.StepDecideRekey, "saved")
	if decide.Warning != apdeployapp.WarningRekeyFromListed || decide.Commands != nil || decide.Refresh != nil || strings.Contains(raw, "rekey "+saved) {
		t.Fatalf("the recovered account is offered a command: %+v\n%s", decide, raw)
	}
	if !slices.ContainsFunc(status.Plan.Warnings, func(warning apdeployapp.Warning) bool {
		return warning.Code == apdeployapp.WarningRekeyFromListed && warning.Subject == ops["saved"].ID
	}) {
		t.Fatalf("warnings = %+v", status.Plan.Warnings)
	}
	for _, step := range status.HumanSteps {
		if step.Account == saved && step.Code != apdeployapp.StepDecideRekey {
			t.Fatalf("the recovered account has a step %+v", step)
		}
	}

	// moved: the refresh comes before the rekey.
	again := w.humanStep(status, apdeployapp.StepRekey, "moved")
	if want := []string{"network " + w.network, "rekey refresh " + moved, "rekey " + moved + " to " + guard}; again.Node != "vault" ||
		again.Warning != apdeployapp.WarningRekeyFromOther || !slices.Equal(again.Commands, want) {
		t.Fatalf("step = %+v, want the commands %q", again, want)
	}

	// shared: both nodes are named, and neither is picked.
	either := w.humanStep(status, apdeployapp.StepRekey, "shared")
	held := slices.Sorted(slices.Values(ops["shared"].Authorizer.Nodes))
	if !slices.Equal(held, []string{"spare", "vault"}) || ops["shared"].Authorizer.Node != "" || either.Node != "" || either.Commands != nil ||
		strings.Contains(raw, "rekey "+shared+" to") || !strings.Contains(strings.Join(either.Text, " "), strings.Join(ops["shared"].Authorizer.Nodes, " and ")) {
		t.Fatalf("authorizer %+v, step %+v", ops["shared"].Authorizer, either)
	}

	// moved's commands do as given. shared's holder decides for vault. saved
	// is left as it is: its rekey goes out of the file.
	holder.run(again.Commands...)
	holder.run(append(either.Refresh, "rekey "+shared+" to "+guard)...)
	assistant.do("write_files", map[string]any{"files": []map[string]any{{"path": "deployment.yaml", "content": head + rekey("moved") + rekey("shared")}}}, &apdeployapp.WriteFilesResult{})
	status, _ = assistant.deploymentStatus(apdeployapp.StateConverged, "deployment.resolved.yaml")
	delete(accounts, "saved")
	w.requireAuthorizers(status, accounts, map[string]string{"moved": guard, "shared": guard})
	if now := authAddress(t, w.chain, saved); now != recovery.Address.String() {
		t.Fatalf("the recovered account answers to %s", now)
	}
}

// requireAuthorizers requires that a status names, for the rekey of each
// account by label, the authorizer algod names, and that it is the one given.
// It returns the rekeys' operations.
func (w *planWorld) requireAuthorizers(status apdeployapp.DeploymentStatus, accounts, want map[string]string) map[string]apdeployapp.Op {
	w.t.Helper()
	ops := map[string]apdeployapp.Op{}
	for label, account := range accounts {
		id := "rekey:" + w.network + "/@vault." + label
		i := slices.IndexFunc(status.Plan.Ops, func(op apdeployapp.Op) bool { return op.ID == id })
		if i < 0 || status.Plan.Ops[i].Authorizer == nil {
			w.t.Fatalf("%s is not read: %+v", id, status.Plan.Ops)
		}
		chain := authAddress(w.t, w.chain, account)
		if chain == "" {
			chain = account
		}
		if got := status.Plan.Ops[i].Authorizer.Address; got != chain || got != want[label] {
			w.t.Fatalf("%s answers to %s by the status, %s by algod, and should to %s", label, got, chain, want[label])
		}
		ops[label] = status.Plan.Ops[i]
	}
	return ops
}

// humanStep is a status's step of code for the rekey of vault's key label.
func (w *planWorld) humanStep(status apdeployapp.DeploymentStatus, code apdeployapp.HumanStepCode, label string) apdeployapp.HumanStep {
	w.t.Helper()
	id := "rekey:" + w.network + "/@vault." + label
	i := slices.IndexFunc(status.HumanSteps, func(step apdeployapp.HumanStep) bool { return step.Code == code && step.Op == id })
	if i < 0 {
		w.t.Fatalf("no step %s for %s in %+v", code, label, status.HumanSteps)
	}
	return status.HumanSteps[i]
}
