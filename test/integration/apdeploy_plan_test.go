// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/engine"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/transport"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

const planRotatingKeyType = "aplane.rotating-triple-slhdsa.v1"

// planNode is a running node of a deployment, with its operator's admin
// channel and the API client of the agent enrolled there.
type planNode struct {
	url         string
	dataDir     string
	clientData  string // the data directory of an apshell whose signer it is
	hostKeyPath string
	ipc         *transport.IPCClient
	client      *signerclient.Client
}

// planWorld is a client data directory with the agent's credentials, a workspace with a
// deployment, and the real nodes the deployment uses.
type planWorld struct {
	t           *testing.T
	chain       *harness.TestnetConfig
	funder      *harness.FundTestAccount
	agent       *apdeployapp.Agent
	clientData  string
	workspace   string
	fingerprint string
	network     string
	assetID     uint64
	nodes       map[string]*planNode
	apshell     *harness.ApshellHarness // built for the first spending client
}

// startPlanNode starts a node of role on a store initialized for it, not a
// copy of the shared one, which an earlier test may have changed: no key,
// reference or asset, the shipped default, and the key types a new store has.
func startPlanNode(t *testing.T, role string) *planNode {
	t.Helper()
	env := prepareFreshEnrollmentEnv(t, true)
	paths := storepaths.NewPaths(env.SignerDataDir)
	if err := os.RemoveAll(paths.ProductDir()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(paths.NodeRolePath()); err != nil {
		t.Fatal(err)
	}
	passphrase := os.Getenv("TEST_PASSPHRASE")
	if output, err := harness.NewApStoreHarness(t, env.SignerDataDir).RunWithInput(passphrase+"\n"+passphrase+"\n", "initialize", "--role", role); err != nil {
		t.Fatalf("initialize a %s store: %v\n%s", role, err, output)
	}
	signerd := harness.NewSignerHarness(t)
	if err := signerd.Start(); err != nil {
		t.Fatalf("start the %s: %v", role, err)
	}
	t.Cleanup(func() { _ = signerd.Stop() })
	ipc := mustConnectIPCClient(t, signerd.GetWorkDir())
	t.Cleanup(func() { ipc.Close() })
	ssh := mustLoadClientSSHConfig(t)
	return &planNode{url: "ssh://" + net.JoinHostPort(ssh.Host, strconv.Itoa(ssh.Port)), dataDir: env.SignerDataDir, clientData: env.ClientDataDir, hostKeyPath: env.HostPublicKeyPath, ipc: ipc}
}

// addNode adds a node under name+"-node", as apshell's endpoints create does,
// and has the agent ask to enroll there, trusting its host key.
func (w *planWorld) addNode(name, role string) {
	w.t.Helper()
	node := startPlanNode(w.t, role)
	w.nodes[name] = node
	want := mustClientKeyFingerprint(w.t, node.hostKeyPath)
	shell := apshellapp.New(engine.NewEngine("localnet"), config.DefaultConfig(), w.clientData)
	if _, err := shell.EndpointCreate(w.t.Context(), apshellapp.EndpointCreateRequest{Alias: name + "-node", Role: config.ClientEndpointRoleOtherSigner, URL: node.url}); err != nil {
		w.t.Fatal(err)
	}
	asked, err := w.agent.Enroll(w.t.Context(), apdeployapp.EnrollRequest{Node: name + "-node", Label: "planner"},
		func(_, fingerprint string) (bool, error) { return fingerprint == want, nil })
	if err != nil || asked.PinnedHostKey != want || !asked.Pending || asked.Fingerprint != w.fingerprint {
		w.t.Fatalf("enroll at %s = %+v, %v", name, asked, err)
	}
}

// approveAgent approves the agent's enrollment at a node, and connects the
// client its later writes go through.
func (w *planWorld) approveAgent(name string) {
	w.t.Helper()
	node := w.nodes[name]
	if approved := approveEnrollmentViaIPC(w.t, node.ipc, w.fingerprint, "agent", "", listedAgentDigest(w.t, node.ipc, w.fingerprint)); !approved.Success {
		w.t.Fatalf("approve the agent at %s: %+v", name, approved)
	}
	node.client = w.connect(name, apdeployapp.CredentialDir(w.clientData))
}

// connect connects an API client to a node with the SSH key in keyDir and the
// host keys clientData pins.
func (w *planWorld) connect(name, keyDir string) *signerclient.Client {
	w.t.Helper()
	host, portText, err := net.SplitHostPort(strings.TrimPrefix(w.nodes[name].url, "ssh://"))
	if err != nil {
		w.t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		w.t.Fatal(err)
	}
	tunnel := sshtunnel.NewClient(host, port, filepath.Join(keyDir, "id_ed25519"), filepath.Join(w.clientData, ".ssh", "known_hosts"))
	tunnel.RequireIdentityFile()
	if err := tunnel.ConnectWithKey(w.t.Context()); err != nil {
		w.t.Fatalf("connect to %s: %v", name, err)
	}
	w.t.Cleanup(func() { _ = tunnel.Close() })
	overTunnel := sshtunnel.NewHTTPTransport(tunnel, agentAPIAuthority)
	w.t.Cleanup(overTunnel.CloseIdleConnections)
	client := signerclient.NewSignerClient("http://" + agentAPIAuthority)
	client.Client = &http.Client{Transport: overTunnel}
	return client
}

func (w *planWorld) write(name, content string) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.workspace, name), []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// plan plans text as the workspace's deployment file.
func (w *planWorld) plan(text string) apdeployapp.Plan {
	w.t.Helper()
	w.write("deployment.yaml", text)
	plan, err := w.agent.Plan(w.t.Context(), apdeployapp.PlanRequest{File: filepath.Join(w.workspace, "deployment.yaml")})
	if err != nil {
		w.t.Fatalf("plan: %v", err)
	}
	for _, op := range plan.Ops {
		w.t.Logf("%s = %s %s: %s", op.ID, op.Status, op.Code, op.Detail)
	}
	return plan
}

// requirePlanned requires each operation's status and code in a plan, given
// as "status code", and returns the operations by ID.
func (w *planWorld) requirePlanned(plan apdeployapp.Plan, want map[string]string) map[string]apdeployapp.Op {
	w.t.Helper()
	ops := map[string]apdeployapp.Op{}
	for _, op := range plan.Ops {
		ops[op.ID] = op
	}
	for id, outcome := range want {
		op, ok := ops[id]
		if got := strings.TrimSpace(string(op.Status) + " " + string(op.Code)); !ok || got != outcome {
			w.t.Errorf("%s = %q (%s), want %q", id, got, op.Detail, outcome)
		}
	}
	if w.t.Failed() {
		w.t.FailNow()
	}
	return ops
}

// requireConverged requires a plan with nothing to do, say or wait for.
func (w *planWorld) requireConverged(plan apdeployapp.Plan) {
	w.t.Helper()
	for _, op := range plan.Ops {
		if op.Status != apdeployapp.StatusMatched {
			w.t.Errorf("%s = %s %s (%s), want matched", op.ID, op.Status, op.Code, op.Detail)
		}
	}
	for _, node := range plan.Nodes {
		if node.Read != apdeployapp.NodeOK || node.Rounds != 0 {
			w.t.Errorf("node %+v, want read with no round left", node)
		}
	}
	if !plan.Settled() || len(plan.Warnings) > 0 || len(plan.Unresolved) > 0 {
		w.t.Errorf("settled %v, warnings %+v, unresolved %+v", plan.Settled(), plan.Warnings, plan.Unresolved)
	}
	if w.t.Failed() {
		w.t.FailNow()
	}
}

// bundle binds the workspace's deployment file with the files it names.
func (w *planWorld) bundle() *deployment.Bundle {
	w.t.Helper()
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(w.workspace, name))
		if err != nil {
			w.t.Fatal(err)
		}
		return data
	}
	d, err := deployment.Parse(read("deployment.yaml"))
	if err != nil {
		w.t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, name := range slices.Concat(d.PolicyFiles(), d.BoundaryFiles()) {
		files[name] = read(name)
	}
	bundle, err := deployment.Bind(d, files)
	if err != nil {
		w.t.Fatal(err)
	}
	return bundle
}

// carryOut does what plan says apply does, through the routes the agent
// has: it generates each key to create and files each change to propose,
// under the request ID the plan gives it. It returns the changes filed, by
// operation.
func (w *planWorld) carryOut(plan apdeployapp.Plan) map[string]string {
	w.t.Helper()
	bundle := w.bundle()
	selectors := map[string]string{}
	for _, op := range plan.Ops {
		if op.Kind == apdeployapp.OpGenerate && op.Status == apdeployapp.StatusMatched {
			selectors["@"+strings.TrimPrefix(op.ID, "gen:")] = op.Selector
		}
	}
	resolve := func(id deployment.KeyID) (string, bool) {
		selector, ok := selectors[id.Ref()]
		return selector, ok
	}
	filed := map[string]string{}
	for _, op := range plan.Ops {
		switch op.Status {
		case apdeployapp.StatusCreate:
			w.generate(bundle, op, resolve)
		case apdeployapp.StatusPropose:
			answer, err := w.nodes[op.Node].client.FileChange(w.t.Context(), w.filing(bundle, op, resolve))
			if err != nil || answer.Replayed {
				w.t.Fatalf("file %s = %+v, %v", op.ID, answer, err)
			}
			filed[op.ID] = answer.Change.ID
		}
	}
	return filed
}

func (w *planWorld) generate(bundle *deployment.Bundle, op apdeployapp.Op, resolve deployment.Resolver) {
	w.t.Helper()
	for _, key := range bundle.Keys {
		if op.ID != "gen:"+key.ID.String() {
			continue
		}
		params, pending, err := bundle.Parameters(key.ID, func(name string) bool { return name == "recipients" }, resolve)
		if err != nil || len(pending) > 0 {
			w.t.Fatalf("%s is to be created with %v pending: %v", op.ID, pending, err)
		}
		if _, err := w.nodes[op.Node].client.AdminGenerate(w.t.Context(), signerapi.AdminGenerateRequest{
			KeyType: key.KeyType, Parameters: params, Label: key.ID.Label,
		}); err != nil {
			w.t.Fatalf("generate %s: %v", key.ID, err)
		}
	}
}

// filing is the change a proposed operation files.
func (w *planWorld) filing(bundle *deployment.Bundle, op apdeployapp.Op, resolve deployment.Resolver) signerapi.FileChangeRequest {
	w.t.Helper()
	switch op.Kind {
	case apdeployapp.OpAsset:
		return signerapi.FileChangeRequest{RequestID: op.Change.RequestID, Kind: signerapi.ChangeKindAsset,
			Asset: &signerapi.AssetChangeRequest{Network: w.network, AssetID: w.assetID}}
	case apdeployapp.OpReference:
		return signerapi.FileChangeRequest{RequestID: op.Change.RequestID, Kind: signerapi.ChangeKindReference,
			Reference: &signerapi.ReferenceChangeRequest{Name: bundle.References[0].Name, Envelope: w.witnessReference()}}
	case apdeployapp.OpPolicies:
		declared, _ := bundle.Node(op.Node)
		paths := map[string]string{"default": declared.Default}
		for _, key := range bundle.Keys {
			if selector, ok := resolve(key.ID); ok {
				paths[selector] = key.Policy
			}
		}
		documents := map[string]string{}
		for _, selector := range op.Documents {
			doc, pending, err := bundle.Policy(paths[selector], resolve)
			if err != nil || len(pending) > 0 {
				w.t.Fatalf("%s for %s is to be filed with %v pending: %v", paths[selector], selector, pending, err)
			}
			documents[selector] = string(doc)
		}
		return w.policiesFiling(op.Node, op.Change.RequestID, documents)
	}
	w.t.Fatalf("%s proposes a change of no known kind", op.ID)
	return signerapi.FileChangeRequest{}
}

// witnessReference is the public reference to control's one key.
func (w *planWorld) witnessReference() signerapi.WitnessPublicReference {
	w.t.Helper()
	keys, err := w.nodes["control"].client.GetKeysWithContext(w.t.Context())
	if err != nil || len(keys.Keys) != 1 {
		w.t.Fatalf("the cosigner's keys = %+v, %v", keys, err)
	}
	row := keys.Keys[0]
	public, err := witness.NewPublicReference(row.KeyType, row.Address, row.PublicKeyHex)
	if err != nil {
		w.t.Fatal(err)
	}
	return signerapi.WitnessPublicReference(public)
}

// policiesFiling is a policies change against the node's current policy.
func (w *planWorld) policiesFiling(node, requestID string, documents map[string]string) signerapi.FileChangeRequest {
	w.t.Helper()
	base, err := w.nodes[node].client.PolicyContext(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	content := &signerapi.PolicyChangeContent{BasePolicySetSHA256: base.PolicySetSHA256, BaseSnapshotSHA256: base.SnapshotSHA256}
	for selector, doc := range documents {
		content.Documents = append(content.Documents, signerapi.PolicyChangeDocument{Selector: selector, Document: doc})
	}
	return signerapi.FileChangeRequest{RequestID: requestID, Kind: signerapi.ChangeKindPolicies, Policies: content}
}

func planMessage(kind string) protocol.BaseMessage {
	return protocol.BaseMessage{Type: kind, ID: fmt.Sprintf("%s-%d", kind, time.Now().UnixNano())}
}

// approve approves a change as the node's operator does: it reads the review
// and confirms the content the review shows.
func (w *planWorld) approve(node, changeID string) {
	w.t.Helper()
	ipc := w.nodes[node].ipc
	ask := planMessage(protocol.MsgTypeGetChangeReview)
	var review protocol.ChangeReviewMessage
	ipcRequest(w.t, ipc, protocol.GetChangeReviewMessage{BaseMessage: ask, ChangeID: changeID}, ask.ID, protocol.MsgTypeChangeReview, &review)
	if !review.Success || len(review.Errors) > 0 {
		w.t.Fatalf("review of %s = %+v", changeID, review)
	}
	confirm := planMessage(protocol.MsgTypeApproveChange)
	var result protocol.ApproveChangeResultMessage
	ipcRequest(w.t, ipc, protocol.ApproveChangeMessage{BaseMessage: confirm, ChangeID: changeID, ContentSHA256: review.Change.ContentSHA256},
		confirm.ID, protocol.MsgTypeApproveChangeResult, &result)
	if !result.Success || result.Change.State != signerapi.ChangeStateApplied {
		w.t.Fatalf("approve %s = %+v", changeID, result)
	}
}

func (w *planWorld) reject(node, changeID, reason string) {
	w.t.Helper()
	refuse := planMessage(protocol.MsgTypeRejectChange)
	var result protocol.RejectChangeResultMessage
	ipcRequest(w.t, w.nodes[node].ipc, protocol.RejectChangeMessage{BaseMessage: refuse, ChangeID: changeID, Reason: reason},
		refuse.ID, protocol.MsgTypeRejectChangeResult, &result)
	if !result.Success {
		w.t.Fatalf("reject %s = %+v", changeID, result)
	}
}

// operatorDefault has the node's operator replace its default themselves.
func (w *planWorld) operatorDefault(node, doc string) {
	w.t.Helper()
	base, err := w.nodes[node].client.PolicyContext(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	apply := planMessage(protocol.MsgTypeApplyPolicy)
	var result protocol.ApplyPolicyResultMessage
	ipcRequest(w.t, w.nodes[node].ipc, protocol.ApplyPolicyMessage{
		BaseMessage: apply, Documents: []protocol.PolicyDocumentWire{{Key: "default", Document: doc}},
		ExpectedPolicySetSHA256: base.PolicySetSHA256, ExpectedSnapshotSHA256: base.SnapshotSHA256,
	}, apply.ID, protocol.MsgTypeApplyPolicyResult, &result)
	if !result.Success {
		w.t.Fatalf("apply the operator's default = %+v", result)
	}
}

// setByHand has vault's operator add the deployment's asset and import its
// witness, under a name of their own, or remove both again.
func (w *planWorld) setByHand(present bool) {
	w.t.Helper()
	ipc := w.nodes["vault"].ipc
	if !present {
		removeAsset, removeReference := planMessage(protocol.MsgTypeRemoveASA), planMessage(protocol.MsgTypeRemoveCosignerReference)
		var assetGone protocol.RemoveASAResultMessage
		ipcRequest(w.t, ipc, protocol.RemoveASAMessage{BaseMessage: removeAsset, Network: w.network, AssetID: w.assetID},
			removeAsset.ID, protocol.MsgTypeRemoveASAResult, &assetGone)
		var referenceGone protocol.RemoveCosignerReferenceResultMessage
		ipcRequest(w.t, ipc, protocol.RemoveCosignerReferenceMessage{BaseMessage: removeReference, Name: "by-hand"},
			removeReference.ID, protocol.MsgTypeRemoveCosignerReferenceResult, &referenceGone)
		if !assetGone.Success || !referenceGone.Removed {
			w.t.Fatalf("remove by hand = %+v, %+v", assetGone, referenceGone)
		}
		return
	}
	lookup, add, load := planMessage(protocol.MsgTypeLookupASA), planMessage(protocol.MsgTypeAddASA), planMessage(protocol.MsgTypeImportCosignerReference)
	var found protocol.LookupASAResultMessage
	ipcRequest(w.t, ipc, protocol.LookupASAMessage{BaseMessage: lookup, Network: w.network, AssetID: w.assetID},
		lookup.ID, protocol.MsgTypeLookupASAResult, &found)
	var added protocol.AddASAResultMessage
	ipcRequest(w.t, ipc, protocol.AddASAMessage{BaseMessage: add, Confirmed: found.Asset}, add.ID, protocol.MsgTypeAddASAResult, &added)
	envelope, err := json.Marshal(w.witnessReference())
	if err != nil {
		w.t.Fatal(err)
	}
	var imported protocol.ImportCosignerReferenceResultMessage
	ipcRequest(w.t, ipc, protocol.ImportCosignerReferenceMessage{BaseMessage: load, Name: "by-hand", EnvelopeJSON: string(envelope)},
		load.ID, protocol.MsgTypeImportCosignerReferenceResult, &imported)
	if !added.Success || !imported.Success {
		w.t.Fatalf("set by hand = %+v, %+v, %+v", found, added, imported)
	}
}

// requireStale requires that the node lists a change as pending and stale,
// and that plan takes it for no open change.
func (w *planWorld) requireStale(plan apdeployapp.Plan, node, id string) {
	w.t.Helper()
	if change := w.change(node, id); change.State != signerapi.ChangeStatePending || !change.Stale {
		w.t.Fatalf("change %s = %+v, want pending and stale", id, change)
	}
	for _, op := range plan.Ops {
		if op.Kind == apdeployapp.OpOpenChange || op.Supersedes != nil || op.Change != nil && op.Change.ID == id {
			w.t.Fatalf("%s = %+v, want no operation to stand on the stale change %s", op.ID, op, id)
		}
	}
}

func (w *planWorld) activate(node, keyType string) {
	w.t.Helper()
	activate := planMessage(protocol.MsgTypeActivateKeyType)
	var result protocol.ActivateKeyTypeResultMessage
	ipcRequest(w.t, w.nodes[node].ipc, protocol.ActivateKeyTypeMessage{BaseMessage: activate, KeyType: keyType},
		activate.ID, protocol.MsgTypeActivateKeyTypeResult, &result)
	if !result.Success {
		w.t.Fatalf("activate %s = %+v", keyType, result)
	}
}

func (w *planWorld) change(node, id string) signerapi.Change {
	w.t.Helper()
	answer, err := w.nodes[node].client.GetChange(w.t.Context(), id)
	if err != nil {
		w.t.Fatal(err)
	}
	return answer.Change
}

// newPlanWorld makes an agent's credentials and an empty workspace, with no
// node yet.
func newPlanWorld(t *testing.T) *planWorld {
	t.Helper()
	if os.Getenv("TEST_FUNDING_MNEMONIC") == "" {
		t.Skip("TEST_FUNDING_MNEMONIC not set, skipping funding-backed test")
	}
	chain, err := harness.NewTestnetConfig()
	if err != nil {
		t.Fatalf("connect to network: %v", err)
	}
	funder, err := harness.NewFundTestAccount(chain.Client)
	if err != nil {
		t.Fatalf("load funding account: %v", err)
	}
	clientData := newClientData(t)
	w := &planWorld{
		t: t, chain: chain, funder: funder, clientData: clientData, workspace: t.TempDir(),
		network: harness.IntegrationNetwork(), nodes: map[string]*planNode{},
	}
	identity, err := apdeployapp.Init(clientData)
	if err != nil {
		t.Fatal(err)
	}
	w.fingerprint = identity.Fingerprint
	if w.agent, err = apdeployapp.Open(clientData); err != nil {
		t.Fatal(err)
	}
	return w
}

// startPlanWorld starts a signer, vault, and a cosigner, control, both
// asked to enroll a new agent, and writes the deployment it returns: a
// witness, a native key, and two accounts that name them, one from a
// boundary file.
func startPlanWorld(t *testing.T) (*planWorld, string) {
	t.Helper()
	w := newPlanWorld(t)
	w.assetID = corridorTestAssetID(t, w.chain, w.funder)
	w.addNode("vault", "signer")
	w.addNode("control", "cosigner")

	w.write("default.json", policytest.Signer(t, "default", `{"transfer_policy": {"on_no_route": "operator_default"}}`))
	w.write("treasury.json", w.treasuryPolicy("0"))
	w.write("reserve.json", policytest.Signer(t, "@vault.reserve", `{"transfer_policy": {"on_no_route": "operator_default"}}`))
	w.write("witness.json", policytest.Cosigner(t, "@control.ops", fmt.Sprintf(`{"address_sets": {"hot": ["@vault.hot"]},
		"transfer_policy": {"routes": [{"id": "to-hot", "networks": [%q], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@hot"]}]}}`, w.network)))
	w.write("reserve.yaml", `schema: aplane.boundary.v1
spend: [pay]
recipients: ["@vault.hot"]
rekey: {authority: only_these, to: ["@vault.hot"]}
`)
	return w, fmt.Sprintf(`schema: aplane.deployment.v1
nodes:
  vault: {endpoint: vault-node, role: signer, default: default.json}
  control: {endpoint: control-node, role: cosigner}
keys:
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: witness.json}
  vault.hot: {key_type: native.ed25519, policy: inherit}
  vault.treasury:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: "pay,axfer", recipients: ["@vault.hot"], rekey_authority: refused, cosigner: "@control.ops"}
    policy: treasury.json
  vault.reserve: {key_type: aplane.falcon1024.v1, boundary: reserve.yaml, policy: reserve.json}
references:
  - {node: vault, name: ops-cosigner, witness: "@control.ops"}
assets:
  - {node: vault, network: %s, asset_id: %d}
`, w.network, w.assetID)
}

// treasuryPolicy is the treasury's document, with a maximum fee: it names
// the deployment's asset, so it can be filed only once vault holds that.
func (w *planWorld) treasuryPolicy(maxFee string) string {
	return policytest.Signer(w.t, "@vault.treasury", fmt.Sprintf(`{"max_fee_microalgos": %q, "transfer_policy": {"routes": [
		{"id": "to-hot", "networks": [%q], "sources": ["@vault.treasury"], "assets": ["algo", "asa:%d"], "destinations": ["@vault.hot"]}]}}`,
		maxFee, w.network, w.assetID))
}

// apdeploy plans a deployment against running nodes, a signer and a cosigner,
// from empty ones to the state the file declares. Each step between two
// plans is what the first one says, done through the routes an agent has
// and approved by the nodes' operators.
func TestApdeployPlansAgainstRealNodes(t *testing.T) {
	w, text := startPlanWorld(t)
	assetOp := fmt.Sprintf("asset:vault/%s/%d", w.network, w.assetID)

	// Before its enrollment is approved the agent reads no node.
	plan := w.plan(text)
	w.requirePlanned(plan, map[string]string{"gen:vault.hot": "blocked node_unreadable", "pol:control": "blocked node_unreadable"})
	for _, node := range plan.Nodes {
		if node.Read != apdeployapp.NodeNotEnrolled {
			t.Fatalf("node %+v, want not enrolled", node)
		}
	}
	w.approveAgent("vault")
	w.approveAgent("control")

	// Empty nodes: what depends on nothing is created or proposed.
	plan = w.plan(text)
	ops := w.requirePlanned(plan, map[string]string{
		"gen:control.ops": "create unpinned", "gen:vault.hot": "create unpinned",
		"gen:vault.treasury": "waiting dependency", "gen:vault.reserve": "waiting dependency",
		"ref:vault/ops-cosigner": "waiting dependency", assetOp: "propose",
		"pol:vault": "waiting dependency", "pol:control": "waiting dependency",
	})
	if !strings.Contains(ops[assetOp].Detail, corridorTestAssetName+" ("+corridorTestAssetUnit+"), 0 decimals") {
		t.Errorf("asset detail = %q", ops[assetOp].Detail)
	}
	if !plan.Settled() {
		t.Error("a plan with nothing blocked is not settled")
	}
	asset := w.carryOut(plan)[assetOp]

	// The node lists the filed change as the one the plan asked for. A file
	// that no longer asks for it does not lose sight of it.
	plan = w.plan(text)
	ops = w.requirePlanned(plan, map[string]string{
		"gen:control.ops": "matched", "gen:vault.hot": "matched", "gen:vault.reserve": "create unpinned",
		"gen:vault.treasury": "waiting dependency", "ref:vault/ops-cosigner": "propose", assetOp: "waiting change_pending",
	})
	if ops[assetOp].Change.ID != asset {
		t.Fatalf("%s waits on %+v, want %s", assetOp, ops[assetOp].Change, asset)
	}
	withoutAsset, _, _ := strings.Cut(text, "assets:\n")
	w.requirePlanned(w.plan(withoutAsset), map[string]string{"change:vault/" + asset: "blocked change_unwanted"})

	w.write("deployment.yaml", text)
	reference := w.carryOut(plan)["ref:vault/ops-cosigner"]

	// The operator does by hand what both changes ask for: neither is open any
	// more, and a person has nothing to withdraw. Undone, both are open again.
	w.setByHand(true)
	plan = w.plan(text)
	w.requirePlanned(plan, map[string]string{"ref:vault/ops-cosigner": "matched", assetOp: "matched"})
	w.requireStale(plan, "vault", reference)
	w.requireStale(plan, "vault", asset)
	if !plan.Settled() {
		t.Fatal("a plan with stale changes only is not settled")
	}
	w.setByHand(false)
	w.requirePlanned(w.plan(text), map[string]string{"ref:vault/ops-cosigner": "waiting change_pending", assetOp: "waiting change_pending"})

	w.approve("vault", reference)
	w.approve("vault", asset)
	plan = w.plan(text)
	w.requirePlanned(plan, map[string]string{
		"gen:vault.reserve": "matched", "gen:vault.treasury": "create unpinned", "ref:vault/ops-cosigner": "matched", assetOp: "matched",
	})
	w.carryOut(plan)

	// Every key exists: each node's documents go in one change.
	plan = w.plan(text)
	ops = w.requirePlanned(plan, map[string]string{"gen:vault.treasury": "matched", "pol:vault": "propose", "pol:control": "propose"})
	if len(ops["pol:vault"].Documents) != 3 || len(ops["pol:control"].Documents) != 1 {
		t.Fatalf("documents = %v and %v", ops["pol:vault"].Documents, ops["pol:control"].Documents)
	}
	first := w.carryOut(plan)
	ops = w.requirePlanned(w.plan(text), map[string]string{"pol:vault": "waiting change_pending", "pol:control": "waiting change_pending"})
	if ops["pol:vault"].Change.ID != first["pol:vault"] {
		t.Fatalf("pol:vault waits on %+v, want %s", ops["pol:vault"].Change, first["pol:vault"])
	}

	// The operator changes the default meanwhile: the open change is on an
	// old base, and filing the same content again ends it.
	w.operatorDefault("vault", policytest.Signer(t, "default", `{"max_fee_microalgos": "5000"}`))
	plan = w.plan(text)
	ops = w.requirePlanned(plan, map[string]string{"pol:vault": "propose", "pol:control": "waiting change_pending"})
	if !slices.Equal(ops["pol:vault"].Ends, []string{first["pol:vault"]}) || ops["pol:vault"].Supersedes != nil {
		t.Fatalf("pol:vault ends %v and supersedes %v, want it to end %s", ops["pol:vault"].Ends, ops["pol:vault"].Supersedes, first["pol:vault"])
	}
	second := w.carryOut(plan)
	if old := w.change("vault", first["pol:vault"]); old.State != signerapi.ChangeStateStale {
		t.Fatalf("the change on the old base is %s, want stale", old.State)
	}
	w.approve("vault", second["pol:vault"])
	w.approve("control", first["pol:control"])
	plan = w.plan(text)
	w.requireConverged(plan)

	w.planVariants(plan, text)
	w.planOpenChanges(text)
	w.requireConverged(w.plan(text))

	// A locked node says no more than that it is locked.
	lock := planMessage(protocol.MsgTypeLockIdentity)
	var locked protocol.LockIdentityResultMessage
	ipcRequest(t, w.nodes["vault"].ipc, protocol.LockIdentityMessage{BaseMessage: lock}, lock.ID, protocol.MsgTypeLockIdentityResult, &locked)
	if !locked.Success {
		t.Fatalf("lock = %+v", locked)
	}
	plan = w.plan(text)
	w.requirePlanned(plan, map[string]string{"gen:control.ops": "matched", "gen:vault.hot": "blocked node_locked", "pol:vault": "blocked node_locked"})
}

// requireUnknownParameterRefused requires that vault refuses to generate a key
// of a held one's type with a parameter that type does not take, and to
// compare the held one with that request.
func (w *planWorld) requireUnknownParameterRefused(held apdeployapp.Op) {
	w.t.Helper()
	label := strings.TrimPrefix(held.ID, "gen:vault.")
	key, ok := w.bundle().Key(deployment.KeyID{Node: "vault", Label: label})
	if !ok {
		w.t.Fatalf("the deployment declares no %s", held.ID)
	}
	client := w.nodes["vault"].client
	request := signerapi.AdminGenerateRequest{KeyType: key.KeyType, Parameters: map[string]string{"color": "red"}, Label: label}
	_, compared := client.CompareGeneration(w.t.Context(), signerapi.AdminGenerateCompareRequest{AdminGenerateRequest: request, Address: held.Selector})
	request.Label += "-refused"
	_, generated := client.AdminGenerate(w.t.Context(), request)
	for _, err := range []error{compared, generated} {
		var status *signerclient.HTTPStatusError
		if !errors.As(err, &status) || status.Code != signerapi.ErrCodeBadRequest || !strings.Contains(err.Error(), "color") {
			w.t.Fatalf("%s with an unknown parameter = %v, want it refused as a bad request that names it", key.KeyType, err)
		}
	}
}

// planVariants plans files that differ from the converged one, whose plan is
// given. It leaves vault with one more key type and a key of it, which the
// converged file does not name.
func (w *planWorld) planVariants(converged apdeployapp.Plan, text string) {
	w.t.Helper()
	replaced := func(old, new string) string {
		if strings.Count(text, old) != 1 {
			w.t.Fatalf("the deployment has %d of %q", strings.Count(text, old), old)
		}
		return strings.Replace(text, old, new, 1)
	}
	hot := "vault.hot: {key_type: native.ed25519, policy: inherit}"
	before := w.requirePlanned(converged, nil)
	selector := before["gen:vault.hot"].Selector

	// Pinned to the key held, nothing changes.
	w.requireConverged(w.plan(replaced(hot, "vault.hot: {key_type: native.ed25519, policy: inherit, expected_selector: "+selector+"}")))

	// The reference vault holds serves under any name.
	plan := w.plan(replaced("name: ops-cosigner", "name: renamed"))
	w.requirePlanned(plan, map[string]string{"ref:vault/renamed": "matched", "gen:vault.treasury": "matched", "pol:vault": "matched"})
	if len(plan.Warnings) != 1 || plan.Warnings[0].Code != apdeployapp.WarningReferenceOtherName {
		w.t.Fatalf("warnings = %+v", plan.Warnings)
	}

	// The node tells a key made with other parameters from the one asked for.
	ops := w.requirePlanned(w.plan(replaced("rekey_authority: refused", "rekey_authority: spending_key")), map[string]string{"gen:vault.treasury": "conflict contract_differs"})
	if !strings.Contains(ops["gen:vault.treasury"].Detail, "parameter rekey_authority") {
		w.t.Fatalf("detail = %q", ops["gen:vault.treasury"].Detail)
	}

	// A key type names the parameters it takes, a native one none. The plan
	// blocks a key with another, held or to come, where the node refuses to
	// generate or compare it.
	w.requirePlanned(w.plan(strings.Replace(replaced("rekey_authority: refused", "rekey_authority: refused, color: red"), hot,
		"vault.hot: {key_type: native.ed25519, policy: inherit, parameters: {color: red}}\n"+
			"  vault.cold: {key_type: native.ed25519, policy: inherit, parameters: {color: red}}\n"+
			"  vault.frozen: {key_type: aplane.falcon1024.v1, policy: inherit, parameters: {color: red}}", 1)),
		map[string]string{
			"gen:vault.treasury": "blocked parameter_unknown", "gen:vault.frozen": "blocked parameter_unknown",
			"gen:vault.hot": "blocked parameter_unknown", "gen:vault.cold": "blocked parameter_unknown",
		})
	for _, held := range []apdeployapp.Op{before["gen:vault.hot"], before["gen:vault.treasury"]} {
		w.requireUnknownParameterRefused(held)
	}

	// A rotating key is blocked before it exists, whether or not the node
	// offers its type, and one held all the same is in conflict.
	rotating := replaced(hot, hot+"\n  vault.turning: {key_type: "+planRotatingKeyType+", policy: inherit, parameters: {network: "+w.network+"}}")
	w.requirePlanned(w.plan(rotating), map[string]string{"gen:vault.turning": "blocked key_type_unavailable"})
	w.activate("vault", planRotatingKeyType)
	w.requirePlanned(w.plan(rotating), map[string]string{"gen:vault.turning": "blocked contract_unverifiable", "gen:vault.hot": "matched"})
	if _, err := w.nodes["vault"].client.AdminGenerate(w.t.Context(), signerapi.AdminGenerateRequest{
		KeyType: planRotatingKeyType, Parameters: map[string]string{"network": w.network}, Label: "turning",
	}); err != nil {
		w.t.Fatalf("generate a rotating key: %v", err)
	}
	w.requirePlanned(w.plan(rotating), map[string]string{"gen:vault.turning": "conflict contract_unverifiable", "gen:vault.hot": "matched"})

	// The node shows that the reserve's program keeps a list, which a policy of
	// other routes alone shuts.
	reserve, err := os.ReadFile(filepath.Join(w.workspace, "reserve.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	w.write("reserve.json", policytest.Signer(w.t, "@vault.reserve", fmt.Sprintf(`{"transfer_policy": {"on_no_route": "reject", "routes": [
		{"id": "to-hot", "networks": [%q], "sources": ["@vault.reserve"], "assets": ["algo"], "destinations": ["@vault.hot"]}]}}`, w.network)))
	plan = w.plan(text)
	w.requirePlanned(plan, map[string]string{"pol:vault": "propose"})
	if len(plan.Warnings) != 1 || plan.Warnings[0].Code != apdeployapp.WarningRecoveryRekeyRefused || plan.Warnings[0].Subject != "gen:vault.reserve" ||
		!strings.Contains(plan.Warnings[0].Detail, "on "+w.network+" (rule transfer_policy:route_miss)") {
		w.t.Fatalf("warnings = %+v", plan.Warnings)
	}
	w.write("reserve.json", string(reserve))

	// A rekey waits for the account's signer once its policy and its program
	// allow it. The node shows that the reserve's program takes only a rekey to
	// its list, which holds the hot key.
	rekey := func(account, to string) (string, string) {
		return "rekey:" + w.network + "/" + account, text + fmt.Sprintf("rekeys:\n  - {network: %s, account: %q, to: %q}\n", w.network, account, to)
	}
	for _, tc := range []struct{ account, to, outcome string }{
		{"@vault.hot", "@vault.treasury", "waiting rekey_pending"},
		{"@vault.reserve", "@vault.hot", "waiting rekey_pending"},
		{"@vault.reserve", "@vault.treasury", "blocked rekey_refused_by_program"},
		{"@vault.treasury", "@vault.hot", "blocked rekey_refused_by_policy"},
	} {
		id, file := rekey(tc.account, tc.to)
		op := w.requirePlanned(w.plan(file), map[string]string{id: tc.outcome})[id]
		if op.Status == apdeployapp.StatusWaiting && (op.Authorizer == nil || op.Authorizer.Label != strings.TrimPrefix(tc.account, "@vault.") || op.Review == "") {
			w.t.Fatalf("%s to %s = %+v", tc.account, tc.to, op)
		}
	}
}

// planOpenChanges plans a converged deployment around policies changes the
// file does not ask for, one the operator overtakes by hand and one they
// reject, and leaves it converged.
func (w *planWorld) planOpenChanges(text string) {
	w.t.Helper()
	// An open change that would undo what is in place is to be withdrawn.
	stray, err := w.nodes["vault"].client.FileChange(w.t.Context(), w.policiesFiling("vault", "by-hand",
		map[string]string{"default": policytest.Signer(w.t, "default", `{"max_fee_microalgos": "7000"}`)}))
	if err != nil {
		w.t.Fatal(err)
	}
	plan := w.plan(text)
	ops := w.requirePlanned(plan, map[string]string{"pol:vault": "withdraw change_unwanted"})
	if plan.Settled() || !slices.Equal(ops["pol:vault"].Supersedes, []string{stray.Change.ID}) {
		w.t.Fatalf("settled %v, supersedes %v, want %s", plan.Settled(), ops["pol:vault"].Supersedes, stray.Change.ID)
	}
	if _, err := w.nodes["vault"].client.WithdrawChange(w.t.Context(), stray.Change.ID); err != nil {
		w.t.Fatal(err)
	}
	w.requireConverged(w.plan(text))

	// The operator puts the document of the agent's change in place by hand.
	// The change is stale: nothing is left to do, and the next filing ends it.
	w.write("default.json", policytest.Signer(w.t, "default", `{"max_fee_microalgos": "6000", "transfer_policy": {"on_no_route": "operator_default"}}`))
	plan = w.plan(text)
	w.requirePlanned(plan, map[string]string{"pol:vault": "propose"})
	overtaken := w.carryOut(plan)["pol:vault"]
	w.operatorDefault("vault", w.change("vault", overtaken).Policies.Documents[0].Document)
	plan = w.plan(text)
	w.requireConverged(plan)
	w.requireStale(plan, "vault", overtaken)

	// A rejected document is filed again if the file asks for it, and the
	// plan says it was rejected.
	w.write("treasury.json", w.treasuryPolicy("9000"))
	plan = w.plan(text)
	ops = w.requirePlanned(plan, map[string]string{"pol:vault": "propose"})
	if !slices.Equal(ops["pol:vault"].Ends, []string{overtaken}) || ops["pol:vault"].Supersedes != nil {
		w.t.Fatalf("pol:vault ends %v and supersedes %v, want it to end %s", ops["pol:vault"].Ends, ops["pol:vault"].Supersedes, overtaken)
	}
	rejected := w.carryOut(plan)["pol:vault"]
	if old := w.change("vault", overtaken); old.State != signerapi.ChangeStateStale {
		w.t.Fatalf("the overtaken change is %s, want stale", old.State)
	}
	// Withdrawn, it is filed again as a change of its own, not answered from
	// the receipt: carryOut fails on a replay.
	if _, err := w.nodes["vault"].client.WithdrawChange(w.t.Context(), rejected); err != nil {
		w.t.Fatal(err)
	}
	plan = w.plan(text)
	w.requirePlanned(plan, map[string]string{"pol:vault": "propose"})
	withdrawn := rejected
	if rejected = w.carryOut(plan)["pol:vault"]; rejected == withdrawn {
		w.t.Fatalf("filing again answered the withdrawn change %s", withdrawn)
	}
	w.reject("vault", rejected, "too high a fee")
	plan = w.plan(text)
	w.requirePlanned(plan, map[string]string{"pol:vault": "propose"})
	if len(plan.Warnings) != 1 || plan.Warnings[0].Code != apdeployapp.WarningRejectedDocument || !strings.HasSuffix(plan.Warnings[0].Detail, ", which the operator rejected: too high a fee") {
		w.t.Fatalf("warnings = %+v", plan.Warnings)
	}
	w.write("treasury.json", w.treasuryPolicy("0"))
}
