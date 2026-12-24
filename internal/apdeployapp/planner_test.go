// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apdeployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

var testPrincipal = fakenode.Principal

// hostParams are the creation parameters of the test's host key types.
var hostParams = []signerapi.CreationParamInfo{
	{Name: "spend_effects", Type: "string"}, {Name: "recipients", Type: "address[]"}, {Name: "max_fee", Type: "string"},
	{Name: "rekey_authority", Type: "string"}, {Name: "rekey_to", Type: "address[]"}, {Name: "cosigner", Type: "string"},
}

// testKeyTypes are the key types the test's nodes enable, by role.
var testKeyTypes = map[noderole.Role][]signerapi.KeyTypeInfo{
	noderole.RoleSigner: {
		{KeyType: "native.ed25519", ValidRekeyTarget: true},
		{KeyType: "native.falcon1024", ValidRekeyTarget: true},
		{KeyType: "aplane.falcon1024.v1", ValidRekeyTarget: true, CreationParams: hostParams},
		{KeyType: "aplane.slhdsa128s.v2", ValidRekeyTarget: true, CreationParams: hostParams},
		{KeyType: "aplane.htlc.v1", CreationParams: []signerapi.CreationParamInfo{{Name: "receiver", Type: "string"}}},
		{KeyType: "aplane.htlc.v2", CreationParams: []signerapi.CreationParamInfo{{Name: "receiver", Type: "address"}}},
		{KeyType: "aplane.rotating.v1", ValidRekeyTarget: true, SigningFlow: signerapi.SigningFlowRotating1},
	},
	noderole.RoleCosigner: {{KeyType: witness.Ed25519V1}, {KeyType: witness.Falcon1024V1}},
}

// planExample is the proposal's deployment, with an Ed25519 witness.
const planExample = `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer, default: signer-default.json}
  control: {endpoint: finance-cosigner, role: cosigner}
keys:
  control.ops: {key_type: aplane.witness-ed25519.v1, policy: witness.json}
  vault.hot: {key_type: native.ed25519, policy: inherit}
  vault.treasury:
    key_type: aplane.falcon1024.v1
    parameters:
      spend_effects: pay
      recipients: ["@vault.hot"]
      rekey_authority: refused
      cosigner: "@control.ops"
    policy: treasury.json
references:
  - {node: vault, name: ops-cosigner, witness: "@control.ops"}
assets:
  - {node: vault, network: mainnet, asset_id: 1234567}
`

func planExampleFiles(t *testing.T) map[string]string {
	return map[string]string{
		"signer-default.json": policytest.Signer(t, "default", ""),
		"treasury.json": policytest.Signer(t, "@vault.treasury", `{"transfer_policy": {"routes": [
			{"id": "to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"], "assets": ["algo"], "destinations": ["@vault.hot"]}]}}`),
		"witness.json": policytest.Cosigner(t, "@control.ops", `{"address_sets": {"hot": ["@vault.hot"]},
			"transfer_policy": {"routes": [{"id": "to-hot", "networks": ["localnet"], "sources": ["@vault.treasury"],
			"assets": ["algo"], "destinations": ["@hot"]}]}}`),
	}
}

// testNet is a deployment and the fake nodes it is planned against.
type testNet struct {
	t      *testing.T
	text   string
	files  map[string]string
	nodes  map[string]*fakenode.Node
	urls   map[string]string
	bundle *deployment.Bundle
}

// newTestNet serves a fake node of the declared role for each node text
// declares, with the test's key types.
func newTestNet(t *testing.T, text string, files map[string]string) *testNet {
	t.Helper()
	n := &testNet{t: t, text: text, files: files, nodes: map[string]*fakenode.Node{}, urls: map[string]string{}}
	n.bind()
	for _, declared := range n.bundle.Nodes {
		n.start(declared.Name, declared.Role)
	}
	return n
}

func (n *testNet) start(name string, role noderole.Role) {
	node := fakenode.New(role)
	for _, info := range testKeyTypes[role] {
		node.AddKeyType(info)
	}
	node.SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 1234567, Name: "Example", UnitName: "EX", Decimals: 6, Creator: addressOf(9)})
	server := httptest.NewServer(node)
	n.t.Cleanup(server.Close)
	n.nodes[name], n.urls[name] = node, server.URL
}

func (n *testNet) bind() {
	n.t.Helper()
	d, err := deployment.Parse([]byte(n.text))
	if err != nil {
		n.t.Fatalf("Parse: %v", err)
	}
	files := map[string][]byte{}
	for path, content := range n.files {
		files[path] = []byte(content)
	}
	if n.bundle, err = deployment.Bind(d, files); err != nil {
		n.t.Fatalf("Bind: %v", err)
	}
}

// connect is a deploymentJob's connect, to the fake nodes.
func (n *testNet) connect(_ context.Context, left map[string]time.Duration) ([]planTarget, func()) {
	var targets []planTarget
	for _, declared := range n.bundle.Nodes {
		target := planTarget{name: declared.Name, node: Node{Name: declared.Endpoint, URL: n.urls[declared.Name]}, patience: nodePatience}
		if left != nil {
			target.patience = min(target.patience, left[declared.Name])
		}
		if target.patience > 0 {
			target.client = signerclient.NewSignerClient(n.urls[declared.Name])
		} else {
			target.err = errNoTimeLeft
		}
		targets = append(targets, target)
	}
	return targets, func() {}
}

// plan plans the deployment, a minute after anything before it, and requires
// that it wrote nothing.
func (n *testNet) plan() Plan {
	n.t.Helper()
	return n.read(true).plan
}

// status is where the deployment stands, read as plan reads.
func (n *testNet) status() DeploymentStatus {
	n.t.Helper()
	return n.read(false).status()
}

func (n *testNet) read(lookUpAssets bool) *planner {
	n.t.Helper()
	n.bind()
	before := n.writes()
	for _, node := range n.nodes {
		node.PassMinute()
	}
	targets, _ := n.connect(n.t.Context(), nil)
	p := planDeployment(n.t.Context(), n.bundle, testPrincipal, targets, nil, lookUpAssets)
	if after := n.writes(); !slices.Equal(after, before) {
		n.t.Fatalf("the plan wrote: %q, then %q", before, after)
	}
	for name, node := range n.nodes {
		if unanswered := node.Unanswered(); len(unanswered) > 0 {
			n.t.Fatalf("the plan asked %s for %q", name, unanswered)
		}
	}
	return p
}

// writes lists every request that writes the nodes got, as "node METHOD
// path".
func (n *testNet) writes() []string {
	var writes []string
	for _, declared := range n.bundle.Nodes {
		for _, write := range n.nodes[declared.Name].Writes() {
			writes = append(writes, declared.Name+" "+write)
		}
	}
	return writes
}

// resolver resolves the keys the plan matched.
func resolverOf(plan Plan) deployment.Resolver {
	return func(id deployment.KeyID) (string, bool) {
		op := findOp(plan, "gen:"+id.String())
		return op.Selector, op != nil && op.Status == StatusMatched
	}
}

func keyTypeInfo(role noderole.Role, keyType string) signerapi.KeyTypeInfo {
	for _, info := range testKeyTypes[role] {
		if info.KeyType == keyType {
			return info
		}
	}
	return signerapi.KeyTypeInfo{}
}

// apply runs one apply, a minute after anything before it.
func (n *testNet) apply() ApplyResult {
	n.t.Helper()
	n.bind()
	for _, node := range n.nodes {
		node.PassMinute()
	}
	result, err := applyDeployment(n.t.Context(), n.bundle, testPrincipal, n.connect)
	if err != nil {
		n.t.Fatalf("apply: %v", err)
	}
	unmatched := slices.ContainsFunc(result.Plan.Ops, func(op Op) bool { return op.Status != StatusMatched })
	if unmatched != (len(result.Next) > 0) {
		n.t.Fatalf("next = %+v for %s", result.Next, opSummary(*result.Plan))
	}
	return result
}

// approve has every node's operator approve the agent's pending changes.
func (n *testNet) approve() (applied int) {
	for _, node := range n.nodes {
		applied += node.Approve()
	}
	return applied
}

// converge applies, with the operators approving every change, until neither
// has anything left to do, and returns the plan then.
func (n *testNet) converge() Plan {
	n.t.Helper()
	for range 8 {
		if len(n.apply().Writes) == 0 && n.approve() == 0 {
			return n.plan()
		}
	}
	n.t.Fatal("the deployment did not converge in 8 runs")
	return Plan{}
}

func findOp(plan Plan, id string) *Op {
	for i := range plan.Ops {
		if plan.Ops[i].ID == id {
			return &plan.Ops[i]
		}
	}
	return nil
}

func requireOp(t *testing.T, plan Plan, id string, status OpStatus, code OpCode) *Op {
	t.Helper()
	op := findOp(plan, id)
	if op == nil {
		t.Fatalf("plan has no %s; ops %s", id, opSummary(plan))
	}
	if op.Status != status || op.Code != code {
		t.Fatalf("%s = %s %s (%s), want %s %s", id, op.Status, op.Code, op.Detail, status, code)
	}
	return op
}

func opSummary(plan Plan) string {
	var parts []string
	for _, op := range plan.Ops {
		parts = append(parts, fmt.Sprintf("%s=%s/%s", op.ID, op.Status, op.Code))
	}
	return strings.Join(parts, " ")
}

func addressOf(b byte) string {
	return types.Address{b}.String()
}

func TestPlanOnEmptyNodes(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	plan := n.plan()
	requireOp(t, plan, "gen:control.ops", StatusCreate, CodeUnpinned)
	requireOp(t, plan, "gen:vault.hot", StatusCreate, CodeUnpinned)
	treasury := requireOp(t, plan, "gen:vault.treasury", StatusWaiting, CodeDependency)
	if !slices.Equal(treasury.DependsOn, []string{"gen:vault.hot", "ref:vault/ops-cosigner"}) {
		t.Fatalf("treasury depends on %v", treasury.DependsOn)
	}
	requireOp(t, plan, "ref:vault/ops-cosigner", StatusWaiting, CodeDependency)
	asset := requireOp(t, plan, "asset:vault/mainnet/1234567", StatusPropose, "")
	if !strings.Contains(asset.Detail, "Example (EX), 6 decimals") || !strings.HasPrefix(asset.Change.RequestID, "ag1:") {
		t.Fatalf("asset = %+v", asset)
	}
	requireOp(t, plan, "pol:vault", StatusWaiting, CodeDependency)
	requireOp(t, plan, "pol:control", StatusWaiting, CodeDependency)
	if want := []string{"gen:control.ops", "gen:vault.hot", "gen:vault.treasury", "ref:vault/ops-cosigner",
		"asset:vault/mainnet/1234567", "pol:control", "pol:vault"}; !slices.Equal(opIDs(plan), want) {
		t.Fatalf("ops = %v, want %v", opIDs(plan), want)
	}
	if !plan.Settled() {
		t.Fatal("a plan with nothing blocked is not settled")
	}
	rounds := map[string]int{}
	for _, node := range plan.Nodes {
		rounds[node.Name] = node.Rounds
		if node.Read != NodeOK || node.NodeRole != node.Role {
			t.Fatalf("node %+v", node)
		}
	}
	if rounds["vault"] != 2 || rounds["control"] != 1 {
		t.Fatalf("rounds = %v", rounds)
	}
	var placeholders []string
	for _, u := range plan.Unresolved {
		if u.Code == UnresolvedPlaceholders {
			placeholders = append(placeholders, u.Op)
		}
	}
	if !slices.Equal(placeholders, []string{"pol:control", "pol:vault"}) {
		t.Fatalf("unresolved = %+v", plan.Unresolved)
	}
	if len(plan.Networks) != 2 || plan.Networks[0].Name != "localnet" || plan.Networks[1].Name != "mainnet" || len(plan.Networks[0].Nodes) != 2 {
		t.Fatalf("networks = %+v", plan.Networks)
	}
}

// Documents that name the same keys name each key waited for once.
func TestPlanNamesEachPlaceholderOnce(t *testing.T) {
	route := func(key string) string {
		return policytest.Signer(t, key, `{"transfer_policy": {"routes": [
			{"id": "mesh", "networks": ["localnet"], "sources": ["@vault.b", "@vault.a"], "assets": ["algo"], "destinations": ["@vault.b", "@vault.a"]}]}}`)
	}
	n := newTestNet(t, `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer}
keys:
  vault.b: {key_type: native.ed25519, policy: b.json}
  vault.a: {key_type: native.ed25519, policy: a.json}
`, map[string]string{"a.json": route("@vault.a"), "b.json": route("@vault.b")})
	plan := n.plan()
	var details []string
	for _, u := range plan.Unresolved {
		if u.Code == UnresolvedPlaceholders {
			details = append(details, u.Detail)
		}
	}
	if want := []string{"checked with placeholders for vault.a, vault.b; checked again with the real selectors before filing"}; !slices.Equal(details, want) {
		t.Fatalf("placeholders %q, want %q", details, want)
	}
	if op := requireOp(t, plan, "pol:vault", StatusWaiting, CodeDependency); !slices.Equal(op.DependsOn, []string{"gen:vault.a", "gen:vault.b"}) {
		t.Fatalf("pol:vault depends on %v", op.DependsOn)
	}
}

func opIDs(plan Plan) []string {
	var ids []string
	for _, op := range plan.Ops {
		ids = append(ids, op.ID)
	}
	return ids
}

// A converged deployment plans nothing: every operation matched, every
// held key matched through the node's comparison, no round left.
func TestPlanOfAConvergedDeploymentIsEmpty(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	plan := n.converge()
	for _, op := range plan.Ops {
		if op.Status != StatusMatched {
			t.Fatalf("%s = %s %s (%s)", op.ID, op.Status, op.Code, op.Detail)
		}
	}
	for _, node := range plan.Nodes {
		if node.Rounds != 0 {
			t.Fatalf("%s has %d rounds left", node.Name, node.Rounds)
		}
	}
	if len(plan.Unresolved) != 0 || len(plan.Warnings) != 0 {
		t.Fatalf("unresolved %+v, warnings %+v", plan.Unresolved, plan.Warnings)
	}
	// An asset the node holds is not looked up: chain reads are budgeted.
	n.nodes["vault"].OnRead(func(path string) {
		if path == "/assets/lookup" {
			t.Error("a converged plan looked up an asset")
		}
	})
	if again := n.plan(); fmt.Sprint(again) != fmt.Sprint(plan) {
		t.Fatalf("a second plan differs:\n%v\n%v", again, plan)
	}
}

// Each way a held key fails to match the file is its own conflict, and a
// comparison the node cannot make blocks.
func TestPlanGenerationStates(t *testing.T) {
	text := `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.b: {key_type: native.ed25519, policy: inherit}
  vault.c: {key_type: native.ed25519, policy: inherit}
  vault.d: {key_type: native.ed25519, policy: inherit}
  vault.e: {key_type: native.ed25519, policy: inherit}
  vault.f: {key_type: native.ed25519, policy: inherit, expected_selector: ` + addressOf(7) + `}
  vault.g: {key_type: native.ed25519, policy: inherit}
  vault.h: {key_type: native.ed25519, policy: inherit}
  vault.i: {key_type: aplane.unknown.v1, policy: inherit}
  vault.j: {key_type: aplane.htlc.v1, policy: inherit, parameters: {receiver: "@vault.a"}}
`
	n := newTestNet(t, text, nil)
	vault := n.nodes["vault"]
	req := func(label string) signerapi.AdminGenerateRequest {
		return signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: label}
	}
	vault.AddKey(testPrincipal, req("a"))
	vault.AddKey(testPrincipal, req("b"))
	vault.AddKey(testPrincipal, req("b"))
	vault.AddKey("client:SHA256:someone-else", req("c"))
	d := vault.AddKey(testPrincipal, req("d"))
	vault.SetComparison(d.Address, signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonDiffers,
		Differences: []signerapi.ComparisonDifference{{Fact: signerapi.ComparisonFactParameter, Name: "recipients"}}})
	e := vault.AddKey(testPrincipal, req("e"))
	vault.SetComparison(e.Address, signerapi.AdminGenerateCompareResponse{Result: signerapi.ComparisonUnverifiable,
		Differences: []signerapi.ComparisonDifference{{Fact: signerapi.ComparisonFactKeyType}}})
	vault.AddKey(testPrincipal, req("g"))
	plan := n.plan()

	a := requireOp(t, plan, "gen:vault.a", StatusMatched, "")
	if a.Selector == "" {
		t.Fatal("a matched key has no selector")
	}
	requireOp(t, plan, "gen:vault.b", StatusConflict, CodeLabelAmbiguous)
	requireOp(t, plan, "gen:vault.c", StatusConflict, CodeLabelHeldByOther)
	if op := requireOp(t, plan, "gen:vault.d", StatusConflict, CodeContractDiffers); !strings.Contains(op.Detail, "parameter recipients") {
		t.Fatalf("detail = %q", op.Detail)
	}
	requireOp(t, plan, "gen:vault.e", StatusConflict, CodeContractUnverifiable)
	requireOp(t, plan, "gen:vault.f", StatusConflict, CodePinnedKeyMissing)
	requireOp(t, plan, "gen:vault.h", StatusCreate, CodeUnpinned)
	requireOp(t, plan, "gen:vault.i", StatusBlocked, CodeKeyTypeUnavailable)
	requireOp(t, plan, "gen:vault.j", StatusConflict, CodeReferenceUntyped)
	if plan.Settled() {
		t.Fatal("a plan with conflicts is settled")
	}

	// A pin the held key does not match; a comparison the node fails.
	n.text = strings.Replace(text, "vault.g: {key_type: native.ed25519, policy: inherit}", "vault.g: {key_type: native.ed25519, policy: inherit, expected_selector: "+addressOf(7)+"}", 1)
	vault.Fail("/admin/generate/compare", http.StatusForbidden, signerapi.ErrCodeLocked)
	plan = n.plan()
	requireOp(t, plan, "gen:vault.g", StatusConflict, CodePinMismatch)
	requireOp(t, plan, "gen:vault.a", StatusBlocked, CodeCompareFailed)
}

// An embedded witness needs a reference to it on the key's node: a held
// one, or a declared one, or the generation cannot go ahead.
func TestPlanAnEmbeddedWitnessNeedsAReference(t *testing.T) {
	files := planExampleFiles(t)
	text := strings.Replace(planExample, "references:\n  - {node: vault, name: ops-cosigner, witness: \"@control.ops\"}\n", "", 1)
	n := newTestNet(t, text, files)
	// Said at once, before the witness exists.
	requireOp(t, n.plan(), "gen:vault.treasury", StatusBlocked, CodeReferenceUndeclared)
	n.converge()
	plan := n.plan()
	requireOp(t, plan, "gen:vault.treasury", StatusBlocked, CodeReferenceUndeclared)

	// The operator imported it under another name: that serves.
	ops := findOp(plan, "gen:control.ops")
	n.nodes["vault"].AddCosigner("theirs", witness.Ed25519V1, ops.Selector)
	plan = n.plan()
	requireOp(t, plan, "gen:vault.treasury", StatusCreate, CodeUnpinned)
}

// A cosigner given by its Witness Key ID is no declared key, so nothing the
// plan does brings a reference to it: the node must hold one.
func TestPlanALiteralCosignerNeedsAReference(t *testing.T) {
	id := witness.DeriveID(witness.Ed25519V1, make([]byte, 32))
	n := newTestNet(t, `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.a: {key_type: aplane.falcon1024.v1, policy: inherit, parameters: {rekey_authority: refused, cosigner: `+id+`}}
`, nil)
	requireOp(t, n.plan(), "gen:vault.a", StatusBlocked, CodeReferenceUndeclared)
	n.nodes["vault"].AddCosigner("theirs", witness.Ed25519V1, id)
	requireOp(t, n.plan(), "gen:vault.a", StatusCreate, CodeUnpinned)
	requireOp(t, n.converge(), "gen:vault.a", StatusMatched, "")
}

// Only a reference on the key's own node, to the key's own witness, brings
// the witness to it, and a held account is not compared without one.
func TestPlanAnotherReferenceDoesNotServeAWitness(t *testing.T) {
	const declared = "  - {node: vault, name: ops-cosigner, witness: \"@control.ops\"}\n"
	files := planExampleFiles(t)
	n := newTestNet(t, planExample, files)
	n.converge()
	for name, tc := range map[string]struct{ nodes, keys, reference string }{
		"another node":    {"  hold: {endpoint: h, role: signer}\n", "", strings.Replace(declared, "node: vault", "node: hold", 1)},
		"another witness": {"", "  control.other: {key_type: aplane.witness-ed25519.v1, policy: inherit}\n", strings.Replace(declared, "@control.ops", "@control.other", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Replace(planExample, declared, tc.reference, 1)
			text = strings.Replace(text, "keys:\n", tc.nodes+"keys:\n"+tc.keys, 1)
			m := newTestNet(t, text, files)
			requireOp(t, m.plan(), "gen:vault.treasury", StatusBlocked, CodeReferenceUndeclared)
			m.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "aplane.falcon1024.v1", Label: "treasury"})
			requireOp(t, m.plan(), "gen:vault.treasury", StatusBlocked, CodeReferenceUndeclared)
		})
	}
}

// A witness the node holds a reference to under another name is there: the
// node takes no second reference to it, and the accounts need no other.
func TestPlanReferenceUnderAnotherName(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	ops := n.nodes["control"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["vault"].AddCosigner("theirs", witness.Ed25519V1, ops.Address)
	plan := n.plan()
	requireOp(t, plan, "ref:vault/ops-cosigner", StatusMatched, "")
	if len(plan.Warnings) != 1 || plan.Warnings[0].Subject != "ref:vault/ops-cosigner" || plan.Warnings[0].Code != WarningReferenceOtherName || !strings.Contains(plan.Warnings[0].Detail, "as theirs, not ops-cosigner") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	for _, op := range n.converge().Ops {
		if op.Status != StatusMatched {
			t.Fatalf("%s = %s %s", op.ID, op.Status, op.Code)
		}
	}
}

// Nothing a node records of a rotating key shows what it was made from, so
// the plan creates none, by what the key type declares and not its name. One
// held already is a conflict, as any key that cannot be confirmed.
func TestPlanCreatesNoKeyItCouldNotConfirm(t *testing.T) {
	const text = `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.rot: {key_type: aplane.turning.v1, policy: inherit, parameters: {network: mainnet}}
`
	n := newTestNet(t, text, nil)
	n.nodes["vault"].AddKeyType(signerapi.KeyTypeInfo{KeyType: "aplane.turning.v1", SigningFlow: signerapi.SigningFlowRotating1,
		CreationParams: []signerapi.CreationParamInfo{{Name: "network"}}})
	plan := n.plan()
	if op := requireOp(t, plan, "gen:vault.rot", StatusBlocked, CodeContractUnverifiable); !strings.Contains(op.Detail, "a key of type aplane.turning.v1 was made from") || plan.Settled() {
		t.Fatalf("op = %+v", op)
	}
	n.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "aplane.turning.v1", Label: "rot", Parameters: map[string]string{"network": "mainnet"}})
	requireOp(t, n.plan(), "gen:vault.rot", StatusConflict, CodeContractUnverifiable)
}

// A node refuses a parameter the key type does not take, to generate a key or
// to compare one. The plan says so for that key alone, whether it is held or
// not and whether the file gives the parameter inline or as a boundary, and
// asks the node nothing about it.
func TestPlanBlocksAParameterTheKeyTypeDoesNotTake(t *testing.T) {
	n := newTestNet(t, `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: e, role: signer}
  control: {endpoint: f, role: cosigner}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit, parameters: {color: red}}
  vault.b: {key_type: native.ed25519, policy: inherit, boundary: b.yaml}
  vault.c: {key_type: native.ed25519, policy: inherit}
  vault.d: {key_type: aplane.falcon1024.v1, policy: inherit, parameters: {shape: "@vault.c", color: red, rekey_authority: refused}}
  vault.e: {key_type: native.ed25519, policy: inherit, parameters: {cosigner: "@control.x"}}
  control.w: {key_type: aplane.witness-ed25519.v1, policy: inherit, parameters: {color: red}}
  control.x: {key_type: aplane.witness-ed25519.v1, policy: inherit}
`, map[string]string{"b.yaml": "schema: aplane.boundary.v1\nrekey: {authority: refused}\n"})
	for _, node := range n.nodes {
		node.OnRead(func(path string) {
			if path == "/admin/generate/compare" {
				t.Error("the plan asked for a comparison the node refuses")
			}
		})
	}
	requireBlocked := func() Plan {
		t.Helper()
		plan := n.plan()
		for id, names := range map[string]string{
			"gen:vault.a": "native.ed25519 with color:", "gen:vault.b": "native.ed25519 with rekey_authority:",
			"gen:vault.d": "aplane.falcon1024.v1 with color, shape:", "gen:vault.e": "native.ed25519 with cosigner:",
			"gen:control.w": "aplane.witness-ed25519.v1 with color:",
		} {
			if op := requireOp(t, plan, id, StatusBlocked, CodeParameterUnknown); !strings.Contains(op.Detail, names) {
				t.Fatalf("%s = %q", id, op.Detail)
			}
		}
		return plan
	}
	plan := requireBlocked()
	requireOp(t, plan, "gen:vault.c", StatusCreate, CodeUnpinned)
	requireOp(t, plan, "gen:control.x", StatusCreate, CodeUnpinned)
	held := map[string]string{}
	for _, id := range []deployment.KeyID{{Node: "vault", Label: "a"}, {Node: "vault", Label: "b"}, {Node: "vault", Label: "d"}, {Node: "control", Label: "w"}} {
		key, _ := n.bundle.Key(id)
		held[id.String()] = n.nodes[id.Node].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: key.KeyType, Label: id.Label}).Address
	}
	requireBlocked()

	// The refusal the plan spares the node.
	for _, node := range n.nodes {
		node.OnRead(nil)
	}
	for _, refused := range []struct{ node, label, param string }{
		{"vault", "a", "color"}, {"vault", "a", "cosigner"}, {"vault", "d", "color"}, {"control", "w", "color"},
	} {
		id := deployment.KeyID{Node: refused.node, Label: refused.label}
		key, _ := n.bundle.Key(id)
		_, err := signerclient.NewSignerClient(n.urls[id.Node]).CompareGeneration(t.Context(), signerapi.AdminGenerateCompareRequest{
			AdminGenerateRequest: signerapi.AdminGenerateRequest{KeyType: key.KeyType, Label: id.Label, Parameters: map[string]string{refused.param: "red"}},
			Address:              held[id.String()],
		})
		var status *signerclient.HTTPStatusError
		if !errors.As(err, &status) || status.Code != signerapi.ErrCodeBadRequest {
			t.Fatalf("comparing %s with parameter %s = %v, want a bad request", id, refused.param, err)
		}
	}
}

// A cosigned type lists its cosigner's public key until the node holds a
// reference to embed, and only then the cosigner parameter. The account waits
// for the reference all the same, and is created and matched after it.
func TestPlanCosignedTypeThatDoesNotListItsCosignerYet(t *testing.T) {
	n := newTestNet(t, strings.Replace(planExample, "key_type: aplane.falcon1024.v1", "key_type: aplane.cosigned.v1", 1), planExampleFiles(t))
	var params []signerapi.CreationParamInfo
	for _, param := range keyTypeInfo(noderole.RoleSigner, "aplane.falcon1024.v1").CreationParams {
		if param.Name == "cosigner" {
			param.Name = "cosigner_public_key"
		}
		params = append(params, param)
	}
	info := signerapi.KeyTypeInfo{KeyType: "aplane.cosigned.v1", ValidRekeyTarget: true, CreationParams: params,
		CosignerComponentKeyTypes: []string{witness.Ed25519V1}}
	n.nodes["vault"].AddKeyType(info)
	requireOp(t, n.plan(), "gen:vault.treasury", StatusWaiting, CodeDependency)
	n.apply()
	n.approve()
	requireOp(t, n.plan(), "gen:vault.treasury", StatusCreate, CodeUnpinned)
	requireOp(t, n.converge(), "gen:vault.treasury", StatusMatched, "")
}

// A held key was made with another that is gone. A new one of that name has
// a new selector, so the held key can never match again: the plan says so
// before apply creates it.
func TestPlanWarnsWhenANewKeyStrandsAHeldOne(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	plan := n.converge()
	hot := findOp(plan, "gen:vault.hot").Selector
	treasury := findOp(plan, "gen:vault.treasury").Selector
	gone := func(node, selector string) {
		n.nodes[node].EditKey(selector, func(k *signerapi.KeyInfo) { k.Label = "gone" })
	}
	gone("vault", hot)
	plan = n.plan()
	requireOp(t, plan, "gen:vault.treasury", StatusWaiting, CodeDependency)
	if len(plan.Warnings) != 1 || plan.Warnings[0].Subject != "gen:vault.hot" || plan.Warnings[0].Code != WarningStrandsHeldKey ||
		!strings.Contains(plan.Warnings[0].Detail, "vault.treasury ("+treasury+") is in conflict") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	n.converge()
	requireOp(t, n.plan(), "gen:vault.treasury", StatusConflict, CodeContractDiffers)

	// A new witness strands it as a new account does.
	n = newTestNet(t, planExample, planExampleFiles(t))
	gone("control", findOp(n.converge(), "gen:control.ops").Selector)
	if plan = n.plan(); !slices.Equal(warningCodes(plan), []WarningCode{WarningStrandsHeldKey}) || plan.Warnings[0].Subject != "gen:control.ops" {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}

	// Down a chain, the key to be created strands the one made with it: a
	// key still to be created later does too, one held and waiting does not.
	const chain = `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.x: {key_type: aplane.falcon1024.v1, policy: inherit, parameters: {recipients: ["@vault.y"]}}
  vault.y: {key_type: aplane.falcon1024.v1, policy: inherit, parameters: {recipients: ["@vault.z"]}}
  vault.z: {key_type: native.ed25519, policy: inherit}
`
	for _, tc := range []struct{ gone, want []string }{
		{[]string{"z"}, []string{"gen:vault.z"}},
		{[]string{"y", "z"}, []string{"gen:vault.y"}},
	} {
		n := newTestNet(t, chain, nil)
		plan := n.converge()
		for _, label := range tc.gone {
			n.nodes["vault"].EditKey(findOp(plan, "gen:vault."+label).Selector, func(k *signerapi.KeyInfo) { k.Label = "gone-" + label })
		}
		var subjects []string
		for _, w := range n.plan().Warnings {
			subjects = append(subjects, w.Subject)
		}
		if !slices.Equal(subjects, tc.want) {
			t.Fatalf("without %v: warnings about %v, want %v", tc.gone, subjects, tc.want)
		}
	}

	// Nothing is stranded where no key is held.
	if plan := newTestNet(t, planExample, planExampleFiles(t)).plan(); len(plan.Warnings) != 0 {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// The rest of what decides a held key: its type must still be enabled, and
// the node compares the type the file asks for, under the file's label.
func TestPlanHeldKeyTypes(t *testing.T) {
	n := newTestNet(t, `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer}}
keys:
  vault.a: {key_type: native.ed25519, policy: inherit}
  vault.gone: {key_type: aplane.gone.v1, policy: inherit}
  vault.other: {key_type: native.ed25519, policy: inherit}
  vault.lock: {key_type: aplane.htlc.v2, policy: inherit, parameters: {receiver: "@vault.a"}}
`, nil)
	vault := n.nodes["vault"]
	gone := vault.AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "aplane.gone.v1", Label: "gone"})
	other := vault.AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "aplane.htlc.v1", Label: "other"})
	requireOp(t, n.plan(), "gen:vault.gone", StatusBlocked, CodeKeyTypeUnavailable)
	if op := requireOp(t, n.plan(), "gen:vault.other", StatusConflict, CodeContractDiffers); !strings.Contains(op.Detail, "key_type") {
		t.Fatalf("detail = %q", op.Detail)
	}
	vault.DeleteKey(other.Address)
	requireOp(t, n.converge(), "gen:vault.lock", StatusMatched, "")
	n.text = strings.Replace(n.text, "aplane.gone.v1, policy: inherit", "aplane.gone.v1, policy: inherit, expected_selector: "+gone.Address, 1)
	requireOp(t, n.plan(), "gen:vault.gone", StatusBlocked, CodeKeyTypeUnavailable)
}

func TestPlanReferenceStates(t *testing.T) {
	// A name on the node that holds another witness is a conflict.
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["control"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["vault"].AddCosigner("ops-cosigner", witness.Ed25519V1, witness.DeriveID(witness.Ed25519V1, make([]byte, 32)))
	requireOp(t, n.plan(), "ref:vault/ops-cosigner", StatusConflict, CodeReferenceNameTaken)

	// A reference to an existing witness is proposed, and the account that
	// embeds the witness waits for it.
	n = newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["control"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	requireOp(t, n.plan(), "ref:vault/ops-cosigner", StatusPropose, "")
	requireOp(t, n.plan(), "gen:vault.treasury", StatusWaiting, CodeDependency)

	// A reference declared on a cosigner node is blocked.
	text := strings.Replace(planExample, "references:\n", "references:\n  - {node: control, name: self, witness: \"@control.ops\"}\n", 1)
	n = newTestNet(t, text, planExampleFiles(t))
	requireOp(t, n.plan(), "ref:control/self", StatusBlocked, CodeReferenceNeedsSigner)
}

// A change the agent filed decides the operation: an open one waits, a
// refusal blocks, and a lapsed one is filed again under the next attempt.
func TestPlanReadsTheAgentsChanges(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	first := requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusPropose, "")
	request := first.Change.RequestID
	parsed, _ := parseRequestID(request)
	if parsed.attempt != 1 || parsed.base != noBase {
		t.Fatalf("request ID %s", request)
	}
	vault := n.nodes["vault"]

	vault.AddChange(signerapi.Change{ID: "c1", RequestID: request, Kind: signerapi.ChangeKindAsset, State: signerapi.ChangeStateExpired})
	again := requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusPropose, "")
	if again.Change.RequestID != requestID(parsed.intent, parsed.base, 2) {
		t.Fatalf("refiled as %s", again.Change.RequestID)
	}

	vault.AddChange(assetChange("c2", again.Change.RequestID, signerapi.ChangeStatePending, 1234567))
	pending := requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusWaiting, CodeChangePending)
	if pending.Change.ID != "c2" {
		t.Fatalf("waits on %+v", pending.Change)
	}

	m := newTestNet(t, planExample, planExampleFiles(t))
	m.nodes["vault"].AddChange(signerapi.Change{ID: "c3", RequestID: request, Kind: signerapi.ChangeKindAsset, State: signerapi.ChangeStateRejected, Reason: "not this one"})
	// Content the operator rejected is proposed again, under the next.
	if op := requireOp(t, m.plan(), "asset:vault/mainnet/1234567", StatusPropose, ""); op.Change.RequestID != again.Change.RequestID {
		t.Fatalf("refiled as %s", op.Change.RequestID)
	}
	w := newTestNet(t, planExample, planExampleFiles(t))
	w.nodes["vault"].AddChange(signerapi.Change{ID: "c4", RequestID: request, Kind: signerapi.ChangeKindAsset, State: signerapi.ChangeStateWithdrawn})
	// What the agent withdrew itself it may file again, as a new request: the
	// node would answer the old one with the withdrawn change.
	if op := requireOp(t, w.plan(), "asset:vault/mainnet/1234567", StatusPropose, ""); op.Change.RequestID != again.Change.RequestID {
		t.Fatalf("refiled as %s", op.Change.RequestID)
	}

	// Another agent's request ID, or another kind, is not this content. An
	// open change looks no asset up: chain reads are budgeted.
	w.nodes["vault"].AddChange(assetChange("c7", requestID(parsed.intent, parsed.base, 2), signerapi.ChangeStatePending, 1234567))
	w.nodes["vault"].OnRead(func(path string) {
		if path == "/assets/lookup" {
			t.Error("a plan looked up an asset its changes decide")
		}
	})
	requireOp(t, w.plan(), "asset:vault/mainnet/1234567", StatusWaiting, CodeChangePending)

	o := newTestNet(t, planExample, planExampleFiles(t))
	o.nodes["vault"].AddChange(assetChange("c5", "other", signerapi.ChangeStatePending, 99))
	o.nodes["vault"].AddChange(referenceChange("c6", request, signerapi.ChangeStatePending, "other", addressOf(3)))
	requireOp(t, o.plan(), "asset:vault/mainnet/1234567", StatusPropose, "")
}

func TestPlanAssetStates(t *testing.T) {
	text := planExample + "  - {node: vault, network: testnet, asset_id: 5}\n  - {node: vault, network: devnet, asset_id: 6}\n  - {node: vault, network: mainnet, asset_id: 7}\n" +
		"  - {node: vault, network: testnet, asset_id: 7}\n  - {node: vault, network: testnet, asset_id: 8}\n"
	n := newTestNet(t, text, planExampleFiles(t))
	n.nodes["vault"].AddAsset("mainnet", 7, "Held", "HD", 0)
	n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "testnet", AssetID: 8, Name: "Test", UnitName: "T"})
	plan := n.plan()
	// The same ID on another chain is another asset.
	requireOp(t, plan, "asset:vault/testnet/7", StatusBlocked, CodeAssetLookupFailed)
	if op := requireOp(t, plan, "asset:vault/testnet/8", StatusPropose, ""); !strings.Contains(op.Detail, "add Test (T)") {
		t.Fatalf("detail = %q", op.Detail)
	}
	requireOp(t, plan, "asset:vault/testnet/5", StatusBlocked, CodeAssetLookupFailed)
	requireOp(t, plan, "asset:vault/devnet/6", StatusBlocked, CodeNetworkUnknown)
	requireOp(t, plan, "asset:vault/mainnet/7", StatusMatched, "")

	// A node out of chain reads for the minute is waited for.
	n.nodes["vault"].Fail("/assets/lookup", http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
	requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusWaiting, CodeRateLimited)

	// One added since the node's context was read is there.
	n = newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["vault"].AddAsset("mainnet", 1234567, "Example", "EX", 6)
	n.nodes["vault"].EditContext(func(c *signerapi.PolicyContextResponse) { c.Assets = nil })
	requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusMatched, "")
}

// manyAssets is a deployment of count assets on one signer, each known to
// the node's chain.
func manyAssets(t *testing.T, count int) *testNet {
	var assets strings.Builder
	for i := range count {
		fmt.Fprintf(&assets, "  - {node: vault, network: mainnet, asset_id: %d}\n", i+1)
	}
	n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nassets:\n"+assets.String(), nil)
	for i := range count {
		n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: uint64(i + 1)})
	}
	return n
}

// A plan asks a node for no more chain reads than it answers in a minute,
// and says that it is partial; filing what it shows lets the next reach the
// rest.
func TestPlanStaysWithinANodesChainReads(t *testing.T) {
	n := manyAssets(t, maxChainReads+5)
	lookups := 0
	n.nodes["vault"].OnRead(func(path string) {
		if path == "/assets/lookup" {
			lookups++
		}
	})
	limited := func(plan Plan) (ids []string) {
		for _, op := range plan.Ops {
			if op.Code == CodeRateLimited {
				ids = append(ids, op.ID)
			}
		}
		return ids
	}
	plan := n.plan()
	if lookups != maxChainReads || len(limited(plan)) != 5 || limited(plan)[0] != "asset:vault/mainnet/21" {
		t.Fatalf("%d lookups, limited %v", lookups, limited(plan))
	}
	if len(plan.Unresolved) != 1 || plan.Unresolved[0].Op != "node:vault" || plan.Unresolved[0].Code != UnresolvedPartial || !strings.Contains(plan.Unresolved[0].Detail, "this plan is partial") {
		t.Fatalf("unresolved = %+v", plan.Unresolved)
	}
	for i, op := range plan.Ops[:maxOpenChanges] {
		n.nodes["vault"].AddChange(assetChange(fmt.Sprintf("chg-%d", i+1), op.Change.RequestID, signerapi.ChangeStatePending, uint64(i+1)))
	}
	lookups = 0
	if plan = n.plan(); lookups != 9 || limited(plan) != nil || len(plan.Unresolved) != 0 {
		t.Fatalf("after filing: %d lookups, limited %v, unresolved %+v", lookups, limited(plan), plan.Unresolved)
	}

	// Nothing more is asked once the node says it answers no more.
	n = manyAssets(t, 5)
	lookups = 0
	n.nodes["vault"].OnRead(func(path string) {
		if path != "/assets/lookup" {
			return
		}
		if lookups++; lookups == 3 {
			n.nodes["vault"].Fail("/assets/lookup", http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
		}
	})
	if plan = n.plan(); lookups != 3 || len(limited(plan)) != 3 || len(plan.Unresolved) != 1 {
		t.Fatalf("%d lookups, limited %v, unresolved %+v", lookups, limited(plan), plan.Unresolved)
	}
}

// A node's rounds count what still waits to be filed: a reference alone,
// then the policies, and one round more past the open-change limit.
func TestPlanRounds(t *testing.T) {
	roundsOf := func(text string) int {
		t.Helper()
		for _, node := range newTestNet(t, text, planExampleFiles(t)).plan().Nodes {
			if node.Name == "vault" {
				return node.Rounds
			}
		}
		t.Fatal("no vault")
		return 0
	}
	if got := roundsOf(strings.Replace(planExample, "assets:\n  - {node: vault, network: mainnet, asset_id: 1234567}\n", "", 1)); got != 2 {
		t.Errorf("a waiting reference and policies take %d rounds, want 2", got)
	}
	var assets strings.Builder
	for i := range maxOpenChanges {
		fmt.Fprintf(&assets, "  - {node: control, network: mainnet, asset_id: %d}\n", i+1)
	}
	text := strings.Replace(planExample, "assets:\n", "assets:\n"+strings.ReplaceAll(assets.String(), "control", "vault"), 1)
	n := newTestNet(t, text, planExampleFiles(t))
	for i := range maxOpenChanges {
		n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: uint64(i + 1)})
	}
	if got := n.plan().Nodes[1].Rounds; got != 3 {
		t.Errorf("%d assets, a reference and policies take %d rounds, want 3", maxOpenChanges+1, got)
	}
}

// A plan that generates keys explains the default they follow meanwhile,
// and one that generates none does not.
func TestPlanExplainsTheDefaultNewKeysFollow(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	for _, node := range n.plan().Nodes {
		if !strings.Contains(node.DefaultEffect, "default document: governs every key") || node.DefaultSHA256 == "" {
			t.Errorf("%s: default effect %q", node.Name, node.DefaultEffect)
		}
	}
	// A key that only waits to be created follows it later.
	n.nodes["control"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	if node := n.plan().Nodes[1]; node.DefaultEffect == "" {
		t.Errorf("%s: no default effect while a key waits", node.Name)
	}
	for _, node := range n.converge().Nodes {
		if node.DefaultEffect != "" {
			t.Errorf("%s, converged: default effect %q", node.Name, node.DefaultEffect)
		}
	}
}

func TestPlanPolicyStates(t *testing.T) {
	// A document the node would refuse blocks, with the check's problems.
	files := planExampleFiles(t)
	files["treasury.json"] = strings.Replace(files["treasury.json"], `"localnet"`, `"nowhere"`, 1)
	n := newTestNet(t, planExample, files)
	op := requireOp(t, n.plan(), "pol:vault", StatusBlocked, CodePolicyInvalid)
	if len(op.Problems) == 0 {
		t.Fatal("no problems listed")
	}

	// A document keyed to another key.
	files = planExampleFiles(t)
	files["treasury.json"] = strings.Replace(files["treasury.json"], `"key": "@vault.treasury"`, `"key": "@vault.hot"`, 1)
	n = newTestNet(t, planExample, files)
	requireOp(t, n.plan(), "pol:vault", StatusBlocked, CodePolicyInvalid)

	// A key that inherits in the file but has its own document.
	n = newTestNet(t, planExample, planExampleFiles(t))
	plan := n.converge()
	hot := findOp(plan, "gen:vault.hot")
	n.nodes["vault"].SetPolicy(hot.Selector, policytest.Signer(t, hot.Selector, ""))
	requireOp(t, n.plan(), "pol:vault", StatusConflict, CodeInheritConflicts)

	// A label held by another agent: its policy is not this agent's.
	n = newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["vault"].AddKey("client:SHA256:other", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	requireOp(t, n.plan(), "pol:vault", StatusConflict, CodeKeyNotOwned)

	// Nor is it known which of two keys with the label the document is for.
	n = newTestNet(t, planExample, planExampleFiles(t))
	for range 2 {
		n.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "hot"})
	}
	requireOp(t, n.plan(), "pol:vault", StatusConflict, CodeKeyNotOwned)

	// A changed document proposes only what differs, and withdraws the
	// agent's pending policies change for other content.
	n = newTestNet(t, planExample, planExampleFiles(t))
	n.converge()
	n.nodes["vault"].AddChange(signerapi.Change{ID: "old", RequestID: requestID(strings.Repeat("0", 32), "0123456789abcdef", 1), Kind: signerapi.ChangeKindPolicies, Selectors: []string{"default"}, State: signerapi.ChangeStatePending})
	n.files["signer-default.json"] = policytest.Signer(t, "default", `{"max_fee_microalgos": "100000"}`)
	op = requireOp(t, n.plan(), "pol:vault", StatusPropose, "")
	if !slices.Equal(op.Documents, []string{"default"}) || !slices.Equal(op.Supersedes, []string{"old"}) {
		t.Fatalf("policies = %+v", op)
	}

	// The agent's pending change for this content on an old base is not
	// withdrawn: the node ends it when it takes the new one for the
	// content.
	parsed, _ := parseRequestID(op.Change.RequestID)
	n.nodes["vault"].AddChange(signerapi.Change{ID: "moved", RequestID: requestID(parsed.intent, "0123456789abcdef", 1), Kind: signerapi.ChangeKindPolicies, Selectors: []string{"default"}, State: signerapi.ChangeStatePending, Policies: &signerapi.PolicyChangeContent{}})
	op = requireOp(t, n.plan(), "pol:vault", StatusPropose, "")
	if !slices.Equal(op.Supersedes, []string{"old"}) || !slices.Equal(op.Ends, []string{"moved"}) {
		t.Fatalf("supersedes %v, ends %v", op.Supersedes, op.Ends)
	}
	n.nodes["vault"].AddChange(signerapi.Change{ID: "now", RequestID: op.Change.RequestID, Kind: signerapi.ChangeKindPolicies, Selectors: []string{"default"}, State: signerapi.ChangeStatePending})
	if op = requireOp(t, n.plan(), "pol:vault", StatusWaiting, CodeChangePending); op.Change.ID != "now" {
		t.Fatalf("waits on %+v", op.Change)
	}
}

// A change holds sixty-four documents, in a request of at most 5 MiB.
func TestPlanRefusesAnOversizedPoliciesChange(t *testing.T) {
	policies := func(count int, sparse string) Plan {
		t.Helper()
		var keys strings.Builder
		files := map[string]string{}
		for i := range count {
			fmt.Fprintf(&keys, "  vault.k%02d: {key_type: native.ed25519, policy: k%d.json}\n", i, i)
			files[fmt.Sprintf("k%d.json", i)] = policytest.Signer(t, fmt.Sprintf("@vault.k%02d", i), sparse)
		}
		n := newTestNet(t, "schema: aplane.deployment.v1\nnodes: {vault: {endpoint: e, role: signer}}\nkeys:\n"+keys.String(), files)
		for _, key := range n.bundle.Keys {
			n.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: key.KeyType, Label: key.ID.Label})
		}
		return n.plan()
	}
	op := requireOp(t, policies(maxChangeDocuments, ""), "pol:vault", StatusPropose, "")
	if len(op.Documents) != maxChangeDocuments || !slices.IsSorted(op.Documents) {
		t.Fatalf("documents = %v", op.Documents)
	}
	requireOp(t, policies(maxChangeDocuments+1, ""), "pol:vault", StatusBlocked, CodeChangeTooLarge)

	// Six documents near their own limit of 1 MiB.
	var addresses []string
	for i := range 14_000 {
		addresses = append(addresses, `"`+types.Address{byte(i), byte(i >> 8), 1}.String()+`"`)
	}
	large := `{"address_sets": {"many": [` + strings.Join(addresses, ",") + `]}}`
	requireOp(t, policies(6, large), "pol:vault", StatusBlocked, CodeChangeTooLarge)
}

// A node that cannot be planned on blocks every operation on it, and only
// those.
func TestPlanNodeStates(t *testing.T) {
	for name, tc := range map[string]struct {
		break_ func(*fakenode.Node)
		read   NodeStatusCode
		status OpStatus
		code   OpCode
	}{
		"locked":     {func(n *fakenode.Node) { n.SetLocked(true) }, NodeLocked, StatusBlocked, CodeNodeLocked},
		"unreadable": {func(n *fakenode.Node) { n.Fail("/keys", http.StatusInternalServerError, "internal") }, NodeUnavailable, StatusBlocked, CodeNodeUnreadable},
		"not let deploy": {func(n *fakenode.Node) {
			n.Fail("/cosigners", http.StatusForbidden, signerapi.ErrCodeDeployNotAllowed)
		}, NodeDeployNotAllowed, StatusBlocked, CodeDeployNotAllowed},
		"wrong role":  {func(n *fakenode.Node) { n.SetRole(noderole.RoleCosigner) }, NodeOK, StatusConflict, CodeNodeRoleMismatch},
		"not settled": {func(n *fakenode.Node) { n.OnRead(func(path string) { n.BumpRevision() }) }, NodeUnsettled, StatusBlocked, CodeNodeUnsettled},
		"policy moving": {func(n *fakenode.Node) {
			reads := 0
			n.OnRead(func(path string) {
				if path == "/policy/default" {
					reads++
					n.SetPolicy("default", fmt.Sprintf("document %d", reads))
				}
			})
		}, NodeUnsettled, StatusBlocked, CodeNodeUnsettled},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTestNet(t, planExample, planExampleFiles(t))
			tc.break_(n.nodes["vault"])
			plan := n.plan()
			for _, op := range plan.Ops {
				if op.Node == "vault" && (op.Status != tc.status || op.Code != tc.code) {
					t.Fatalf("%s = %s %s", op.ID, op.Status, op.Code)
				}
			}
			requireOp(t, plan, "gen:control.ops", StatusCreate, CodeUnpinned)
			if node := plan.Nodes[1]; node.Name != "vault" || node.Read != tc.read {
				t.Fatalf("vault read %+v", node)
			}
		})
	}
}

// A node that moved during one read is read again.
func TestPlanReadsAMovedNodeAgain(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	moved := false
	n.nodes["vault"].OnRead(func(path string) {
		if path == "/keys" && !moved {
			moved = true
			n.nodes["vault"].BumpRevision()
		}
	})
	requireOp(t, n.plan(), "gen:vault.hot", StatusCreate, CodeUnpinned)
	if !moved {
		t.Fatal("the node did not move")
	}
}

// A node with no connection blocks its operations, and the plan says why.
func TestPlanWithoutAConnection(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	plan := planDeployment(t.Context(), n.bundle, testPrincipal, []planTarget{
		{name: "control", client: signerclient.NewSignerClient(n.urls["control"]), patience: nodePatience},
		{name: "vault", err: sshtunnel.ErrKeyNotEnrolled, patience: nodePatience},
	}, nil, true).plan
	requireOp(t, plan, "gen:vault.hot", StatusBlocked, CodeNodeUnreadable)
	requireOp(t, plan, "gen:control.ops", StatusCreate, CodeUnpinned)
	if plan.Nodes[1].Read != NodeNotEnrolled {
		t.Fatalf("vault read %+v", plan.Nodes[1])
	}
}

// A policy context that is not the node's own digest, or is under other
// rules, is not checked against, and the plan says the check is missing.
func TestPlanContextSkew(t *testing.T) {
	for name, edit := range map[string]func(*signerapi.PolicyContextResponse){
		"rules version":  func(c *signerapi.PolicyContextResponse) { c.RulesVersion++ },
		"context_sha256": func(c *signerapi.PolicyContextResponse) { c.ContextSHA256 = strings.Repeat("0", 64) },
		"genesis":        func(c *signerapi.PolicyContextResponse) { c.Networks[0].GenesisHash = "nope" },
	} {
		t.Run(name, func(t *testing.T) {
			// The document names a network the node does not map, which only
			// a check against its context finds.
			files := planExampleFiles(t)
			files["treasury.json"] = strings.Replace(files["treasury.json"], `"localnet"`, `"nowhere"`, 1)
			n := newTestNet(t, planExample, files)
			n.nodes["vault"].EditContext(edit)
			plan := n.plan()
			requireOp(t, plan, "pol:vault", StatusWaiting, CodeDependency)
			if !slices.ContainsFunc(plan.Unresolved, func(u Unresolved) bool {
				return u.Op == "node:vault" && u.Code == UnresolvedContextSkew && strings.Contains(u.Detail, name)
			}) {
				t.Fatalf("unresolved = %+v", plan.Unresolved)
			}

			// A document that does not decode is still the file's problem.
			n.files["treasury.json"] = `{"key": "@vault.treasury"}`
			if op := requireOp(t, n.plan(), "pol:vault", StatusBlocked, CodePolicyInvalid); len(op.Problems) == 0 || op.Problems[0].Path != "treasury.json" {
				t.Fatalf("problems = %+v", op.Problems)
			}
		})
	}
}

// A policy that names an asset the file adds waits for it, checked as if
// the node held it; one that names any other asset is refused.
func TestPlanPoliciesWaitForTheirAssets(t *testing.T) {
	text := `schema: aplane.deployment.v1
nodes: {vault: {endpoint: e, role: signer, default: default.json}}
assets:
  - {node: vault, network: mainnet, asset_id: 1234567}
`
	document := func(asset string) map[string]string {
		return map[string]string{"default.json": policytest.Signer(t, "default", `{"transfer_policy": {"routes": [
			{"id": "r", "networks": ["mainnet"], "sources": ["*"], "assets": ["asa:`+asset+`"], "destinations": ["self"]}]}}`)}
	}
	n := newTestNet(t, text, document("1234567"))
	op := requireOp(t, n.plan(), "pol:vault", StatusWaiting, CodeDependency)
	if !slices.Equal(op.DependsOn, []string{"asset:vault/mainnet/1234567"}) {
		t.Fatalf("depends on %v", op.DependsOn)
	}
	requireOp(t, n.converge(), "pol:vault", StatusMatched, "")

	requireOp(t, newTestNet(t, text, document("99")).plan(), "pol:vault", StatusBlocked, CodePolicyInvalid)

	// One the file adds to another node is not this node's.
	other := strings.Replace(text, "vault: {", "hold: {endpoint: h, role: signer}, vault: {", 1)
	other = strings.Replace(other, "{node: vault, network", "{node: hold, network", 1)
	requireOp(t, newTestNet(t, other, document("1234567")).plan(), "pol:vault", StatusBlocked, CodePolicyInvalid)

	// One the node holds already leaves the documents checked as before.
	n = newTestNet(t, text, map[string]string{"default.json": policytest.Signer(t, "default", `{"transfer_policy": {"routes": [
		{"id": "r", "networks": ["nowhere"], "sources": ["*"], "assets": ["algo"], "destinations": ["self"]}]}}`)})
	n.nodes["vault"].AddAsset("mainnet", 1234567, "Example", "EX", 6)
	requireOp(t, n.plan(), "pol:vault", StatusBlocked, CodePolicyInvalid)
}

// Every page of the agent's changes counts, the last one too.
func TestPlanReadsEveryPageOfChanges(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	request := requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusPropose, "").Change.RequestID
	n.nodes["vault"].AddChange(signerapi.Change{ID: "first", RequestID: request, Kind: signerapi.ChangeKindAsset, State: signerapi.ChangeStateWithdrawn})
	for i := range changesPageSize + 1 {
		n.nodes["vault"].AddChange(signerapi.Change{ID: fmt.Sprintf("c%d", i), RequestID: fmt.Sprintf("r%d", i), Kind: signerapi.ChangeKindAsset, State: signerapi.ChangeStateApplied})
	}
	if op := requireOp(t, n.plan(), "asset:vault/mainnet/1234567", StatusPropose, ""); op.Change.RequestID == request {
		t.Fatalf("the first change was not read: %s", op.Change.RequestID)
	}
}

// A witness whose public key does not give its ID is not proposed.
func TestPlanRefusesAWitnessWhoseKeyIsNotItsOwn(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	ops := n.nodes["control"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: witness.Ed25519V1, Label: "ops"})
	n.nodes["control"].EditKey(ops.Address, func(k *signerapi.KeyInfo) { k.PublicKeyHex = strings.Repeat("00", 32) })
	requireOp(t, n.plan(), "ref:vault/ops-cosigner", StatusBlocked, CodeWitnessInvalid)
}

// One network name must name one chain on every node.
func TestPlanNetworkGenesisDiffers(t *testing.T) {
	n := newTestNet(t, planExample, planExampleFiles(t))
	n.nodes["control"].SetNetwork("localnet", "YmF6cXV1eGZvb2JhcmJhenF1dXhmb29iYXJiYXpxdXU=")
	plan := n.plan()
	op := requireOp(t, plan, "net:localnet", StatusConflict, CodeNetworkGenesisDiffers)
	if !strings.Contains(op.Detail, "control: ") || !strings.Contains(op.Detail, "vault: ") {
		t.Fatalf("detail = %q", op.Detail)
	}
}

// selfRoutes is a policy that routes a self-transfer, as the shipped default
// does, with its rekeys setting, or the default's for "".
func selfRoutes(t *testing.T, key, rekeys string) string {
	sparse := `{"transfer_policy": {"routes": [{"id": "self", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["self"]}]}`
	if rekeys != "" {
		sparse += `, "rekeys": "` + rekeys + `"`
	}
	return policytest.Signer(t, key, sparse+"}")
}

// rekeyNetwork is one account rekeyed to a guard that lists a recovery
// address, with each one's rekeys setting.
func rekeyNetwork(t *testing.T, accountRekeys, guardRekeys string) (string, map[string]string) {
	text := `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer}
keys:
  vault.a: {key_type: native.ed25519, policy: a.json}
  vault.b: {key_type: native.ed25519, policy: inherit}
  vault.a-guard:
    key_type: aplane.slhdsa128s.v2
    parameters: {spend_effects: pay, recipients: ["@vault.b"], rekey_authority: only_these, rekey_to: [` + addressOf(5) + `]}
    policy: guard.json
rekeys:
  - {network: mainnet, account: "@vault.a", to: "@vault.a-guard"}
`
	return text, map[string]string{
		"a.json":     selfRoutes(t, "@vault.a", accountRekeys),
		"guard.json": selfRoutes(t, "@vault.a-guard", guardRekeys),
	}
}

const rekeyOp = "rekey:mainnet/@vault.a"

func warningCodes(plan Plan) []WarningCode {
	var codes []WarningCode
	for _, w := range plan.Warnings {
		codes = append(codes, w.Code)
	}
	return codes
}

// The addendum's rekey rows, in the order apply meets them.
func TestPlanRekeyRows(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	op := requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeDependency)
	if !slices.Equal(op.DependsOn, []string{"gen:vault.a-guard", "pol:vault", "gen:vault.a"}) {
		t.Fatalf("depends on %v", op.DependsOn)
	}

	// Once both keys and the policies are in place the holder rekeys, signed
	// by the authorizer the node's algod names.
	plan := n.converge()
	op = requireOp(t, plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	guard := findOp(plan, "gen:vault.a-guard")
	want := RekeyAuthorizer{Address: findOp(plan, "gen:vault.a").Selector, Round: fakenode.AuthorizerRound, Node: "vault", Label: "a"}
	if op.Authorizer == nil || !reflect.DeepEqual(*op.Authorizer, want) || op.Review != "vault's policy leaves it to the operator default" || !strings.Contains(op.Detail, guard.Selector) {
		t.Fatalf("rekey = %+v", op)
	}
	if !plan.Settled() || len(plan.Warnings) != 0 {
		t.Fatalf("settled %v, warnings %+v", plan.Settled(), plan.Warnings)
	}

	// The account's program allows no rekey to the guard.
	account := findOp(plan, "gen:vault.a")
	n.nodes["vault"].EditKey(account.Selector, func(k *signerapi.KeyInfo) { k.Host = &signerapi.HostInfo{Rekey: "refused"} })
	requireOp(t, n.plan(), rekeyOp, StatusBlocked, CodeRekeyRefusedByProgram)
	n.nodes["vault"].EditKey(account.Selector, func(k *signerapi.KeyInfo) { k.Host = &signerapi.HostInfo{Rekey: "spending_key"} })
	requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeRekeyPending)

	// A network the target's node does not map.
	n.text = strings.Replace(text, "network: mainnet", "network: devnet", 1)
	requireOp(t, n.plan(), "rekey:devnet/@vault.a", StatusBlocked, CodeNetworkUnknown)
}

func TestPlanRekeyRefusedByTheAccountsPolicy(t *testing.T) {
	text, files := rekeyNetwork(t, "reject_all_rekeys", "")
	n := newTestNet(t, text, files)
	op := requireOp(t, n.converge(), rekeyOp, StatusBlocked, CodeRekeyRefusedByPolicy)
	if !strings.Contains(op.Detail, "reject_all_rekeys") {
		t.Fatalf("detail = %q", op.Detail)
	}
}

// A guard whose own policy refuses a rekey to its listed recovery address
// is warned of: recovery through it would need a policy change first.
func TestPlanWarnsOfARefusedRecoveryRekey(t *testing.T) {
	text, files := rekeyNetwork(t, "", "reject_all_rekeys")
	n := newTestNet(t, text, files)
	before, plan := n.plan(), n.converge()
	requireOp(t, plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	for _, plan := range []Plan{before, plan} {
		// The rekey's network alone is tried.
		if !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryRekeyRefused}) || plan.Warnings[0].Subject != rekeyOp || !strings.Contains(plan.Warnings[0].Detail, " on mainnet (rule ") {
			t.Fatalf("warnings = %+v", plan.Warnings)
		}
	}

	// A guard that lists no address has no recovery to warn of, whatever
	// its policy refuses.
	files["guard.json"] = policytest.Signer(t, "@vault.a-guard", "")
	text = strings.Replace(text, "rekey_authority: only_these, rekey_to: ["+addressOf(5)+"]", "rekey_authority: refused", 1)
	if plan = newTestNet(t, text, files).converge(); len(plan.Warnings) != 0 {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// recoveryNetwork is an account that spends by its own program, with a
// rekey-to list of a declared key and an address, and the document its policy
// is, for key, with its routes.
func recoveryNetwork(t *testing.T, key, routes string) (string, map[string]string) {
	t.Helper()
	text := `schema: aplane.deployment.v1
nodes:
  vault: {endpoint: finance-signer, role: signer}
keys:
  vault.hot: {key_type: native.ed25519, policy: inherit}
  vault.next: {key_type: native.ed25519, policy: inherit}
  vault.acct:
    key_type: aplane.falcon1024.v1
    parameters: {spend_effects: pay, recipients: ["@vault.hot"], rekey_authority: only_these, rekey_to: ["@vault.next", ` + addressOf(5) + `]}
    policy: acct.json
`
	return text, map[string]string{"acct.json": policytest.Signer(t, key, `{"transfer_policy": {"on_no_route": "reject", "routes": [`+routes+`]}}`)}
}

const (
	payHot  = `{"id": "pay", "networks": ["mainnet", "localnet"], "sources": ["*"], "assets": ["algo"], "destinations": ["@vault.hot"]}`
	paySelf = `{"id": "self", "networks": ["mainnet", "localnet"], "sources": ["@vault.acct"], "assets": ["algo"], "destinations": ["self"]}`
)

// A key no rekey names is an account of its own, and its way out is tried
// too: before it exists, when its policy is filed, and after.
func TestPlanWarnsOfAnAccountsRefusedRecovery(t *testing.T) {
	text, files := recoveryNetwork(t, "@vault.acct", payHot)
	n := newTestNet(t, text, files)
	want := Warning{Subject: "gen:vault.acct", Code: WarningRecoveryRekeyRefused,
		Detail: "vault.acct's policy refuses to rekey @vault.acct to @vault.next, " + addressOf(5) + ", on vault.acct's own rekey-to list, on localnet, mainnet (rule transfer_policy:route_miss): " +
			"that way out is shut. It may be meant: ask the person before changing anything. A rekey is a payment of 0 ALGO from the account to itself, and no route takes it: " +
			"it needs one with @vault.acct in sources, algo in assets and self in destinations. " +
			"Or, if vault.acct is to authorize another account, declare that rekey: this is then tried for that account"}
	requireWarned := func(when string, plan Plan) {
		t.Helper()
		if !slices.Equal(plan.Warnings, []Warning{want}) {
			t.Errorf("%s: warnings %+v\nwant %+v", when, plan.Warnings, want)
		}
	}
	requireWarned("before the key exists", n.plan())
	requireWarned("in an apply's answer", *n.apply().Plan)
	requireWarned("once all is in place", n.converge())
	requireWarned("in a status", n.status().Plan)

	text, files = recoveryNetwork(t, "@vault.acct", payHot+","+paySelf)
	n = newTestNet(t, text, files)
	if before, after := n.plan(), n.converge(); len(before.Warnings)+len(after.Warnings) != 0 {
		t.Errorf("with a self route: warnings %+v, %+v", before.Warnings, after.Warnings)
	}

	// A key declared to authorize an account is tried for that one alone.
	text, files = recoveryNetwork(t, "@vault.acct", payHot+","+strings.Replace(paySelf, "@vault.acct", "@vault.hot", 1))
	if plan := newTestNet(t, text, files).plan(); len(plan.Warnings) != 1 {
		t.Errorf("warnings = %+v", plan.Warnings)
	}
	text += "rekeys:\n  - {network: mainnet, account: \"@vault.hot\", to: \"@vault.acct\"}\n"
	if plan := newTestNet(t, text, files).plan(); slices.Contains(warningCodes(plan), WarningRecoveryRekeyRefused) {
		t.Errorf("warnings = %+v", plan.Warnings)
	}
	_, files = recoveryNetwork(t, "@vault.acct", strings.NewReplacer("@vault.acct", "@vault.hot", `["self"]`, `["`+addressOf(9)+`"]`).Replace(paySelf))
	plan := newTestNet(t, text, files).plan()
	if i := slices.IndexFunc(plan.Warnings, func(w Warning) bool { return w.Code == WarningRecoveryRekeyRefused }); i < 0 ||
		plan.Warnings[i].Subject != "rekey:mainnet/@vault.hot" || strings.Contains(plan.Warnings[i].Detail, "declare that rekey") || !strings.Contains(plan.Warnings[i].Detail, "@vault.hot in sources") {
		t.Errorf("warnings = %+v", plan.Warnings)
	}

	// A policy that refuses rekeys as such needs no route. Where a transfer
	// that takes none is not refused, nor one on a network the routes name
	// all, every network the node maps is tried.
	all := "betanet, localnet, mainnet, testnet"
	for name, test := range map[string]struct{ sparse, rule string }{
		"no route needed": {`{"rekeys": "reject_all_rekeys", "transfer_policy": {"on_no_route": "operator_default", "routes": [{"id": "pay", "networks": ["mainnet"], "sources": ["*"], "assets": ["*"], "destinations": ["*"]}]}}`, "reject_all_rekeys"},
		"routes for all":  {`{"transfer_policy": {"on_no_route": "reject", "routes": [{"id": "pay", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["@vault.hot"]}]}}`, "transfer_policy:route_miss"},
		// Algorand's lowest fee, which a cap below it refuses.
		"a fee cap": {`{"max_fee_microalgos": "999", "transfer_policy": {"on_no_route": "operator_default", "routes": [{"id": "self", "networks": ["mainnet"], "sources": ["*"], "assets": ["*"], "destinations": ["self"]}]}}`, "max_fee_exceeded"},
	} {
		text, files := recoveryNetwork(t, "@vault.acct", "")
		files["acct.json"] = policytest.Signer(t, "@vault.acct", test.sparse)
		plan := newTestNet(t, text, files).plan()
		if len(plan.Warnings) != 1 || !strings.Contains(plan.Warnings[0].Detail, "on "+all+" (rule "+test.rule+")") {
			t.Errorf("%s: warnings = %+v", name, plan.Warnings)
		}
	}
	// A cap at that fee lets the rekey through.
	text, files = recoveryNetwork(t, "@vault.acct", "")
	files["acct.json"] = policytest.Signer(t, "@vault.acct", `{"max_fee_microalgos": "1000", "transfer_policy": {"on_no_route": "operator_default", "routes": []}}`)
	if plan := newTestNet(t, text, files).plan(); len(plan.Warnings) != 0 {
		t.Errorf("a cap at the lowest fee: warnings = %+v", plan.Warnings)
	}
}

// An address on the list that can be no rekey target shuts that way out
// whatever the policy: a signer that holds it refuses it first. Until the key
// is generated the list can still be corrected.
func TestPlanWarnsOfAListedAddressThatIsNoRekeyTarget(t *testing.T) {
	refused := func(plan Plan) []string {
		var details []string
		for _, w := range plan.Warnings {
			if w.Code != WarningRecoveryRekeyRefused || w.Subject != "gen:vault.acct" {
				t.Fatalf("warnings = %+v", plan.Warnings)
			}
			details = append(details, w.Detail)
		}
		return details
	}
	before := ": vault holds it, so its signer refuses that rekey before any policy. Correct the list before vault.acct is generated: after that it cannot change"
	after := ": vault holds it, so its signer refuses that rekey before any policy. The list cannot change"
	for keyType, decl := range map[string]string{
		"htlc":     `{key_type: aplane.htlc.v2, parameters: {receiver: "@vault.hot"}, policy: inherit}`,
		"rotating": `{key_type: aplane.rotating.v1, policy: inherit}`,
	} {
		text, files := recoveryNetwork(t, "@vault.acct", payHot+","+paySelf)
		text = strings.Replace(text, `rekey_to: ["@vault.next", `, `rekey_to: ["@vault.lock", `, 1)
		text = strings.Replace(text, "keys:\n", "keys:\n  vault.lock: "+decl+"\n", 1)
		n := newTestNet(t, text, files)
		head := "@vault.lock, on vault.acct's own rekey-to list, can be no rekey target, as its key type says or because it rotates"
		if got := refused(n.plan()); !slices.Equal(got, []string{head + before}) {
			t.Errorf("%s before: %q", keyType, got)
		}
		// No declared rotating key is generated: its record is unreadable.
		if got := refused(n.converge()); keyType == "htlc" && !slices.Equal(got, []string{head + after}) {
			t.Errorf("%s after: %q", keyType, got)
		}
	}

	// A key the node holds and the file does not declare, of either kind.
	for keyType, req := range map[string]signerapi.AdminGenerateRequest{
		"htlc":     {KeyType: "aplane.htlc.v2", Label: "elsewhere", Parameters: map[string]string{"receiver": addressOf(3)}},
		"rotating": {KeyType: "aplane.rotating.v1", Label: "turning"},
	} {
		text, files := recoveryNetwork(t, "@vault.acct", payHot+","+paySelf)
		n := newTestNet(t, text, files)
		held := n.nodes["vault"].AddKey("someone", req)
		n.text = strings.Replace(n.text, addressOf(5), held.Address, 1)
		if got := refused(n.plan()); !slices.Equal(got, []string{held.Address + ", on vault.acct's own rekey-to list, can be no rekey target, as its key type says or because it rotates" + before}) {
			t.Errorf("held %s: %q", keyType, got)
		}
	}

	// Only the signer that holds the target refuses the rekey first.
	text, files := recoveryNetwork(t, "@vault.acct", payHot+","+paySelf)
	text = strings.Replace(text, `rekey_to: ["@vault.next", `, `rekey_to: ["@other.lock", `, 1)
	text = strings.Replace(text, "keys:\n", "keys:\n  other.lock: {key_type: aplane.htlc.v2, parameters: {receiver: \"@vault.hot\"}, policy: inherit}\n", 1)
	text = strings.Replace(text, "nodes:\n", "nodes:\n  other: {endpoint: other-signer, role: signer}\n", 1)
	if got := refused(newTestNet(t, text, files).plan()); !slices.Equal(got, []string{"@other.lock, on vault.acct's own rekey-to list, can be no rekey target, as its key type says or because it rotates: " +
		"only a signer that holds it refuses that rekey before any policy, and vault does not, so its policy alone decides. Correct the list before vault.acct is generated: after that it cannot change"}) {
		t.Errorf("on another node: %q", got)
	}
}

// What the node's policy context is does not matter to an address that can be
// no rekey target, but no policy is tried without it. A node the plan cannot
// work on gets no warning of either kind.
func TestPlanRecoveryWarningsOfANodeOutOfStep(t *testing.T) {
	text, files := recoveryNetwork(t, "@vault.acct", payHot)
	text = strings.Replace(text, `rekey_to: ["@vault.next", `, `rekey_to: ["@vault.lock", `, 1)
	text = strings.Replace(text, "keys:\n", "keys:\n  vault.lock: {key_type: aplane.htlc.v2, parameters: {receiver: \"@vault.hot\"}, policy: inherit}\n", 1)
	n := newTestNet(t, text, files)
	if plan := n.plan(); !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryRekeyRefused, WarningRecoveryRekeyRefused}) {
		t.Fatalf("in step: warnings = %+v", plan.Warnings)
	}
	n.nodes["vault"].EditContext(func(c *signerapi.PolicyContextResponse) { c.RulesVersion = 99 })
	if plan := n.plan(); len(plan.Warnings) != 1 || !strings.HasPrefix(plan.Warnings[0].Detail, "@vault.lock, on vault.acct's own rekey-to list, can be no rekey target") {
		t.Fatalf("skew: warnings = %+v", plan.Warnings)
	}
	for name, block := range map[string]func(*testNet){
		"role":   func(n *testNet) { n.nodes["vault"].SetRole(noderole.RoleCosigner) },
		"locked": func(n *testNet) { n.nodes["vault"].SetLocked(true) },
	} {
		n := newTestNet(t, text, files)
		block(n)
		if plan := n.plan(); slices.Contains(warningCodes(plan), WarningRecoveryRekeyRefused) {
			t.Errorf("%s: warnings = %+v", name, plan.Warnings)
		}
	}
}

// A rekey-to list the key type's own program keeps, with no rekey authority
// among the parameters, is tried too; a policy file that is no document is
// not.
func TestPlanWarnsOfARefusedRecoveryOfAListingType(t *testing.T) {
	text, files := recoveryNetwork(t, "@vault.acct", payHot)
	text = strings.Replace(text, "key_type: aplane.falcon1024.v1\n    parameters: {spend_effects: pay, recipients: [\"@vault.hot\"], rekey_authority: only_these, ", "key_type: aplane.listed.v1\n    parameters: {", 1)
	n := newTestNet(t, text, files)
	n.nodes["vault"].AddKeyType(signerapi.KeyTypeInfo{KeyType: "aplane.listed.v1", ValidRekeyTarget: true,
		CreationParams: []signerapi.CreationParamInfo{{Name: boundary.ParameterRekeyTo, Type: "address[]"}},
		Host:           &signerapi.HostInfo{Rekey: boundary.RekeyRefused, RekeyList: &signerapi.HostRekeyListInfo{}}})
	if plan := n.plan(); !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryRekeyRefused}) {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}

	text, files = recoveryNetwork(t, "@vault.acct", payHot)
	files["acct.json"] = `{"format": "aplane.policy.v1", "role": `
	if plan := newTestNet(t, text, files).plan(); slices.Contains(warningCodes(plan), WarningRecoveryRekeyRefused) {
		t.Fatalf("broken policy: warnings = %+v", plan.Warnings)
	}
}

// A key yet to be generated whose list the cosigner adds to, plus_cosigned,
// keeps one too. The key it recovers to follows this node's default, which
// pays only itself.
func TestPlanWarnsOfARefusedRecoveryWithACosigner(t *testing.T) {
	text := strings.Replace(planExample, "rekey_authority: refused", "rekey_authority: plus_cosigned\n      rekey_to: [\"@vault.hot\"]", 1)
	files := planExampleFiles(t)
	files["treasury.json"] = policytest.Signer(t, "@vault.treasury", `{"rekeys": "reject_all_rekeys"}`)
	if plan := newTestNet(t, text, files).plan(); !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryRekeyRefused, WarningRecoveryKeyShut}) || plan.Warnings[0].Subject != "gen:vault.treasury" {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// A key that follows the node default is tried against the default the file
// gives the node, and without one against the one it has. So is the key it
// recovers to, which follows the same default.
func TestPlanWarnsOfADefaultThatRefusesRecovery(t *testing.T) {
	text, files := recoveryNetwork(t, "default", payHot)
	text = strings.Replace(text, "policy: acct.json", "policy: inherit", 1)
	inFile := strings.Replace(text, "role: signer}", "role: signer, default: acct.json}", 1)
	n := newTestNet(t, inFile, files)
	for _, plan := range []Plan{n.plan(), n.converge()} {
		if !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryRekeyRefused, WarningRecoveryKeyShut}) || !strings.HasPrefix(plan.Warnings[0].Detail, "vault's default policy, which vault.acct follows, refuses") ||
			!strings.Contains(plan.Warnings[0].Detail, "give vault.acct a policy of its own, never a changed default") {
			t.Fatalf("warnings = %+v", plan.Warnings)
		}
	}
	live, _, err := n.bundle.Policy("acct.json", resolverOf(n.plan()))
	if err != nil {
		t.Fatal(err)
	}

	n = newTestNet(t, text, nil)
	if plan := n.plan(); len(plan.Warnings) != 0 {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	n.nodes["vault"].SetPolicy("default", string(live))
	if plan := n.plan(); !slices.Equal(warningCodes(plan), []WarningCode{WarningRecoveryRekeyRefused, WarningRecoveryKeyShut}) ||
		!strings.HasPrefix(plan.Warnings[0].Detail, "vault's default policy, which vault.acct follows, refuses") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
}

// A target or account that can never take part is a conflict before any
// key exists, so apply stops before its first write.
func TestPlanRekeyConflictsComeFirst(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, strings.Replace(text, "key_type: aplane.slhdsa128s.v2", "key_type: aplane.htlc.v1", 1), files)
	requireOp(t, n.plan(), rekeyOp, StatusConflict, CodeRekeyTargetNotValid)

	n = newTestNet(t, strings.Replace(text, "vault.a: {key_type: native.ed25519", "vault.a: {key_type: aplane.rotating.v1", 1), files)
	requireOp(t, n.plan(), rekeyOp, StatusConflict, CodeRekeyAccountRotating)
}

// An account the file names by address has no policy here to try: the rekey
// is pending, and what was not tried is said. Its own guard's
// address is refused.
func TestPlanRekeyOfALiteralAccount(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, strings.Replace(text, `account: "@vault.a"`, "account: "+addressOf(6), 1), files)
	plan := n.converge()
	op := requireOp(t, plan, "rekey:mainnet/"+addressOf(6), StatusWaiting, CodeRekeyPending)
	if op.Authorizer.Node != "" || op.Authorizer.Address != addressOf(6) || len(plan.Unresolved) != 1 || plan.Unresolved[0].Code != UnresolvedPolicyUnreadable {
		t.Fatalf("rekey %+v, unresolved %+v", op, plan.Unresolved)
	}
	guard := findOp(plan, "gen:vault.a-guard").Selector
	n.text = strings.Replace(text, `account: "@vault.a"`, "account: "+guard, 1)
	requireOp(t, n.plan(), "rekey:mainnet/"+guard, StatusConflict, CodeRekeySelf)

	// Nor may an address stand for a declared account the file rekeys
	// already, or for another rekey's target: the parser sees only names.
	address := findOp(plan, "gen:vault.a").Selector
	n.text = text + "  - {network: mainnet, account: " + address + ", to: \"@vault.b\"}\n"
	requireOp(t, n.plan(), rekeyOp, StatusConflict, CodeRekeyTwice)
	requireOp(t, n.plan(), "rekey:mainnet/"+address, StatusConflict, CodeRekeyTwice)
	n.text = text + "  - {network: mainnet, account: " + guard + ", to: \"@vault.b\"}\n"
	requireOp(t, n.plan(), rekeyOp, StatusConflict, CodeRekeyChain)
	// On another network it is another account's authorizer to change.
	n.text = text + "  - {network: testnet, account: " + address + ", to: \"@vault.b\"}\n"
	requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeRekeyPending)
}

// An account on one signer rekeyed to a key on another: the account's
// signer sees a foreign target, which its default refuses.
func TestPlanCrossNodeRekey(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, "  vault: {endpoint: finance-signer, role: signer}\n", "  vault: {endpoint: finance-signer, role: signer}\n  hold: {endpoint: holder, role: signer}\n", 1)
	text = strings.Replace(text, "vault.a: {", "hold.a: {", 1)
	text = strings.Replace(text, `account: "@vault.a"`, `account: "@hold.a"`, 1)
	files["a.json"] = selfRoutes(t, "@hold.a", "allow_rekeys")
	n := newTestNet(t, text, files)
	plan := n.converge()
	requireOp(t, plan, "rekey:mainnet/@hold.a", StatusWaiting, CodeRekeyPending)
	if !slices.Equal(warningCodes(plan), []WarningCode{WarningRekeyCrossNode}) {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}

	files["a.json"] = selfRoutes(t, "@hold.a", "")
	n.files = files
	n.converge()
	requireOp(t, n.plan(), "rekey:mainnet/@hold.a", StatusBlocked, CodeRekeyRefusedByPolicy)
}
