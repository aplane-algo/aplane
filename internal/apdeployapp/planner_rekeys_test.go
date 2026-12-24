// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// byAddress is a rekey deployment with the account written as address.
func byAddress(text, address string) string {
	return strings.Replace(text, `account: "@vault.a"`, "account: "+address, 1)
}

// An account written as the address of a declared key gets every check the
// reference to it would: its policy, its program, its key type, and the
// policies it waits for.
func TestPlanRekeyOfADeclaredKeyByItsAddress(t *testing.T) {
	text, files := rekeyNetwork(t, "reject_all_rekeys", "")
	n := newTestNet(t, text, files)
	plan := n.converge()
	requireOp(t, plan, rekeyOp, StatusBlocked, CodeRekeyRefusedByPolicy)
	address := findOp(plan, "gen:vault.a").Selector
	literal := "rekey:mainnet/" + address
	n.text = byAddress(text, address)
	op := requireOp(t, n.plan(), literal, StatusBlocked, CodeRekeyRefusedByPolicy)
	if !slices.Equal(op.DependsOn, []string{"gen:vault.a-guard", "pol:vault", "gen:vault.a"}) {
		t.Fatalf("depends on %v", op.DependsOn)
	}

	// Its policy is about to change, and the rekey waits for that.
	n.files["a.json"] = selfRoutes(t, "@vault.a", "")
	requireOp(t, n.plan(), literal, StatusWaiting, CodeDependency)
	plan = n.converge()
	if op := requireOp(t, plan, literal, StatusWaiting, CodeRekeyPending); op.Review == "" || len(plan.Unresolved) != 0 {
		t.Fatalf("rekey %+v, unresolved %+v", op, plan.Unresolved)
	}
	n.nodes["vault"].EditKey(address, func(k *signerapi.KeyInfo) { k.Host = &signerapi.HostInfo{Rekey: "refused"} })
	requireOp(t, n.plan(), literal, StatusBlocked, CodeRekeyRefusedByProgram)
	n.nodes["vault"].EditKey(address, func(k *signerapi.KeyInfo) { k.SigningFlow = signerapi.SigningFlowRotating1 })
	requireOp(t, n.plan(), literal, StatusConflict, CodeRekeyAccountRotating)

	// A pin names the key before it exists.
	n = newTestNet(t, byAddress(strings.Replace(text, "policy: a.json", "policy: a.json, expected_selector: "+addressOf(6), 1), addressOf(6)), files)
	op = requireOp(t, n.plan(), "rekey:mainnet/"+addressOf(6), StatusWaiting, CodeDependency)
	if !slices.Contains(op.DependsOn, "gen:vault.a") {
		t.Fatalf("depends on %v", op.DependsOn)
	}
}

// An account written once by reference and once by its address is one account
// as soon as its address is known, from a pin or from the node: the conflict
// is in the first plan that can see it, before anything the rekeys wait for.
func TestPlanFindsAliasedRekeysBeforeAnythingIsReady(t *testing.T) {
	entry := func(account, to string) string {
		return "  - {network: mainnet, account: " + account + `, to: "` + to + "\"}\n"
	}
	text, files := rekeyNetwork(t, "", "")
	pin := addressOf(6)
	pinned := strings.Replace(text, "policy: a.json", "policy: a.json, expected_selector: "+pin, 1)
	plan := newTestNet(t, pinned+entry(pin, "@vault.b"), files).plan()
	requireOp(t, plan, rekeyOp, StatusConflict, CodeRekeyTwice)
	requireOp(t, plan, "rekey:mainnet/"+pin, StatusConflict, CodeRekeyTwice)

	// The target is pinned, so it is known before it exists too.
	pinned = strings.Replace(text, "policy: guard.json", "policy: guard.json\n    expected_selector: "+pin, 1)
	plan = newTestNet(t, pinned+entry(pin, "@vault.b"), files).plan()
	requireOp(t, plan, rekeyOp, StatusConflict, CodeRekeyChain)
	plan = newTestNet(t, byAddress(pinned, pin), files).plan()
	requireOp(t, plan, "rekey:mainnet/"+pin, StatusConflict, CodeRekeySelf)

	// Held, with its generation still waiting and a policies change due.
	n := newTestNet(t, text, files)
	guard := n.nodes["vault"].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "aplane.slhdsa128s.v2", Label: "a-guard"}).Address
	n.text = byAddress(text, guard)
	plan = n.plan()
	requireOp(t, plan, "gen:vault.a-guard", StatusWaiting, CodeDependency)
	requireOp(t, plan, "rekey:mainnet/"+guard, StatusConflict, CodeRekeySelf)

	// Two accounts whose addresses are not known are not one account.
	n = newTestNet(t, text+entry(`"@vault.b"`, "@vault.a-guard"), files)
	plan = n.plan()
	requireOp(t, plan, rekeyOp, StatusWaiting, CodeDependency)
	requireOp(t, plan, "rekey:mainnet/@vault.b", StatusWaiting, CodeDependency)

	// Another agent's key under the label is not the declared one.
	n = newTestNet(t, text, files)
	other := n.nodes["vault"].AddKey("client:SHA256:other", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "a"}).Address
	n.text = text + entry(other, "@vault.b")
	requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeDependency)
}

// An address one of the nodes holds, though the file declares no such key,
// is that node's key: the plan checks what the node shows, and says what it
// does not.
func TestPlanRekeyOfAHeldUndeclaredKey(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, "  vault: {endpoint: finance-signer, role: signer}\n", "  vault: {endpoint: finance-signer, role: signer}\n  hold: {endpoint: holder, role: signer}\n", 1)
	n := newTestNet(t, text, files)
	hold := n.nodes["hold"]
	held := hold.AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "undeclared"})
	hold.SetPolicy(held.Address, selfRoutes(t, held.Address, "reject_all_rekeys"))
	n.text = byAddress(text, held.Address)
	literal := "rekey:mainnet/" + held.Address
	plan := n.converge()
	op := requireOp(t, plan, literal, StatusBlocked, CodeRekeyRefusedByPolicy)
	if !slices.Equal(op.DependsOn, []string{"gen:vault.a-guard", "pol:vault", "pol:hold"}) || !slices.Equal(warningCodes(plan), []WarningCode{WarningRekeyCrossNode}) {
		t.Fatalf("depends on %v, warnings %+v", op.DependsOn, plan.Warnings)
	}
	hold.SetPolicy(held.Address, selfRoutes(t, held.Address, "allow_rekeys"))
	requireOp(t, n.plan(), literal, StatusWaiting, CodeRekeyPending)

	// A rekey-to list is in no listing, so its answer is not guessed.
	hold.EditKey(held.Address, func(k *signerapi.KeyInfo) {
		k.Host = &signerapi.HostInfo{Rekey: "refused", RekeyList: &signerapi.HostRekeyListInfo{}}
	})
	requireUnresolved(t, n.plan(), literal, "does not show")
	hold.EditKey(held.Address, func(k *signerapi.KeyInfo) { k.Host = &signerapi.HostInfo{Rekey: "refused"} })
	requireOp(t, n.plan(), literal, StatusBlocked, CodeRekeyRefusedByProgram)

	// Another principal's key: the node does not show its policy.
	hold.EditKey(held.Address, func(k *signerapi.KeyInfo) { k.Host, k.GeneratedBy = nil, "admin" })
	requireUnresolved(t, n.plan(), literal, "this agent did not generate the key")
	hold.EditKey(held.Address, func(k *signerapi.KeyInfo) { k.SigningFlow = signerapi.SigningFlowRotating1 })
	requireOp(t, n.plan(), literal, StatusConflict, CodeRekeyAccountRotating)

	// A node that may hold it was not read.
	hold.SetLocked(true)
	requireUnresolved(t, n.plan(), literal, "hold was not read, so whether it holds "+held.Address)
	hold.SetLocked(false)
	n.text = byAddress(text, addressOf(6))
	requireUnresolved(t, n.plan(), "rekey:mainnet/"+addressOf(6), "neither a declared key nor held by any node")
}

// requireUnresolved requires a pending rekey whose policy the plan says it
// did not try, and why.
func requireUnresolved(t *testing.T, plan Plan, id, why string) {
	t.Helper()
	requireOp(t, plan, id, StatusWaiting, CodeRekeyPending)
	if len(plan.Unresolved) != 1 || plan.Unresolved[0].Op != id || plan.Unresolved[0].Code != UnresolvedPolicyUnreadable || !strings.Contains(plan.Unresolved[0].Detail, why) {
		t.Fatalf("unresolved = %+v, want %q", plan.Unresolved, why)
	}
}

// An account with a rekey-to list may go where it lists, on another node
// too, and nowhere else.
func TestPlanRekeyOfAnAccountWithARekeyList(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, "  vault: {endpoint: finance-signer, role: signer}\n", "  vault: {endpoint: finance-signer, role: signer}\n  hold: {endpoint: holder, role: signer}\n", 1)
	listed := func(node, to string) string {
		return strings.NewReplacer("vault.a: {key_type: native.ed25519,", node+`.a: {key_type: aplane.falcon1024.v1, parameters: {rekey_authority: only_these, rekey_to: [`+to+`]},`,
			`account: "@vault.a"`, `account: "@`+node+`.a"`).Replace(text)
	}
	plan := newTestNet(t, listed("vault", `"@vault.a-guard"`), files).converge()
	requireOp(t, plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	plan = newTestNet(t, listed("vault", addressOf(8)), files).converge()
	requireOp(t, plan, rekeyOp, StatusBlocked, CodeRekeyRefusedByProgram)

	files["a.json"] = selfRoutes(t, "@hold.a", "")
	n := newTestNet(t, listed("hold", `"@vault.a-guard"`), files)
	if op := requireOp(t, n.plan(), "rekey:mainnet/@hold.a", StatusWaiting, CodeDependency); !slices.Contains(op.DependsOn, "pol:hold") {
		t.Fatalf("depends on %v", op.DependsOn)
	}
	requireOp(t, n.converge(), "rekey:mainnet/@hold.a", StatusWaiting, CodeRekeyPending)

	// Where the account's program has no list, a parameter named rekey_to is
	// its template's own and makes no address known to the policy.
	account := findOp(n.plan(), "gen:hold.a").Selector
	setHost := func(host *signerapi.HostInfo) {
		n.nodes["hold"].EditKey(account, func(k *signerapi.KeyInfo) { k.Host = host })
	}
	for _, host := range []*signerapi.HostInfo{{Rekey: boundary.RekeySpendingKey}, nil} {
		setHost(host)
		requireOp(t, n.plan(), "rekey:mainnet/@hold.a", StatusBlocked, CodeRekeyRefusedByPolicy)
	}
	setHost(&signerapi.HostInfo{Rekey: boundary.RekeyRefused, RekeyList: &signerapi.HostRekeyListInfo{}})

	// The rekey is the target's node's to plan on.
	n.nodes["vault"].SetLocked(true)
	if op := requireOp(t, n.plan(), "rekey:mainnet/@hold.a", StatusBlocked, CodeNodeLocked); op.Node != "vault" {
		t.Fatalf("op = %+v", op)
	}
}

// A key that exists answers for itself, whatever its type declares now, and
// a rotating key is no target even where its type declares a valid one.
func TestPlanRekeyTargetFacts(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	guard := findOp(n.converge(), "gen:vault.a-guard").Selector
	n.nodes["vault"].EditKey(guard, func(k *signerapi.KeyInfo) { k.ValidRekeyTarget = false })
	requireOp(t, n.plan(), rekeyOp, StatusConflict, CodeRekeyTargetNotValid)

	text = strings.Replace(text, `to: "@vault.a-guard"`, `to: "@vault.rot"`, 1)
	text = strings.Replace(text, "rekeys:\n", "  vault.rot: {key_type: aplane.rotating.v1, policy: inherit}\nrekeys:\n", 1)
	n = newTestNet(t, text, files)
	requireOp(t, n.plan(), rekeyOp, StatusConflict, CodeRekeyTargetNotValid)
}

// Where the node's context did not rebuild, the account's policy is not
// tried, and the plan says so. A network only a rekey names is compared
// between the nodes too.
func TestPlanRekeyWithoutAContext(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, "  vault: {endpoint: finance-signer, role: signer}\n", "  vault: {endpoint: finance-signer, role: signer}\n  hold: {endpoint: holder, role: signer}\n", 1)
	n := newTestNet(t, text, files)
	if plan := n.converge(); !slices.ContainsFunc(plan.Networks, func(s NetworkSummary) bool { return s.Name == "mainnet" }) {
		t.Fatalf("networks = %+v", plan.Networks)
	}
	n.nodes["vault"].EditContext(func(c *signerapi.PolicyContextResponse) { c.RulesVersion++ })
	plan := n.plan()
	op := requireOp(t, plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	if op.Review != "its policy was not tried" || len(plan.Unresolved) != 2 || plan.Unresolved[1].Op != rekeyOp || !strings.Contains(plan.Unresolved[1].Detail, "rules version") {
		t.Fatalf("review %q, unresolved %+v", op.Review, plan.Unresolved)
	}
	n.nodes["hold"].SetNetwork("mainnet", "YmF6cXV1eGZvb2JhcmJhenF1dXhmb29iYXJiYXpxdXU=")
	requireOp(t, n.plan(), "net:mainnet", StatusConflict, CodeNetworkGenesisDiffers)
}
