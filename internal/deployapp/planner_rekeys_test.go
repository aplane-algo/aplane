// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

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
