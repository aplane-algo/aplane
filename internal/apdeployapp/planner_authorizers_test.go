// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sdkconfig "github.com/algorand/go-algorand-sdk/v2/protocol/config"

	"github.com/aplane-algo/aplane/internal/apdeployapp/fakenode"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// authorizerReads counts the authorizer requests node gets, and the accounts
// of each.
func (n *testNet) authorizerReads(node string) *[]int {
	var reads []int
	fake := n.nodes[node]
	n.answer(node, "/accounts/authorizers", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		var req signerapi.AccountAuthorizersRequest
		if err != nil || json.Unmarshal(body, &req) != nil {
			n.t.Errorf("authorizer request %q, %v", body, err)
		}
		reads = append(reads, len(req.Accounts))
		r.Body = io.NopCloser(bytes.NewReader(body))
		fake.ServeHTTP(w, r)
	})
	return &reads
}

// A rekey is made once the account's authorizer is its target, whoever made
// it, and until then is the authorizer's to sign.
func TestPlanReadsTheAuthorizerOfARekeyedAccount(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	plan := n.converge()
	vault := n.nodes["vault"]
	a, b, guard := findOp(plan, "gen:vault.a").Selector, findOp(plan, "gen:vault.b").Selector, findOp(plan, "gen:vault.a-guard").Selector
	if next := n.status().Next; len(next) != 1 || next[0].Code != NextRekey {
		t.Fatalf("next = %+v", next)
	}

	vault.Rekey("mainnet", a, guard)
	op := requireOp(t, n.plan(), rekeyOp, StatusMatched, "")
	if want := fmt.Sprintf("vault's algod names %s as its authorizer, at round %d", guard, fakenode.AuthorizerRound); op.Detail != want || op.Authorizer.Address != guard {
		t.Fatalf("op = %+v, want detail %q", op, want)
	}
	if next := n.status().Next; next != nil {
		t.Fatalf("next = %+v with the rekey made", next)
	}
	// On another network the account is as it was.
	vault.Rekey("mainnet", a, a)
	vault.Rekey("testnet", a, guard)
	requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeRekeyPending)

	// Another authorizer signs the rekey, so its policy and program answer.
	vault.Rekey("mainnet", a, b)
	plan = n.plan()
	op = requireOp(t, plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	if op.Authorizer.Label != "b" || !strings.Contains(op.Detail, "signed by its authorizer "+b+", b on vault") || !slices.Equal(warningCodes(plan), []WarningCode{WarningRekeyFromOther}) || !slices.Contains(op.DependsOn, "gen:vault.b") {
		t.Fatalf("op %+v, warnings %+v", op, plan.Warnings)
	}
	vault.EditKey(b, func(k *signerapi.KeyInfo) { k.Host = &signerapi.HostInfo{Rekey: "refused"} })
	requireOp(t, n.plan(), rekeyOp, StatusBlocked, CodeRekeyRefusedByProgram)

	// The account was recovered to an address the guard lists.
	vault.Rekey("mainnet", a, addressOf(5))
	plan = n.plan()
	op = requireOp(t, plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	if op.Authorizer.Node != "" || !strings.Contains(op.Detail, "which no node of the deployment is known to hold") || !slices.Equal(warningCodes(plan), []WarningCode{WarningRekeyFromListed}) {
		t.Fatalf("op %+v, warnings %+v", op, plan.Warnings)
	}
	requireUnresolved(t, plan, rekeyOp, addressOf(5)+" is neither a declared key nor held by any node")
}

// An account that answers to an address nobody here expects is warned of,
// with what to do if it left on purpose, and so is every place the file still
// pays it from. A recovery is not such an account.
func TestPlanWarnsThatALeftAccountIsStillPayable(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, `recipients: ["@vault.b"]`, `recipients: ["@vault.b", "@vault.a"]`, 1)
	text = strings.Replace(text, "vault.b: {key_type: native.ed25519, policy: inherit}", "vault.b: {key_type: native.ed25519, policy: b.json}", 1)
	files["b.json"] = policytest.Signer(t, "@vault.b", `{"transfer_policy": {"routes": [{"id": "r", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["@vault.a"]}]}}`)
	n := newTestNet(t, text, files)
	a := findOp(n.converge(), "gen:vault.a").Selector
	exit := addressOf(9)
	n.nodes["vault"].Rekey("mainnet", a, exit)
	plan := n.plan()
	want := []Warning{
		{Subject: rekeyOp, Code: WarningRekeyFromOther, Detail: "@vault.a answers to " + exit + ", neither its own key nor vault.a-guard: whoever holds that key signs the rekey. If the account left on purpose, leave it as it is, and take its rekey out of a deployment file written by hand"},
		{Subject: rekeyOp, Code: WarningStillPayable, Detail: "@vault.a is still named by the programs of vault.a-guard and the policies in b.json, so accounts can still pay it, and whoever holds " + exit + "'s key then has the money. A program cannot change. If the account left on purpose, take it out of those policies if they are written by hand."},
	}
	if !slices.Equal(plan.Warnings, want) {
		t.Fatalf("warnings = %+v\nwant %+v", plan.Warnings, want)
	}
	// Its fund step says so too.
	if !slices.ContainsFunc(n.status().HumanSteps, func(step HumanStep) bool {
		return step.Code == StepFund && step.Warning == WarningRekeyFromOther && strings.Contains(strings.Join(step.Text, "\n"), "do not fund it")
	}) {
		t.Errorf("steps = %+v", n.status().HumanSteps)
	}
	// Each kind of place is named alone too.
	n.files["b.json"] = selfRoutes(t, "@vault.b", "")
	if plan := n.converge(); len(plan.Warnings) != 2 || !strings.HasPrefix(plan.Warnings[1].Detail, "@vault.a is still named by the programs of vault.a-guard, so") || !strings.HasSuffix(plan.Warnings[1].Detail, "has the money. A program cannot change.") {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	// A recovery to an address the guard lists is not warned of so.
	n.nodes["vault"].Rekey("mainnet", a, addressOf(5))
	if codes := warningCodes(n.plan()); !slices.Equal(codes, []WarningCode{WarningRekeyFromListed}) {
		t.Fatalf("warnings after a recovery = %v", codes)
	}

	// The file may name the account by its address where the rekey names it
	// by reference, and the other way round. An address set counts where a
	// route's destinations name it.
	text, files = rekeyNetwork(t, "", "")
	text = strings.Replace(text, "vault.b: {key_type: native.ed25519, policy: inherit}", "vault.b: {key_type: native.ed25519, policy: b.json}", 1)
	files["b.json"] = selfRoutes(t, "@vault.b", "")
	n = newTestNet(t, text, files)
	a = findOp(n.converge(), "gen:vault.a").Selector
	// A rekey waits while its node's policies are to change, so each
	// change below is applied before the plan is read.
	n.files["b.json"] = policytest.Signer(t, "@vault.b", fmt.Sprintf(`{"address_sets": {"mesh": [%q], "senders": ["@vault.a"]}, "transfer_policy": {"routes": [
		{"id": "r", "networks": ["*"], "sources": ["@senders"], "assets": ["*"], "destinations": ["@mesh"]}]}}`, a))
	n.converge()
	n.nodes["vault"].Rekey("mainnet", a, exit)
	tail := "named by the policies in b.json, so accounts can still pay it, and whoever holds " + exit + "'s key then has the money. If the account left on purpose, take it out of those policies if they are written by hand."
	if plan := n.plan(); len(plan.Warnings) != 2 || plan.Warnings[1].Detail != "@vault.a is still "+tail {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	n.text = strings.Replace(n.text, `account: "@vault.a"`, "account: "+a, 1)
	n.files["b.json"] = policytest.Signer(t, "@vault.b", `{"transfer_policy": {"routes": [
		{"id": "r", "networks": ["*"], "sources": ["*"], "assets": ["*"], "destinations": ["@vault.a"]}]}}`)
	if plan := n.converge(); !slices.ContainsFunc(plan.Warnings, func(w Warning) bool { return w.Code == WarningStillPayable && w.Detail == a+" is still "+tail }) {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	// Named only as a source, it is paid by no policy.
	n.files["b.json"] = policytest.Signer(t, "@vault.b", `{"transfer_policy": {"routes": [
		{"id": "r", "networks": ["*"], "sources": ["@vault.a"], "assets": ["*"], "destinations": ["*"]}]}}`)
	if codes := warningCodes(n.converge()); !slices.Contains(codes, WarningRekeyFromOther) || slices.Contains(codes, WarningStillPayable) {
		t.Fatalf("warnings = %v", codes)
	}
}

// The document of an undeclared own key is read once the chain names the key
// as an account's authorizer, and one the node shows no agent is not tried.
func TestPlanTriesTheAuthorizersOwnPolicy(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, "  vault: {endpoint: finance-signer, role: signer}\n", "  vault: {endpoint: finance-signer, role: signer}\n  hold: {endpoint: holder, role: signer, default: hold.json}\n", 1)
	files["hold.json"] = selfRoutes(t, "default", "")
	n := newTestNet(t, text, files)
	account := findOp(n.converge(), "gen:vault.a").Selector
	hold := n.nodes["hold"]
	signer := hold.AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "spare"}).Address
	hold.SetPolicy(signer, selfRoutes(t, signer, "reject_all_rekeys"))
	n.nodes["vault"].Rekey("mainnet", account, signer)

	op := requireOp(t, n.plan(), rekeyOp, StatusBlocked, CodeRekeyRefusedByPolicy)
	if !strings.Contains(op.Detail, "the policy of "+signer+" on hold, which signs for @vault.a") || !slices.Contains(op.DependsOn, "pol:hold") {
		t.Fatalf("op = %+v", op)
	}
	hold.SetPolicy(signer, selfRoutes(t, signer, "allow_rekeys"))
	plan := n.plan()
	requireOp(t, plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	if !slices.Equal(warningCodes(plan), []WarningCode{WarningRekeyFromOther, WarningRekeyCrossNode}) {
		t.Fatalf("warnings = %+v", plan.Warnings)
	}
	hold.Fail("/policy/keys/"+signer, http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
	requireUnresolved(t, n.plan(), rekeyOp, "could not be tried")
	hold.EditKey(signer, func(k *signerapi.KeyInfo) { k.GeneratedBy = "admin" })
	requireUnresolved(t, n.plan(), rekeyOp, "this agent did not generate the key")

	// Its node's policies are to change, and the rekey waits for that.
	n.files["hold.json"] = selfRoutes(t, "default", "allow_rekeys")
	requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeDependency)
}

// Nothing is assumed of an account whose authorizer is not known. A node that
// did not say who it is this time is asked again, and one whose answer is none
// blocks the rekey.
func TestPlanRekeyWithoutAnAuthorizer(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	answer := func(body string) func(*testNet, string) {
		return func(n *testNet, _ string) {
			n.answer("vault", "/accounts/authorizers", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
		}
	}
	fail := func(status int, code string) func(*testNet, string) {
		return func(n *testNet, _ string) { n.nodes["vault"].Fail("/accounts/authorizers", status, code) }
	}
	for name, tc := range map[string]struct {
		breakNode func(n *testNet, account string)
		detail    string
		again     bool
	}{
		"unread": {func(n *testNet, account string) {
			n.text += "  - {network: mainnet, account: " + addressOf(6) + ", to: \"@vault.a-guard\"}\n"
			n.nodes["vault"].Rekey("mainnet", account, "")
		}, "its algod did not answer for the account", true},
		"none read":   {func(n *testNet, account string) { n.nodes["vault"].Rekey("mainnet", account, "") }, "unavailable", true},
		"unavailable": {fail(http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable), "unavailable", true},
		"cut off":     {answer(`{"network": "main`), "unexpected EOF", true},
		"refused":     {fail(http.StatusBadRequest, signerapi.ErrCodeBadRequest), "bad_request", false},
		"no JSON":     {answer("<html>"), "invalid character", false},
		"no response": {answer(`{"round": "seven"}`), "cannot unmarshal", false},
		"without the account": {answer(`{"network": "mainnet", "genesis_hash": "` + mainnetGenesis + `", "round": 7, "accounts": [], "unread": []}`),
			"it answered without the account", false},
		"no address": {func(n *testNet, account string) {
			n.nodes["vault"].Rekey("mainnet", account, account+"\n")
		}, "which is no address", false},
		"another chain": {func(n *testNet, account string) {
			n.nodes["vault"].EditContext(func(c *signerapi.PolicyContextResponse) {
				for i := range c.Networks {
					c.Networks[i].GenesisHash = fakenode.LocalnetGenesis
				}
			})
		}, "and maps the network to " + fakenode.LocalnetGenesis, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTestNet(t, text, files)
			tc.breakNode(n, findOp(n.converge(), "gen:vault.a").Selector)
			status, code, next := StatusBlocked, CodeRekeyUnverifiable, NextStep{Code: NextNodeOperator, Node: "vault", Ops: []string{rekeyOp}}
			if tc.again {
				status, code, next = StatusWaiting, CodeAuthorizerUnread, NextStep{Code: NextStatus, Ops: []string{rekeyOp}}
			}
			plan := n.plan()
			op := requireOp(t, plan, rekeyOp, status, code)
			if !strings.Contains(op.Detail, tc.detail) || !strings.Contains(op.Detail, "networks.mainnet.algod") || strings.Contains(op.Detail, "Try again") != tc.again || op.Authorizer != nil {
				t.Fatalf("op = %+v", op)
			}
			if got := nextSteps(plan); !reflect.DeepEqual(got[0], next) {
				t.Fatalf("next = %+v, want %+v", got, next)
			}
			if name == "unread" {
				requireOp(t, plan, "rekey:mainnet/"+addressOf(6), StatusWaiting, CodeRekeyPending)
			}
		})
	}
}

// manyRekeys rekeys count accounts on mainnet, and one on testnet, to a
// guard that is in place.
func manyRekeys(t *testing.T, count int) *testNet {
	text, files := rekeyNetwork(t, "", "")
	text = strings.Replace(text, "  - {network: mainnet, account: \"@vault.a\", to: \"@vault.a-guard\"}\n", "", 1)
	for i := range count {
		text += fmt.Sprintf("  - {network: mainnet, account: %s, to: \"@vault.a-guard\"}\n", addressOf(byte(100+i)))
	}
	text += fmt.Sprintf("  - {network: testnet, account: %s, to: \"@vault.a-guard\"}\n", addressOf(100))
	n := newTestNet(t, text, files)
	n.converge()
	return n
}

// Accounts are read together, sixteen at most to a request, within what a
// node answers in a minute, and a node that answers no more is waited for.
func TestPlanReadsAuthorizersInBatches(t *testing.T) {
	codes := func(plan Plan) map[OpCode]int {
		counts := map[OpCode]int{}
		for _, op := range plan.Ops {
			if op.Kind == OpRekey {
				counts[op.Code]++
			}
		}
		return counts
	}
	n := manyRekeys(t, 18)
	reads := n.authorizerReads("vault")
	plan := n.plan()
	if !slices.Equal(*reads, []int{16, 2, 1}) || codes(plan)[CodeRekeyPending] != 19 {
		t.Fatalf("reads %v, codes %v", *reads, codes(plan))
	}

	// As many as a file may rekey for one node are read in one run.
	n = manyRekeys(t, deployment.MaxNodeRekeys-1)
	reads = n.authorizerReads("vault")
	if plan = n.plan(); !slices.Equal(*reads, []int{16, 3, 1}) || codes(plan)[CodeRekeyPending] != 20 {
		t.Fatalf("reads %v, codes %v", *reads, codes(plan))
	}

	// Asset lookups leave a plan fewer. A status that cannot read them all is
	// to be run again, and no apply.
	n.text += "assets:\n"
	for i := range 5 {
		n.text += fmt.Sprintf("  - {node: vault, network: mainnet, asset_id: %d}\n", i+1)
		n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: uint64(i + 1)})
	}
	*reads = nil
	plan = n.plan()
	if !slices.Equal(*reads, []int{15}) || codes(plan)[CodeRekeyPending] != 15 || codes(plan)[CodeRateLimited] != 5 {
		t.Fatalf("reads %v, codes %v", *reads, codes(plan))
	}
	// It is said once for both networks.
	partial := slices.DeleteFunc(plan.Unresolved, func(u Unresolved) bool { return u.Code != UnresolvedPartial })
	if len(partial) != 1 || partial[0].Op != "node:vault" || !strings.Contains(partial[0].Detail, "not every rekeyed account's authorizer was read") || !plan.Settled() {
		t.Fatalf("unresolved = %+v", partial)
	}

	// The node has less left than it answers in a minute.
	n.nodes["vault"].Fail("/accounts/authorizers", http.StatusTooManyRequests, signerapi.ErrCodeRateLimited)
	*reads = nil
	n.text, _, _ = strings.Cut(n.text, "assets:\n")
	status := n.status()
	if !slices.Equal(*reads, []int{16}) || codes(status.Plan)[CodeRateLimited] != 20 || status.State != StatePending || len(status.Next) != 1 || status.Next[0].Code != NextStatus {
		t.Fatalf("reads %v, codes %v, %s, next %+v", *reads, codes(status.Plan), status.State, status.Next)
	}
}

// Asset lookups and authorizer reads share what a node answers in a minute.
func TestPlanSharesChainReadsWithAssets(t *testing.T) {
	n := manyRekeys(t, 3)
	n.text += "assets:\n"
	for i := range maxChainReads - 1 {
		n.text += fmt.Sprintf("  - {node: vault, network: mainnet, asset_id: %d}\n", i+1)
		n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: uint64(i + 1)})
	}
	reads := n.authorizerReads("vault")
	if n.plan(); !slices.Equal(*reads, []int{1}) {
		t.Fatalf("reads = %v", *reads)
	}
	// A status looks no asset up.
	*reads = nil
	if n.status(); !slices.Equal(*reads, []int{3, 1}) {
		t.Fatalf("reads = %v", *reads)
	}
}

// An apply reads no authorizer, however far it comes: a chain that cannot be
// read fails no finished apply, and the status after it has every read left.
func TestApplyReadsNoAuthorizer(t *testing.T) {
	n := manyRekeys(t, 3)
	n.nodes["vault"].ApproveAtOnce(true)
	n.text = strings.Replace(n.text, "  vault.b: ", "  vault.c: {key_type: native.ed25519, policy: inherit}\n  vault.b: ", 1) + "assets:\n  - {node: vault, network: mainnet, asset_id: 7}\n"
	n.nodes["vault"].SetLookup(signerapi.AssetObservation{Network: "mainnet", AssetID: 7})
	// Another node has writes left for a round more than vault, which the
	// rekeys wait for too.
	n.text = strings.Replace(n.text, "keys:\n", "keys:\n  spare.c: {key_type: native.ed25519, policy: c.json}\n", 1)
	n.text = strings.Replace(n.text, "nodes:\n", "nodes:\n  spare: {endpoint: spare, role: signer}\n", 1)
	n.files["c.json"] = policytest.Signer(t, "@spare.c", "")
	n.start("spare", noderole.RoleSigner)
	n.nodes["spare"].ApproveAtOnce(true)
	reads := n.authorizerReads("vault")
	if result := n.apply(); len(result.Writes) != 4 || *reads != nil || len(result.Next) != 1 || result.Next[0].Code != NextStatus || len(result.Next[0].Ops) != 4 {
		t.Fatalf("writes %+v, reads %v, next %+v", result.Writes, *reads, result.Next)
	}
	n.nodes["vault"].Fail("/accounts/authorizers", http.StatusServiceUnavailable, signerapi.ErrCodeUnavailable)
	if result := n.apply(); len(result.Writes) != 0 || *reads != nil || !result.Plan.Settled() {
		t.Fatalf("writes %+v, reads %v, plan %+v", result.Writes, *reads, result.Plan)
	}
	// Nor is the status named before all the rekeys rely on is in place.
	n.nodes["spare"].AddChange(assetChange("c-other", "ag1:other", signerapi.ChangeStatePending, 9))
	if result := n.apply(); len(result.Next) != 1 || result.Next[0].Code == NextStatus {
		t.Fatalf("next = %+v with a change nobody asked for", result.Next)
	}
}

// The amount a fund step asks for covers what the output says it does: a new
// account's 0.1 ALGO, and the dearest rekey a signer can make, a full group
// around the largest program.
func TestFundAmountCoversAnyRekey(t *testing.T) {
	consensus, err := lsigresource.CurrentConsensus()
	if err != nil {
		t.Fatal(err)
	}
	minBalance := sdkconfig.Consensus[lsigresource.CurrentConsensusVersion].MinBalance
	// Each program byte past a transaction's free ones costs a small part of
	// the minimum fee, less than a transaction that brings more free bytes.
	largest := consensus.MaxGroupSize * consensus.MinTxnFee
	if free := consensus.MaxGroupSize * consensus.SizeUnit; minBalance != 100_000 || largest != 16_000 || consensus.MaxProgramBytes > free || fundAmount < minBalance+largest {
		t.Fatalf("minimum balance %d, a full group's fee %d, programs of %d bytes with %d free", minBalance, largest, consensus.MaxProgramBytes, free)
	}
}

// An account that was recovered gets no command that would undo it, and one
// that another key authorizes has its authorizer read again first.
func TestStepsOfAnAccountThatWasRekeyedBefore(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	plan := n.converge()
	vault := n.nodes["vault"]
	a, b := findOp(plan, "gen:vault.a").Selector, findOp(plan, "gen:vault.b").Selector
	guard := findOp(plan, "gen:vault.a-guard").Selector

	vault.Rekey("mainnet", a, addressOf(5))
	status := n.requireState(StatePending)
	op := requireOp(t, status.Plan, rekeyOp, StatusWaiting, CodeRekeyPending)
	if !strings.Contains(op.Detail, "@vault.a's holder decides whether to rekey it to "+guard) || !slices.Equal(warningCodes(status.Plan), []WarningCode{WarningRekeyFromListed}) {
		t.Fatalf("op %+v, warnings %+v", op, status.Plan.Warnings)
	}
	if want := []HumanStepCode{StepInspect, StepBackUp, StepSpender, StepDecideRekey, StepCheck}; !slices.Equal(stepCodes(status), want) {
		t.Fatalf("steps = %v, want %v", stepCodes(status), want)
	}
	want := HumanStep{Code: StepDecideRekey, Op: rekeyOp, Network: "mainnet", GenesisHash: mainnetGenesis, Warning: WarningRekeyFromListed,
		Account: a, Target: "vault.a-guard", TargetAddress: guard}
	step := status.HumanSteps[3]
	if text := strings.Join(step.Text, " "); !strings.Contains(text, "would undo the recovery") || strings.Contains(text, "rekey "+a) {
		t.Fatalf("the step says %q", step.Text)
	}
	if step.Text = nil; !reflect.DeepEqual(step, want) {
		t.Fatalf("step %+v, want %+v", status.HumanSteps[3], want)
	}
	if len(status.Next) != 1 || status.Next[0].Code != NextDecideRekey {
		t.Fatalf("next = %+v", status.Next)
	}

	vault.Rekey("mainnet", a, b)
	status = n.requireState(StatePending)
	rekey := status.HumanSteps[4]
	if rekey.Code != StepRekey || rekey.Warning != WarningRekeyFromOther || rekey.GenesisHash != mainnetGenesis ||
		!slices.Equal(rekey.Commands, []string{"network mainnet", "rekey refresh " + a, "rekey " + a + " to " + guard}) {
		t.Fatalf("step = %+v", rekey)
	}
	if status.Next[0].Code != NextRekey || status.HumanSteps[3].Amount != fundAmount {
		t.Fatalf("next %+v, fund %+v", status.Next, status.HumanSteps[3])
	}
}

// Two nodes may hold one key. The one the file declares it on signs, whatever
// order they are read in, and with neither declared none is picked.
func TestAnAuthorizerHeldOnTwoNodes(t *testing.T) {
	for _, other := range []string{"hold", "zone"} {
		text, files := rekeyNetwork(t, "", "")
		text = strings.Replace(text, "nodes:\n", "nodes:\n  "+other+": {endpoint: "+other+", role: signer}\n", 1)
		n := newTestNet(t, text, files)
		plan := n.converge()
		a, b := findOp(plan, "gen:vault.a").Selector, findOp(plan, "gen:vault.b").Selector
		spare := n.nodes[other].AddKey(testPrincipal, signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: "spare"}).Address
		n.nodes[other].EditKey(spare, func(k *signerapi.KeyInfo) { k.Address = b })
		n.nodes["vault"].Rekey("mainnet", a, b)
		if op := requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeRekeyPending); op.Authorizer.Node != "vault" || op.Authorizer.Label != "b" || op.Authorizer.Nodes != nil {
			t.Fatalf("with %s: authorizer %+v", other, op.Authorizer)
		}

		n.text = strings.Replace(strings.Replace(n.text, "  vault.b: {key_type: native.ed25519, policy: inherit}\n", "", 1), "@vault.b", b, 1)
		status := n.requireState(StatePending)
		op := requireOp(t, status.Plan, rekeyOp, StatusWaiting, CodeRekeyPending)
		nodes := []string{other, "vault"}
		slices.Sort(nodes)
		want := RekeyAuthorizer{Address: b, Round: fakenode.AuthorizerRound, Nodes: nodes}
		if !reflect.DeepEqual(*op.Authorizer, want) || !strings.Contains(op.Detail, "held on "+strings.Join(nodes, " and ")) || !slices.Contains(op.DependsOn, "pol:"+other) || !slices.Contains(op.DependsOn, "pol:vault") {
			t.Fatalf("op = %+v", op)
		}
		requireUnresolved(t, status.Plan, rekeyOp, "each hold "+b)
		i := slices.Index(stepCodes(status), StepRekey)
		if step := status.HumanSteps[i]; step.Node != "" || step.Commands != nil || step.Refresh == nil {
			t.Fatalf("steps = %+v", status.HumanSteps)
		}
	}
}

// A label that is none is shown quoted and short, so that padding in it
// cannot look like a row of its own.
func TestNodeLabel(t *testing.T) {
	padded := "hot" + strings.Repeat(" ", 200) + "Signed by   somebody"
	for label, want := range map[string]string{"": "", "hot": "hot", strings.Repeat("a", 64): strings.Repeat("a", 64), "Hot": `"Hot"`} {
		if got := nodeLabel(label); got != want {
			t.Errorf("nodeLabel(%q) = %q, want %q", label, got, want)
		}
	}
	if got := nodeLabel(padded); len(got) != 32 {
		t.Errorf("nodeLabel of a padded label = %q", got)
	}
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	account := findOp(n.converge(), "gen:vault.a").Selector
	signer := n.nodes["vault"].AddKey("admin", signerapi.AdminGenerateRequest{KeyType: "native.ed25519", Label: padded}).Address
	n.nodes["vault"].Rekey("mainnet", account, signer)
	if op := requireOp(t, n.plan(), rekeyOp, StatusWaiting, CodeRekeyPending); op.Authorizer.Label != nodeLabel(padded) || strings.Contains(op.Detail, strings.Repeat(" ", 32)) {
		t.Fatalf("op = %+v", op)
	}
}

func TestPlanRekeyOnASlowNode(t *testing.T) {
	text, files := rekeyNetwork(t, "", "")
	n := newTestNet(t, text, files)
	n.converge()
	n.nodes["vault"].PassMinute()
	n.answer("vault", "/accounts/authorizers", hang)
	plan := n.planWithin(t.Context(), 1500*time.Millisecond)
	requireOp(t, plan, rekeyOp, StatusWaiting, CodeNodeSlow)
	if len(plan.Unresolved) != 1 || !strings.Contains(plan.Unresolved[0].Detail, "answered too slowly") {
		t.Fatalf("unresolved = %+v", plan.Unresolved)
	}
}
