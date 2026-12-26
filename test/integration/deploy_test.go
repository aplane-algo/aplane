// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// The deployment tests build networks as a person does: a client whose key may
// deploy takes empty nodes to what a network file describes, operators approve with
// apadmin, and the same client spends with apshell. They prove that what was built
// can spend what its rules permit, and nothing they refuse.

// network is a client's network file on the world's nodes.
type network struct {
	*spendingClient
	file string
}

// newNetwork is a client of a signer and of cosigners, whose key may deploy on
// each, with an alias home for the funder.
func (w *deployWorld) newNetwork(cosigners ...string) *network {
	w.t.Helper()
	c := w.newSpendingClient(signerName, cosigners...)
	aliases := cache.LoadAliasCacheFromStore(cache.NewStore(c.dir))
	if aliases.Aliases == nil {
		aliases.Aliases = map[string]string{}
	}
	aliases.Aliases["home"] = w.funder.GetAddress()
	if err := aliases.SaveCacheLocked(); err != nil {
		w.t.Fatal(err)
	}
	for node := range c.clients {
		c.mayDeploy(node, "on")
	}
	return &network{spendingClient: c, file: filepath.Join(w.t.TempDir(), "mesh.net")}
}

// mayDeploy has a node's operator turn "may deploy" on or off for the client's key.
func (c *spendingClient) mayDeploy(node, setting string) {
	c.w.t.Helper()
	if setting == "on" {
		c.w.operatorConfirms(node, "Let it deploy? [y/N]: ", "clients", "deploy", "on", c.fingerprint)
		return
	}
	c.w.operator(node, "clients", "deploy", setting, c.fingerprint)
}

// write describes the network, on the world's chain.
func (n *network) write(statements string) {
	n.w.t.Helper()
	n.writeOn(n.w.network, statements)
}

// writeOn is write for the networks named.
func (n *network) writeOn(networks, statements string) {
	n.w.t.Helper()
	text := fmt.Sprintf("aplane network v1\nnetwork %s\nsigner %s\n%s", networks, signerName, statements)
	if err := os.WriteFile(n.file, []byte(text), 0o600); err != nil {
		n.w.t.Fatal(err)
	}
}

func (n *network) deployer() *deployapp.Deployer { return deployapp.New(n.dir) }

func (n *network) plan() deployapp.Plan {
	n.w.t.Helper()
	plan, err := n.deployer().Plan(n.w.t.Context(), n.file)
	if err != nil {
		n.w.t.Fatalf("plan: %v", err)
	}
	return plan
}

// apply applies the file once, agreed to.
func (n *network) apply() deployapp.ApplyResult {
	n.w.t.Helper()
	result, err := n.deployer().Apply(n.w.t.Context(), n.file, func(deployapp.Proposal) bool { return true })
	if err != nil {
		n.w.t.Fatalf("apply: %v", err)
	}
	for _, write := range result.Writes {
		n.w.t.Logf("%s %s = %s %s %s", write.Kind, write.Op, write.Result, write.Code, write.Detail)
	}
	for _, op := range result.Plan.Ops {
		n.w.t.Logf("%s = %s %s: %s", op.ID, op.Status, op.Code, op.Detail)
	}
	return result
}

// deploy applies the file until everything but its rekeys is in place, with the
// operators approving what each run asks them to, and requires that a run after
// that writes nothing.
func (n *network) deploy() {
	n.w.t.Helper()
	for range 5 {
		result := n.apply()
		if !slices.ContainsFunc(result.Next, func(step deployapp.NextStep) bool { return step.Code == deployapp.NextReviewChanges }) {
			if again := n.apply(); len(again.Writes) != 0 {
				n.w.t.Fatalf("an apply with everything in place wrote %+v", again.Writes)
			}
			return
		}
		n.w.operatorsApprove(result.Next)
	}
	n.w.t.Fatal("the network is not in place after five runs")
}

func (n *network) status(want deployapp.DeploymentState) deployapp.Status {
	n.w.t.Helper()
	status, err := n.deployer().Status(n.w.t.Context(), n.file)
	if err != nil || status.State != want {
		n.w.t.Fatalf("status = %s, %v; want %s: %+v %+v", status.State, err, want, status.Plan.Ops, status.Plan.Unresolved)
	}
	return status
}

// requireCodes requires the operations of each code a plan has, and no other code.
func (n *network) requireCodes(plan deployapp.Plan, want map[deployapp.OpCode][]string) {
	n.w.t.Helper()
	got := map[deployapp.OpCode][]string{}
	for _, op := range plan.Ops {
		if op.Code != "" {
			got[op.Code] = append(got[op.Code], op.ID)
		}
	}
	if len(got) != len(want) {
		n.w.t.Fatalf("codes = %v, want %v", got, want)
	}
	for code, ops := range want {
		if !slices.Equal(got[code], ops) {
			n.w.t.Fatalf("%s = %v, want %v", code, got[code], ops)
		}
	}
}

// funderCloses has the funder, whom account answers to by the test's end, close it.
func (w *deployWorld) funderCloses(accounts ...string) {
	for _, account := range accounts {
		w.atEnd(account, func() error {
			return w.closeSigned(account, func(txn types.Transaction) (string, []byte, error) {
				return w.funder.PrepareAndSignTransaction(txn, uint64(txn.Fee))
			})
		})
	}
}

// atPrompt is an apshell at a terminal, with the client's data directory.
func (n *network) atPrompt() *terminalProcess {
	n.w.t.Helper()
	binary := filepath.Join(n.w.t.TempDir(), "apshell")
	buildBinary(n.w.t, "./cmd/apshell", binary)
	shell := startOnTerminal(n.w.t, binary, append(os.Environ(), "APCLIENT_DATA="+n.dir, "TERM=xterm-256color"))
	shell.waitFor(n.w.network + "> ")
	return shell
}

// turn is a line typed at a terminal, and what is waited for after it.
type turn struct{ typed, answer string }

func (p *terminalProcess) turns(turns ...turn) {
	p.t.Helper()
	for _, turn := range turns {
		p.typed(turn.typed)
		p.waitFor(turn.answer)
	}
}

// pressed presses key, a control character, and waits for answer.
func (p *terminalProcess) pressed(key, answer string) {
	p.t.Helper()
	if _, err := p.pty.WriteString(key); err != nil {
		p.t.Fatal(err)
	}
	p.waitFor(answer)
}

// A person builds a mesh at the shell's prompt, from an empty signer to
// CONVERGED, with deploy commands and send alone. Its accounts pay each other
// and nobody else, and leave to the account the file names, after which it is
// CONVERGED still.
func TestDeployMesh(t *testing.T) {
	w := newDeployWorld(t)
	w.addNode(signerName, "signer")
	n := w.newNetwork()
	shell := n.atPrompt()
	shell.turns(
		turn{"deploy edit " + n.file, "still needed: the network, the signer, an account"},
		turn{"network " + w.network, "still needed: the signer, an account"},
		turn{"signer " + signerName, "still needed: an account"},
		turn{"account a, b : ed25519 anchor, guarded by falcon", "still needed for a, b: what it may send, whether it may be rekeyed, a fee limit"},
		turn{"account d : falcon, unrestricted", ""},
		turn{"account bank : ed25519, unrestricted", ""},
		turn{"a, b may send algo to each other", "still needed for a, b: whether it may be rekeyed, a fee limit"},
		turn{"a, b may be rekeyed only to d, home", "still needed for a, b: a fee limit"},
		turn{"a, b fee at most 0.02 algo", "The network is complete."},
	)
	shell.pressed("\x13", "saved")
	shell.pressed("\x18", "is saved. deploy show says what it means")
	shell.turns(
		turn{"deploy apply " + n.file, "Apply this? [y/N]: "},
		turn{"y", "Save them as aliases? [y/N]: "},
		turn{"y", "Saved "},
		turn{"deploy finish " + n.file, "nothing was rekeyed: the nodes do not hold everything the file asks for yet"},
	)
	n.w.operatorsApprove(n.status(deployapp.StatePending).Next)
	a, b, d, bank := n.key(signerName, "a"), n.key(signerName, "b"), n.key(signerName, "d"), n.key(signerName, "bank")
	aliases := cache.LoadAliasCacheFromStore(cache.NewStore(n.dir)).Aliases
	if aliases["mesh-a"] != a || aliases["mesh-b"] != b || aliases["mesh-d"] != d {
		t.Fatalf("aliases = %v, want a %s, b %s and d %s", aliases, a, b, d)
	}
	n.owns(bank)
	w.fund(4_000_000, bank)
	n.ownsListed(a, b)

	rekeyed := func(want ...string) {
		t.Helper()
		for i, account := range []string{a, b} {
			if got := authAddress(t, w.chain, account); got != want[i] {
				t.Fatalf("%s answers to %q, want %q", account, got, want[i])
			}
		}
	}
	shell.turns(
		turn{"deploy apply " + n.file, "0 writes sent"},
		turn{"disconnect", "Tunnel disconnected"},
		turn{"deploy finish " + n.file, `it is not connected to ` + signerName},
		turn{"connect", "Signer verified"},
		turn{"deploy finish " + n.file, "send 1 algo from PAYER to " + b},
		turn{"send 1 algo from mesh-bank to " + a, "Confirmed"},
		turn{"send 1 algo from mesh-bank to " + b, "Confirmed"},
		turn{"deploy finish " + n.file, "Rekey " + signerName + ".a? [y/N]: "},
	)
	rekeyed("", "")
	// Interrupted at the second question, it has made the first rekey alone.
	shell.turns(turn{"y", "Rekey " + signerName + ".b? [y/N]: "}, turn{"\x03", "Not every rekey is made."})
	aGuard, bGuard := n.key(signerName, "a-guard"), n.key(signerName, "b-guard")
	rekeyed(aGuard, "")
	shell.typed("deploy finish " + n.file)
	if again := shell.waitFor("[y/N]: "); !strings.Contains(again, "Rekey "+signerName+".b? ") || strings.Contains(again, "Rekey "+signerName+".a? ") {
		t.Fatalf("finish taken up again asks:\n%s", again)
	}
	converged := func(rekeys string) {
		t.Helper()
		shell.typed("deploy status " + n.file)
		if status := shell.waitFor(rekeys); !strings.Contains(status, "CONVERGED") {
			t.Fatalf("the network is not converged:\n%s", status)
		}
	}
	shell.turns(turn{"y", "No rekey is left to make."})
	converged("2 of 2 rekeys made")
	rekeyed(aGuard, bGuard)

	before := w.balance(b)
	shell.turns(turn{"send 0.25 algo from mesh-a to mesh-b", "Confirmed"})
	if got := w.balance(b); got != before+250_000 {
		t.Fatalf("b holds %d after 250000 came on top of %d", got, before)
	}
	for _, outside := range []string{d, w.funder.GetAddress()} {
		before := w.balance(a)
		if output, err := n.script("send 0.1 algo from " + a + " to " + outside); err == nil {
			t.Fatalf("a paid %s, outside the mesh:\n%s", outside, output)
		}
		if got := w.balance(a); got != before {
			t.Fatalf("a holds %d after a refused payment, not %d", got, before)
		}
	}

	// The way out: rekeyed to d, b is d's to spend, and stays so.
	shell.turns(turn{"rekey mesh-b to mesh-d", "is now rekeyed"})
	n.owns(b)
	rekeyed(aGuard, d)
	n.run("send 0.1 algo from " + b + " to " + w.funder.GetAddress())
	converged("1 of 2 rekeys made, 1 recovered")
	shell.turns(
		turn{"deploy finish " + n.file, "No rekey is left to make."},
		turn{"deploy apply " + n.file, "0 writes sent"},
	)
	rekeyed(aGuard, d)

	shell.typed("quit")
	select {
	case err := <-shell.done:
		shell.done <- err
		if err != nil {
			t.Fatalf("apshell ended with %v:\n%s", err, shell.screen())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("apshell did not quit:\n%s", shell.screen())
	}
}

// Each of two cosigners signs its own account's payments up to its limit, and
// neither signature stands in for the other's.
func TestDeployTwoCosigners(t *testing.T) {
	w := newDeployWorld(t)
	w.addNode(signerName, "signer")
	w.addNode("control", "cosigner")
	w.addNode("second", "cosigner")
	n := w.newNetwork("control", "second")
	n.write(`cosigner control
cosigner second
account hot        : ed25519, unrestricted
account east, west : falcon, bounded
east, west may send algo to hot
east needs control for payments
west needs second for payments
control refuses over 0.5 algo from east
second refuses over 0.3 algo from west
east, west may be rekeyed only to home
east, west fee at most 0.02 algo
`)
	n.deploy()
	n.status(deployapp.StateConverged)

	hot, east, west := n.key(signerName, "hot"), n.key(signerName, "east"), n.key(signerName, "west")
	n.ownsListed(east, west)
	n.owns(hot)
	w.fund(2_000_000, east, west)
	n.pays(payment{east, hot, 500_000, "control"})
	n.pays(payment{west, hot, 300_000, "second"})
	n.refused(payment{east, hot, 500_001, "control"}, policy.MaxAlgoPaymentExceededRuleID)
	n.refused(payment{west, hot, 300_001, "second"}, policy.MaxAlgoPaymentExceededRuleID)

	// Control signs no payment of west's: its policy knows east alone. What second
	// signs, west's signer assembles.
	allowed := payment{west, hot, 100_000, "second"}
	if _, err := n.assemble(allowed, "second"); err != nil {
		t.Fatalf("the signer does not assemble a payment both its nodes sign: %v", err)
	}
	if _, err := n.alone("control", n.freeze(allowed), west); err == nil {
		t.Fatal("control signed a payment of an account that needs second")
	}
}

// allowNetworks sets networks_allowed in the client's config.yaml, from the
// world's own network alone.
func (n *network) allowNetworks(networks ...string) {
	n.w.t.Helper()
	path := filepath.Join(n.dir, "config.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		n.w.t.Fatal(err)
	}
	old := "networks_allowed: [" + n.w.network + "]"
	if !strings.Contains(string(data), old) {
		n.w.t.Fatalf("%s has no line %q", path, old)
	}
	text := strings.Replace(string(data), old, "networks_allowed: ["+strings.Join(networks, ", ")+"]", 1)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		n.w.t.Fatal(err)
	}
}

// A file for two networks makes one account, whose rules hold on both, and each
// line that names a network on that one alone. The mainnet payments are signed,
// and never sent.
func TestDeployOnSeveralNetworks(t *testing.T) {
	w := newDeployWorld(t)
	w.addNode(signerName, "signer")
	w.addNode("control", "cosigner")
	n := w.newNetwork("control")
	n.allowNetworks(w.network, "mainnet")
	n.writeOn("*", `cosigner control
account hot, far : ed25519, unrestricted
account pool     : falcon, bounded
pool may send algo to hot
pool may send algo to far on mainnet
pool needs control for payments
control refuses over 0.5 algo from pool on `+w.network+`
control refuses over 0.2 algo from pool on mainnet
pool may be rekeyed only to home
pool fee at most 0.02 algo
`)
	n.deploy()
	n.status(deployapp.StateConverged)

	hot, far, pool := n.key(signerName, "hot"), n.key(signerName, "far"), n.key(signerName, "pool")
	n.ownsListed(pool)
	n.owns(hot)
	w.fund(2_000_000, pool)
	n.pays(payment{pool, hot, 500_000, "control"})
	n.refused(payment{pool, hot, 500_001, "control"}, policy.MaxAlgoPaymentExceededRuleID)

	// Each node alone holds pool to its rules.
	requireSigned := func(p payment, bySigner, byCosigner bool) {
		t.Helper()
		group := n.freeze(p)
		for node, want := range map[string]bool{signerName: bySigner, "control": byCosigner} {
			if _, err := n.alone(node, group, pool); (err == nil) != want {
				t.Fatalf("%s on %s of %+v = %v, want it signed: %t", node, n.genesisHash(), p, err, want)
			}
		}
	}
	requireSigned(payment{pool, far, 100_000, "control"}, false, false)
	n.genesis = config.AlgorandMainnetGenesisHash
	requireSigned(payment{pool, far, 100_000, "control"}, true, true)
	requireSigned(payment{pool, hot, 200_000, "control"}, true, true)
	requireSigned(payment{pool, hot, 200_001, "control"}, true, false)
	n.genesis = config.AlgorandBetanetGenesisHash
	requireSigned(payment{pool, hot, 100_000, "control"}, false, false)
}

// A cosigner signs a treasury's payments up to a limit, and no rekey of a mesh
// until a line allows one.
func TestDeployCosignedNetwork(t *testing.T) {
	w := newDeployWorld(t)
	w.addNode(signerName, "signer")
	w.addNode("control", "cosigner")
	n := w.newNetwork("control")
	const text = `cosigner control
account hot      : ed25519, unrestricted
account treasury : falcon, bounded
account a, b     : ed25519 anchor, guarded by falcon
treasury may send algo to hot
treasury needs control for payments
control refuses over 0.5 algo from treasury
treasury may be rekeyed only to home
a, b may send algo to each other
a, b may be rekeyed anywhere with control
control allows a to be rekeyed to home
treasury, a, b fee at most 0.02 algo
`
	n.write(text)
	n.deploy()
	hot, treasury, a, b := n.key(signerName, "hot"), n.key(signerName, "treasury"), n.key(signerName, "a"), n.key(signerName, "b")
	home := w.funder.GetAddress()
	w.fund(2_000_000, treasury, a, b)
	n.ownsListed(treasury)
	// The test hands each to the funder.
	w.funderCloses(a, b)
	n.run("rekey "+a+" to "+n.key(signerName, "a-guard"), "rekey "+b+" to "+n.key(signerName, "b-guard"))
	n.status(deployapp.StateConverged)

	refused := func(why, command string) {
		t.Helper()
		if output, err := n.script(command); err == nil || !strings.Contains(output, why) {
			t.Fatalf("%q was not refused with %q: %v\n%s", command, why, err, output)
		}
	}
	mark := w.signings()
	n.run("send 0.5 algo from " + treasury + " to " + hot)
	n.owns(hot)
	if since := w.signingsSince(mark); len(since["control"]) != 1 || w.balance(hot) != 500_000 {
		t.Fatalf("hot holds %d, and the nodes signed %+v", w.balance(hot), since)
	}
	refused("cosigner policy rejected", "send 0.500001 algo from "+treasury+" to "+hot)

	// The mesh pays without the cosigner, and leaves only with it.
	mark = w.signings()
	n.run("send 0.1 algo from " + a + " to " + b)
	if since := w.signingsSince(mark); len(since["control"]) != 0 {
		t.Fatalf("the cosigner signed a payment within the mesh: %+v", since)
	}
	refused("cosigner policy rejected", "rekey "+a+" to "+hot)
	refused("cosigner policy rejected", "rekey "+b+" to "+home)
	n.run("rekey " + a + " to " + home)

	// One more line opens b's exit, and changes the cosigner's policy alone.
	n.write(text + "control allows b to be rekeyed to home\n")
	opened := n.apply()
	if len(opened.Writes) != 1 || opened.Writes[0].Node != "control" {
		t.Fatalf("opening an exit wrote %+v", opened.Writes)
	}
	w.operatorsApprove(opened.Next)
	n.run("rekey " + b + " to " + home)
	for _, account := range []string{a, b} {
		if got := authAddress(t, w.chain, account); got != home {
			t.Fatalf("%s answers to %s, not home", account, got)
		}
	}
	// Both left as the cosigner lets them, so nothing is left to do.
	for _, op := range n.status(deployapp.StateConverged).Plan.Ops {
		if op.Kind == deployapp.OpRekey && op.Code != deployapp.CodeRecovered {
			t.Fatalf("%s = %s %s, not recovered", op.ID, op.Status, op.Code)
		}
	}
}

// An apply that stops on the way is taken up by the next, with nothing made twice:
// one that was interrupted, one whose file changed under review, one whose node
// moved on, and one whose key may no longer deploy.
func TestDeployTakesUpWhereItStopped(t *testing.T) {
	w := newDeployWorld(t)
	w.addNode(signerName, "signer")
	n := w.newNetwork()
	const text = `account hot      : ed25519, unrestricted
account treasury : falcon, bounded
treasury may send algo to hot%s
treasury may never be rekeyed
treasury fee at most 0.02 algo
`
	n.write(fmt.Sprintf(text, ""))
	client := n.clients[signerName]

	// Without the flag the node says which of its rules it is, and does the rest a
	// client may.
	n.mayDeploy(signerName, "off")
	n.requireCodes(n.plan(), map[deployapp.OpCode][]string{deployapp.CodeDeployNotAllowed: {
		"gen:primary.hot", "gen:primary.treasury", "pol:primary",
	}})
	if _, err := client.GetKeysWithContext(t.Context()); err != nil {
		t.Fatalf("a client that may not deploy lists no keys: %v", err)
	}
	n.mayDeploy(signerName, "on")

	// Interrupted once its first key exists, wherever it has got to.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		defer cancel()
		for ctx.Err() == nil {
			if keys, err := client.GetKeysWithContext(ctx); err != nil || len(keys.Keys) > 0 {
				return
			}
		}
	}()
	interrupted, err := n.deployer().Apply(ctx, n.file, func(deployapp.Proposal) bool { return true })
	if !errors.Is(err, context.Canceled) || interrupted.Plan != nil || len(interrupted.Writes) == 0 {
		t.Fatalf("the interrupted apply = %+v, %v", interrupted, err)
	}

	pending := func() string {
		t.Helper()
		result := n.apply()
		if len(result.Next) != 1 || result.Next[0].Code != deployapp.NextReviewChanges || len(result.Next[0].Changes) != 1 {
			t.Fatalf("next = %+v, want one change to review", result.Next)
		}
		return result.Next[0].Changes[0]
	}
	requireState := func(change, want string) {
		t.Helper()
		answer, err := client.GetChange(t.Context(), change)
		if err != nil || answer.Change.State != want {
			t.Fatalf("change %s = %+v, %v; want %s", change, answer, err, want)
		}
	}
	first := pending()
	if again := n.apply(); len(again.Writes) != 0 {
		t.Fatalf("an apply while its change waits wrote %+v", again.Writes)
	}

	// The operator changes the default meanwhile, so the change is on an old base.
	document := filepath.Join(t.TempDir(), "default.json")
	if err := os.WriteFile(document, []byte(policytest.Signer(t, "default", `{"max_fee_microalgos": "30000"}`)), 0o600); err != nil {
		t.Fatal(err)
	}
	w.operator(signerName, "policy", "apply", "--yes", document)
	second := pending()
	requireState(first, signerapi.ChangeStateStale)

	// Off ends what waits, and on again the next apply files it anew.
	n.mayDeploy(signerName, "off")
	var refused *signerclient.HTTPStatusError
	if _, err := client.GetChange(t.Context(), second); !errors.As(err, &refused) || refused.Code != signerapi.ErrCodeDeployNotAllowed {
		t.Fatalf("a change of a key that may not deploy is answered %v", err)
	}
	n.mayDeploy(signerName, "on")
	third := pending()
	if third == second {
		t.Fatalf("change %s waits still", second)
	}
	n.deploy()
	if keys, err := client.GetKeysWithContext(t.Context()); err != nil || len(keys.Keys) != 2 {
		t.Fatalf("keys = %+v, %v; want two", keys, err)
	}

	// The program of an account that exists cannot change, so a file that says
	// otherwise writes nothing.
	n.write(fmt.Sprintf(text, ", home"))
	conflict := n.apply()
	if len(conflict.Writes) != 0 || conflict.Next[0].Code != deployapp.NextResolveConflict {
		t.Fatalf("a file against what exists wrote %+v, next %+v", conflict.Writes, conflict.Next)
	}
}
