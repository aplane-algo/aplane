// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/signerapp/audit"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/sshtunnel"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// signerName is the endpoint a new client data directory has for its signer.
const signerName = "primary"

// deployNode is a running node.
type deployNode struct {
	url        string
	dataDir    string
	clientData string // a client data directory with this node as its signer
}

// deployWorld is a chain, its funding account, and real nodes that start empty.
type deployWorld struct {
	t       *testing.T
	chain   *harness.TestnetConfig
	funder  *harness.FundTestAccount
	network string
	nodes   map[string]*deployNode
	apshell *harness.ApshellHarness // built for the first client
}

func newDeployWorld(t *testing.T) *deployWorld {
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
	return &deployWorld{t: t, chain: chain, funder: funder, network: harness.IntegrationNetwork(), nodes: map[string]*deployNode{}}
}

// addNode starts a node of role on a store initialized for it, not a copy of the
// shared one, which an earlier test may have changed: no key, reference or asset,
// the shipped default, and the key types a new store has.
func (w *deployWorld) addNode(name, role string) {
	t := w.t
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
	ssh := mustLoadClientSSHConfig(t)
	w.nodes[name] = &deployNode{url: "ssh://" + net.JoinHostPort(ssh.Host, strconv.Itoa(ssh.Port)), dataDir: env.SignerDataDir, clientData: env.ClientDataDir}
}

// operator runs apadmin as a node's operator does.
func (w *deployWorld) operator(node string, args ...string) string {
	w.t.Helper()
	output, err := harness.NewApAdminHarness(w.t, w.nodes[node].dataDir).RunWithInput(os.Getenv("TEST_PASSPHRASE")+"\n", args...)
	if err != nil {
		w.t.Fatalf("apadmin %v at %s: %v\n%s", args, node, err, output)
	}
	return output
}

// operatorConfirms is operator for a command that asks question on the terminal,
// and is told yes there.
func (w *deployWorld) operatorConfirms(node, question string, args ...string) {
	w.t.Helper()
	dataDir := w.nodes[node].dataDir
	apadmin := startOnTerminal(w.t, harness.NewApAdminHarness(w.t, dataDir).Binary(),
		append(os.Environ(), "APSIGNER_DATA="+dataDir, "APSIGNER_IPC_PATH=", "DISABLE_MEMORY_LOCK=1"), args...)
	apadmin.waitFor("passphrase: ")
	apadmin.typed(os.Getenv("TEST_PASSPHRASE"))
	apadmin.waitFor(question)
	apadmin.typed("y")
	err := <-apadmin.done
	apadmin.done <- err
	if err != nil {
		w.t.Fatalf("apadmin %v at %s: %v\n%s", args, node, err, apadmin.screen())
	}
}

var approveLine = regexp.MustCompile(`approve with: apadmin (changes approve \S+ --sha256 \S+)`)

// operatorsApprove approves what an apply's next steps ask each node's operator to
// review, with the command apadmin's own review ends with.
func (w *deployWorld) operatorsApprove(next []deployapp.NextStep) {
	w.t.Helper()
	for _, step := range next {
		if step.Code != deployapp.NextReviewChanges {
			w.t.Fatalf("next = %+v, want reviews only", next)
		}
		for _, id := range step.Changes {
			line := approveLine.FindStringSubmatch(w.operator(step.Node, "changes", "show", id))
			if line == nil {
				w.t.Fatalf("the review of %s at %s names no approval", id, step.Node)
			}
			w.operator(step.Node, strings.Fields(line[1])...)
		}
	}
}

// spendingClient is a client of one signer and of cosigners, with an SSH key
// and an apshell data directory of its own.
type spendingClient struct {
	w         *deployWorld
	signer    string
	principal string
	// fingerprint is its SSH key's.
	fingerprint string
	dir         string
	apshell     *harness.ApshellHarness
	// clients connect to the same nodes with the same key, to ask one node
	// for its signature without the others.
	clients map[string]*signerclient.Client
	// genesis is the genesis hash of what freeze makes, or "" for the world's.
	genesis string
}

// newSpendingClient sets an apshell up as a person does, with enroll at the
// signer and endpoints add for each cosigner, and has the nodes' operators
// approve its key.
func (w *deployWorld) newSpendingClient(signer string, cosigners ...string) *spendingClient {
	w.t.Helper()
	if w.apshell == nil {
		w.apshell = harness.NewApshellHarness(w.t)
	}
	c := &spendingClient{w: w, signer: signer, dir: w.t.TempDir(), clients: map[string]*signerclient.Client{}}
	c.apshell = w.apshell.For(c.dir)
	for _, name := range []string{"config.yaml", "endpoints.yaml"} {
		data, err := os.ReadFile(filepath.Join(w.nodes[signer].clientData, name))
		if err == nil {
			err = os.WriteFile(filepath.Join(c.dir, name), data, 0o600)
		}
		if err != nil {
			w.t.Fatal(err)
		}
	}
	ssh := filepath.Join(c.dir, ".ssh")
	if err := os.Mkdir(ssh, 0o700); err != nil {
		w.t.Fatal(err)
	}
	writeSSHIdentity(w.t, filepath.Join(ssh, "id_ed25519"), filepath.Join(ssh, "id_ed25519.pub"))
	c.fingerprint = mustClientKeyFingerprint(w.t, filepath.Join(ssh, "id_ed25519.pub"))
	c.principal = "client:" + c.fingerprint

	nodes := append([]string{signer}, cosigners...)
	var known string
	for _, node := range nodes {
		known += readFileIfExists(w.t, filepath.Join(w.nodes[node].clientData, ".ssh", "known_hosts"))
	}
	if err := os.WriteFile(filepath.Join(ssh, "known_hosts"), []byte(known), 0o600); err != nil {
		w.t.Fatal(err)
	}
	for _, node := range nodes {
		add := fmt.Sprintf("endpoints add %s --alias %s", w.nodes[node].url, node)
		if node == signer {
			c.run("enroll --label spender")
		} else if output, err := c.script(add); err == nil || !strings.Contains(output, "waiting for the cosigner's operator") {
			w.t.Fatalf("add %s before its operator approves the client: %v\n%s", node, err, output)
		}
		ipc := mustConnectIPCClient(w.t, w.nodes[node].dataDir)
		mustApproveEnrollmentViaIPC(w.t, ipc, c.fingerprint, "")
		ipc.Close()
		c.clients[node] = c.connect(node)
		if node != signer {
			if output := c.run(add); !strings.Contains(output, "Connection "+node+" ready") {
				w.t.Fatalf("%s is not ready:\n%s", node, output)
			}
		}
	}
	return c
}

// connect opens a connection to node with the client's key.
func (c *spendingClient) connect(node string) *signerclient.Client {
	c.w.t.Helper()
	address, err := url.Parse(c.w.nodes[node].url)
	if err != nil {
		c.w.t.Fatal(err)
	}
	port, err := strconv.Atoi(address.Port())
	if err != nil {
		c.w.t.Fatal(err)
	}
	ssh := filepath.Join(c.dir, ".ssh")
	tunnel := sshtunnel.NewClient(address.Hostname(), port, filepath.Join(ssh, "id_ed25519"), filepath.Join(ssh, "known_hosts"))
	if err := tunnel.ConnectWithKey(c.w.t.Context()); err != nil {
		c.w.t.Fatalf("connect to %s: %v", node, err)
	}
	c.w.t.Cleanup(func() { _ = tunnel.Close() })
	const authority = "signer.aplane.invalid:80"
	overTunnel := sshtunnel.NewHTTPTransport(tunnel, authority)
	c.w.t.Cleanup(overTunnel.CloseIdleConnections)
	client := signerclient.NewSignerClient("http://" + authority)
	client.Client = &http.Client{Transport: overTunnel}
	return client
}

// script runs commands in an apshell of their own, which fails at the first
// that does.
func (c *spendingClient) script(commands ...string) (string, error) {
	c.w.t.Helper()
	file := filepath.Join(c.dir, "commands.ap")
	if err := os.WriteFile(file, []byte(strings.Join(commands, "\n")+"\n"), 0o600); err != nil {
		c.w.t.Fatal(err)
	}
	return c.apshell.Run("-script", file)
}

// run is script for commands that must succeed.
func (c *spendingClient) run(commands ...string) string {
	c.w.t.Helper()
	output, err := c.script(commands...)
	if err != nil {
		c.w.t.Fatalf("apshell %q: %v", commands, err)
	}
	return output
}

// owns has the client close accounts to the funder when the test ends.
func (c *spendingClient) owns(accounts ...string) {
	for _, account := range accounts {
		c.w.atEnd(account, func() error {
			_, err := c.script("rekey refresh "+account, "close "+account+" to "+c.w.funder.GetAddress())
			return err
		})
	}
}

// ownsListed is owns for accounts whose program takes no close-out, and lists
// the funder as the address they may be rekeyed to. Such a rekey asks no
// cosigner.
func (c *spendingClient) ownsListed(accounts ...string) {
	for _, account := range accounts {
		c.w.atEnd(account, func() error {
			if _, err := c.script("rekey " + account + " to " + c.w.funder.GetAddress()); err != nil {
				return err
			}
			return c.w.closeSigned(account, func(txn types.Transaction) (string, []byte, error) {
				return c.w.funder.PrepareAndSignTransaction(txn, uint64(txn.Fee))
			})
		})
	}
}

// atEnd has home send all that account holds to the funder when the test
// ends.
func (w *deployWorld) atEnd(account string, home func() error) {
	w.t.Cleanup(func() {
		if w.balance(account) == 0 {
			return
		}
		if err := home(); err != nil || w.balance(account) != 0 {
			w.t.Errorf("%s is not closed to the funder: %v", account, err)
		}
	})
}

// closeSigned closes account to the funder with a transaction that sign, its
// present authorizer, signs.
func (w *deployWorld) closeSigned(account string, sign func(types.Transaction) (string, []byte, error)) error {
	home := w.funder.GetAddress()
	sp, err := w.chain.GetSuggestedParams()
	if err != nil {
		return err
	}
	txn, err := transaction.MakePaymentTxn(account, home, 0, nil, home, sp)
	if err != nil {
		return err
	}
	txid, signed, err := sign(txn)
	if err != nil {
		return err
	}
	if _, err := w.chain.Client.SendRawTransaction(signed).Do(context.Background()); err != nil {
		return err
	}
	return w.funder.WaitForConfirmation(txid)
}

// payment is a payment from a cosigned account whose cosigner holds one key.
type payment struct {
	from, to string
	amount   uint64
	cosigner string
}

func (p payment) command() string {
	return fmt.Sprintf("send %d.%06d algo from %s to %s", p.amount/1_000_000, p.amount%1_000_000, p.from, p.to)
}

// pays makes a payment in apshell, and requires that it is confirmed, that
// its signer and its cosigner each signed that very transaction for this
// client, and that no other node was asked.
func (c *spendingClient) pays(p payment) {
	w := c.w
	w.t.Helper()
	mark, before := w.signings(), w.balance(p.to)
	output := c.run(p.command())

	signed := w.signingsSince(mark)
	if len(signed) != 2 || len(signed[p.cosigner]) != 1 || len(signed[c.signer]) != 1 {
		w.t.Fatalf("the payment had %+v signed, want once by %s and once by %s", signed, c.signer, p.cosigner)
	}
	witness, base := signed[p.cosigner][0], signed[c.signer][0]
	c.requireSigning(witness, audit.AuditSignApproved, c.witness(p.cosigner), p)
	c.requireSigning(base, audit.AuditSignApproved, p.from, p)
	if witness.TxID == "" || witness.TxID != base.TxID || !strings.Contains(output, witness.TxID) {
		w.t.Fatalf("%s signed %s and %s %s, and apshell says\n%s", p.cosigner, witness.TxID, c.signer, base.TxID, output)
	}

	info, stxn, err := w.chain.Client.PendingTransactionInformation(witness.TxID).Do(context.Background())
	if err != nil || info.ConfirmedRound == 0 {
		w.t.Fatalf("payment %s is not confirmed: %+v, %v", witness.TxID, info, err)
	}
	if txn := stxn.Txn; txn.Sender.String() != p.from || txn.Receiver.String() != p.to || uint64(txn.Amount) != p.amount {
		w.t.Fatalf("%s is %+v, want %+v", witness.TxID, txn, p)
	}
	if got := w.balance(p.to); got != before+p.amount {
		w.t.Fatalf("%s holds %d after %d came on top of %d", p.to, got, p.amount, before)
	}
}

// refused makes a payment in apshell that its cosigner must refuse for rule, and
// requires that nothing of it reached the chain, though the signer signed it.
func (c *spendingClient) refused(p payment, rule string) {
	w := c.w
	w.t.Helper()
	mark := w.signings()
	from, to := w.balance(p.from), w.balance(p.to)
	output, err := c.script(p.command())
	if err == nil || !strings.Contains(output, rule) {
		w.t.Fatalf("apshell says of a payment %s refuses for %s: %v\n%s", p.cosigner, rule, err, output)
	}
	signed := w.signingsSince(mark)
	if len(signed) != 2 || len(signed[p.cosigner]) != 1 || len(signed[c.signer]) != 1 || signed[p.cosigner][0].PolicyRuleID != rule {
		w.t.Fatalf("the nodes recorded %+v, want one signature of %s and one refusal of %s for %s", signed, c.signer, p.cosigner, rule)
	}
	c.requireSigning(signed[p.cosigner][0], audit.AuditSignRejected, c.witness(p.cosigner), p)
	base := signed[c.signer][0]
	c.requireSigning(base, audit.AuditSignApproved, p.from, p)
	// algod knows nothing of the transaction the signer signed.
	if info, _, err := w.chain.Client.PendingTransactionInformation(base.TxID).Do(context.Background()); err == nil || !strings.Contains(err.Error(), "404") {
		w.t.Fatalf("algod knows the refused payment %s: %+v, %v", base.TxID, info, err)
	}
	if gotFrom, gotTo := w.balance(p.from), w.balance(p.to); gotFrom != from || gotTo != to {
		w.t.Fatalf("the balances moved from %d and %d to %d and %d", from, to, gotFrom, gotTo)
	}
}

func (c *spendingClient) genesisHash() string {
	if c.genesis == "" {
		return c.w.chain.GenesisHash
	}
	return c.genesis
}

// freeze has the client's signer plan a payment, and returns the group it
// and the cosigner are to sign. The signer plans what it would not sign.
func (c *spendingClient) freeze(p payment) []string {
	c.w.t.Helper()
	sp, err := c.w.chain.GetSuggestedParams()
	if err == nil {
		sp.GenesisHash, err = base64.StdEncoding.DecodeString(c.genesisHash())
	}
	if err != nil {
		c.w.t.Fatal(err)
	}
	// The hash alone says which chain a transaction is of.
	sp.GenesisID = ""
	plan, err := c.clients[c.signer].RequestGroupPlanWithContext(c.w.t.Context(), []signerapi.SignRequest{{AuthAddress: p.from, TxnBytesHex: mustUnsignedPaymentTxnHex(c.w.t, sp, p.from, p.to, p.amount, "")}})
	if err != nil || len(plan.Transactions) == 0 {
		c.w.t.Fatalf("plan %+v = %+v, %v", p, plan, err)
	}
	return plan.Transactions
}

// alone asks one node for its signature on the first transaction of a frozen
// group from account: the signer with the account's key, and a cosigner with
// its one key.
func (c *spendingClient) alone(node string, group []string, account string) (signerapi.Component, error) {
	c.w.t.Helper()
	target := signerapi.ComponentTarget{Kind: signerapi.ComponentTargetKindBase, AuthAddress: account}
	if node != c.signer {
		target = signerapi.ComponentTarget{Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: c.witness(node)}
	}
	request := signerapi.ComponentRequest{GroupBytesHex: group, Targets: []signerapi.ComponentTarget{target}}
	for i := range group[1:] {
		request.DummyPositions = append(request.DummyPositions, signerapi.ComponentDummyPosition{TargetIndex: i + 1})
	}
	answer, err := c.clients[node].RequestComponentsWithContext(c.w.t.Context(), request)
	if err != nil {
		return signerapi.Component{}, err
	}
	return answer.Components[0], nil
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

// requireSigning requires that an audit entry is this client's request to
// have key sign a transaction of the payment's sender, and how it went.
func (c *spendingClient) requireSigning(entry audit.AuditEntry, event audit.AuditEventType, key string, p payment) {
	c.w.t.Helper()
	sender := entry.TxnSender
	if sender == "" {
		sender = entry.TxnAuth
	}
	if entry.Event != event || entry.TxnAuth != key || sender != p.from || entry.RequesterPrincipal != c.principal {
		c.w.t.Fatalf("audit entry %+v, want %s of %s with key %s for %s", entry, event, p.from, key, c.principal)
	}
}

// signings counts what each node has recorded of signing so far.
func (w *deployWorld) signings() map[string]int {
	w.t.Helper()
	mark := map[string]int{}
	for name := range w.nodes {
		mark[name] = len(w.signingsOf(name))
	}
	return mark
}

// signingsSince is what nodes recorded after mark, without those that
// recorded nothing.
func (w *deployWorld) signingsSince(mark map[string]int) map[string][]audit.AuditEntry {
	w.t.Helper()
	since := map[string][]audit.AuditEntry{}
	for name := range w.nodes {
		if entries := w.signingsOf(name)[mark[name]:]; len(entries) > 0 {
			since[name] = entries
		}
	}
	return since
}

// signingsOf reads what a node's audit log says it signed, refused to sign
// and failed to sign. The node writes an entry before it answers.
func (w *deployWorld) signingsOf(node string) []audit.AuditEntry {
	w.t.Helper()
	file, err := os.Open(filepath.Join(w.nodes[node].dataDir, "audit.log"))
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var entries []audit.AuditEntry
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var entry audit.AuditEntry
		if err := json.Unmarshal(lines.Bytes(), &entry); err != nil {
			w.t.Fatalf("%s's audit log: %v", node, err)
		}
		switch entry.Event {
		case audit.AuditSignApproved, audit.AuditSignRejected, audit.AuditSignFailed:
			entries = append(entries, entry)
		}
	}
	if err := lines.Err(); err != nil {
		w.t.Fatal(err)
	}
	return entries
}

func (w *deployWorld) balance(account string) uint64 {
	w.t.Helper()
	amount, err := w.chain.GetAccountInfo(account)
	if err != nil {
		w.t.Fatal(err)
	}
	return amount
}

// fund sends each account an amount to spend from.
func (w *deployWorld) fund(amount uint64, accounts ...string) {
	w.t.Helper()
	for _, account := range accounts {
		if err := w.funder.FundMicroAlgosAndWait(account, amount); err != nil {
			w.t.Fatal(err)
		}
	}
}

// key is the selector of the key node holds under label.
func (c *spendingClient) key(node, label string) string {
	c.w.t.Helper()
	keys, err := c.clients[node].GetKeysWithContext(c.w.t.Context())
	if err != nil {
		c.w.t.Fatal(err)
	}
	for _, key := range keys.Keys {
		if key.Label == label {
			return key.Address
		}
	}
	c.w.t.Fatalf("%s holds no key %s", node, label)
	return ""
}

// witness is the one key a cosigner holds.
func (c *spendingClient) witness(cosigner string) string {
	c.w.t.Helper()
	keys, err := c.clients[cosigner].GetKeysWithContext(c.w.t.Context())
	if err != nil || len(keys.Keys) != 1 {
		c.w.t.Fatalf("%s's keys = %+v, %v; want one", cosigner, keys, err)
	}
	return keys.Keys[0].Address
}
