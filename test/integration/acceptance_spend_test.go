// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package integration_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/signerapp/audit"
	"github.com/aplane-algo/aplane/internal/signerclient"
	"github.com/aplane-algo/aplane/pkg/signerapi"
	"github.com/aplane-algo/aplane/test/integration/harness"
)

// spendingClient is a client of one signer and of cosigners, with an SSH key
// and an apshell data directory of its own.
type spendingClient struct {
	w         *planWorld
	signer    string
	principal string
	dir       string
	apshell   *harness.ApshellHarness
	// clients connect to the same nodes with the same key, to ask one node
	// for its signature without the others.
	clients map[string]*signerclient.Client
}

// newSpendingClient sets an apshell up as a person does, with enroll at the
// signer and endpoints add for each cosigner, and has the nodes' operators
// approve its key.
func (w *planWorld) newSpendingClient(signer string, cosigners ...string) *spendingClient {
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
	fingerprint := mustClientKeyFingerprint(w.t, filepath.Join(ssh, "id_ed25519.pub"))
	c.principal = "client:" + fingerprint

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
		approved := approveEnrollmentViaIPC(w.t, ipc, fingerprint, "client", "", "")
		ipc.Close()
		if !approved.Success {
			w.t.Fatalf("approve the spender at %s: %+v", node, approved)
		}
		c.clients[node] = w.connect(node, ssh)
		if node != signer {
			if output := c.run(add); !strings.Contains(output, "Connection "+node+" ready") {
				w.t.Fatalf("%s is not ready:\n%s", node, output)
			}
		}
	}
	return c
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
func (w *planWorld) atEnd(account string, home func() error) {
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
func (w *planWorld) closeSigned(account string, sign func(types.Transaction) (string, []byte, error)) error {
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

// payment is a payment from a cosigned account whose witness is cosigner's
// key ops.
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
	c.requireSigning(witness, audit.AuditSignApproved, w.heldSelector(p.cosigner, "ops"), p)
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

// refused makes a payment in apshell that node by must refuse for rule, and
// requires that nothing of it reached the chain. Asked alone by the same
// client, by refuses it again and the payment's other node signs it: by's
// policy is all that stands in its way.
func (c *spendingClient) refused(p payment, by, rule string) {
	w := c.w
	w.t.Helper()
	other, refusingKey := p.cosigner, p.from
	if by == p.cosigner {
		other, refusingKey = c.signer, w.heldSelector(by, "ops")
	}
	mark := w.signings()
	from, to := w.balance(p.from), w.balance(p.to)
	output, err := c.script(p.command())
	if err == nil || !strings.Contains(output, rule) {
		w.t.Fatalf("apshell says of a payment %s refuses for %s: %v\n%s", by, rule, err, output)
	}

	// The signer is asked first: what it refuses no cosigner hears of, and
	// what a cosigner refuses it has signed.
	signed := w.signingsSince(mark)
	if len(signed[by]) != 1 {
		w.t.Fatalf("%s recorded %+v, want one refusal", by, signed[by])
	}
	c.requireSigning(signed[by][0], audit.AuditSignRejected, refusingKey, p)
	if got := signed[by][0].PolicyRuleID; got != rule {
		w.t.Fatalf("%s refused for %q, want %q", by, got, rule)
	}
	delete(signed, by)
	if by == p.cosigner {
		if len(signed[c.signer]) != 1 {
			w.t.Fatalf("%s recorded %+v, want one signature", c.signer, signed[c.signer])
		}
		base := signed[c.signer][0]
		c.requireSigning(base, audit.AuditSignApproved, p.from, p)
		delete(signed, c.signer)
		// algod knows nothing of the transaction the signer signed.
		if info, _, err := w.chain.Client.PendingTransactionInformation(base.TxID).Do(context.Background()); err == nil || !strings.Contains(err.Error(), "404") {
			w.t.Fatalf("algod knows the refused payment %s: %+v, %v", base.TxID, info, err)
		}
	}
	if len(signed) != 0 {
		w.t.Fatalf("nodes that had no part in it recorded %+v", signed)
	}
	if waiting, _, err := w.chain.Client.PendingTransactionsByAddress(p.from).Do(context.Background()); err != nil || waiting != 0 {
		w.t.Fatalf("%d transactions of %s wait at algod, %v", waiting, p.from, err)
	}
	if gotFrom, gotTo := w.balance(p.from), w.balance(p.to); gotFrom != from || gotTo != to {
		w.t.Fatalf("the balances moved from %d and %d to %d and %d", from, to, gotFrom, gotTo)
	}

	group := c.freeze(p)
	mark = w.signings()
	var denied *signerclient.HTTPStatusError
	if _, err := c.alone(by, group, p.from); !errors.As(err, &denied) || denied.StatusCode != http.StatusForbidden {
		w.t.Fatalf("%s, asked alone, says %v, want it refused", by, err)
	}
	if signed := w.signingsSince(mark); len(signed[by]) != 1 || signed[by][0].PolicyRuleID != rule {
		w.t.Fatalf("%s, asked alone, recorded %+v, want %s", by, signed, rule)
	}
	if _, err := c.alone(other, group, p.from); err != nil {
		w.t.Fatalf("%s alone does not allow the payment either: %v", other, err)
	}
}

// freeze has the client's signer plan a payment, and returns the group it
// and the cosigner are to sign. The signer plans what it would not sign.
func (c *spendingClient) freeze(p payment) []string {
	c.w.t.Helper()
	sp, err := c.w.chain.GetSuggestedParams()
	if err != nil {
		c.w.t.Fatal(err)
	}
	plan, err := c.clients[c.signer].RequestGroupPlanWithContext(c.w.t.Context(), []signerapi.SignRequest{{AuthAddress: p.from, TxnBytesHex: mustUnsignedPaymentTxnHex(c.w.t, sp, p.from, p.to, p.amount, "")}})
	if err != nil || len(plan.Transactions) == 0 {
		c.w.t.Fatalf("plan %+v = %+v, %v", p, plan, err)
	}
	return plan.Transactions
}

// alone asks one node for its signature on the first transaction of a frozen
// group from account: the signer with the account's key, and a cosigner with
// its key ops.
func (c *spendingClient) alone(node string, group []string, account string) (signerapi.Component, error) {
	c.w.t.Helper()
	target := signerapi.ComponentTarget{Kind: signerapi.ComponentTargetKindBase, AuthAddress: account}
	if node != c.signer {
		target = signerapi.ComponentTarget{Kind: signerapi.ComponentTargetKindCosigner, ComponentKey: c.w.heldSelector(node, "ops")}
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
func (w *planWorld) signings() map[string]int {
	w.t.Helper()
	mark := map[string]int{}
	for name := range w.nodes {
		mark[name] = len(w.signingsOf(name))
	}
	return mark
}

// signingsSince is what nodes recorded after mark, without those that
// recorded nothing.
func (w *planWorld) signingsSince(mark map[string]int) map[string][]audit.AuditEntry {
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
func (w *planWorld) signingsOf(node string) []audit.AuditEntry {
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

func (w *planWorld) balance(account string) uint64 {
	w.t.Helper()
	amount, err := w.chain.GetAccountInfo(account)
	if err != nil {
		w.t.Fatal(err)
	}
	return amount
}

// fund sends each account an amount to spend from.
func (w *planWorld) fund(amount uint64, accounts ...string) {
	w.t.Helper()
	for _, account := range accounts {
		if err := w.funder.FundMicroAlgosAndWait(account, amount); err != nil {
			w.t.Fatal(err)
		}
	}
}
