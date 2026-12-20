// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// rekey is a declared rekey. apagent never signs one: the op says what the
// account's holder does, and what stands in the way.
func (p *planner) rekey(i int) *Op {
	rekey := p.bundle.Rekeys[i]
	op := &Op{ID: "rekey:" + rekey.Network + "/" + rekey.Account, Node: rekey.To.Node, Kind: OpRekey}
	p.ops[op.ID] = op
	if !p.nodeBlocked(op, rekey.To.Node) {
		p.evalRekey(op, i)
	}
	return op
}

// keyFacts are what decide whether a key may be a rekey's target or
// account: from /keys once it exists, from /keytypes before. known is false
// when neither lists it.
func (p *planner) keyFacts(id deployment.KeyID) (validTarget, rotating, known bool) {
	if row, ok := p.heldKey(id); ok {
		return row.ValidRekeyTarget, row.SigningFlow == signerapi.SigningFlowRotating1, true
	}
	view := p.views[id.Node]
	if view == nil {
		return false, false, false
	}
	key, _ := p.bundle.Key(id)
	info, ok := view.keyTypes[key.KeyType]
	return info.ValidRekeyTarget, info.SigningFlow == signerapi.SigningFlowRotating1, ok
}

// knownAddress is a declared key's address as the file pins it, or as the
// agent's one key under its label has it, before its generation is matched.
// It is empty when neither gives one.
func (p *planner) knownAddress(id deployment.KeyID) string {
	if key, _ := p.bundle.Key(id); key.ExpectedSelector != "" {
		return key.ExpectedSelector
	}
	if view := p.views[id.Node]; view != nil {
		if held := view.labelled(id.Label); len(held) == 1 && held[0].GeneratedBy == p.principal {
			return held[0].Address
		}
	}
	return ""
}

// rekeyAccount is a rekeyed account as the deployment and its nodes know it,
// however the file writes it.
type rekeyAccount struct {
	// address is empty while it is not known.
	address string
	// node holds the account's key, or will: empty when no node read does.
	node string
	// declared is the account's declared key, if it has one.
	declared *deployment.KeyID
	// held is the key's row in /keys, nil until it exists and, for a
	// declared key, is matched.
	held *signerapi.KeyInfo
}

// rekeyAccount finds the account a rekey names. An address that is a
// declared key's, held under its label or pinned in the file, is that key,
// and one any node holds is the node's key: either way it gets the checks a
// reference does.
func (p *planner) rekeyAccount(rekey deployment.Rekey) rekeyAccount {
	if rekey.AccountKey != nil {
		return p.declaredAccount(*rekey.AccountKey)
	}
	account := rekeyAccount{address: rekey.Account}
	for _, node := range p.bundle.Nodes {
		if p.views[node.Name] == nil {
			continue
		}
		for _, row := range p.views[node.Name].keys {
			if row.Address != rekey.Account {
				continue
			}
			id := deployment.KeyID{Node: node.Name, Label: row.Label}
			if _, declared := p.bundle.Key(id); declared {
				return p.declaredAccount(id)
			}
			account.node, account.held = node.Name, &row
		}
	}
	for _, key := range p.bundle.Keys {
		if key.ExpectedSelector == rekey.Account {
			return p.declaredAccount(key.ID)
		}
	}
	return account
}

func (p *planner) declaredAccount(id deployment.KeyID) rekeyAccount {
	account := rekeyAccount{address: p.knownAddress(id), node: id.Node, declared: &id}
	if row, ok := p.heldKey(id); ok {
		account.held = &row
	}
	return account
}

// rotating reports that the account is a rotating one: from its key, or
// before that exists from its key type.
func (p *planner) rotating(account rekeyAccount) bool {
	if account.held != nil {
		return account.held.SigningFlow == signerapi.SigningFlowRotating1
	}
	if account.declared == nil {
		return false
	}
	_, rotating, _ := p.keyFacts(*account.declared)
	return rotating
}

// rekeyAliased settles rekey i when the addresses known so far break a rule
// the file's parser checks by name: an account given by address may be a
// declared key. The rules are that no account is rekeyed to itself or twice
// on a network, and that no target is rekeyed.
func (p *planner) rekeyAliased(op *Op, i int, account string) bool {
	rekey := p.bundle.Rekeys[i]
	target := p.knownAddress(rekey.To)
	for j, other := range p.bundle.Rekeys {
		address := p.rekeyAccount(other).address
		switch {
		case other.Network != rekey.Network || address == "":
		case address == target && i == j:
			op.set(StatusConflict, CodeRekeySelf, "%s is %s's own address", rekey.Account, rekey.To)
			return true
		case address == target:
			op.set(StatusConflict, CodeRekeyChain, "%s is itself rekeyed on %s, as %s: Algorand follows no chain of rekeys", rekey.To, rekey.Network, other.Account)
			return true
		case address == account && i != j:
			op.set(StatusConflict, CodeRekeyTwice, "%s and %s are one account: it has one authorizer at a time on %s", rekey.Account, other.Account, rekey.Network)
			return true
		}
	}
	return false
}

func (p *planner) evalRekey(op *Op, i int) {
	rekey := p.bundle.Rekeys[i]
	// A target or account that can never take part is known before any
	// key exists, and one that is the same as another as soon as its address
	// is, so a conflict stops apply before its first write.
	if valid, rotating, known := p.keyFacts(rekey.To); known && (!valid || rotating) {
		op.set(StatusConflict, CodeRekeyTargetNotValid, "%s is no valid rekey target: its key type says so, or it is rotating", rekey.To)
		return
	}
	account := p.rekeyAccount(rekey)
	if p.rotating(account) {
		op.set(StatusConflict, CodeRekeyAccountRotating, "%s is a rotating account, which rekeys itself on every spend", rekey.Account)
		return
	}
	if p.rekeyAliased(op, i, account.address) {
		return
	}
	target := p.gen(rekey.To)
	deps := []*Op{target, p.ops["pol:"+rekey.To.Node]}
	if account.declared != nil {
		deps = append(deps, p.gen(*account.declared))
	}
	if account.node != "" {
		deps = append(deps, p.ops["pol:"+account.node])
	}
	if !waitOn(op, deps...) {
		op.set(StatusWaiting, CodeDependency, "waits for %s", strings.Join(op.DependsOn, ", "))
		return
	}
	if _, ok := contextNetwork(p.views[rekey.To.Node].context, rekey.Network); !ok {
		op.set(StatusBlocked, CodeNetworkUnknown, "%s maps no network %s; its operator adds the mapping", rekey.To.Node, rekey.Network)
		return
	}
	p.recoveryWarnings(op, rekey, account.address, target.Selector)
	if account.node == "" {
		p.unresolved(op.ID, UnresolvedPolicyUnreadable, p.unknownAccount(rekey.Account))
		op.set(StatusWaiting, CodeRekeyPending, "whoever authorizes %s rekeys it to %s (%s); no chain read yet", rekey.Account, target.Selector, rekey.To)
		op.Unverified = true
		return
	}
	if account.node != rekey.To.Node {
		p.warn(op.ID, WarningRekeyCrossNode, fmt.Sprintf("%s's signer is on %s and %s on %s: %s sees a foreign target, and spenders must connect to %s afterwards",
			rekey.Account, account.node, rekey.To, rekey.To.Node, account.node, rekey.To.Node))
	}
	if p.rekeyRefused(op, rekey, account, target.Selector) {
		return
	}
	op.set(StatusWaiting, CodeRekeyPending, "%s's holder rekeys it to %s (%s), signed by its own key on %s (assumed: no chain read yet); %s",
		rekey.Account, target.Selector, rekey.To, account.node, op.Review)
	op.Unverified = true
}

// unknownAccount says why a rekeyed address's policy was not tried: no node
// holds it, or one that may was not read.
func (p *planner) unknownAccount(account string) string {
	var unread []string
	for _, node := range p.bundle.Nodes {
		if p.views[node.Name] == nil {
			unread = append(unread, node.Name)
		}
	}
	if unread != nil {
		return fmt.Sprintf("%s was not read, so whether it holds %s is not known, and the account's policy was not tried", strings.Join(unread, ", "), account)
	}
	return account + " is neither a declared key nor held by any node of the deployment, so its signer's policy was not tried"
}

// rekeyRefused tries the rekey against what would sign it, assumed to be the
// account's own key: its governing document, and its program when it is a
// host. It settles op and reports true when either refuses it.
func (p *planner) rekeyRefused(op *Op, rekey deployment.Rekey, account rekeyAccount, target string) bool {
	host := account.held.Host
	var list []string
	if account.declared != nil {
		list = p.rekeyList(*account.declared)
	} else if host != nil && host.RekeyList != nil {
		p.unresolved(op.ID, UnresolvedPolicyUnreadable, fmt.Sprintf("%s holds %s with a rekey-to list that it does not show and no declared key gives, so neither its policy nor its program was tried",
			account.node, rekey.Account))
		op.Review = "its policy was not tried"
		return false
	}
	result, err := p.try(p.views[account.node], account.address, policyauthor.TryTxn{
		Network: rekey.Network, Sender: account.address, Receiver: account.address, RekeyTo: target,
		RekeyTargetHeld: account.node == rekey.To.Node || slices.Contains(list, target),
	})
	switch {
	case err != nil:
		p.unresolved(op.ID, UnresolvedPolicyUnreadable, fmt.Sprintf("%s's policy could not be tried: %v", rekey.Account, err))
		op.Review = "its policy was not tried"
	case result.Outcome == policyeval.Reject:
		op.set(StatusBlocked, CodeRekeyRefusedByPolicy, "%s's policy on %s refuses the rekey (rule %s)", rekey.Account, account.node, ruleOf(result))
		return true
	case result.Outcome == policyeval.Default:
		op.Review = fmt.Sprintf("%s's policy leaves it to the operator default", account.node)
	default:
		op.Review = fmt.Sprintf("%s's policy: %s", account.node, result.OutcomeWord())
		if result.RuleID != "" {
			op.Review += " (" + result.RuleID + ")"
		}
	}
	if host != nil && host.Rekey == boundary.RekeyRefused && (host.RekeyList == nil || !slices.Contains(list, target)) {
		op.set(StatusBlocked, CodeRekeyRefusedByProgram, "%s's program refuses a rekey to %s: it allows no rekey, or only to its listed addresses", rekey.Account, rekey.To)
		return true
	}
	return false
}

// ruleOf is the rule that decided a try: a rejection names its first
// violation's.
func ruleOf(result policyauthor.TryResult) string {
	if result.RuleID == "" && len(result.Violations) > 0 {
		return result.Violations[0].RuleID
	}
	return result.RuleID
}

// rekeyList is a matched key's rekey-to list, expanded: every key its
// parameters name exists. A program without a list has none, whatever its
// template calls a parameter.
func (p *planner) rekeyList(id deployment.KeyID) []string {
	if held, ok := p.heldKey(id); !ok || held.Host == nil || held.Host.RekeyList == nil {
		return nil
	}
	key, _ := p.bundle.Key(id)
	info := p.views[id.Node].keyTypes[key.KeyType]
	params, _, _ := p.bundle.Parameters(id, addressParameter(info), p.resolve)
	if params[boundary.ParameterRekeyTo] == "" {
		return nil
	}
	return strings.Split(params[boundary.ParameterRekeyTo], ",")
}

// try asks what the document governing selector on a node decides for txn.
func (p *planner) try(view *nodeView, selector string, txn policyauthor.TryTxn) (policyauthor.TryResult, error) {
	doc := view.keyDocs[selector]
	if doc == nil {
		return policyauthor.TryResult{}, errors.New("this agent did not generate the key, and a node shows an agent no other key's policy")
	}
	if view.policyContext == nil {
		return policyauthor.TryResult{}, errors.New(view.contextSkew)
	}
	networks, err := policyauthor.LiveNodeContext(view.policyContext).Networks(time.Now())
	if err != nil {
		return policyauthor.TryResult{}, err
	}
	return policyauthor.Try(policyauthor.ParseBytes(selector, []byte(doc.Document)), txn, networks)
}

// recoveryWarnings warns when the target's own policy refuses a rekey to an
// address on its rekey-to list: recovery through this node would need a
// policy change first.
func (p *planner) recoveryWarnings(op *Op, rekey deployment.Rekey, account, target string) {
	view := p.views[rekey.To.Node]
	for _, entry := range p.rekeyList(rekey.To) {
		result, err := p.try(view, target, policyauthor.TryTxn{
			Network: rekey.Network, Sender: account, Receiver: account, RekeyTo: entry, RekeyTargetHeld: true,
		})
		if err == nil && result.Outcome == policyeval.Reject {
			p.warn(op.ID, WarningRecoveryRekeyRefused, fmt.Sprintf("%s's policy refuses a rekey to %s, on its own rekey-to list (rule %s): recovery through %s needs a policy change first",
				rekey.To, entry, ruleOf(result), rekey.To.Node))
		}
	}
}
