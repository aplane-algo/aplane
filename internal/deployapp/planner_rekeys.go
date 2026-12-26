// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policycontext"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
	"github.com/aplane-algo/aplane/internal/termsafe"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// rekeys computes the declared rekeys. Nothing here signs one: each op says
// what the account's holder does, and what stands in the way. It returns the
// ops' IDs.
func (p *planner) rekeys() []string {
	ids := make([]string, len(p.bundle.Rekeys))
	var ready []readyRekey
	for i, rekey := range p.bundle.Rekeys {
		op := &Op{ID: rekeyOpID(rekey), Node: rekey.To.Node, Kind: OpRekey, Network: rekey.Network}
		ids[i], p.ops[op.ID] = op.ID, op
		if p.nodeBlocked(op, rekey.To.Node) {
			continue
		}
		if r, ok := p.prepareRekey(op, i); ok {
			ready = append(ready, r)
		}
	}
	if p.run != nil {
		for _, r := range ready {
			r.op.set(StatusWaiting, CodeAuthorizerUnread, "apply does not read who authorizes %s on %s: deploy status does", r.rekey.Account.Ref(), r.rekey.Network)
		}
		return ids
	}
	p.readAuthorizers(ready)
	for _, r := range ready {
		if r.op.Authorizer != nil {
			p.evalRekey(r)
		}
	}
	return ids
}

func rekeyOpID(rekey deployment.Rekey) string {
	return "rekey:" + rekey.Network + "/" + rekey.Account.Ref()
}

// readyRekey is a rekey that only the chain is left to say about: who
// authorizes account now, the target or another.
type readyRekey struct {
	op      *Op
	rekey   deployment.Rekey
	account string
	target  string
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

// knownAddress is a declared key's address as the one key under its label has
// it, before its generation is matched, and empty when there is none.
func (p *planner) knownAddress(id deployment.KeyID) string {
	if view := p.views[id.Node]; view != nil {
		if held := view.labelled(id.Label); len(held) == 1 {
			return held[0].Address
		}
	}
	return ""
}

// keyholding is what the deployment and its nodes know of the key with an
// address.
type keyholding struct {
	address string
	// nodes hold the key: none when no node read does, and
	// several when each holds a key with this address that the file does not
	// declare.
	nodes []string
	// declared is the key's name in the file, if it has one.
	declared *deployment.KeyID
	// held is the key's row in /keys, nil until a declared key is matched.
	held *signerapi.KeyInfo
}

// keyAt finds the key with an address, or with a Witness Key ID.
func (p *planner) keyAt(address string) keyholding {
	found := keyholding{address: address}
	for _, node := range p.bundle.Nodes {
		if p.views[node.Name] == nil {
			continue
		}
		for _, row := range p.views[node.Name].keys {
			if row.Address != address {
				continue
			}
			id := deployment.KeyID{Node: node.Name, Label: row.Label}
			if _, inFile := p.bundle.Key(id); inFile {
				declared := keyholding{address: address, nodes: []string{node.Name}, declared: &id}
				if _, matched := p.heldKey(id); matched {
					declared.held = &row
				}
				return declared
			}
			if !slices.Contains(found.nodes, node.Name) {
				found.nodes = append(found.nodes, node.Name)
			}
			found.held = &row
		}
	}
	return found
}

// prepareRekey settles what needs no chain read of rekey i: its conflicts, what
// it waits for, and the network. It returns the rekey when nothing of that
// stands in its way.
func (p *planner) prepareRekey(op *Op, i int) (readyRekey, bool) {
	rekey := p.bundle.Rekeys[i]
	// A target or account that can never take part is known before any key
	// exists, so a conflict stops apply before its first write.
	if valid, rotating, known := p.keyFacts(rekey.To); known && (!valid || rotating) {
		op.set(StatusConflict, CodeRekeyTargetNotValid, "%s is no valid rekey target: its key type says so, or it is rotating", rekey.To)
		return readyRekey{}, false
	}
	if _, rotating, _ := p.keyFacts(rekey.Account); rotating {
		op.set(StatusConflict, CodeRekeyAccountRotating, "%s is a rotating account, which rekeys itself on every spend", rekey.Account.Ref())
		return readyRekey{}, false
	}
	target, account := p.gen(rekey.To), p.gen(rekey.Account)
	if !waitOn(op, target, p.ops["pol:"+rekey.To.Node], account, p.ops["pol:"+rekey.Account.Node]) {
		op.set(StatusWaiting, CodeDependency, "waits for %s", strings.Join(op.DependsOn, ", "))
		return readyRekey{}, false
	}
	if _, ok := contextNetwork(p.views[rekey.To.Node].context, rekey.Network); !ok {
		op.set(StatusBlocked, CodeNetworkUnknown, "%s maps no network %s; its operator adds the mapping", rekey.To.Node, rekey.Network)
		return readyRekey{}, false
	}
	return readyRekey{op: op, rekey: rekey, account: account.Selector, target: target.Selector}, true
}

// evalRekey settles a rekey whose account's authorizer was read. The account
// is rekeyed when its authorizer is the target; otherwise that authorizer is
// what would sign the rekey, so its policy and its program are asked.
func (p *planner) evalRekey(r readyRekey) {
	op, rekey, auth := r.op, r.rekey, r.op.Authorizer
	if auth.Address == r.target {
		op.set(StatusMatched, "", "%s's algod names %s as its authorizer, at round %d", op.Node, r.target, auth.Round)
		return
	}
	signer := p.keyAt(auth.Address)
	if auth.Address != r.account {
		if p.mayGoTo(r, auth.Address) {
			p.recoveredTo(r, signer)
			return
		}
		p.warnOtherAuthorizer(r)
	}
	var deps []*Op
	if signer.declared != nil {
		deps = append(deps, p.gen(*signer.declared))
	}
	for _, node := range signer.nodes {
		deps = append(deps, p.ops["pol:"+node])
	}
	if !waitOn(op, deps...) {
		op.set(StatusWaiting, CodeDependency, "waits for %s", strings.Join(op.DependsOn, ", "))
		return
	}
	if len(signer.nodes) != 1 {
		auth.Nodes = signer.nodes
		p.unresolved(op.ID, UnresolvedPolicyUnreadable, p.unknownSigner(signer))
		op.Review = "its signer's policy was not tried"
	} else {
		auth.Node, auth.Label = signer.nodes[0], nodeLabel(signer.held.Label)
		if auth.Node != rekey.To.Node {
			p.warn(op.ID, WarningRekeyCrossNode, fmt.Sprintf("%s's signer is on %s and %s on %s: %s sees a foreign target, and spenders must connect to %s afterwards",
				rekey.Account.Ref(), auth.Node, rekey.To, rekey.To.Node, auth.Node, rekey.To.Node))
		}
		if p.rekeyRefused(r, signer) {
			return
		}
	}
	op.finishable = auth.Address == r.account && auth.Node == op.Node
	op.set(StatusWaiting, CodeRekeyPending, "%s's holder rekeys it to %s (%s), signed by %s, as %s's algod says at round %d; %s",
		rekey.Account.Ref(), r.target, rekey.To, auth.describe(r.account), op.Node, auth.Round, op.Review)
}

// recoveredTo settles a rekey whose account left, as the file lets it, for
// signer's address.
func (p *planner) recoveredTo(r readyRekey, signer keyholding) {
	auth := r.op.Authorizer
	if len(signer.nodes) == 1 && signer.held != nil {
		auth.Node, auth.Label = signer.nodes[0], nodeLabel(signer.held.Label)
	}
	r.op.set(StatusMatched, CodeRecovered, "%s answers to %s, as %s's algod says at round %d. The file lets it be rekeyed there, so this is done: its own rules no longer apply. To bring it back, with that key: rekey %s to %s",
		r.rekey.Account.Ref(), auth.describe(r.account), r.op.Node, auth.Round, r.account, r.target)
}

// mayGoTo reports that the file names address as one that r's account may be
// rekeyed to, by the rules of the key it is to answer to, or of a declared key
// those let it go to.
func (p *planner) mayGoTo(r readyRekey, address string) bool {
	keys := []deployment.KeyID{r.rekey.To}
	for i := 0; i < len(keys); i++ {
		exits := func(to string) bool {
			return slices.Contains(p.rekeyList(keys[i]), to) || p.cosignerAllows(keys[i], r, to)
		}
		if exits(address) {
			return true
		}
		for _, key := range p.bundle.Keys {
			if selector, ok := p.resolve(key.ID); ok && !slices.Contains(keys, key.ID) && exits(selector) {
				keys = append(keys, key.ID)
			}
		}
	}
	return false
}

// cosignerAllows reports that the file has the cosigner of a declared key sign
// a rekey of r's account to address.
func (p *planner) cosignerAllows(id deployment.KeyID, r readyRekey, address string) bool {
	witness := p.bundle.Needs(id).Witness
	if witness == nil {
		return false
	}
	if key, _ := p.bundle.Key(*witness); key.Inherits() {
		return false
	}
	file, _ := p.plannedPolicy(*witness)
	return file.Document != nil && slices.ContainsFunc(file.Document.RekeyPolicy, func(rule policy.RekeyRuleV1) bool {
		return termNames(file.Document, rule.Sender, r.rekey.Network, r.account) &&
			slices.ContainsFunc(rule.Targets, func(target string) bool { return termNames(file.Document, target, r.rekey.Network, address) })
	})
}

// nodeLabel is a key's label, as a node lists it, to be shown: one that is no
// label is quoted and cut short, so that it cannot pass for more than one.
func nodeLabel(label string) string {
	if label == "" || keylabel.Valid(label) {
		return label
	}
	return termsafe.ResultLabel(label)
}

// describe names the key that signs for an account with this authorizer.
func (a *RekeyAuthorizer) describe(account string) string {
	name := "its authorizer " + a.Address
	if a.Address == account {
		name = "its own key"
	}
	switch {
	case a.Nodes != nil:
		return name + ", held on " + strings.Join(a.Nodes, " and ")
	case a.Node == "":
		return name + ", which no node of the deployment is known to hold"
	case a.Label == "":
		return name + ", on " + a.Node
	}
	return fmt.Sprintf("%s, %s on %s", name, a.Label, a.Node)
}

// warnOtherAuthorizer warns that an account answers to neither itself nor the
// target, nor an address the file lets it go to.
func (p *planner) warnOtherAuthorizer(r readyRekey) {
	auth := r.op.Authorizer.Address
	p.warn(r.op.ID, WarningRekeyFromOther, fmt.Sprintf("%s answers to %s, neither its own key nor %s: whoever holds that key signs the rekey. If the account left on purpose, leave it as it is",
		r.rekey.Account.Ref(), auth, r.rekey.To))
	// Whoever holds the authorizer's key has what the file still pays the
	// account.
	keys, files := p.bundle.Payers([]string{r.account, r.rekey.Account.Ref()})
	var payers []string
	var fixed string
	if len(keys) > 0 {
		names := make([]string, len(keys))
		for i, key := range keys {
			names[i] = key.String()
		}
		payers, fixed = append(payers, "the programs of "+strings.Join(names, ", ")), " A program cannot change."
	}
	if len(files) > 0 {
		payers = append(payers, "the policies in "+strings.Join(files, ", "))
	}
	if len(payers) > 0 {
		p.warn(r.op.ID, WarningStillPayable, fmt.Sprintf("%s is still named by %s, so accounts can still pay it, and whoever holds %s's key then has the money.%s",
			r.rekey.Account.Ref(), strings.Join(payers, " and "), auth, fixed))
	}
}

// unknownSigner says why the policy of a rekey's signer was not tried: several
// nodes hold the key and the file declares it on none, or no node holds it, or
// one that may was not read.
func (p *planner) unknownSigner(signer keyholding) string {
	if signer.nodes != nil {
		return fmt.Sprintf("%s each hold %s, and the file declares it on none of them, so which one signs is not known, and no policy was tried",
			strings.Join(signer.nodes, " and "), signer.address)
	}
	var unread []string
	for _, node := range p.bundle.Nodes {
		if p.views[node.Name] == nil {
			unread = append(unread, node.Name)
		}
	}
	if unread != nil {
		return fmt.Sprintf("%s was not read, so whether it holds %s is not known, and its policy was not tried", strings.Join(unread, ", "), signer.address)
	}
	return signer.address + " is neither a declared key nor held by any node of the deployment, so its policy was not tried"
}

// rekeyRefused tries the rekey against signer, the key that would sign it:
// its governing document, and its program when it is a host. It settles the op
// and reports true when either refuses it.
func (p *planner) rekeyRefused(r readyRekey, signer keyholding) bool {
	op, host := r.op, signer.held.Host
	var list []string
	if signer.declared != nil {
		list = p.rekeyList(*signer.declared)
	} else if host != nil && host.RekeyList != nil {
		p.unresolved(op.ID, UnresolvedPolicyUnreadable, fmt.Sprintf("%s holds %s with a rekey-to list that it does not show and no declared key gives, so neither its policy nor its program was tried",
			op.Authorizer.Node, signer.address))
		op.Review = "its policy was not tried"
		return false
	}
	result, err := p.trySigner(op.Authorizer.Node, signer, policyauthor.TryTxn{
		Network: r.rekey.Network, Sender: r.account, Receiver: r.account, RekeyTo: r.target,
		RekeyTargetHeld: op.Authorizer.Node == r.rekey.To.Node || slices.Contains(list, r.target),
	})
	switch {
	case err != nil:
		p.unresolved(op.ID, UnresolvedPolicyUnreadable, fmt.Sprintf("the policy of %s on %s could not be tried: %v", signer.address, op.Authorizer.Node, err))
		op.Review = "its policy was not tried"
	case result.Outcome == policyeval.Reject:
		op.set(StatusBlocked, CodeRekeyRefusedByPolicy, "the policy of %s on %s, which signs for %s, refuses the rekey (rule %s)", signer.address, op.Authorizer.Node, r.rekey.Account.Ref(), ruleOf(result))
		return true
	case result.Outcome == policyeval.Default:
		op.Review = fmt.Sprintf("%s's policy leaves it to the operator default", op.Authorizer.Node)
	default:
		op.Review = fmt.Sprintf("%s's policy: %s", op.Authorizer.Node, result.OutcomeWord())
		if result.RuleID != "" {
			op.Review += " (" + result.RuleID + ")"
		}
	}
	if host != nil && host.Rekey == boundary.RekeyRefused && (host.RekeyList == nil || !slices.Contains(list, r.target)) {
		op.set(StatusBlocked, CodeRekeyRefusedByProgram, "the program of %s, which signs for %s, refuses a rekey to %s: it allows no rekey, or only to its listed addresses", signer.address, r.rekey.Account.Ref(), r.rekey.To)
		return true
	}
	return false
}

// trySigner asks what the document governing signer, the key on node that signs
// for an account, decides for txn. That of a key the deployment does not name
// is read here: only the chain says that it matters.
func (p *planner) trySigner(node string, signer keyholding, txn policyauthor.TryTxn) (policyauthor.TryResult, error) {
	view := p.views[node]
	if view.keyDocs[signer.address] == nil {
		err := p.ask(node, func(ctx context.Context) (err error) {
			view.keyDocs[signer.address], err = p.clients[node].KeyPolicy(ctx, signer.address, view.context.SnapshotSHA256)
			return err
		})
		if err != nil {
			return policyauthor.TryResult{}, err
		}
	}
	return tryDocument(view, policyauthor.ParseBytes(signer.address, []byte(view.keyDocs[signer.address].Document)), txn)
}

// ruleOf is the rule that decided a try: a rejection names its first
// violation's.
func ruleOf(result policyauthor.TryResult) string {
	if result.RuleID == "" && len(result.Violations) > 0 {
		return result.Violations[0].RuleID
	}
	return result.RuleID
}

// rulesOf names every rule that refuses, once each.
func rulesOf(result policyauthor.TryResult) string {
	var rules []string
	for _, violation := range result.Violations {
		if !slices.Contains(rules, violation.RuleID) {
			rules = append(rules, violation.RuleID)
		}
	}
	return strings.Join(rules, ", ")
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
	return splitRekeyTo(params)
}

func splitRekeyTo(params map[string]string) []string {
	if params[boundary.ParameterRekeyTo] == "" {
		return nil
	}
	return strings.Split(params[boundary.ParameterRekeyTo], ",")
}

// tryDocument asks what a document decides for txn on a node's networks.
func tryDocument(view *nodeView, file *policyauthor.File, txn policyauthor.TryTxn) (policyauthor.TryResult, error) {
	if view.policyContext == nil {
		return policyauthor.TryResult{}, errors.New(view.contextSkew)
	}
	networks, err := policyauthor.LiveNodeContext(view.policyContext).Networks(time.Now())
	if err != nil {
		return policyauthor.TryResult{}, err
	}
	return policyauthor.Try(file, txn, networks)
}

// recoveryWarnings warns of each declared key whose program keeps a rekey-to
// list that is shut: an address on it that can be no rekey target, or a
// policy, as the file has it, that refuses the rekey to one. The account
// spends, but its way out is gone. It tries the accounts the key is to
// authorize, or for no rekey's target the key's own, and needs neither the key
// nor the policy to be in place. A node the plan cannot work on gets none.
func (p *planner) recoveryWarnings() {
	for _, id := range p.bundle.Order {
		var scratch Op
		if p.nodeBlocked(&scratch, id.Node) {
			continue
		}
		list := p.plannedRekeyList(id)
		var open []string
		for _, target := range list {
			if no, holders := p.noRekeyTarget(target); no {
				p.warn("gen:"+id.String(), WarningRecoveryRekeyRefused, p.noTargetDetail(id, target, holders))
				continue
			}
			open = append(open, target)
		}
		file, inherits := p.plannedPolicy(id)
		if open == nil || file.Document == nil || p.views[id.Node].policyContext == nil {
			continue
		}
		recovery := recoveryRekey{id: id, list: open, file: file, inherits: inherits}
		target := false
		for _, rekey := range p.bundle.Rekeys {
			if rekey.To != id {
				continue
			}
			target = true
			account, _ := p.plannedSelector(rekey.Account)
			p.tryRecovery(recovery, rekeyOpID(rekey), rekey.Account.Ref(), account, []string{rekey.Network})
		}
		if !target {
			account, _ := p.plannedSelector(id)
			p.tryRecovery(recovery, "gen:"+id.String(), id.Ref(), account, routedNetworks(file.Document, p.views[id.Node].policyContext))
		}
	}
}

// noRekeyTarget reports that an address is a key's, declared or held, that no
// account can be rekeyed to, and the nodes that hold that key or will.
func (p *planner) noRekeyTarget(address string) (bool, []string) {
	for _, key := range p.bundle.Keys {
		if selector, _ := p.plannedSelector(key.ID); selector == address {
			valid, rotating, known := p.keyFacts(key.ID)
			return known && (!valid || rotating), []string{key.ID.Node}
		}
	}
	account := p.keyAt(address)
	held := account.held
	return held != nil && (!held.ValidRekeyTarget || held.SigningFlow == signerapi.SigningFlowRotating1), account.nodes
}

// noTargetDetail says of target, on id's rekey-to list, that it can be no
// rekey target. Only a signer that holds the target refuses the rekey whatever
// the policy says, and the list is fixed once the key exists.
func (p *planner) noTargetDetail(id deployment.KeyID, target string, holders []string) string {
	detail := fmt.Sprintf("%s, on %s's own rekey-to list, can be no rekey target, as its key type says or because it rotates", p.plannedName(target), id)
	if slices.Contains(holders, id.Node) {
		detail += ": " + id.Node + " holds it, so its signer refuses that rekey before any policy"
	} else {
		detail += ": only a signer that holds it refuses that rekey before any policy, and " + id.Node + " does not, so its policy alone decides"
	}
	if _, held := p.heldKey(id); held {
		return detail + ". The list cannot change"
	}
	return detail + ". Correct the list before " + id.String() + " is generated: after that it cannot change"
}

// recoveryRekey is a declared key's way out: the addresses of its rekey-to
// list that can be targets, and the policy that governs it, the node default
// when it inherits.
type recoveryRekey struct {
	id       deployment.KeyID
	list     []string
	file     *policyauthor.File
	inherits bool
}

// tryRecovery warns, once for each reason, of the rekeys of account, which the
// file names name, to r's list that r's policy refuses on networks.
func (p *planner) tryRecovery(r recoveryRekey, subject, name, account string, networks []string) {
	p.noteRecovered(r, name, account, networks)
	type refusal struct{ targets, networks []string }
	refusals := map[string]*refusal{}
	var reasons []string
	add := func(list []string, item string) []string {
		if slices.Contains(list, item) {
			return list
		}
		return append(list, item)
	}
	for _, network := range networks {
		for _, target := range r.list {
			// At the lowest fee a network takes, so that a fee cap below it
			// counts as the refusal it is.
			result, err := tryDocument(p.views[r.id.Node], r.file, policyauthor.TryTxn{
				Network: network, Sender: account, Receiver: account, RekeyTo: target, RekeyTargetHeld: true, Fee: 1000,
			})
			if err != nil || result.Outcome != policyeval.Reject {
				continue
			}
			reason := rulesOf(result)
			if refusals[reason] == nil {
				refusals[reason] = &refusal{}
				reasons = append(reasons, reason)
			}
			refusals[reason].targets = add(refusals[reason].targets, p.plannedName(target))
			refusals[reason].networks = add(refusals[reason].networks, network)
		}
	}
	governs := r.id.String() + "'s policy"
	if r.inherits {
		governs = r.id.Node + "'s default policy, which " + r.id.String() + " follows,"
	}
	for _, reason := range reasons {
		targets, networks := strings.Join(refusals[reason].targets, ", "), strings.Join(refusals[reason].networks, ", ")
		detail := fmt.Sprintf("%s refuses to rekey %s to %s, on %s's own rekey-to list, on %s (rule %s): that way out is shut. It may be meant: ask the person before changing anything",
			governs, name, targets, r.id, networks, reason)
		if r.inherits {
			detail += fmt.Sprintf(", and to open it give %s a policy of its own, never a changed default, which every key that follows it would get", r.id)
		}
		if slices.Contains(strings.Split(reason, ", "), policy.TransferRoutingRouteMissRuleID) {
			detail += fmt.Sprintf(". A rekey is a payment of 0 ALGO from the account to itself, and no route takes it: it needs one with %s in sources, algo in assets and self in destinations", name)
			if name == r.id.Ref() {
				detail += fmt.Sprintf(". Or, if %s is to authorize another account, declare that rekey: this is then tried for that account", r.id)
			}
		}
		p.warn(subject, WarningRecoveryRekeyRefused, detail)
	}
}

// routedNetworks are the node's networks that a document is for: those its
// routes name when it rejects what takes none, since an account pays nobody on
// the others, and otherwise all.
func routedNetworks(doc *policy.PolicyV1, ctx *policycontext.Context) []string {
	all := slices.Sorted(maps.Keys(ctx.Networks()))
	if doc.OnNoRoute != policy.TransferOnNoRouteReject || len(doc.Routes) == 0 {
		return all
	}
	return slices.DeleteFunc(all, func(network string) bool {
		return !slices.ContainsFunc(doc.Routes, func(route policy.RouteV1) bool {
			return route.NetworkWildcard || slices.Contains(route.Networks, network)
		})
	})
}

// plannedSelector is a declared key's selector, or its placeholder while that
// is not known.
func (p *planner) plannedSelector(id deployment.KeyID) (string, bool) {
	if address := p.knownAddress(id); address != "" {
		return address, true
	}
	return p.bundle.Placeholder(id), true
}

// plannedName names a selector plannedSelector gave as the file does, so that
// no placeholder is shown, or else is the address itself.
func (p *planner) plannedName(selector string) string {
	for _, key := range p.bundle.Keys {
		if known, _ := p.plannedSelector(key.ID); known == selector {
			return key.ID.Ref()
		}
	}
	return selector
}

// plannedRekeyList is a declared key's rekey-to list, if its program has one
// or will.
func (p *planner) plannedRekeyList(id deployment.KeyID) []string {
	if p.views[id.Node] == nil {
		return nil
	}
	if _, held := p.heldKey(id); held {
		return p.rekeyList(id)
	}
	key, _ := p.bundle.Key(id)
	info := p.views[id.Node].keyTypes[key.KeyType]
	params, _, _ := p.bundle.Parameters(id, addressParameter(info), p.plannedSelector)
	authority := params[boundary.ParameterRekeyAuthority]
	listed := authority == boundary.RekeyOnlyThese || authority == boundary.RekeyPlusCosigned || (info.Host != nil && info.Host.RekeyList != nil)
	if !listed {
		return nil
	}
	return splitRekeyTo(params)
}

// plannedPolicy is the document that governs a declared key once the file is
// applied, and whether that is the node's default.
func (p *planner) plannedPolicy(id deployment.KeyID) (*policyauthor.File, bool) {
	key, _ := p.bundle.Key(id)
	if key.Inherits() {
		return policyauthor.ParseBytes(policy.DefaultKey, []byte(p.views[id.Node].defaultDoc.Document)), true
	}
	// A document that does not expand is refused where it is to be filed.
	data, _, _ := p.bundle.Policy(key.Policy, p.plannedSelector)
	return policyauthor.ParseBytes(key.Policy, data), false
}
