// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/noderole"
)

// NodeHandoff is what a node that was read holds of the deployment, beside
// its NodeSummary: what its operator compares with the node itself.
type NodeHandoff struct {
	Node string
	// HostKeys are the fingerprints known_hosts pins for the node.
	HostKeys []string
	Keys     []KeyHandoff
	// Note is what its operator must know beside that.
	Note string
}

// KeyHandoff is a declared key that is in place, as its node lists it.
type KeyHandoff struct {
	Key      string
	Selector string
	KeyType  string
	// What an account's program allows, when it is a host: the transfer
	// kinds and the highest fees of a bounded one, its recipients, and its
	// rekey authority as a boundary file has it. A node gives two of those as
	// refused or spending_key beside a list. A bounded3 account may have
	// either fee ceiling, both or neither.
	SpendEffects []string
	MaxFee       *uint64
	KeyregMaxFee *uint64
	Recipients   []string
	Rekey        string
	// RekeyTo is the account's rekey-to list, as the file has it: the node
	// compared the key with the file, and shows no list.
	RekeyTo []string
	// ProgramUnlisted reports that a program governs the key and the node
	// lists none of its terms.
	ProgramUnlisted bool
	// Cosigner is the whole Witness Key ID of the cosigner the account
	// embeds, and CosignerNodes the deployment's nodes that hold it, several
	// only when the file declares it on none: a spender needs one of them
	// beside the account's own.
	Cosigner      string
	CosignerNodes []string
	// PolicySource and PolicySHA256 are the live document that governs the
	// key: its own, or the node default.
	PolicySource string
	PolicySHA256 string
}

// HumanStepCode is something only a person can do.
type HumanStepCode string

const (
	// StepInspect: each node's operator compares the node, in apadmin, with
	// the handoff.
	StepInspect HumanStepCode = "inspect"
	// StepBackUp: each node's operator backs its store up.
	StepBackUp HumanStepCode = "back_up"
	// StepFund: whoever funds Account sends it Amount, unless it already
	// holds that much above its minimum balance, which is not read here.
	StepFund HumanStepCode = "fund"
	// StepDecideRekey: Account answers to an address on Target's rekey-to
	// list, so it was probably recovered there, and rekeying it to Target
	// would undo that. Its holder decides: no commands are given.
	StepDecideRekey HumanStepCode = "decide_rekey"
	// StepRekey: Account's holder rekeys it to Target.
	StepRekey HumanStepCode = "rekey"
	// StepCheck: run status again, after the steps before it.
	StepCheck HumanStepCode = "check"
	// StepTestSpend: a small transfer shows that the accounts spend.
	StepTestSpend HumanStepCode = "test_spend"
)

// fundAmount is what a fund step asks for, in microAlgos: 1 ALGO. It covers a
// new account's minimum balance, 0.1 ALGO, and the fee of a rekey signed by a
// key of any type, at most a full group's. What is left stays in the account.
const fundAmount = 1_000_000

// HumanStep is one thing people do, after the steps before it.
type HumanStep struct {
	Code HumanStepCode
	// Node is the signer that signs a rekey: empty when no node of the
	// deployment is known to.
	Node string
	// Op is the rekey that a fund, a decide_rekey or a rekey step is for, on
	// Network, the chain of GenesisHash.
	Op          string
	Network     string
	GenesisHash string
	// Warning is the plan's about who authorizes the account now, when that
	// is neither itself nor Target.
	Warning WarningCode
	// Account is the rekeyed account's address.
	Account string
	// Amount is what a fund step sends, in microAlgos.
	Amount uint64
	// Target is the declared key the account is rekeyed to, and TargetAddress
	// its address.
	Target        string
	TargetAddress string
	// Commands are typed into apshell, connecting to Node first; there are none
	// when no node is known to sign. Those for an account that is rekeyed
	// already have apshell read its authorizer first. Refresh are typed into
	// any other apshell that spends from the account: it keeps the authorizer
	// it last read. They hold network names and addresses alone, each checked
	// to be one, so nothing a node or a file says can add to them.
	Commands []string
	Refresh  []string
	// Text is the step in words, a line each, for whoever does it: what to do
	// and what to check first.
	Text []string
}

// handoff is what each node that was read holds of the deployment.
func (p *planner) handoff() []NodeHandoff {
	handoffs := []NodeHandoff{}
	for _, node := range p.bundle.Nodes {
		handoff := NodeHandoff{Node: node.Name}
		if node.Role == noderole.RoleCosigner {
			handoff.Note = witnessRouteNote
		}
		for _, key := range p.bundle.Keys {
			if _, held := p.heldKey(key.ID); held && key.ID.Node == node.Name {
				handoff.Keys = append(handoff.Keys, p.keyHandoff(key))
			}
		}
		handoffs = append(handoffs, handoff)
	}
	return handoffs
}

func (p *planner) keyHandoff(key *deployment.Key) KeyHandoff {
	row, _ := p.heldKey(key.ID)
	doc := p.views[key.ID.Node].keyDocs[row.Address]
	handoff := KeyHandoff{
		Key: key.ID.String(), Selector: row.Address, KeyType: row.KeyType, RekeyTo: p.rekeyList(key.ID),
		PolicySource: doc.Source, PolicySHA256: doc.SHA256,
	}
	// Of the parameters a node lists for a key, only the recipient list holds
	// addresses, under whatever name the key's type gives it.
	isAddress := addressParameter(p.views[key.ID.Node].keyTypes[key.KeyType])
	for name, value := range row.Parameters {
		if isAddress(name) && value != "" {
			handoff.Recipients = strings.Split(value, ",")
		}
	}
	if row.Host == nil {
		handoff.ProgramUnlisted = row.AuthorizationKind != string(algorithm.AuthorizationEd25519) && row.AuthorizationKind != string(algorithm.AuthorizationNativePQ) && !key.Witness()
		return handoff
	}
	handoff.Rekey = row.Host.Rekey
	if row.Host.RekeyList != nil {
		switch row.Host.Rekey {
		case boundary.RekeyRefused:
			handoff.Rekey = boundary.RekeyOnlyThese
		case boundary.RekeySpendingKey:
			handoff.Rekey = boundary.RekeyPlusCosigned
		}
	}
	if row.Host.Bounds != nil {
		bounds := row.Host.Bounds
		handoff.SpendEffects, handoff.MaxFee, handoff.KeyregMaxFee = bounds.SpendEffects, bounds.MaxFee, bounds.KeyregMaxFee
	}
	if row.Host.Cosigner != nil {
		handoff.Cosigner = row.Host.Cosigner.ComponentKeyID
		handoff.CosignerNodes = p.keyAt(handoff.Cosigner).nodes
	}
	return handoff
}

// humanSteps lists what is left to people, once every operation but the
// rekeys is matched, and none before. Every account to rekey is funded before
// the first is rekeyed. One that was probably recovered is neither: nothing
// here says how to undo that.
func (p *planner) humanSteps(handoffs []NodeHandoff) []HumanStep {
	if slices.ContainsFunc(p.plan.Ops, func(op Op) bool { return op.Kind != OpRekey && op.Status != StatusMatched }) {
		return nil
	}
	steps := []HumanStep{{Code: StepInspect}, {Code: StepBackUp}}
	var rekeys []HumanStep
	for _, rekey := range p.bundle.Rekeys {
		op := p.ops[rekeyOpID(rekey)]
		if op.Code != CodeRekeyPending {
			continue
		}
		account, target := p.gen(rekey.Account).Selector, p.gen(rekey.To).Selector
		genesis, _ := contextNetwork(p.views[rekey.To.Node].context, rekey.Network)
		step := HumanStep{
			Code: StepRekey, Op: op.ID, Network: rekey.Network, GenesisHash: genesis, Warning: op.otherAuthorizer,
			Account: account, Target: rekey.To.String(), TargetAddress: target,
		}
		if step.Warning == WarningRekeyFromListed {
			step.Code = StepDecideRekey
			rekeys = append(rekeys, step)
			continue
		}
		steps = append(steps, HumanStep{
			Code: StepFund, Op: op.ID, Network: rekey.Network, GenesisHash: genesis, Warning: op.otherAuthorizer,
			Account: account, Amount: fundAmount,
		})
		network, refresh := "network "+rekey.Network, "rekey refresh "+account
		step.Refresh = []string{network, refresh}
		if step.Node = op.Authorizer.Node; step.Node != "" {
			signer := p.nodes[step.Node]
			step.Commands = []string{connectCommand(signer.Endpoint, signer.endpointRole), network}
			if op.Authorizer.Address != account {
				step.Commands = append(step.Commands, refresh)
			}
			step.Commands = append(step.Commands, "rekey "+account+" to "+target)
		}
		rekeys = append(rekeys, step)
	}
	last := HumanStep{Code: StepCheck}
	if p.state() == StateConverged {
		last.Code = StepTestSpend
	}
	steps = append(append(steps, rekeys...), last)
	describeSteps(steps, p.ops, handoffs)
	return steps
}
