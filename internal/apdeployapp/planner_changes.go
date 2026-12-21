// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// isOpen reports whether a change may still take effect: it is pending on the
// base the node is at, or being applied. A pending change the node has moved
// from (stale) is not open: its operator cannot approve it, and the node ends
// it when the next change is filed.
func isOpen(c signerapi.Change) bool {
	return c.State == signerapi.ChangeStatePending && !c.Stale || c.State == signerapi.ChangeStateApplying
}

// changeOf is the change an operation stands on.
func changeOf(c signerapi.Change) *OpChange {
	return &OpChange{ID: c.ID, RequestID: c.RequestID, State: c.State, Reason: c.Reason}
}

// unwanted settles an operation that an open change of the agent's stands
// in the way of, or that is such a change. Apply withdraws only the policies
// changes that stand in the way of the file's (otherPolicies), so a person
// withdraws c or puts what it does in the file.
func (p *planner) unwanted(op *Op, c signerapi.Change, why string) {
	op.Change = changeOf(c)
	op.set(StatusBlocked, CodeChangeUnwanted, "%s: withdraw it with apdeploy change withdraw %s %s, or have the file ask for it", why, p.nodes[op.Node].Endpoint, c.ID)
}

// leftoverChanges lists the agent's open changes on node that no operation
// names, each as an operation of its own: a change its operator can still
// approve is never left out of the plan.
func (p *planner) leftoverChanges(node string) []Op {
	view := p.views[node]
	if view == nil {
		return nil
	}
	var named []string
	for _, op := range p.ops {
		if op.Node == node {
			if op.Change != nil {
				named = append(named, op.Change.ID)
			}
			named = append(append(named, op.Supersedes...), op.Ends...)
		}
	}
	var ops []Op
	for _, c := range view.changes {
		if !isOpen(c) || slices.Contains(named, c.ID) {
			continue
		}
		op := Op{ID: "change:" + node + "/" + c.ID, Node: node, Kind: OpOpenChange, Change: changeOf(c)}
		subject, about := describeChange(node, c)
		declared := p.ops[about]
		switch {
		case c.State == signerapi.ChangeStateApplying:
			op.applying(subject, c, p.filingOf(node, c))
			p.run.hold(&op, view.changes)
		case declared != nil && declared.Change == nil && declared.Status != StatusMatched:
			op.set(StatusWaiting, CodeChangePending, "%s is open; whether the file still asks for it is known once %s is ready", subject, about)
		case declared != nil && c.Kind == signerapi.ChangeKindPolicies:
			p.unwanted(&op, c, subject+" is open, and the file has no policy document for what it names")
		case declared != nil:
			p.unwanted(&op, c, subject+" is open, and "+node+" needs none for it")
		default:
			p.unwanted(&op, c, subject+" is open, and the file does not ask for it")
		}
		ops = append(ops, op)
	}
	return ops
}

// applying settles an operation that stands on c, which its node is applying.
// A node that was interrupted there settles the change when it next takes a
// filing, so apply files this one again: filing is the one that made it, or
// nil when the file does not ask for what it does.
func (op *Op) applying(subject string, c signerapi.Change, filing *signerapi.FileChangeRequest) {
	op.Change = changeOf(c)
	if filing == nil || c.RequestID == "" {
		op.set(StatusWaiting, CodeChangePending, "%s is being applied; if it stays so, the node settles it when its operator next approves a change or unlocks it", subject)
		return
	}
	op.set(StatusWaiting, CodeChangePending, "%s is being applied; apply files it again, which has the node settle it", subject)
	op.refiling = filing
}

// filingOf is the filing that made c, one of the agent's changes on node,
// when the file asks for what c does, and nil otherwise.
func (p *planner) filingOf(node string, c signerapi.Change) *signerapi.FileChangeRequest {
	switch {
	case c.Kind == signerapi.ChangeKindPolicies:
		held := documentsFor(p.documents[node], c.Selectors)
		if id, _ := parseRequestID(c.RequestID); policiesIntent(digestsOf(held)) != id.intent {
			return nil
		}
		filing := policiesFiling(p.views[node].context, held)
		return &filing
	case c.Kind == signerapi.ChangeKindAsset && c.Asset != nil:
		genesis, _ := contextNetwork(p.views[node].context, c.Asset.Network)
		for _, asset := range p.bundle.Assets {
			if asset.Node == node && asset.Network == c.Asset.Network && asset.AssetID == c.Asset.AssetID && genesis == c.Asset.GenesisHash {
				filing := assetFiling(asset)
				return &filing
			}
		}
	case c.Kind == signerapi.ChangeKindReference && c.Reference != nil:
		for _, ref := range p.bundle.References {
			row, held := p.heldKey(ref.Witness)
			if !held || ref.Node != node || ref.Name != c.Reference.Name || row.Address != c.Reference.WitnessKeyID {
				continue
			}
			if filing, err := referenceFiling(ref.Name, row); err == nil {
				return &filing
			}
		}
	}
	return nil
}

// staleChanges lists the agent's pending changes for what op is for that the
// node has moved from: for a policies operation every one, since a node's
// policies go in one change.
func (op *Op) staleChanges(changes []signerapi.Change) []string {
	var ids []string
	for _, c := range changes {
		if _, about := describeChange(op.Node, c); about == op.ID && c.State == signerapi.ChangeStatePending && c.Stale {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// describeChange says what a change is for, and names the operation that
// would be for the same thing.
func describeChange(node string, c signerapi.Change) (subject, op string) {
	switch {
	case c.Kind == signerapi.ChangeKindPolicies:
		return "a policies change for " + strings.Join(c.Selectors, ", "), "pol:" + node
	case c.Kind == signerapi.ChangeKindAsset && c.Asset != nil:
		return fmt.Sprintf("a change to add asset %d on %s", c.Asset.AssetID, c.Asset.Network), assetOpID(node, c.Asset.Network, c.Asset.AssetID)
	case c.Kind == signerapi.ChangeKindReference && c.Reference != nil:
		return fmt.Sprintf("a change to import witness key %s as %s", c.Reference.WitnessKeyID, c.Reference.Name), "ref:" + node + "/" + c.Reference.Name
	}
	return "a change of kind " + c.Kind, ""
}

// ChangeSubject says what a change is for, in the words a plan uses.
func ChangeSubject(c signerapi.Change) string {
	subject, _ := describeChange("", c)
	return subject
}
