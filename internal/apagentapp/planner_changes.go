// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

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
// in the way of, or that is such a change. Apply withdraws only policies
// changes, so a person withdraws this one or puts it in the file.
func (op *Op) unwanted(why string) {
	op.set(StatusBlocked, CodeChangeUnwanted, "%s: withdraw the change, or have the file ask for it", why)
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
			op.set(StatusWaiting, CodeChangePending, "%s is being applied", subject)
		case declared != nil && declared.Change == nil && declared.Status != StatusMatched:
			op.set(StatusWaiting, CodeChangePending, "%s is open; whether the file still asks for it is known once %s is ready", subject, about)
		case declared != nil:
			op.unwanted(subject + " is open, and " + node + " needs none for it")
		default:
			op.unwanted(subject + " is open, and the file does not ask for it")
		}
		ops = append(ops, op)
	}
	return ops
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
