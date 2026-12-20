// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apagentapp

import (
	"slices"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// NextCode is something to be done after an apply, and says who does it.
type NextCode string

const (
	// NextResolveConflict: whoever owns the deployment decides between the
	// file and what a node holds. Nothing is written until they do.
	NextResolveConflict NextCode = "resolve_conflict"
	// NextReviewChanges: Node's operator approves or rejects Changes in
	// apadmin. Apply goes on after that.
	NextReviewChanges NextCode = "review_changes"
	// NextNodeOperator: Node's operator does what the operations' details
	// say: unlocks the node, say, or enables a key type.
	NextNodeOperator NextCode = "node_operator"
	// NextFixDeployment: whoever owns the deployment changes the file, or
	// deals with the change the operations name.
	NextFixDeployment NextCode = "fix_deployment"
	// NextApplyAgain: run apply again later: the node was busy, or takes no
	// more requests for now. Its limits are by the minute, and for direct
	// changes by the hour.
	NextApplyAgain NextCode = "apply_again"
	// NextRekey: each account's holder rekeys it, unless it is rekeyed
	// already, which apagent has not read. Everything the rekeys rely on is
	// in place. apagent never rekeys.
	NextRekey NextCode = "rekey"
)

// NextStep is one thing to be done after an apply.
type NextStep struct {
	Code NextCode `json:"code"`
	// Node is whose operator acts, or the node the operations are on.
	Node string `json:"node,omitempty"`
	// Ops are the plan's operations the step is for.
	Ops []string `json:"ops"`
	// Changes are the pending changes to review.
	Changes []string `json:"changes,omitempty"`
}

// nextSteps is what a plan leaves to others, the most pressing first. The
// rekeys are named only once every other operation is matched: an account
// rekeyed before then would answer to a key whose policy is not in place.
func nextSteps(plan Plan) []NextStep {
	order := []NextCode{NextResolveConflict, NextReviewChanges, NextNodeOperator, NextFixDeployment, NextApplyAgain, NextRekey}
	var steps []NextStep
	settled := !slices.ContainsFunc(plan.Ops, func(op Op) bool { return op.Kind != OpRekey && op.Status != StatusMatched })
	for _, op := range plan.Ops {
		code := nextFor(op)
		if code == "" || code == NextRekey && !settled {
			continue
		}
		node := op.Node
		if code == NextRekey {
			node = ""
		}
		i := slices.IndexFunc(steps, func(s NextStep) bool { return s.Code == code && s.Node == node })
		if i < 0 {
			steps = append(steps, NextStep{Code: code, Node: node})
			i = len(steps) - 1
		}
		steps[i].Ops = append(steps[i].Ops, op.ID)
		if code == NextReviewChanges && op.Change != nil {
			steps[i].Changes = append(steps[i].Changes, op.Change.ID)
		}
	}
	slices.SortStableFunc(steps, func(x, y NextStep) int { return slices.Index(order, x.Code) - slices.Index(order, y.Code) })
	return steps
}

// nextFor is the step an operation needs, or none: it is matched, or waits
// for others that have their own.
func nextFor(op Op) NextCode {
	if op.Status == StatusConflict {
		return NextResolveConflict
	}
	switch op.Code {
	case CodeChangePending:
		switch {
		case op.refiling != nil:
			return NextApplyAgain
		case op.Change.State == signerapi.ChangeStateApplying:
			// No filing of the file's settles it.
			return NextNodeOperator
		case op.Kind == OpOpenChange:
			// The file may not ask for it: the operation it is about has
			// its own step first.
			return ""
		}
		return NextReviewChanges
	case CodeQueueFull:
		if len(op.Supersedes) > 0 {
			// Apply withdraws those first: none is to be approved.
			return NextApplyAgain
		}
		return NextReviewChanges
	case CodeRateLimited, CodeNodeSlow, CodeNodeUnsettled, CodeAlreadyTried:
		return NextApplyAgain
	case CodeNodeLocked, CodeNodeUnreadable, CodeNodeUnavailable, CodeNodeUnhealthy, CodeAgentRevoked,
		CodeKeyTypeUnavailable, CodeNetworkUnknown, CodeChangeFailed, CodeContractMismatch:
		return NextNodeOperator
	case CodeRekeyPending:
		return NextRekey
	}
	switch {
	case op.Status != StatusBlocked:
		return ""
	case op.refiling != nil:
		// The file asks for the change; the node does not settle it.
		return NextNodeOperator
	}
	return NextFixDeployment
}
