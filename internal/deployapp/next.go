// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"slices"

	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// NextCode is something to be done next, and says who does it.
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
	// NextAllowDeploy: Node's operator turns "may deploy" on for this client's
	// key.
	NextAllowDeploy NextCode = "allow_deploy"
	// NextFixDeployment: whoever owns the deployment changes the file, or
	// deals with the change the operations name.
	NextFixDeployment NextCode = "fix_deployment"
	// NextApply: run apply, which writes what the operations propose. It is a
	// status's: an apply leaves nothing it can write itself.
	NextApply NextCode = "apply"
	// NextApplyAgain: run apply again later: the node was busy, or takes no
	// more requests for now. Its limits are by the minute.
	NextApplyAgain NextCode = "apply_again"
	// NextStatus: run status, now after an apply, or again after a
	// minute when a status could not read everything. It reads who authorizes
	// each rekeyed account and says what is left to people. Everything the
	// rekeys rely on is in place.
	NextStatus NextCode = "status"
	// NextDecideRekey: each account's holder decides whether to rekey it: it
	// answers to an address on the target's rekey-to list, so it was probably
	// recovered, and the rekey would undo that.
	NextDecideRekey NextCode = "decide_rekey"
	// NextRekey: each account's holder rekeys it, as status says. Everything
	// the rekeys rely on is in place. Apply never rekeys.
	NextRekey NextCode = "rekey"
)

// NextStep is one thing to be done next.
type NextStep struct {
	Code NextCode
	// Node is whose operator acts, or the node the operations are on.
	Node string
	// Ops are the plan's operations the step is for.
	Ops []string
	// Changes are the pending changes to review.
	Changes []string
}

// nextSteps is what a plan leaves to others, the most pressing first. The
// rekeys are named only once every other operation is matched: an account
// rekeyed before then would answer to a key whose policy is not in place. Nor
// is apply named while there is a conflict: it would write nothing.
func nextSteps(plan Plan) []NextStep {
	order := []NextCode{NextResolveConflict, NextAllowDeploy, NextReviewChanges, NextNodeOperator, NextFixDeployment, NextApply, NextApplyAgain, NextStatus, NextDecideRekey, NextRekey}
	var steps []NextStep
	settled := !slices.ContainsFunc(plan.Ops, func(op Op) bool { return op.Kind != OpRekey && op.Status != StatusMatched })
	conflict := slices.ContainsFunc(plan.Ops, func(op Op) bool { return op.Status == StatusConflict })
	for _, op := range plan.Ops {
		code := nextFor(op)
		rekey := code == NextStatus || code == NextDecideRekey || code == NextRekey
		if code == "" || rekey && !settled || code == NextApply && conflict {
			continue
		}
		node := op.Node
		if rekey || code == NextApply {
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
	switch op.Status {
	case StatusConflict:
		return NextResolveConflict
	case StatusCreate, StatusPropose, StatusWithdraw:
		return NextApply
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
	case CodeAuthorizerUnread:
		return NextStatus
	case CodeRateLimited, CodeNodeSlow, CodeNodeUnsettled, CodeAlreadyTried:
		if op.Kind == OpRekey {
			return NextStatus
		}
		return NextApplyAgain
	case CodeNodeLocked, CodeNodeUnreadable, CodeNodeUnavailable, CodeNodeUnhealthy, CodeKeyRevoked,
		CodeKeyTypeUnavailable, CodeNetworkUnknown, CodeChangeFailed, CodeContractMismatch, CodeRekeyUnverifiable:
		return NextNodeOperator
	case CodeDeployNotAllowed:
		return NextAllowDeploy
	case CodeRekeyPending:
		if op.otherAuthorizer == WarningRekeyFromListed {
			return NextDecideRekey
		}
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
