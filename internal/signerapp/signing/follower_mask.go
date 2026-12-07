// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import "fmt"

// approvedFollowerMask is the follower mask the group signature of the leader
// at position leader binds (internal/groupauth): bit j for each later
// position j that the approval gates judged under authorizer, the leader's
// key, and whose transaction is from the leader's sender.
//
// It reads the positions the gates recorded as they passed
// (approvalBinding.judged), never the group alone. The leader's program
// computes the mask from the group on chain, so a mask built from the group
// would match there whatever the gates judged. Built from the gates, it makes
// the chain refuse a group with a later transaction from the sender that they
// never judged, or judged under another key's policy.
//
// Layered on purpose: checkFollowerMask also holds the mask to the group's
// own transactions from the sender, so such a coverage fault is an internal
// error here, before any signature, and the chain is the backstop. Its
// callers have checked the approval binding; a plan without one judged
// nothing, so its leader is refused here.
func (p *PlanResult) approvedFollowerMask(leader int, authorizer string) (uint64, *ServiceError) {
	if selector, judged := p.approval.judged[leader]; !judged || selector != authorizer {
		return 0, internal(fmt.Sprintf("refusing to sign: transaction %d was not judged under the policy of %s", leader+1, authorizer))
	}
	sender := p.AllTxns[leader].Sender
	var mask uint64
	for j, selector := range p.approval.judged {
		if j > leader && selector == authorizer && p.AllTxns[j].Sender == sender {
			mask |= 1 << j
		}
	}
	return mask, checkFollowerMask(mask, leader, len(p.AllTxns), func(j int) bool { return p.AllTxns[j].Sender == sender })
}

// approvedFollowerMasks is the follower mask of every group leader among
// positions (approvedFollowerMask), keyed by position, with authorizer naming
// each position's key. Both signing paths build them after the approval
// binding check and before key use opens, so a coverage fault refuses the
// request with no key in use, and its record is written whatever happens to
// the session afterwards.
func (s *Service) approvedFollowerMasks(plan *PlanResult, positions []int, authorizer func(int) string) (map[int]uint64, *ServiceError) {
	masks := make(map[int]uint64)
	for _, i := range positions {
		if plan.groupRole(i) != groupLeader {
			continue
		}
		mask, err := plan.approvedFollowerMask(i, authorizer(i))
		if err != nil {
			s.logCoverageFault(authorizer(i), plan.AllTxns[i].Sender.String(), err)
			return nil, err
		}
		masks[i] = mask
	}
	return masks, nil
}

// leaderFollowerMask is the mask the caller built for the leader at position
// i (approvedFollowerMasks). Layered: a leader without one is a plan whose
// roles disagree with the positions the masks were built for, refused rather
// than signed over an empty mask.
func leaderFollowerMask(masks map[int]uint64, i int) (uint64, *ServiceError) {
	mask, ok := masks[i]
	if !ok {
		return 0, internal(fmt.Sprintf("refusing to sign: transaction %d leads its sender's group signature, but the plan gives it no leader's follower mask", i+1))
	}
	return mask, nil
}

// logCoverageFault records a group signature refused because the gates
// judged fewer of its sender's transactions than it would reach. Only a fault
// in the signer causes one, never a request or a decision, so it is a
// SIGN_FAILED on either node role, outside the cosigner's rate-limited
// rejections.
func (s *Service) logCoverageFault(authAddress, txnSender string, refused *ServiceError) {
	if s.Executor == nil || s.Executor.AuditLog == nil {
		return
	}
	s.Executor.AuditLog.LogSignFailed(authAddress, txnSender, auditCoverageFault+refused.Message)
}

// checkFollowerMask refuses a leader's follower mask that leaves out a later
// position, in a group of count transactions, from the leader's sender. The
// mask holds only such positions, so one missing is the only way it can
// differ from them.
func checkFollowerMask(mask uint64, leader, count int, fromSender func(int) bool) *ServiceError {
	for j := leader + 1; j < count; j++ {
		if fromSender(j) && mask&(1<<j) == 0 {
			return internal(fmt.Sprintf("refusing to sign: transaction %d is from the sender of transaction %d, whose signature covers it, but the gates did not judge it with that transaction", j+1, leader+1))
		}
	}
	return nil
}
