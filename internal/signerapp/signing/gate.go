// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"context"

	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
	"github.com/aplane-algo/aplane/internal/txnreview"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Audit reason prefixes for a refused sign. A signer invariant is audited
// the same way on both node roles.
const (
	auditSignerInvariant        = "signer_invariant: "
	auditPolicyRejected         = "policy_engine_rejected: "
	auditCosignerPolicyRejected = "cosigner_policy_rejected: "
	// auditCoverageFault begins the SIGN_FAILED of a group signature whose
	// gates judged fewer of the sender's transactions than it would reach
	// (logCoverageFault): an internal fault, never a decision.
	auditCoverageFault = "coverage_fault: "
)

// gateInput carries the facts the shared approval gate sequence needs. It is
// deliberately independent of the /sign request and plan shapes so ordinary
// group signing and cosigned user-component signing evaluate the same gates
// with the same semantics.
type gateInput struct {
	// AllTxns is the full decoded group, including dummy transactions. The
	// valid-target invariant judges every position of it.
	AllTxns []types.Transaction
	// EvalCount bounds the candidate positions policy and the other signer
	// invariants evaluate: AllTxns[:EvalCount].
	EvalCount int
	// PassthroughIndices and ForeignIndices classify positions this signer does
	// not sign. They are skipped by per-position policy and covered by the
	// foreign-slot always-review warnings instead; the valid-target invariant
	// judges them as it judges every position.
	PassthroughIndices map[int]bool
	ForeignIndices     map[int]bool
	// AuthKeys[i] is the key selector whose policy governs position i ("" or
	// a short slice resolves to the node default).
	AuthKeys       []string
	KnownAddresses map[string]bool
	// InvalidRekeyTargets are the held addresses whose aplane key records that
	// it is not a valid rekey target, from the same snapshot as
	// KnownAddresses: what the valid-target invariant refuses at any position
	// of AllTxns.
	InvalidRekeyTargets map[string]txnreview.InvalidRekeyTarget
	// ProtocolRekeyTargets are rekeys the signer issued itself (a rotation's
	// next stage); warning review does not count them.
	ProtocolRekeyTargets map[string]bool
	// ListedRekeyTargets is each position's account rekey-to list, by index.
	ListedRekeyTargets map[int]map[string]bool
	// ForcedReviewRuleID is a signer-owned unconditional review gate evaluated
	// before policy autoapproval. User Auto-Approve satisfies it without a prompt.
	// It does not depend on policy settings.
	ForcedReviewRuleID string
	// Plan is what Always Approve reads from the planner. Nil means the
	// surface has no auto-approval path.
	Plan *policyeval.PlanFacts
	// LogRejection records per-position audit events for a rejection. The
	// reason carries its audit prefix (auditSignerInvariant,
	// auditPolicyRejected). refusal is the rejection itself: a signer
	// invariant's names its position (RefusedPosition), which is recorded
	// whatever its kind; a policy rejection's names none.
	LogRejection func(reason string, refusal *ServiceError)
	// RequestOperatorApproval blocks on the surface's operator approval prompt.
	// forceReviewRuleID is non-empty when an always-review rule matched.
	RequestOperatorApproval func(ctx context.Context, forceReviewRuleID string) *ServiceError
}

// runApprovalGates runs the shared signer-domain gate sequence: the signer
// invariants (no rekey to a held aplane key whose key type is not a valid
// rekey target at any position of the group, no rekey to a rotating account
// at a position this signer signs, no nonparticipating keyreg at a position
// this signer signs), then the policy verdict (policyeval.Evaluate: hard
// rejection, always-review rules, auto-approval rules), then the operator
// approval fallback. It returns the approval audit outcome (matched Always
// Approve or Always Review rule ID, and whether approval came from Always
// Approve, User Auto-Approve, or a human operator), and the positions the
// gates judged, each with the key selector whose policy judged it.
func (s *Service) runApprovalGates(ctx context.Context, in gateInput, console Console) (approvalOutcome, *ServiceError) {
	console = consoleOf(console)
	slots := clientSlots(in.AllTxns, in.EvalCount, in.PassthroughIndices, in.ForeignIndices, s.policyFor, in.AuthKeys, in.ListedRekeyTargets)
	invariantJudged, err := s.rejectSignerInvariants(in.AllTxns, signerPositions(slots), in.InvalidRekeyTargets)
	if err != nil {
		console.Printf("[SIGNER] Rejected: %s\n", err.Message)
		console.Sync()
		if in.LogRejection != nil {
			in.LogRejection(auditSignerInvariant+err.Message, err)
		}
		return approvalOutcome{}, err
	}
	verdict, evalErr := policyeval.Evaluate(policyeval.Input{
		Group:                in.AllTxns,
		Slots:                slots,
		KnownAddresses:       in.KnownAddresses,
		ProtocolRekeyTargets: in.ProtocolRekeyTargets,
		ForcedReviewRuleID:   in.ForcedReviewRuleID,
		Plan:                 in.Plan,
	})
	var rejection *ServiceError
	switch {
	case evalErr != nil:
		// A position with no policy is a server fault, not a rejection.
		rejection = internal(evalErr.Error())
	case verdict.Outcome == policyeval.Reject:
		rejection = policyRejection(verdict.Violations, console)
	}
	if err := rejection; err != nil {
		if in.LogRejection != nil {
			in.LogRejection(auditPolicyRejected+err.Message, err)
		}
		return approvalOutcome{}, err
	}
	judged := judgedAuthorizers(invariantJudged, verdict.Judged, in.AuthKeys)

	switch verdict.Outcome {
	case policyeval.Review:
		if err := in.RequestOperatorApproval(ctx, verdict.RuleID); err != nil {
			return approvalOutcome{PolicyRuleID: verdict.RuleID}, err
		}
		console.Sync()
		return approvalOutcome{PolicyRuleID: verdict.RuleID, ApprovalSource: s.operatorApprovalSource(), JudgedAuth: judged}, nil
	case policyeval.Approve:
		console.Printf("[POLICY] Txn auto-approved (%s)\n", verdict.RuleID)
		console.Sync()
		return approvalOutcome{PolicyRuleID: verdict.RuleID, ApprovalSource: ApprovalSourceAlwaysApprove, JudgedAuth: judged}, nil
	default:
		if err := in.RequestOperatorApproval(ctx, ""); err != nil {
			return approvalOutcome{}, err
		}
	}
	console.Sync()
	return approvalOutcome{ApprovalSource: s.operatorApprovalSource(), JudgedAuth: judged}, nil
}

// judgedAuthorizers maps each position the signer invariants and the policy
// both report judging to the key selector whose policy judged it. Both are
// run over the same slots (signerPositions), so they agree: the intersection
// is a consistency check, not two independent judgments, and a stage ever
// run over fewer positions leaves them out of the follower masks.
func judgedAuthorizers(invariantPositions, policyPositions []int, authKeys []string) map[int]string {
	byPolicy := make(map[int]bool, len(policyPositions))
	for _, i := range policyPositions {
		byPolicy[i] = true
	}
	judged := make(map[int]string, len(invariantPositions))
	for _, i := range invariantPositions {
		if !byPolicy[i] {
			continue
		}
		selector := ""
		if i < len(authKeys) {
			selector = authKeys[i]
		}
		judged[i] = selector
	}
	return judged
}

func (s *Service) operatorApprovalSource() string {
	if s.Approval != nil && s.Approval.UserAutoApprove {
		return ApprovalSourceUserAutoApprove
	}
	return ApprovalSourceHuman
}
