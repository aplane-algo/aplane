// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
	"github.com/aplane-algo/aplane/internal/txnreview"
	"github.com/aplane-algo/aplane/internal/witness"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// runCosignerGates is the cosigner's gate sequence for a component request.
// It checks that this node holds the component key, then refuses a group on
// a network it doesn't know or one the network would never accept, then runs
// the signer invariants over the targets, then applies the cosigner key's
// policy (its own document, or the node default) to every target. The
// invariants come after the key check, so a request for a key this node
// doesn't hold is refused as such and never audited, and before the policy,
// so no policy can allow what they refuse. A cosigner has no operator, so
// every verdict is sign or reject: a review verdict, which the document
// format cannot express on a cosigner node, is treated as a rejection. Last
// come the document's external checks, which run only for a request the
// policy would sign and can only refuse it. When every gate passed, it sets
// the targets' messages from the positions they judged
// (bindCosignerMessages).
func (s *Service) runCosignerGates(ctx context.Context, plan *ComponentSignPlan) *ServiceError {
	if plan == nil {
		return internal("component sign plan is nil")
	}
	// prepareComponentSigning made the plan's key canonical; every step
	// below, the external checks and the audit record included, uses it as
	// it stands.
	componentKey, err := witness.NormalizeID(plan.ComponentKey)
	if err != nil {
		return badRequest(err.Error())
	}
	if componentKey != plan.ComponentKey {
		return internal("component sign plan carries a non-canonical Witness Key ID")
	}
	if s.HoldsCosignerKey == nil || !s.HoldsCosignerKey(componentKey) {
		return badRequest(fmt.Sprintf("Witness Key ID %q not found", componentKey))
	}
	group := makeTxnSlice(plan.Group)
	// The cosigner judges every position its signatures reach.
	targets := plan.Covered
	// A group for a network this node doesn't know, or one the network could
	// never accept, gets no witness signature: a bad request, as on /sign,
	// and nothing is audited, as for this route's other bad requests. This
	// route reaches neither the planner nor the frozen-component validation,
	// so it makes their checks itself.
	if err := validateGroupBeforePolicy(group, s.genesisHashResolver(), consoleOf(s.Console)); err != nil {
		return err
	}
	// A cosigner holds only witness keys. Their 52-character IDs never equal
	// a 58-character RekeyTo address, but an Ed25519 witness key's public key
	// is an address, and the key records that it is not a valid rekey target:
	// the valid-target invariant refuses a rekey to it, at any position, as a
	// signer refuses one to its own keys. A set it can't build refuses the
	// request rather than passing it.
	var invalidTargets map[string]txnreview.InvalidRekeyTarget
	if groupRekeys(group) {
		if s.Planner == nil || s.Planner.Snapshot == nil {
			return internal("planner not configured")
		}
		var addressErr error
		if invalidTargets, addressErr = cosignerKeyAddresses(s.Planner.Snapshot()); addressErr != nil {
			return internal(addressErr.Error())
		}
	}
	invariantJudged, invariantErr := s.rejectSignerInvariants(group, targets, invalidTargets)
	if invariantErr != nil {
		s.logCosignerRejections(plan, auditSignerInvariant+invariantErr.Message, "")
		return invariantErr
	}
	cfg := s.policyFor(componentKey)
	if cfg == nil {
		return internal("policy is not loaded")
	}

	slots := make([]policyeval.Slot, len(targets))
	for i, target := range targets {
		slots[i] = policyeval.Slot{Index: target, Policy: cfg}
	}
	verdict, evalErr := policyeval.Evaluate(policyeval.Input{
		Role:  policyeval.RoleCosigner,
		Group: group,
		Slots: slots,
	})
	if evalErr != nil {
		return internal(evalErr.Error())
	}
	violations := verdict.Violations
	if len(violations) > 0 {
		return s.rejectCosignerComponentPolicy(plan, violations)
	}
	checked, checkErr := s.runExternalChecks(ctx, plan, cfg, group, targets)
	if checkErr != nil {
		return checkErr
	}
	// Each stage reports the positions it judged: the invariants and the
	// external checks those they were run over, the policy each slot it
	// linted. All three are run over plan.Covered, so they agree: the
	// intersection is a consistency check, and a stage ever run over fewer
	// positions (the named targets only, say) leaves the rest out of the masks.
	return s.bindCosignerMessages(plan, judgedByAll(invariantJudged, verdict.Judged, checked))
}

// judgedByAll is the set of positions every list holds.
func judgedByAll(lists ...[]int) map[int]bool {
	counts := make(map[int]int)
	for _, list := range lists {
		for _, i := range slices.Compact(slices.Sorted(slices.Values(list))) {
			counts[i]++
		}
	}
	judged := make(map[int]bool, len(counts))
	for i, n := range counts {
		if n == len(lists) {
			judged[i] = true
		}
	}
	return judged
}

// bindCosignerMessages sets each target's message once every gate has passed:
// over its leader's transaction ID and the follower mask of the later
// positions from its sender that every gate judged (judged).
//
// The mask is built from what the gates judged, never from the group alone.
// The leader's program computes it from the group on chain, so a mask built
// from the group would match there whatever the gates judged; built from the
// gates, it makes the chain refuse a group with a later transaction from the
// sender that a gate never judged. Layered on purpose: checkFollowerMask also
// holds it to the group's own transactions from the sender, so such a
// coverage fault is an internal error here, before any signature, and the
// chain is the backstop. A leader the gates did not judge refuses the
// request. A refusal sets no message and is recorded as a coverage fault.
func (s *Service) bindCosignerMessages(plan *ComponentSignPlan, judged map[int]bool) *ServiceError {
	messages, refused, err := cosignerMessages(plan, judged)
	if err != nil {
		s.logCoverageFault(plan.ComponentKey, plan.Targets[refused].Sender, err)
		return err
	}
	for i := range plan.Targets {
		plan.Targets[i].Message = messages[i]
	}
	plan.messagesBound = true
	return nil
}

// cosignerMessages is each target's message, in plan.Targets order, with
// its leader's follower mask built from judged. A refusal names the target
// it refused, by its index in plan.Targets.
func cosignerMessages(plan *ComponentSignPlan, judged map[int]bool) (messages [][32]byte, refused int, err *ServiceError) {
	entries := plan.Group.Entries
	messages = make([][32]byte, len(plan.Targets))
	for i, target := range plan.Targets {
		leader := target.Leader
		if !judged[leader] {
			return nil, i, internal(fmt.Sprintf("refusing to sign: transaction %d leads its sender's transactions, but the gates did not judge it", leader+1))
		}
		sender := entries[leader].Txn.Sender
		var mask uint64
		for j := range judged {
			if j > leader && entries[j].Txn.Sender == sender {
				mask |= 1 << j
			}
		}
		if err := checkFollowerMask(mask, leader, len(entries), func(j int) bool { return entries[j].Txn.Sender == sender }); err != nil {
			return nil, i, err
		}
		messages[i] = message.Message(entries[leader].TxID, mask)
	}
	return messages, 0, nil
}

func (s *Service) rejectCosignerComponentPolicy(plan *ComponentSignPlan, violations []policy.LintViolation) *ServiceError {
	reason := policy.JoinLintViolations(violations)
	if reason == "" {
		reason = "cosigner policy rejected request"
	}
	s.logCosignerRejections(plan, auditCosignerPolicyRejected+reason, firstPolicyRuleID(violations))
	return forbidden("cosigner policy rejected request: " + reason)
}

func firstPolicyRuleID(violations []policy.LintViolation) string {
	if len(violations) == 0 {
		return ""
	}
	return violations[0].RuleID
}

// logCosignerRejections records a refused cosigner request for every target;
// reason carries its own prefix (auditCosignerPolicyRejected,
// auditSignerInvariant).
func (s *Service) logCosignerRejections(plan *ComponentSignPlan, reason, policyRuleID string) {
	rejectLogger, ok := s.AuditLog.(policyAuditLogger)
	if !ok || rejectLogger == nil || plan == nil {
		return
	}
	for _, target := range plan.Targets {
		if limited, ok := s.AuditLog.(AuditCosignerRejectLogger); ok && limited != nil {
			limited.LogCosignerComponentRejected(plan.ComponentKey, target.Sender, reason, policyRuleID)
			continue
		}
		if policyRuleID != "" {
			if ruleLogger, ok := s.AuditLog.(AuditRejectPolicyRuleLogger); ok && ruleLogger != nil {
				ruleLogger.LogSignRejectedWithPolicyRule(plan.ComponentKey, target.Sender, reason, policyRuleID)
				continue
			}
		}
		rejectLogger.LogSignRejected(plan.ComponentKey, target.Sender, reason)
	}
}

func (s *Service) logCosignerComponentApproved(plan *ComponentSignPlan, result *ComponentSignResult) []SignedRecord {
	if s.AuditLog == nil || plan == nil || result == nil {
		return nil
	}
	componentKey := result.ComponentKey
	if componentKey == "" {
		componentKey = plan.ComponentKey
	}
	// The cosigner signs once per target sender, over the sender's leader's
	// transaction ID; it signs no dummies. Each target's record names
	// its own transaction from the target and takes only the group's ID and
	// transaction IDs from the group.
	group := decodedSignedGroup(plan.Group, 0)
	note := externalChecksNote(plan.ExternalChecks)
	records := make([]SignedRecord, 0, len(plan.Covered))
	named := make(map[int]bool, len(plan.Targets))
	for _, target := range plan.Targets {
		named[target.TargetIndex] = true
		records = append(records, group.inGroup(SignedRecord{
			AuthAddress: componentKey,
			TxnSender:   target.Sender,
			Details:     fmt.Sprintf("cosigner component signature target %d signed", target.TargetIndex) + note,
			TxID:        txIDString(target.TxID),
			Fee:         target.Fee,
		}))
	}
	// The signature reaches each of a target sender's transactions in the
	// group, so one the request did not name gets its own record too.
	for _, position := range plan.Covered {
		if named[position] {
			continue
		}
		entry := plan.Group.Entries[position]
		records = append(records, group.inGroup(SignedRecord{
			AuthAddress: componentKey,
			TxnSender:   entry.Txn.Sender.String(),
			Details:     fmt.Sprintf("cosigner component signature covers position %d", position) + note,
			TxID:        txIDString(entry.TxID),
			Fee:         uint64(entry.Txn.Fee),
		}))
	}
	for _, record := range records {
		s.AuditLog.LogSignApproved(record)
	}
	return records
}

// genesisHashResolver is the node's network map, shared with /sign planning.
// A zero resolver resolves the built-in networks only.
func (s *Service) genesisHashResolver() apconfig.GenesisHashNetworkResolver {
	if s == nil || s.Planner == nil {
		return apconfig.GenesisHashNetworkResolver{}
	}
	return s.Planner.GenesisHashResolver
}

// cosignerKeyAddresses is the address of each witness key this cosigner holds
// whose public key is also one (an Ed25519 key's), with its key type. Those
// keys sign only their component message, so an account rekeyed to one could
// never be spent again. A key whose public key can't be read is an error.
func cosignerKeyAddresses(snapshot PlannerRuntimeSnapshot) (map[string]txnreview.InvalidRekeyTarget, error) {
	var addresses map[string]txnreview.InvalidRekeyTarget
	for id, keyType := range snapshot.KeyTypes {
		if !witness.IsKeyType(keyType) {
			continue
		}
		publicKey, err := hex.DecodeString(snapshot.KeyMetadata[id].PublicKeyHex)
		if err != nil {
			return nil, fmt.Errorf("cosigner key %s: unreadable public key: %w", id, err)
		}
		address, hasAddress, err := witness.AccountAddress(keyType, publicKey)
		if err != nil {
			return nil, fmt.Errorf("cosigner key %s: %w", id, err)
		}
		if !hasAddress {
			continue
		}
		if addresses == nil {
			addresses = make(map[string]txnreview.InvalidRekeyTarget)
		}
		addresses[types.Address(address).String()] = txnreview.InvalidRekeyTarget{KeyType: keyType}
	}
	return addresses, nil
}
