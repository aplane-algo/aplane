// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"fmt"
	"sort"

	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/signerapp/externalcheck"
	"github.com/aplane-algo/aplane/internal/witness"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

type ComponentSignPlan struct {
	RequestID    string
	ComponentKey string
	Group        *canonical.Group
	Targets      []ComponentSignTarget
	// Covered is every position the cosigner's signatures reach, in group
	// order: each transaction a target's sender sends in the group, targets
	// included. The signature binds the sender's leader's transaction ID, which
	// reaches them all, so the cosigner judges them all
	// (docs/DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md, 5.2).
	Covered []int
	// ExternalChecks is what the external check step ran for this request;
	// nil when the governing document has no checks.
	ExternalChecks *externalcheck.Summary
	// messagesBound is set when every gate passed and bindCosignerMessages
	// set the targets' messages; signing refuses a plan without it.
	messagesBound bool
}

type ComponentSignTarget struct {
	TargetIndex int
	Sender      string
	TxID        [32]byte
	// Fee is the target's fee in microAlgos, as the frozen group has it.
	Fee uint64
	// Leader is the position of the sender's first target, whose program
	// checks the cosigner's signature for every transaction from the sender.
	Leader int
	// Message is the cosigner's message for the target's sender in this
	// group, the same for every target from that sender: over the leader's
	// transaction ID and the follower mask of the positions the gates judged.
	// Only bindCosignerMessages sets it, once every gate has passed.
	Message [32]byte
}

// componentPlanRequest is a cosigner request as SignComponentsWithContext
// hands it on: validated (signerapi.ComponentRequest.Validate, so every
// target index is distinct and inside the group) and decoded once.
type componentPlanRequest struct {
	RequestID     string
	ComponentKey  string
	Group         *canonical.Group
	TargetIndices []int
}

// prepareComponentSigning lists the request's targets in group order, each
// with its sender's leader, and every position those senders send, which the
// cosigner judges. It refuses a request that leaves out a sender's first
// transaction in the group. The messages wait for the gates
// (bindCosignerMessages). The
// plan carries the canonical Witness Key ID (witness.NormalizeID: surrounding
// space trimmed, then exactly 52 uppercase base32 characters), so the key
// lookup, the policy selection, the external checks' facts and the audit
// record all name the key as the node holds it. A component key that is not
// a Witness Key ID is a bad request.
func prepareComponentSigning(req componentPlanRequest) (*ComponentSignPlan, *ServiceError) {
	componentKey, err := witness.NormalizeID(req.ComponentKey)
	if err != nil {
		return nil, badRequest(err.Error())
	}
	targetIndices := append([]int(nil), req.TargetIndices...)
	sort.Ints(targetIndices)

	// Each sender's leader is its first named target, never a position taken
	// from the group's entries or from Covered: if a gate ever judged only
	// the named targets, a signature over a later target's ID still fails on
	// chain, where the sender's first transaction checks it.
	targets := make([]ComponentSignTarget, len(targetIndices))
	leaders := make(map[types.Address]int, len(targetIndices))
	for i, targetIndex := range targetIndices {
		// No bounds check here: signerapi.ComponentRequest.Validate, which
		// SignComponentsWithContext runs first, refuses a target index that
		// is negative, repeated or outside the group's original prefix
		// (TestComponentRequestValidateRefusesBadTargetIndices).
		entry := req.Group.Entries[targetIndex]
		leader, seen := leaders[entry.Txn.Sender]
		if !seen {
			leader = targetIndex
			leaders[entry.Txn.Sender] = leader
		}
		targets[i] = ComponentSignTarget{
			TargetIndex: targetIndex,
			Sender:      entry.Txn.Sender.String(),
			TxID:        entry.TxID,
			Fee:         uint64(entry.Txn.Fee),
			Leader:      leader,
		}
	}
	var covered []int
	for i, entry := range req.Group.Entries {
		leader, ok := leaders[entry.Txn.Sender]
		if !ok {
			continue
		}
		// Layered on purpose: such a group can't land, since its sender's
		// first transaction checks the signature against its own ID. Refusing
		// it here keeps the gates from judging, approving and auditing it.
		if i < leader {
			return nil, badRequest(fmt.Sprintf("transaction %d is from %s and comes before the first target from it, transaction %d: the cosigner's signature is checked by the sender's first transaction in the group, so name that one", i+1, entry.Txn.Sender, leader+1))
		}
		covered = append(covered, i)
	}

	return &ComponentSignPlan{
		RequestID:    req.RequestID,
		ComponentKey: componentKey,
		Group:        req.Group,
		Targets:      targets,
		Covered:      covered,
	}, nil
}
