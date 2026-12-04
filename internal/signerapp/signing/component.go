// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"sort"

	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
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
	// included. The signature binds the group and the sender, so the cosigner
	// judges them all (docs/PROPOSAL_GROUP_SIGNATURE_HASH_HOSTS.md, 10.2).
	Covered []int
	// ExternalChecks is what the external check step ran for this request;
	// nil when the governing document has no checks.
	ExternalChecks *externalcheck.Summary
}

type ComponentSignTarget struct {
	TargetIndex int
	Sender      string
	TxID        [32]byte
	// Fee is the target's fee in microAlgos, as the frozen group has it.
	Fee uint64
	// Message is the cosigner's message for the target's sender in this
	// group, the same for every target from that sender.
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
// with the cosigner's message for its sender, and every position those
// senders send, which the cosigner judges. The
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

	targets := make([]ComponentSignTarget, len(targetIndices))
	senders := make(map[types.Address]bool, len(targetIndices))
	for i, targetIndex := range targetIndices {
		// No bounds check here: signerapi.ComponentRequest.Validate, which
		// SignComponentsWithContext runs first, refuses a target index that
		// is negative, repeated or outside the group's original prefix
		// (TestComponentRequestValidateRefusesBadTargetIndices).
		entry := req.Group.Entries[targetIndex]
		senders[entry.Txn.Sender] = true
		targets[i] = ComponentSignTarget{
			TargetIndex: targetIndex,
			Sender:      entry.Txn.Sender.String(),
			TxID:        entry.TxID,
			Fee:         uint64(entry.Txn.Fee),
			Message:     message.Message(message.Binding(req.Group.GroupID, entry.TxID), entry.Txn.Sender),
		}
	}
	var covered []int
	for i, entry := range req.Group.Entries {
		if senders[entry.Txn.Sender] {
			covered = append(covered, i)
		}
	}

	return &ComponentSignPlan{
		RequestID:    req.RequestID,
		ComponentKey: componentKey,
		Group:        req.Group,
		Targets:      targets,
		Covered:      covered,
	}, nil
}
