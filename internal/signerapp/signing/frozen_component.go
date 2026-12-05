// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	signingutil "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// ValidateFrozenComponentContext reconstructs the complete group-policy input
// from typed position declarations and signer-owned metadata. It validates the
// supplied bytes in place and never invokes the canonical planner or mutates,
// appends, regroups, fee-pools, or repairs the group.
func (s *Service) ValidateFrozenComponentContext(request signerapi.ComponentRequest) (*PlanResult, signerapi.GroupSignRequest, *ServiceError) {
	if err := request.Validate(); err != nil {
		return nil, signerapi.GroupSignRequest{}, badRequest(err.Error())
	}
	group, decodeErr := canonical.DecodeGroupHex(request.GroupBytesHex)
	if decodeErr != nil {
		return nil, signerapi.GroupSignRequest{}, badRequest(decodeErr.Error())
	}
	allTxns := makeTxnSlice(group)
	if err := validateFrozenComponentDummyPartition(request, allTxns); err != nil {
		return nil, signerapi.GroupSignRequest{}, err
	}
	// DecodeGroupHex has checked the group's consistency and recomputed its
	// ID, so a group is pre-grouped exactly when it has one.
	isPreGrouped := group.GroupID != (types.Digest{})
	if err := validateGroupBeforePolicy(allTxns, s.Planner.GenesisHashResolver, consoleOf(s.Console)); err != nil {
		return nil, signerapi.GroupSignRequest{}, err
	}

	// The partition check refused an empty prefix, so the request has at
	// least one slot and no more than the group.
	req := request.GroupSignRequest()
	evalCount := len(req.Requests)
	originals := allTxns[:evalCount]
	// Every contextual position is foreign to this request's policy and
	// signing: policy judges it and the signer signs it later, on /sign. The
	// valid-target invariant judges it here too, as it judges every position
	// of the frozen group, dummies included. For sizing, a position
	// that names one of this signer's own accounts is not foreign: its
	// authorization is sized from the signer's records, as /plan sized it, so
	// the two always agree on the dummy count.
	foreign := make(map[int]bool, len(request.ContextualPositions))
	sizingForeign := make(map[int]bool, len(request.ContextualPositions))
	holders := make(map[int]string, len(request.ContextualPositions))
	sizing := append([]signerapi.SignRequest(nil), req.Requests...)
	for _, position := range request.ContextualPositions {
		foreign[position.TargetIndex] = true
		if position.AuthAddress == "" {
			sizingForeign[position.TargetIndex] = true
			continue
		}
		holders[position.TargetIndex] = position.AuthAddress
		sizing[position.TargetIndex].AuthAddress = position.AuthAddress
		sizing[position.TargetIndex].LsigArgs = position.LsigArgs
	}

	var snapshot PlannerRuntimeSnapshot
	if s.Planner.Snapshot != nil {
		snapshot = s.Planner.Snapshot()
	}
	if _, err := s.Planner.VerifySignableKeys(snapshot, sizing, map[int]bool{}, sizingForeign); err != nil {
		return nil, signerapi.GroupSignRequest{}, s.frozenComponentPlannerError(err)
	}
	sizingItems, err := resolveHostPlanItems(snapshot, sizing, originals, map[int]bool{}, sizingForeign)
	if err != nil {
		return nil, signerapi.GroupSignRequest{}, s.frozenComponentPlannerError(err)
	}
	// Held positions of an account that leads its group are sized as /plan
	// sized them, leader and followers.
	sizingRoles, err := planGroupAuthorization(snapshot, sizing, originals, sizingItems, map[int]bool{}, sizingForeign)
	if err != nil {
		return nil, signerapi.GroupSignRequest{}, s.frozenComponentPlannerError(err)
	}
	if err := requireGroupIDs(snapshot, sizing, allTxns, sizingRoles); err != nil {
		return nil, signerapi.GroupSignRequest{}, s.frozenComponentPlannerError(err)
	}
	resourcePlan, sizingLsigIndices, sizingUsages, err := calculateLogicSigResources(s.Planner.Console, snapshot, sizing, originals, sizingItems, sizingRoles, map[int]bool{}, sizingForeign, nil, false, false)
	if err != nil {
		return nil, signerapi.GroupSignRequest{}, s.frozenComponentPlannerError(err)
	}
	// The plan this request acts on covers only what it signs: the targets.
	hostItems := make([]*hostPlanItem, len(sizingItems))
	for i, item := range sizingItems {
		if !foreign[i] {
			hostItems[i] = item
		}
	}
	roles := make(map[int]groupRole, len(sizingRoles))
	for i, role := range sizingRoles {
		if !foreign[i] {
			roles[i] = role
		}
	}
	usages := make(map[int]lsigresource.Usage, len(sizingUsages))
	for i, usage := range sizingUsages {
		if !foreign[i] {
			usages[i] = usage
		}
	}
	lsigIndices := make([]int, 0, len(sizingLsigIndices))
	for _, index := range sizingLsigIndices {
		if !foreign[index] {
			lsigIndices = append(lsigIndices, index)
		}
	}
	expectedDummies := int(resourcePlan.DummyCount)
	if expectedDummies != len(request.DummyPositions) {
		return nil, signerapi.GroupSignRequest{}, badRequest(fmt.Sprintf("frozen group declares %d dummy position(s), authorization resources require %d", len(request.DummyPositions), expectedDummies))
	}
	dummyTxns := allTxns[evalCount:]

	budgets, budgetErr := authorizationBudgets(sizing, snapshot, sizingItems, map[int]bool{}, sizingForeign, nil)
	if budgetErr != nil {
		return nil, signerapi.GroupSignRequest{}, s.frozenComponentPlannerError(budgetErr)
	}
	feeInfo, feeErr := applyGroupFees(append([]types.Transaction(nil), allTxns...), budgets, resourcePlan, lsigIndices, true)
	if feeErr != nil {
		return nil, signerapi.GroupSignRequest{}, s.frozenComponentPlannerError(feeErr)
	}
	s.Planner.logRequests(RequestToSign, req, originals, map[int]bool{}, foreign)
	authKeyTypes := make([]string, evalCount)
	for i, txReq := range req.Requests {
		if !foreign[i] {
			authKeyTypes[i] = snapshot.KeyTypes[txReq.AuthAddress]
		}
	}
	return &PlanResult{
		AllTxns: allTxns, DummyTxns: dummyTxns,
		PassthroughIndices: map[int]bool{}, PassthroughSignedTxns: map[int][]byte{},
		ForeignIndices: foreign, HasForeign: len(foreign) > 0,
		HeldForeign: heldForeignPositions(snapshot, originals, foreign, holders),
		LsigIndices: lsigIndices, DummiesNeeded: expectedDummies,
		LogicSigResourcePlan: resourcePlan, LsigUsages: usages, FeeInfo: feeInfo,
		NeedsRegroup: false, IsPreGrouped: isPreGrouped, HasPassthrough: false,
		AuthKeyTypes: authKeyTypes, KnownAddresses: knownAddressesFromSnapshot(snapshot), RotatingAddresses: rotatingAddressesFromSnapshot(snapshot),
		InvalidRekeyTargets: invalidRekeyTargetsFromSnapshot(snapshot), HostItems: hostItems, GroupRoles: roles, Frozen: true,
		presented: group,
	}, req, nil
}

func (s *Service) frozenComponentPlannerError(err *ServiceError) *ServiceError {
	if err != nil && s.IsUnlocked != nil && !s.IsUnlocked() {
		return lockedError()
	}
	return err
}

// validateFrozenComponentDummyPartition makes the request's position labels
// semantic rather than merely structural. Canonical signer-added dummies are
// reserved for the declared contiguous suffix: callers may neither fabricate a
// declared dummy nor relabel a real dummy as an original policy input.
func validateFrozenComponentDummyPartition(request signerapi.ComponentRequest, allTxns []types.Transaction) *ServiceError {
	originalCount := len(allTxns) - len(request.DummyPositions)
	if originalCount <= 0 {
		return badRequest("frozen component original prefix is empty or invalid")
	}
	original := allTxns[0]
	for offset, dummy := range allTxns[originalCount:] {
		if !signingutil.IsSignerAddedDummy(dummy, original, offset) {
			return badRequest(fmt.Sprintf("dummy position %d is not the canonical signer-added dummy", originalCount+offset))
		}
	}
	for start := 1; start < originalCount; start++ {
		canonicalSuffix := true
		for offset, candidate := range allTxns[start:] {
			if !signingutil.IsSignerAddedDummy(candidate, original, offset) {
				canonicalSuffix = false
				break
			}
		}
		if canonicalSuffix {
			return badRequest(fmt.Sprintf("canonical signer-added dummy suffix beginning at position %d must be declared as dummy_positions", start))
		}
	}
	return nil
}

func makeTxnSlice(group *canonical.Group) []types.Transaction {
	txns := make([]types.Transaction, len(group.Entries))
	for i, entry := range group.Entries {
		txns[i] = entry.Txn
	}
	return txns
}
