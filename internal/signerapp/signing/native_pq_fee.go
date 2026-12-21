// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"fmt"
	"math"
	"math/bits"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	sdkconfig "github.com/algorand/go-algorand-sdk/v2/protocol/config"
	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const feeFactorScale = uint64(1_000_000)

type authorizationBudget struct {
	pqScheme          string
	mutable           bool
	maxFeeConstrained bool
	maxFee            uint64
}

func authorizationBudgets(requests []signerapi.SignRequest, txns []types.Transaction, snapshot PlannerRuntimeSnapshot, hostItems []*hostPlanItem, passthrough, foreign map[int]bool, passthroughBytes map[int][]byte) ([]authorizationBudget, *ServiceError) {
	budgets := make([]authorizationBudget, len(requests))
	for i, request := range requests {
		switch {
		case passthrough[i]:
			var stxn types.SignedTxn
			if err := msgpack.Decode(passthroughBytes[i], &stxn); err != nil {
				return nil, badRequest(fmt.Sprintf("transaction %d: cannot inspect passthrough authorization: %v", i+1, err))
			}
			scheme, err := signedTxnPQScheme(stxn)
			if err != nil {
				return nil, badRequest(fmt.Sprintf("transaction %d: %v", i+1, err))
			}
			budgets[i].pqScheme = scheme
		case foreign[i]:
			budgets[i].pqScheme = request.PQScheme
		default:
			budgets[i].mutable = true
			// A plain host has no fee ceiling, and a bounded3 account may have
			// none for the transaction's type, so its fee is unconstrained;
			// otherwise the ceiling is the one for that type.
			if i < len(hostItems) && hostItems[i] != nil {
				if fee := hostItems[i].Metadata.FeeCeilingFor(txns[i].Type); fee != nil {
					budgets[i].maxFeeConstrained = true
					budgets[i].maxFee = *fee
				}
			}
			// A held native PQ key's scheme comes from its key type; one the
			// fee rules below do not know is refused, not planned as non-PQ.
			if scheme, ok := keys.NativePQScheme(snapshot.KeyTypes[request.AuthAddress]); ok {
				budgets[i].pqScheme = string(scheme[:])
			}
		}
		if budgets[i].pqScheme != "" && budgets[i].pqScheme != nativefalcon1024.Scheme {
			return nil, badRequest(fmt.Sprintf("transaction %d: unsupported native PQ scheme %q", i+1, budgets[i].pqScheme))
		}
	}
	return budgets, nil
}

func signedTxnPQScheme(stxn types.SignedTxn) (string, error) {
	top := !stxn.PQsig.Blank()
	nested := !stxn.Lsig.PQsig.Blank()
	if top && nested {
		return "", fmt.Errorf("signed transaction carries both top-level and delegated PQ authorization")
	}
	if top {
		return string(stxn.PQsig.Scheme[:]), nil
	}
	if nested {
		return string(stxn.Lsig.PQsig.Scheme[:]), nil
	}
	return "", nil
}

func applyGroupFees(txns []types.Transaction, budgets []authorizationBudget, resourcePlan lsigresource.Plan, preferredTargets []int, immutable bool) (DummyFeeInfo, *ServiceError) {
	var info DummyFeeInfo
	params, ok := sdkconfig.Consensus[lsigresource.CurrentConsensusVersion]
	if !ok {
		return info, internal(fmt.Sprintf("SDK has no parameters for the compiled consensus contract %s", lsigresource.CurrentConsensusVersion))
	}
	pqCount := uint64(0)
	for _, budget := range budgets {
		if budget.pqScheme == nativefalcon1024.Scheme {
			pqCount++
		}
	}
	if pqCount > 0 && !params.EnablePQSchemeFalcon1024 {
		return info, internal(fmt.Sprintf("compiled consensus contract %s does not enable native Falcon-1024", lsigresource.CurrentConsensusVersion))
	}
	minFee := params.MinTxnFee
	const maxSaneMinFee = uint64(1_000_000)
	if minFee > maxSaneMinFee {
		return info, internal(fmt.Sprintf("compiled v42 minimum fee %d microAlgos is implausibly high", minFee))
	}
	var usage uint64
	var ordinaryUsage uint64
	var paid uint64
	for i, txn := range txns {
		factor := transactionFeeFactor(txn, params)
		if uint64(i) < resourcePlan.TransactionCount {
			ordinaryUsage = saturatingAdd(ordinaryUsage, factor)
		}
		if i < len(budgets) && budgets[i].pqScheme == nativefalcon1024.Scheme {
			factor = saturatingAdd(factor, nativefalcon1024.PQFeeContribution)
		}
		usage = saturatingAdd(usage, factor)
		paid = saturatingAdd(paid, uint64(txn.Fee))
	}
	ordinaryRequired, overflow := scaledFee(minFee, ordinaryUsage)
	if overflow {
		return info, badRequest("ordinary transaction fee calculation overflowed")
	}
	if paid < ordinaryRequired {
		return info, badRequest(fmt.Sprintf(
			"client-supplied group pays %d microAlgos, below the v42 ordinary transaction requirement of %d; construct the transactions with current algod suggested fees",
			paid, ordinaryRequired,
		))
	}
	usage = saturatingAdd(usage, resourcePlan.ProgramFeeFactorUsage)
	required, overflow := scaledFee(minFee, usage)
	if overflow {
		return info, badRequest("group fee calculation overflowed")
	}
	info.LSigCount = len(preferredTargets)
	info.ProgramFeeContribution, overflow = scaledFee(minFee, resourcePlan.ProgramFeeFactorUsage)
	if overflow {
		return DummyFeeInfo{}, badRequest("LogicSig program fee contribution overflowed")
	}
	pqFactor := saturatingMul(pqCount, nativefalcon1024.PQFeeContribution)
	info.NativePQFeeContribution, overflow = scaledFee(minFee, pqFactor)
	if overflow {
		return DummyFeeInfo{}, badRequest("native PQ fee contribution overflowed")
	}
	// An immutable group (pre-grouped, or carrying signatures) cannot be
	// raised, so it is only checked: it must already pay the full requirement.
	if immutable {
		if paid < required {
			return DummyFeeInfo{}, badRequest(fmt.Sprintf("immutable group pays %d microAlgos, requires at least %d under consensus fee rules", paid, required))
		}
		return info, nil
	}
	// Fee ownership: the client's fees pay the client's costs, the ordinary
	// requirement checked above plus anything the group spends when it runs,
	// such as inner transactions drawing on the group's fee credit. The signer
	// pays what authorization adds: resource-dummy bases, priced LogicSig
	// program bytes and native-PQ contributions. A client surplus never offsets
	// that charge, because the planner cannot see what the surplus is for.
	//
	// The charge is a function of the group's shape alone, never of its fees,
	// so it is the same however much the client paid. The rotating flow relies
	// on that to recover the client's spend from a prepared group.
	delta := required - ordinaryRequired
	if delta == 0 {
		return info, nil
	}
	targets := make([]int, 0, len(budgets))
	seen := make(map[int]bool, len(budgets))
	preferred := make(map[int]bool, len(preferredTargets))
	for _, index := range preferredTargets {
		preferred[index] = true
	}
	addTarget := func(index int) {
		if index >= 0 && index < len(budgets) && budgets[index].mutable && !seen[index] {
			seen[index] = true
			targets = append(targets, index)
		}
	}
	// A top-level native-PQ authorization creates its own fee contribution.
	// Prefer that signer-controlled slot before LogicSig participants so an
	// external native-PQ sponsor does not invalidate a LogicSig's compiled fee
	// ceiling. A delegated PQ LogicSig remains in the ordinary LogicSig order.
	for i, budget := range budgets {
		if budget.pqScheme == nativefalcon1024.Scheme && !preferred[i] {
			addTarget(i)
		}
	}
	for _, index := range preferredTargets {
		addTarget(index)
	}
	for i, budget := range budgets {
		if budget.mutable {
			addTarget(i)
		}
	}
	if len(targets) == 0 {
		return DummyFeeInfo{}, badRequest("the signer's authorization charge has no signer-controlled transaction to pay it")
	}
	totalCapacity := uint64(0)
	for _, target := range targets {
		current := uint64(txns[target].Fee)
		capacity := math.MaxUint64 - current
		if budgets[target].maxFeeConstrained {
			if current >= budgets[target].maxFee {
				capacity = 0
			} else {
				capacity = budgets[target].maxFee - current
			}
		}
		totalCapacity = saturatingAdd(totalCapacity, capacity)
	}
	if totalCapacity < delta {
		return DummyFeeInfo{}, badRequest(fmt.Sprintf("the signer's authorization charge of %d microAlgos exceeds signer-controlled bounded fee capacity", delta))
	}
	remaining := delta
	for _, target := range targets {
		current := uint64(txns[target].Fee)
		capacity := math.MaxUint64 - current
		if budgets[target].maxFeeConstrained {
			if current >= budgets[target].maxFee {
				continue
			}
			capacity = budgets[target].maxFee - current
		}
		add := min(remaining, capacity)
		if add == 0 {
			continue
		}
		txns[target].Fee = types.MicroAlgos(current + add)
		info.FeeIndices = append(info.FeeIndices, target)
		remaining -= add
		if remaining == 0 {
			break
		}
	}
	if remaining != 0 {
		return DummyFeeInfo{}, internal("group fee allocation failed after capacity validation")
	}
	info.TotalFees = delta
	return info, nil
}

func transactionFeeFactor(txn types.Transaction, params sdkconfig.ConsensusParams) uint64 {
	if txn.Type == types.StateProofTx {
		return 0
	}
	factor := feeFactorScale
	if txn.Type == types.HeartbeatTx && txn.HeartbeatTxnFields != nil && txn.HbChallengeDiscount {
		factor = 0
	}
	if len(txn.Note) > params.MaxTxnNoteBytes {
		factor = saturatingAdd(factor, saturatingMul(uint64(len(txn.Note)-params.MaxTxnNoteBytes), uint64(params.PerByteTxnSurcharge)))
	}
	if txn.Type == types.ApplicationCallTx {
		basicProgramBytes := params.MaxAppTotalProgramLen * (1 + params.MaxExtraAppProgramPages)
		programBytes := len(txn.ApprovalProgram) + len(txn.ClearStateProgram)
		if programBytes > basicProgramBytes {
			factor = saturatingAdd(factor, saturatingMul(uint64(programBytes-basicProgramBytes), uint64(params.PerByteTxnSurcharge)))
		}
		argBytes := 0
		for _, arg := range txn.ApplicationArgs {
			argBytes += len(arg)
		}
		if argBytes > params.MaxAppTotalArgLen {
			factor = saturatingAdd(factor, saturatingMul(uint64(argBytes-params.MaxAppTotalArgLen), uint64(params.PerByteTxnSurcharge)))
		}
	}
	return factor
}

func scaledFee(base, usage uint64) (uint64, bool) {
	hi, lo := bits.Mul64(base, usage)
	if hi >= feeFactorScale {
		return math.MaxUint64, true
	}
	quotient, remainder := bits.Div64(hi, lo, feeFactorScale)
	if remainder != 0 {
		if quotient == math.MaxUint64 {
			return math.MaxUint64, true
		}
		quotient++
	}
	return quotient, false
}

func saturatingAdd(a, b uint64) uint64 {
	if b > math.MaxUint64-a {
		return math.MaxUint64
	}
	return a + b
}

func saturatingMul(a, b uint64) uint64 {
	if a != 0 && b > math.MaxUint64/a {
		return math.MaxUint64
	}
	return a * b
}
