// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/cosigner/message"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	sigverify "github.com/aplane-algo/aplane/internal/sigconstruction/verify"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

const hostAssemblyReceiptDomain = "APLANE_BOUNDED_COSIGNER_ASSEMBLY_V2"

// componentPaths names each path the cosigned flow carries, as its component
// reports it. The planner has already refused every other transaction.
var componentPaths = map[hostPath]string{
	hostPathPureSpend:        signerapi.ComponentPathSpend,
	hostPathSpendingKeyRekey: signerapi.ComponentPathSpendingRekey,
	hostPathListedRekey:      signerapi.ComponentPathListedRekey,
}

// hostPathNeedsCosigner reports whether the cosigner signs a cosigned
// account's transaction on this path, according to host.cosigner.required_on.
// An unmapped path fails closed so a new hostPath cannot silently bypass A2.
func hostPathNeedsCosigner(metadata *hostmeta.Metadata, path hostPath) bool {
	if metadata == nil || metadata.Cosigner == nil {
		return false
	}
	name, ok := componentPaths[path]
	if !ok {
		return true
	}
	return metadata.Cosigner.RequiresPath(name)
}

func validateHostComponentPlan(req signerapi.ComponentRequest, plan *PlanResult) ([]int, *ServiceError) {
	if plan == nil || len(plan.HostItems) < len(req.GroupSignRequest().Requests) {
		return nil, internal("base component plan is incomplete")
	}
	if plan.HasPassthrough {
		return nil, badRequest("base component signing does not accept signed passthrough entries")
	}
	targets := make([]int, 0)
	for _, target := range req.Targets {
		i := target.TargetIndex
		item := plan.HostItems[i]
		if item == nil || item.Metadata == nil || item.Metadata.Cosigner == nil {
			return nil, badRequest(fmt.Sprintf("transaction %d is not a cosigned account's", i+1))
		}
		if _, ok := componentPaths[item.Path]; !ok {
			return nil, badRequest(fmt.Sprintf("transaction %d is not an admitted cosigned spend or rekey", i+1))
		}
		targets = append(targets, i)
	}
	if len(targets) == 0 {
		return nil, badRequest("base component signing requires at least one cosigned account's target")
	}
	// The cosigner signs once for every transaction a target's sender sends
	// in the group, which the first of them carries (section 10.4): each
	// must be a target here, where policy and approval see it.
	isTarget := make(map[int]bool, len(targets))
	for _, i := range targets {
		isTarget[i] = true
	}
	for _, i := range targets {
		sender := plan.AllTxns[i].Sender
		for j := range req.GroupSignRequest().Requests {
			if !isTarget[j] && plan.AllTxns[j].Sender == sender {
				return nil, badRequest(fmt.Sprintf("transaction %d is from %s, whose cosigned transaction %d covers every transaction from it in the group: sign them all as targets here", j+1, sender, i+1))
			}
		}
	}
	return targets, nil
}

func (s *Service) PrepareHostComponentWithContext(ctx context.Context, req signerapi.ComponentRequest, session *keystore.KeySession) (*signerapi.ComponentResponse, *ServiceError) {
	if ctx == nil {
		ctx = context.Background()
	}
	// The prompt is held under the request's ID and the response returns
	// it, so a direct caller that supplies none gets one for both.
	req.RequestID = RequestID(req.RequestID)
	if s.Planner == nil || s.Approval == nil || s.Executor == nil {
		return nil, internal("signing service not fully configured")
	}
	if session == nil {
		return nil, internal("key session is nil")
	}
	plan, groupReq, err := s.ValidateFrozenComponentContext(req)
	if err != nil {
		return nil, err
	}
	targets, validationErr := validateHostComponentPlan(req, plan)
	if validationErr != nil {
		return nil, validationErr
	}
	plannedUsages, usageErr := plannedTargetUsages(plan, targets)
	if usageErr != nil {
		return nil, usageErr
	}
	outcome, gateErr := s.approveGroupWithPlanContext(ctx, groupReq, plan)
	if gateErr != nil {
		return nil, gateErr
	}
	if bindErr := checkApprovalBinding(groupReq, plan); bindErr != nil {
		return nil, bindErr
	}
	// A group-signing leader's signature binds the later positions the gates
	// judged with it; the approval recorded them.
	followerMasks, maskErr := s.approvedFollowerMasks(plan, targets, func(i int) string { return groupReq.Requests[i].AuthAddress })
	if maskErr != nil {
		return nil, maskErr
	}
	useCtx, endKeyUse, useErr := s.openKeyUse(ctx)
	if useErr != nil {
		s.logSessionEndedAfterApproval(groupReq, plan, useErr)
		return nil, useErr
	}
	defer endKeyUse()
	byIndex := make(map[int]signerapi.Component, len(targets))
	for _, account := range targetAccounts(groupReq, targets) {
		if refused := s.keyUseRefused(ctx, useCtx); refused != nil {
			endKeyUse()
			s.logSessionEndedAfterApproval(groupReq, plan, refused)
			return nil, refused
		}
		signed, signErr := signBaseComponents(useCtx, plan, account.address, account.targets, followerMasks, session)
		if signErr != nil {
			classified := s.classifyKeyUseError(ctx, useCtx, signErr)
			endKeyUse()
			s.logSessionEndedAfterApproval(groupReq, plan, classified)
			return nil, classified
		}
		for _, component := range signed {
			byIndex[component.TargetIndex] = component
		}
	}
	components := make([]signerapi.Component, 0, len(targets))
	for _, targetIndex := range targets {
		component := byIndex[targetIndex]
		component.LsigResources = plannedUsages[targetIndex]
		components = append(components, component)
	}
	if refused := s.keyUseRefused(ctx, useCtx); refused != nil {
		endKeyUse()
		s.logSessionEndedAfterApproval(groupReq, plan, refused)
		return nil, refused
	}
	// Release the key use before blocking console or audit writes so a stalled
	// terminal or disk cannot hold a lock's drain, then recheck the session
	// before returning.
	endKeyUse()
	consoleOf(s.Console).Printf("[GROUP] Prepared %d base component(s) for cosigned accounts\n", len(components))
	records := s.logHostComponentsApproved(req, plan, targets, outcome)
	if refused := s.keyUseRefused(ctx, nil); refused != nil {
		s.logWithheldRecords(records, refused)
		return nil, refused
	}
	return &signerapi.ComponentResponse{RequestID: req.RequestID, Components: components}, nil
}

func (s *Service) logHostComponentsApproved(req signerapi.ComponentRequest, plan *PlanResult, targets []int, outcome approvalOutcome) []SignedRecord {
	if s.AuditLog == nil || plan == nil {
		return nil
	}
	groupReq := req.GroupSignRequest()
	// The group is frozen: each component signs its target's final TxID. The
	// signer never signs the group's dummies: the client signs them itself
	// and sends them as foreign positions to /sign and as passthrough to
	// /sign/assemble, so no record counts them (signerSignedDummies).
	group := auditedGroup(plan)
	records := make([]SignedRecord, 0, len(targets))
	for _, index := range targets {
		if index < 0 || index >= len(groupReq.Requests) || index >= len(plan.AllTxns) {
			continue
		}
		txReq := groupReq.Requests[index]
		const details = "base component of a cosigned account released after policy and operator approval"
		record := group.record(index, txReq.AuthAddress, details, outcome)
		s.AuditLog.LogSignApproved(record)
		records = append(records, record)
	}
	return records
}

// plannedTargetUsages are what the frozen group's plan sized for each target,
// from the one snapshot it was checked against. Its base component reports it
// so a client can give the target the same resources when it signs the
// group's other positions. A cosigned target is a host LogicSig the plan
// always sizes, so one with none is refused.
func plannedTargetUsages(plan *PlanResult, targets []int) (map[int]*signerapi.LogicSigResourceUsage, *ServiceError) {
	usages := make(map[int]*signerapi.LogicSigResourceUsage, len(targets))
	for _, i := range targets {
		usage, ok := plan.LsigUsages[i]
		if !ok {
			return nil, internal(fmt.Sprintf("transaction %d: the plan sized no LogicSig authorization for it", i+1))
		}
		usages[i] = &signerapi.LogicSigResourceUsage{ProgramBytes: usage.ProgramBytes, ArgumentBytes: usage.ArgumentBytes, MaxOpcodeCost: usage.MaxOpcodeCost}
	}
	return usages, nil
}

// accountTargets are one authorizing account's targets, in group order.
type accountTargets struct {
	address string
	targets []int
}

// targetAccounts groups targets by the account that authorizes them, in the
// order each account first appears in the group.
func targetAccounts(req signerapi.GroupSignRequest, targets []int) []accountTargets {
	sorted := slices.Clone(targets)
	slices.Sort(sorted)
	var accounts []accountTargets
	position := make(map[string]int)
	for _, i := range sorted {
		address := req.Requests[i].AuthAddress
		at, seen := position[address]
		if !seen {
			at = len(accounts)
			position[address] = at
			accounts = append(accounts, accountTargets{address: address})
		}
		accounts[at].targets = append(accounts[at].targets, i)
	}
	return accounts
}

// signBaseComponents signs one cosigned account's base components, one for
// each of its targets. A base that signs each transaction signs each target's
// ID; a group-signing base signs each sender's group message once
// (internal/groupauth), and every target from that sender carries it, over
// the leader's follower mask from followerMasks (approvedFollowerMasks). One
// assembly receipt covers all of the account's targets (section 10.4).
func signBaseComponents(ctx context.Context, plan *PlanResult, account string, targets []int, followerMasks map[int]uint64, session componentKeyGetter) ([]signerapi.Component, *ServiceError) {
	keyMaterial, loadErr := loadHostKeyMaterial(ctx, session, account, "host spending key")
	if loadErr != nil {
		return nil, loadErr
	}
	defer zeroLoadedKeyMaterial(keyMaterial)
	if err := ctx.Err(); err != nil {
		return nil, canceledSignRequest(err)
	}
	if keyMaterial.Host == nil || keyMaterial.Host.Cosigner == nil {
		return nil, badRequest("loaded key does not authorize cosigned component signing")
	}
	provider := coresigning.GetProviderForKey(keyMaterial.Type, keyMaterial.BaseKeyType)
	baseProvider := lsigprovider.Get(keyMaterial.BaseKeyType)
	if provider == nil || baseProvider == nil {
		return nil, internal("base signing provider is unavailable")
	}
	groupSigning := lsigprovider.AuthorizesGroups(keyMaterial.Type)
	groupArgs := make(map[types.Address][][]byte)
	defer func() {
		for _, args := range groupArgs {
			zeroGeneratedArgs(args)
		}
	}()
	sign := func(messageBytes []byte) ([][]byte, *ServiceError) {
		signature, signErr := provider.SignMessage(keyMaterial, messageBytes)
		if signErr != nil {
			return nil, internal(fmt.Sprintf("failed to sign base component: %v", signErr))
		}
		defer crypto.ZeroBytes(signature)
		packed, packErr := baseProvider.BuildArgs(signature, nil)
		if packErr != nil {
			return nil, internal(fmt.Sprintf("pack base component: %v", packErr))
		}
		// The slots may share the signature's memory, which is zeroed on
		// return: the caller gets its own copy.
		args := make([][]byte, len(packed))
		for i, slot := range packed {
			args[i] = bytes.Clone(slot)
		}
		if err := validateBaseArgs(keyMaterial, messageBytes, args); err != nil {
			zeroGeneratedArgs(args)
			return nil, err
		}
		return args, nil
	}

	components := make([]signerapi.Component, 0, len(targets))
	receiptTargets := make([]receiptTarget, 0, len(targets))
	for _, targetIndex := range targets {
		if err := ctx.Err(); err != nil {
			return nil, canceledSignRequest(err)
		}
		item := plan.HostItems[targetIndex]
		if integrityErr := verifyHostPlanIntegrity(item, keyMaterial); integrityErr != nil {
			return nil, integrityErr
		}
		componentPath, admitted := componentPaths[item.Path]
		if !admitted {
			return nil, badRequest("loaded key does not authorize cosigned component signing")
		}
		txn := plan.AllTxns[targetIndex]
		var txID [32]byte
		copy(txID[:], algocrypto.TransactionID(txn))
		var baseArgs [][]byte
		if groupSigning {
			args, signed := groupArgs[txn.Sender]
			if !signed {
				// targetAccounts hands targets in group order after
				// validateHostComponentPlan checked every sender slot, so the
				// first target seen per sender is its leader, whose follower
				// mask the caller built from the gates.
				followerMask, maskErr := leaderFollowerMask(followerMasks, targetIndex)
				if maskErr != nil {
					return nil, maskErr
				}
				groupMessage := groupauth.Message(txID, followerMask)
				var signErr *ServiceError
				if args, signErr = sign(groupMessage[:]); signErr != nil {
					return nil, signErr
				}
				groupArgs[txn.Sender] = args
			}
			baseArgs = args
		} else {
			var signErr *ServiceError
			if baseArgs, signErr = sign(txID[:]); signErr != nil {
				return nil, signErr
			}
		}
		component := signerapi.Component{
			TargetIndex: targetIndex, Kind: signerapi.ComponentTargetKindBase,
			AuthAddress: account, RuntimeArgs: encodeRuntimeArgs(item.RuntimeArgs),
			SignatureScheme: keyMaterial.BaseKeyType, Path: componentPath,
		}
		for _, arg := range baseArgs {
			component.BaseSignatures = append(component.BaseSignatures, hex.EncodeToString(arg))
		}
		if !groupSigning {
			zeroGeneratedArgs(baseArgs)
		}
		components = append(components, component)
		receiptTargets = append(receiptTargets, receiptTarget{index: targetIndex, txID: txID, runtimeArgs: item.RuntimeArgs})
	}
	receiptMessage, receiptErr := hostAssemblyReceiptMessage(account, keyMaterial.Host, receiptTargets)
	if receiptErr != nil {
		return nil, internal(fmt.Sprintf("build assembly receipt: %v", receiptErr))
	}
	receipt, receiptSignErr := provider.SignMessage(keyMaterial, receiptMessage[:])
	if receiptSignErr != nil {
		return nil, internal(fmt.Sprintf("sign assembly receipt: %v", receiptSignErr))
	}
	defer crypto.ZeroBytes(receipt)
	for i := range components {
		components[i].AssemblyReceipt = hex.EncodeToString(receipt)
	}
	return components, nil
}

// hostSpendingProofVerifies checks a spending proof through the construction the
// workflow completes for this account's durable base, after checking that the
// account's durable argument layout is that construction's. A base the workflow can't
// complete, or metadata that disagrees with its construction, is refused at the same
// point as a proof that fails to verify.
func hostSpendingProofVerifies(keyMaterial *coresigning.KeyMaterial, workflow hostSigningWorkflow, message []byte, proof ...[]byte) bool {
	construction, supported := hostSpendingConstruction(keyMaterial.Host.Contract, keyMaterial.BaseKeyType, workflow)
	return supported && hostProofVerifies(construction, keyMaterial, message, proof)
}

// hostReceiptVerifies checks an assembly receipt: the spending key's raw
// signature over the receipt message, which a base whose signature spans several
// argument slots carries in its construction's encoding, as its spending proof
// is carried.
func hostReceiptVerifies(keyMaterial *coresigning.KeyMaterial, message, receipt []byte) bool {
	construction, supported := hostSpendingConstruction(keyMaterial.Host.Contract, keyMaterial.BaseKeyType, hostWorkflowCosigner)
	if !supported {
		return false
	}
	slots, err := construction.PackSignature(receipt)
	return err == nil && hostProofVerifies(construction, keyMaterial, message, slots)
}

func hostProofVerifies(construction sigconstruction.Construction, keyMaterial *coresigning.KeyMaterial, message []byte, proof [][]byte) bool {
	return hostLayoutMatches(construction, keyMaterial.Host.BaseSignatureArgLayout) &&
		sigverify.Verify(construction, keyMaterial.PublicKey, message, proof...) == nil
}

func validateBaseArgs(keyMaterial *coresigning.KeyMaterial, messageBytes []byte, args [][]byte) *ServiceError {
	if err := checkBaseSignatureLayout(keyMaterial.Host.BaseSignatureArgLayout, args); err != nil {
		return err
	}
	if !hostSpendingProofVerifies(keyMaterial, hostWorkflowCosigner, messageBytes, args...) {
		return internal("generated base component failed verification")
	}
	return nil
}

func loadHostKeyMaterial(ctx context.Context, session componentKeyGetter, account, label string) (*coresigning.KeyMaterial, *ServiceError) {
	keyMaterial, err := session.GetKeyWithContext(ctx, account)
	if err != nil {
		switch {
		case errors.Is(err, keystore.ErrStoreLocked):
			return nil, lockedError()
		case errors.Is(err, keystore.ErrKeyNotFound):
			return nil, badRequest(fmt.Sprintf("%s %q not found", label, account))
		default:
			return nil, internal(fmt.Sprintf("failed to load %s: %v", label, err))
		}
	}
	if keyMaterial == nil {
		return nil, internal(fmt.Sprintf("loaded %s material is nil", label))
	}
	return keyMaterial, nil
}

// assembleAccountTargets assembles one cosigned account's targets. Every
// transaction from a target's sender must be one of them: the account's first
// transaction in the group carries what its later ones rest on, the cosigner's
// signature and, on a group-signing base, the base signature (section 10.4).
// One assembly receipt, which the account's spending key made at base
// component time, covers them all.
func assembleAccountTargets(ctx context.Context, account string, targets []signerapi.AssemblyTarget, group *canonical.Group, session componentKeyGetter) (map[int]string, *ServiceError) {
	keyMaterial, loadErr := loadHostKeyMaterial(ctx, session, account, "host account key")
	if loadErr != nil {
		return nil, loadErr
	}
	defer zeroLoadedKeyMaterial(keyMaterial)
	if err := ctx.Err(); err != nil {
		return nil, canceledSignRequest(err)
	}
	metadata := keyMaterial.Host
	if metadata == nil || metadata.Cosigner == nil {
		return nil, badRequest(fmt.Sprintf("target index %d is not a cosigned account's", targets[0].TargetIndex))
	}
	targets = slices.Clone(targets)
	slices.SortFunc(targets, func(a, b signerapi.AssemblyTarget) int { return a.TargetIndex - b.TargetIndex })
	isTarget := make(map[int]bool, len(targets))
	senders := make(map[types.Address]bool)
	for _, target := range targets {
		isTarget[target.TargetIndex] = true
		senders[group.Entries[target.TargetIndex].Txn.Sender] = true
	}
	leaders := make(map[types.Address]int)
	for i, entry := range group.Entries {
		sender := entry.Txn.Sender
		if !senders[sender] {
			continue
		}
		if !isTarget[i] {
			return nil, badRequest(fmt.Sprintf("transaction %d is from %s, whose transactions in the group the cosigner approves together: assemble every one of them as this account's target", i+1, sender))
		}
		if _, seen := leaders[sender]; !seen {
			leaders[sender] = i
		}
	}
	// Each sender's follower mask is its targets after its leader, which the
	// loop above made every one of its later transactions. Assembly only
	// checks signatures, which the signer and the cosigner made over the
	// masks their gates built, so a target set that disagrees with them fails
	// here and on chain.
	followerMasks := make(map[types.Address]uint64)
	for _, target := range targets {
		sender := group.Entries[target.TargetIndex].Txn.Sender
		if target.TargetIndex > leaders[sender] {
			followerMasks[sender] |= 1 << target.TargetIndex
		}
	}

	// The receipt: every target carries the same one, over all of them.
	receipt, decodeReceiptErr := decodeAssemblySignatureHex(targets[0].AssemblyReceipt, "assembly_receipt")
	if decodeReceiptErr != nil {
		return nil, decodeReceiptErr
	}
	defer crypto.ZeroBytes(receipt)
	type classified struct {
		path        hostPath
		runtimeArgs map[string][]byte
	}
	classifiedTargets := make([]classified, len(targets))
	receiptTargets := make([]receiptTarget, len(targets))
	for i, target := range targets {
		if target.AssemblyReceipt != targets[0].AssemblyReceipt {
			return nil, badRequest(fmt.Sprintf("target index %d carries another assembly receipt than the account's other targets", target.TargetIndex))
		}
		entry := group.Entries[target.TargetIndex]
		// The path is decided again here, from the canonical transaction and
		// the stored contract, so a client that skipped the cosigner on a
		// target that needs it gets no transaction.
		path, _, classifyErr := hostAccountPath(entry.Txn, metadata, keyMaterial.Parameters)
		if classifyErr != nil {
			return nil, withTransactionIndex(target.TargetIndex, classifyErr)
		}
		if _, ok := componentPaths[path]; !ok {
			return nil, badRequest(fmt.Sprintf("target index %d is not an admitted cosigned spend or rekey", target.TargetIndex))
		}
		runtimeArgs, runtimeErr := validateHostRuntimeArgs(target.RuntimeArgs, metadata, path)
		if runtimeErr != nil {
			return nil, withTransactionIndex(target.TargetIndex, runtimeErr)
		}
		classifiedTargets[i] = classified{path: path, runtimeArgs: runtimeArgs}
		receiptTargets[i] = receiptTarget{index: target.TargetIndex, txID: entry.TxID, runtimeArgs: runtimeArgs}
	}
	receiptMessage, receiptErr := hostAssemblyReceiptMessage(account, metadata, receiptTargets)
	if receiptErr != nil || !hostReceiptVerifies(keyMaterial, receiptMessage[:], receipt) {
		return nil, badRequest(fmt.Sprintf("account %s's assembly receipt is invalid or stale", account))
	}

	cosignerPublicKey, publicKeyErr := hex.DecodeString(metadata.Cosigner.PublicKeyHex)
	if publicKeyErr != nil {
		return nil, internal("stored cosigner public key is invalid")
	}
	groupSigning := lsigprovider.AuthorizesGroups(keyMaterial.Type)
	signed := make(map[int]string, len(targets))
	for i, target := range targets {
		entry := group.Entries[target.TargetIndex]
		path := classifiedTargets[i].path
		leaderIndex := leaders[entry.Txn.Sender]
		follower := leaderIndex != target.TargetIndex
		signedTxnHex, err := assembleCosignedTarget(cosignedTarget{
			target: target, entry: entry, path: path, runtimeArgs: classifiedTargets[i].runtimeArgs,
			follower: follower, groupSigning: groupSigning,
			leaderTxID:        group.Entries[leaderIndex].TxID,
			followerMask:      followerMasks[entry.Txn.Sender],
			cosignerPublicKey: cosignerPublicKey,
		}, keyMaterial)
		if err != nil {
			return nil, err
		}
		signed[target.TargetIndex] = signedTxnHex
	}
	return signed, nil
}

// cosignedTarget is one target of an account's assembly, classified.
type cosignedTarget struct {
	target            signerapi.AssemblyTarget
	entry             canonical.Txn
	path              hostPath
	runtimeArgs       map[string][]byte
	follower          bool
	groupSigning      bool
	leaderTxID        [32]byte
	followerMask      uint64
	cosignerPublicKey []byte
}

func assembleCosignedTarget(t cosignedTarget, keyMaterial *coresigning.KeyMaterial) (string, *ServiceError) {
	metadata := keyMaterial.Host
	target, entry := t.target, t.entry
	baseArgs, decodeErr := decodeBaseArgs(target, metadata)
	if decodeErr != nil {
		return "", decodeErr
	}
	defer zeroGeneratedArgs(baseArgs)
	baseMessage := entry.TxID
	if t.groupSigning {
		baseMessage = groupauth.Message(t.leaderTxID, t.followerMask)
	}
	if err := validateBaseArgs(keyMaterial, baseMessage[:], baseArgs); err != nil {
		return "", badRequest(fmt.Sprintf("target index %d base signatures are invalid", target.TargetIndex))
	}
	needsCosigner := hostPathNeedsCosigner(metadata, t.path)
	if t.follower && needsCosigner && !metadata.Cosigner.RequiresPath(hostmeta.PathSpend) {
		// The program refuses it: the sender's first transaction, a spend,
		// carries no cosigner signature for it to rest on.
		return "", badRequest(fmt.Sprintf("target index %d needs the cosigner after another of its sender's transactions; its cosigner signs only rekeys, so a cosigned rekey must be the account's only transaction in the group", target.TargetIndex))
	}
	var cosignerSignature []byte
	switch {
	case !needsCosigner:
		// Paths outside required_on (a listed rekey, or a spend on a
		// rekey-only cosigned account) never ask the cosigner and carry no
		// cosigner signature.
		if target.CosignerSignature != "" {
			return "", badRequest(fmt.Sprintf("target index %d takes no cosigner_signature on %s", target.TargetIndex, componentPaths[t.path]))
		}
	case target.CosignerSignature == "":
		return "", badRequest(fmt.Sprintf("target index %d needs a cosigner_signature on %s", target.TargetIndex, componentPaths[t.path]))
	default:
		var cosignerErr *ServiceError
		if cosignerSignature, cosignerErr = decodeAssemblySignatureHex(target.CosignerSignature, "cosigner_signature"); cosignerErr != nil {
			return "", cosignerErr
		}
		defer crypto.ZeroBytes(cosignerSignature)
		cosignerMessage := message.Message(t.leaderTxID, t.followerMask)
		if err := verifyCosignerAssemblySignature(metadata.Cosigner.ComponentKeyType, t.cosignerPublicKey, cosignerMessage[:], cosignerSignature); err != nil {
			return "", badRequest(fmt.Sprintf("target index %d cosigner_signature invalid: %v", target.TargetIndex, err))
		}
	}
	item := &hostPlanItem{Path: t.path, Metadata: metadata, RuntimeArgs: t.runtimeArgs, SpendingPublicKey: keyMaterial.PublicKey}
	derivedArgs, deriveErr := hostDerivedArgs(entry.Txn, keyMaterial, metadata, t.path)
	if deriveErr != nil {
		return "", deriveErr
	}
	defer zeroDerivedArgs(derivedArgs)
	// A follower leaves the cosigner's signature, and on a group-signing base
	// the base signature, to the sender's first transaction.
	omit := leaderOnly{base: t.follower && t.groupSigning, cosigner: t.follower}
	if omit.base {
		zeroGeneratedArgs(baseArgs)
		baseArgs = nil
	}
	if omit.cosigner {
		cosignerSignature = nil
	}
	args, argsErr := assembleHostArgsWithCosigner(metadata, item, omit, baseArgs, derivedArgs, cosignerSignature)
	if argsErr != nil {
		return "", argsErr
	}
	lsigAccount := algocrypto.LogicSigAccount{Lsig: types.LogicSig{Logic: keyMaterial.Bytecode, Args: args}}
	address, addressErr := lsigAccount.Address()
	if addressErr != nil || address.String() != target.AuthAddress {
		return "", internal(fmt.Sprintf("loaded host program does not match account %s", target.AuthAddress))
	}
	_, signedBytes, signErr := algocrypto.SignLogicSigAccountTransaction(lsigAccount, entry.Txn)
	if signErr != nil {
		return "", internal(fmt.Sprintf("failed to assemble host transaction: %v", signErr))
	}
	if validateErr := validateAssembledHostTarget(target, entry, signedBytes); validateErr != nil {
		return "", validateErr
	}
	return hex.EncodeToString(signedBytes), nil
}

func decodeBaseArgs(target signerapi.AssemblyTarget, metadata *hostmeta.Metadata) ([][]byte, *ServiceError) {
	if len(target.BaseSignatures) != metadata.BaseSignatureArgLayout.Count {
		return nil, badRequest(fmt.Sprintf("target index %d base signature count does not match stored layout", target.TargetIndex))
	}
	args := make([][]byte, len(target.BaseSignatures))
	for i, value := range target.BaseSignatures {
		arg, err := decodeAssemblySignatureHex(value, fmt.Sprintf("base_signatures[%d]", i))
		if err != nil {
			zeroGeneratedArgs(args)
			return nil, err
		}
		args[i] = arg
	}
	return args, nil
}

func validateAssembledHostTarget(target signerapi.AssemblyTarget, entry canonical.Txn, signedBytes []byte) *ServiceError {
	var signed types.SignedTxn
	if err := msgpack.Decode(signedBytes, &signed); err != nil {
		return internal(fmt.Sprintf("failed to decode assembled host transaction: %v", err))
	}
	if !bytes.Equal(algocrypto.TransactionID(signed.Txn), entry.TxID[:]) {
		return internal(fmt.Sprintf("assembled host transaction at index %d does not match canonical transaction", target.TargetIndex))
	}
	if entry.Txn.Sender.String() != target.AuthAddress && signed.AuthAddr.String() != target.AuthAddress {
		return internal(fmt.Sprintf("assembled host transaction at index %d does not bind host account %s", target.TargetIndex, target.AuthAddress))
	}
	return nil
}

// receiptTarget is one target an assembly receipt covers.
type receiptTarget struct {
	index       int
	txID        [32]byte
	runtimeArgs map[string][]byte
}

// hostAssemblyReceiptMessage is what an account's spending key signs at base
// component time and assembly checks: the account, its stored metadata, and
// each of its targets in group order, with its position, transaction ID and
// runtime arguments.
func hostAssemblyReceiptMessage(account string, metadata *hostmeta.Metadata, targets []receiptTarget) ([32]byte, error) {
	metadataJSON, err := json.Marshal(hostmeta.Clone(metadata))
	if err != nil {
		return [32]byte{}, err
	}
	var transcript bytes.Buffer
	writeReceiptField(&transcript, []byte(hostAssemblyReceiptDomain))
	writeReceiptField(&transcript, []byte(account))
	metadataHash := sha512.Sum512_256(metadataJSON)
	writeReceiptField(&transcript, metadataHash[:])
	_ = binary.Write(&transcript, binary.BigEndian, uint32(len(targets)))
	for _, target := range targets {
		_ = binary.Write(&transcript, binary.BigEndian, uint32(target.index))
		writeReceiptField(&transcript, target.txID[:])
		names := make([]string, 0, len(target.runtimeArgs))
		for name := range target.runtimeArgs {
			names = append(names, name)
		}
		sort.Strings(names)
		_ = binary.Write(&transcript, binary.BigEndian, uint32(len(names)))
		for _, name := range names {
			writeReceiptField(&transcript, []byte(name))
			writeReceiptField(&transcript, target.runtimeArgs[name])
		}
	}
	return sha512.Sum512_256(transcript.Bytes()), nil
}

func writeReceiptField(dst *bytes.Buffer, value []byte) {
	_ = binary.Write(dst, binary.BigEndian, uint32(len(value)))
	_, _ = dst.Write(value)
}

func encodeRuntimeArgs(args map[string][]byte) map[string]string {
	if len(args) == 0 {
		return nil
	}
	out := make(map[string]string, len(args))
	for name, value := range args {
		out[name] = hex.EncodeToString(value)
	}
	return out
}
