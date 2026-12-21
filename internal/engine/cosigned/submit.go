// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package cosigned

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/clientsign"
	"github.com/aplane-algo/aplane/internal/cosigner/canonical"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

type cosignedTarget struct {
	Index                    int
	Sender                   string
	Account                  string
	CosignerComponentKeyType string
	CosignerPublicKey        string
	CosignerRequiredOn       []string
	// HostFeeCeiling is the account's on-chain fee ceiling for the target's
	// transaction type, nil when it has none: a plain host never has one, and
	// a bounded3 account may lack either of its two.
	HostFeeCeiling *feeCeiling
	// HostResources is what the signer planned for the target in the frozen
	// group, as its base component reports, once components are in: what the
	// position is budgeted on in the later /sign of the group's other
	// positions. A later transaction from the account plans less than its
	// path, since its first carries the cosigner's signature.
	HostResources *signerapi.LogicSigResourceUsage
}

// feeCeiling is an on-chain fee ceiling and the bounds field it comes from.
type feeCeiling struct {
	name string
	fee  uint64
}

type cosignerRequestKey struct {
	ComponentKeyType string
	PublicKey        string
}

// flowRoute is the client-side route a signing_flow label takes. Every flow
// label is classified in exactly one place, routeForSigningFlow, so the
// cosigned pre-check and target assembly cannot disagree about a label: a
// target exists only for a label routed through the cosigned flow.
type flowRoute int

const (
	// flowRoutePlain signs through the ordinary client path, a host account
	// without a cosigner included: the signer's transaction-aware host path
	// sits behind /sign.
	flowRoutePlain flowRoute = iota
	// flowRouteCosigned routes through the cosigned2 component
	// orchestration.
	flowRouteCosigned
	// flowRouteUnknown fails closed: the client must be upgraded. Unknown
	// labels still enter cosigned routing so cosignedTargets rejects them
	// explicitly instead of silently falling through to ordinary signing.
	flowRouteUnknown
)

func routeForSigningFlow(flow string) flowRoute {
	switch flow {
	case "":
		return flowRoutePlain
	case signerapi.SigningFlowCosigned2:
		return flowRouteCosigned
	default:
		return flowRouteUnknown
	}
}

// CanAuthorizeOtherAccounts reports whether an account on flow may be another
// account's auth address: the client can route signing for an account
// rekeyed to it. It fails closed, so a flow this client does not know,
// rotating1 included, is never an acceptable rekey target.
func CanAuthorizeOtherAccounts(flow string) bool {
	return routeForSigningFlow(flow) != flowRouteUnknown
}

// frozenGroup is the signer-planned group that every component, signature,
// and assembly commits to. Positions from OriginalCount on are budget dummies.
type frozenGroup struct {
	BytesHex      []string
	Txns          []types.Transaction
	OriginalCount int
}

// txnUsesCosignedFlow reports whether txn requires the cosigned2 component
// flow (or an unknown flow that must fail closed in cosignedTargets). Paths
// outside host.cosigner.required_on (rekey-only spends and Corridor listed
// rekeys) sign directly through /sign unless another transaction from the same
// sender needs the flow (cosignedTargets); a missing required_on cache entry
// fails closed into cosigned2.
func (s *Signer) txnUsesCosignedFlow(account string, txn types.Transaction) bool {
	switch routeForSigningFlow(s.cache.SigningFlow(account)) {
	case flowRoutePlain:
		return false
	case flowRouteUnknown:
		return true
	}
	requiredOn, ok := s.cache.CosignerRequiredOn(account)
	if !ok {
		return true
	}
	if txn.RekeyTo.IsZero() {
		return slices.Contains(requiredOn, signerapi.ComponentPathSpend)
	}
	return slices.Contains(requiredOn, signerapi.ComponentPathSpendingRekey)
}

// HasCosignedEffectiveSigner reports whether any transaction requires a
// cosigned component flow (or an unknown signing flow that must fail closed).
func (s *Signer) HasCosignedEffectiveSigner(txns []types.Transaction) bool {
	for _, txn := range txns {
		sender := txn.Sender.String()
		effectiveSigner := s.authCache.ResolveEffectiveSigner(sender)
		if s.txnUsesCosignedFlow(effectiveSigner, txn) {
			return true
		}
	}
	return false
}

func (s *Signer) SignAndSubmitGroup(txns []types.Transaction, opts clientsign.SubmitOptions) ([]string, []types.Transaction, error) {
	if len(txns) == 0 {
		return nil, nil, fmt.Errorf("no transactions provided")
	}
	if s.algod == nil {
		return nil, nil, fmt.Errorf("algod client not configured")
	}
	if opts.Ctx == nil {
		opts.Ctx = context.Background()
	}
	w := opts.Out
	if w == nil {
		w = io.Discard
	}

	targets, err := s.cosignedTargets(txns)
	if err != nil {
		return nil, nil, err
	}
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("cosigned signing selected with no cosigned effective signers")
	}
	targetsByIndex := make(map[int]cosignedTarget, len(targets))
	for _, target := range targets {
		targetsByIndex[target.Index] = target
	}
	return s.signAndSubmitCosignedGroup(txns, targets, targetsByIndex, opts, w)
}

// signAndSubmitCosignedGroup runs the cosigned2 choreography: the user
// signer's base components, then the cosigner's for each target whose path needs
// one according to host.cosigner.required_on. Assembly checks the path again.
func (s *Signer) signAndSubmitCosignedGroup(txns []types.Transaction, targets []cosignedTarget, targetsByIndex map[int]cosignedTarget, opts clientsign.SubmitOptions, w io.Writer) ([]string, []types.Transaction, error) {
	requests, err := s.buildBaseComponentRequests(txns, targetsByIndex, opts)
	if err != nil {
		return nil, nil, err
	}
	group, err := s.planFrozenGroup(opts.Ctx, txns, requests, w)
	if err != nil {
		return nil, nil, err
	}
	if err := validateHostTargetFees(group.Txns, targets); err != nil {
		return nil, nil, err
	}
	components, baseRequestID, err := s.requestBaseComponents(opts.Ctx, group, requests, targets, targetsByIndex, opts.Batch)
	if err != nil {
		return nil, nil, err
	}
	for i, target := range targets {
		target.HostResources = components[target.Index].LsigResources
		targets[i], targetsByIndex[target.Index] = target, target
	}

	passthrough, err := s.signContextPositions(opts.Ctx, group, targetsByIndex, opts, w)
	if err != nil {
		return nil, nil, err
	}
	cosigned := make([]cosignedTarget, 0, len(targets))
	for _, target := range targets {
		if components[target.Index].NeedsCosignerFor(target.CosignerRequiredOn) {
			cosigned = append(cosigned, target)
		}
	}
	// The user side is complete, including any non-cosigned positions. Only
	// now may the client disclose the frozen group to the cosigner endpoint,
	// and only for the targets that need it.
	var cosignerSignatures map[int]string
	var cosignerRequestIDs map[cosignerRequestKey]string
	if len(cosigned) > 0 {
		cosignerSignatures, cosignerRequestIDs, err = s.requestCosignerComponentSignatures(opts.Ctx, w, group.BytesHex, group.OriginalCount, cosigned, opts.AppCallInfo)
		if err != nil {
			return nil, nil, err
		}
	}
	if skipped := len(targets) - len(cosigned); skipped > 0 {
		_, _ = fmt.Fprintf(w, "[COSIGNED] %d target(s) need no cosigner\n", skipped)
	}

	assemblyTargets := make([]signerapi.AssemblyTarget, 0, len(targets))
	for _, target := range targets {
		component := components[target.Index]
		assemblyTarget := signerapi.AssemblyTarget{
			TargetIndex: target.Index, AuthAddress: target.Account,
			BaseSignatures: component.BaseSignatures, RuntimeArgs: component.RuntimeArgs,
			AssemblyReceipt: component.AssemblyReceipt, BaseSourceRequestID: baseRequestID,
		}
		if component.NeedsCosignerFor(target.CosignerRequiredOn) {
			cosignerSignature, ok := cosignerSignatures[target.Index]
			if !ok {
				return nil, nil, fmt.Errorf("cosigner endpoint returned no signature for target index %d", target.Index)
			}
			assemblyTarget.CosignerSignature = cosignerSignature
			assemblyTarget.CosignerSourceRequestID = cosignerRequestIDs[target.requestKey()]
		}
		assemblyTargets = append(assemblyTargets, assemblyTarget)
	}
	return s.assembleAndSubmit(group, assemblyTargets, passthrough, opts, w)
}

// planFrozenGroup makes the signer-side consensus planner the sole authority
// for dummy membership, fee factors, and final group IDs, and admits only the
// planner's contracted mutations. Component signing begins only after these
// returned bytes are frozen.
func (s *Signer) planFrozenGroup(ctx context.Context, original []types.Transaction, requests []signerapi.SignRequest, w io.Writer) (frozenGroup, error) {
	response, err := s.conn.RequestGroupPlanWithContext(ctx, requests)
	if err != nil {
		return frozenGroup{}, fmt.Errorf("group planning failed: %w", err)
	}
	decoded, err := canonical.DecodeGroupHex(response.Transactions)
	if err != nil {
		return frozenGroup{}, fmt.Errorf("signer returned invalid group plan: %w", err)
	}
	planned := make([]types.Transaction, len(decoded.Entries))
	for i, entry := range decoded.Entries {
		planned[i] = entry.Txn
	}
	if err := clientsign.ValidateGroupPlan(original, planned, response.Mutations); err != nil {
		return frozenGroup{}, fmt.Errorf("invalid group plan: %w", err)
	}
	if dummies := len(planned) - len(original); dummies > 0 {
		_, _ = fmt.Fprintf(w, "[COSIGNED] Signer added %d dummy transaction(s) for LogicSig arguments/opcode budget\n", dummies)
	}
	// The report was checked against the returned bytes above, so it is what
	// the signer changed.
	if m := response.Mutations; m != nil && m.TotalFeesDelta > 0 {
		_, _ = fmt.Fprintf(w, "[COSIGNED] Signer raised fees by %d microAlgos for authorization, on transaction(s) %v\n",
			m.TotalFeesDelta, oneBasedPositions(m.FeesModified))
	}
	// DecodeGroupHex admits only canonical encodings, so re-encoding yields the
	// signer's exact bytes in normalized hex.
	return frozenGroup{BytesHex: encodeGroupHex(planned), Txns: planned, OriginalCount: len(original)}, nil
}

// oneBasedPositions numbers group positions from one, as the prompts do.
func oneBasedPositions(indices []int) []int {
	numbers := make([]int, len(indices))
	for i, index := range indices {
		numbers[i] = index + 1
	}
	return numbers
}

// baseComponentRequest builds the /sign/component request over the
// frozen group from the /plan requests. A non-target position names its
// account, as it did on /plan, so the signer sizes it from the same records
// and the two agree on the group's dummy count.
func baseComponentRequest(group frozenGroup, requests []signerapi.SignRequest, targetsByIndex map[int]cosignedTarget) signerapi.ComponentRequest {
	componentReq := signerapi.ComponentRequest{GroupBytesHex: group.BytesHex}
	for i, request := range requests {
		if _, ok := targetsByIndex[i]; ok {
			componentReq.Targets = append(componentReq.Targets, signerapi.ComponentTarget{
				TargetIndex: i, Kind: signerapi.ComponentTargetKindBase,
				AuthAddress: request.AuthAddress, LsigArgs: request.LsigArgs, AppCallInfo: request.AppCallInfo,
			})
			continue
		}
		componentReq.ContextualPositions = append(componentReq.ContextualPositions, signerapi.ComponentContextPosition{
			TargetIndex: i, AuthAddress: request.AuthAddress, LsigArgs: request.LsigArgs, AppCallInfo: request.AppCallInfo,
		})
	}
	for i := group.OriginalCount; i < len(group.BytesHex); i++ {
		componentReq.DummyPositions = append(componentReq.DummyPositions, signerapi.ComponentDummyPosition{TargetIndex: i})
	}
	return componentReq
}

// requestBaseComponents obtains the user signer's base
// component for every target over the frozen group. This is where user policy
// and operator approval run for cosigned targets, so every contextual position
// carries the caller's app call description, which the /plan requests hold:
// the approval shows another position's ABI method, as the cosigner's request
// does.
func (s *Signer) requestBaseComponents(ctx context.Context, group frozenGroup, requests []signerapi.SignRequest, targets []cosignedTarget, targetsByIndex map[int]cosignedTarget, batch *signerapi.SignBatch) (map[int]signerapi.Component, string, error) {
	componentReq := baseComponentRequest(group, requests, targetsByIndex)
	// The user signer's prompt is the one an operator answers, so the batch
	// label goes on this request alone.
	componentReq.Batch = batch
	componentResp, err := s.conn.RequestComponentsWithContext(ctx, componentReq)
	if err != nil {
		return nil, "", fmt.Errorf("base component signing failed: %w", err)
	}
	components := make(map[int]signerapi.Component, len(componentResp.Components))
	for _, component := range componentResp.Components {
		target, ok := targetsByIndex[component.TargetIndex]
		if !ok || component.Kind != signerapi.ComponentTargetKindBase || component.AuthAddress != target.Account {
			return nil, "", fmt.Errorf("signer returned an unexpected base component for target index %d", component.TargetIndex)
		}
		if _, duplicate := components[component.TargetIndex]; duplicate {
			return nil, "", fmt.Errorf("signer returned a duplicate base component for target index %d", component.TargetIndex)
		}
		components[component.TargetIndex] = component
	}
	for _, target := range targets {
		if _, ok := components[target.Index]; !ok {
			return nil, "", fmt.Errorf("signer returned no base component for target index %d", target.Index)
		}
	}
	return components, componentResp.RequestID, nil
}

// signContextPositions signs the frozen group's positions that are not cosigned
// targets, returning them as assembly passthrough items: budget dummies
// locally, and non-cosigned originals through /sign over the frozen bytes.
func (s *Signer) signContextPositions(ctx context.Context, group frozenGroup, targetsByIndex map[int]cosignedTarget, opts clientsign.SubmitOptions, w io.Writer) ([]signerapi.AssemblyPassthroughItem, error) {
	signedDummies, err := signCosignedDummies(group)
	if err != nil {
		return nil, err
	}
	if nonCosignedCount := group.OriginalCount - len(targetsByIndex); nonCosignedCount > 0 {
		_, _ = fmt.Fprintf(w, "[COSIGNED] Mixed group: signing %d non-cosigned position(s) over canonical bytes\n", nonCosignedCount)
	}
	signedOriginals, err := s.requestNonCosignedSignatures(ctx, group.Txns, group.BytesHex, group.OriginalCount, targetsByIndex, opts)
	if err != nil {
		return nil, err
	}
	passthrough := make([]signerapi.AssemblyPassthroughItem, 0, len(signedOriginals)+len(signedDummies))
	for i := 0; i < group.OriginalCount; i++ {
		if signedHex, ok := signedOriginals[i]; ok {
			passthrough = append(passthrough, signerapi.AssemblyPassthroughItem{TargetIndex: i, SignedTxnHex: signedHex})
		}
	}
	for i, signedHex := range signedDummies {
		passthrough = append(passthrough, signerapi.AssemblyPassthroughItem{TargetIndex: group.OriginalCount + i, SignedTxnHex: signedHex})
	}
	return passthrough, nil
}

// assembleAndSubmit has the signer assemble the frozen group, checks the
// result against the frozen bytes, and then simulates or submits it.
func (s *Signer) assembleAndSubmit(group frozenGroup, targets []signerapi.AssemblyTarget, passthrough []signerapi.AssemblyPassthroughItem, opts clientsign.SubmitOptions, w io.Writer) ([]string, []types.Transaction, error) {
	assemblyResp, err := s.conn.RequestAssembleWithContext(opts.Ctx, signerapi.AssemblyRequest{
		GroupBytesHex: group.BytesHex,
		Targets:       targets,
		Passthrough:   passthrough,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("group assembly failed: %w", err)
	}
	signedBytes, signedObjects, submittedTxns, err := decodeCosignedSignedGroup(assemblyResp.SignedGroup)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyAssembledAgainstFrozen(group.BytesHex, submittedTxns); err != nil {
		return nil, nil, err
	}
	return clientsign.SimulateOrSubmit(opts, s.algod, signedBytes, signedObjects, submittedTxns, group.OriginalCount, w)
}

// signModeRequest builds the sign-mode request for original position i,
// carrying the caller's LogicSig arguments and app-call context for it.
func signModeRequest(i int, authAddress, txnHex string, opts clientsign.SubmitOptions) signerapi.SignRequest {
	request := signerapi.SignRequest{AuthAddress: authAddress, TxnBytesHex: txnHex}
	if i < len(opts.LsigArgsMap) && opts.LsigArgsMap[i] != nil {
		request.LsigArgs = make(map[string]string, len(opts.LsigArgsMap[i]))
		for name, value := range opts.LsigArgsMap[i] {
			request.LsigArgs[name] = hex.EncodeToString(value)
		}
	}
	if i < len(opts.AppCallInfo) {
		request.AppCallInfo = opts.AppCallInfo[i]
	}
	return request
}

func (s *Signer) buildBaseComponentRequests(txns []types.Transaction, targetsByIndex map[int]cosignedTarget, opts clientsign.SubmitOptions) ([]signerapi.SignRequest, error) {
	requests := make([]signerapi.SignRequest, len(txns))
	for i, txn := range txns {
		txnHex := txnutil.EncodeWithPrefixHex(txn)
		if target, ok := targetsByIndex[i]; ok {
			requests[i] = signModeRequest(i, target.Account, txnHex, opts)
			continue
		}
		// Every other position is signed through /sign over the frozen group,
		// so the signer must hold its key. It is sent as the signer's own: the
		// signer sizes it from its records and can put the group's
		// authorization charge on it. A position the signer doesn't hold could
		// never be signed here, so it is refused now, before anything is
		// planned or approved.
		effectiveSigner := s.authCache.ResolveEffectiveSigner(txn.Sender.String())
		if _, held := s.cache.AuthorizationKind(effectiveSigner); !held {
			return nil, fmt.Errorf("transaction at index %d: the signer holds no key for %s; every position of a cosigned group must be signed by this signer (run keys refresh if the key is new)", i, effectiveSigner)
		}
		requests[i] = signModeRequest(i, effectiveSigner, txnHex, opts)
	}
	return requests, nil
}

// verifyAssembledAgainstFrozen pins the client's frozen-bytes invariant at the
// last step: the signer's assembled group must have one signed transaction per
// frozen canonical entry, and each assembled transaction must re-encode to
// exactly the bytes the client signed over. The signer already enforces this on
// its side and the network would reject a mismatch, but re-checking here keeps
// the client from submitting (and recording in its TxnWriter) bytes it never
// committed to.
func verifyAssembledAgainstFrozen(groupBytesHex []string, assembled []types.Transaction) error {
	if len(assembled) != len(groupBytesHex) {
		return fmt.Errorf("assembled group has %d transaction(s), want %d", len(assembled), len(groupBytesHex))
	}
	for i, txn := range assembled {
		if got := txnutil.EncodeWithPrefixHex(txn); got != groupBytesHex[i] {
			return fmt.Errorf("assembled transaction at index %d does not match the frozen canonical bytes", i)
		}
	}
	return nil
}

func validateHostTargetFees(planned []types.Transaction, targets []cosignedTarget) error {
	for _, target := range targets {
		if target.Index < 0 || target.Index >= len(planned) {
			return fmt.Errorf("cosigned target index %d is outside planned group", target.Index)
		}
		ceiling := target.HostFeeCeiling
		if ceiling == nil {
			continue
		}
		if fee := uint64(planned[target.Index].Fee); fee > ceiling.fee {
			return fmt.Errorf("bounded target at index %d: fee %d exceeds advertised %s %d", target.Index, fee, ceiling.name, ceiling.fee)
		}
	}
	return nil
}

// buildGroupSignRequests builds the per-position /sign request array for the
// frozen cosigned group: dummies as foreign placeholders, cosigned targets as
// foreign entries with LogicSig resource hints, and non-cosigned originals in sign
// mode. It returns the requests plus the non-cosigned sign-mode indices.
func (s *Signer) buildGroupSignRequests(plannedTxns []types.Transaction, groupBytesHex []string, originalCount int, cosignedTargets map[int]cosignedTarget, opts clientsign.SubmitOptions) ([]signerapi.SignRequest, []int, error) {
	signRequests := make([]signerapi.SignRequest, len(plannedTxns))
	nonCosigned := make([]int, 0, originalCount)
	for i := range plannedTxns {
		sender := plannedTxns[i].Sender.String()
		switch {
		case i >= originalCount:
			// Dummy: foreign. Already signed locally and passed through at assembly.
			signRequests[i] = signerapi.SignRequest{
				TxnBytesHex: groupBytesHex[i],
				LsigResources: &signerapi.LogicSigResourceUsage{
					ProgramBytes:  uint64(len(signing.EmbeddedDummyTealTok)),
					MaxOpcodeCost: signing.DummyOpcodeCost,
				},
			}
		case cosignedTargets[i].Account != "":
			// Cosigned target: foreign with a LogicSig resource hint. Kept in the group
			// for context and budget accounting but not signed here.
			target := cosignedTargets[i]
			if target.Sender != sender {
				return nil, nil, fmt.Errorf("cosigned target at index %d: sender %s does not match transaction sender %s", i, target.Sender, sender)
			}
			// The caller's app call description goes with it, so this
			// approval shows the position's ABI method as the base
			// component's approval does.
			signRequests[i] = signerapi.SignRequest{TxnBytesHex: groupBytesHex[i]}
			if i < len(opts.AppCallInfo) {
				signRequests[i].AppCallInfo = opts.AppCallInfo[i]
			}
			if target.HostResources == nil {
				return nil, nil, fmt.Errorf("cosigned target at index %d: the signer's base component reports no lsig_resources", i)
			}
			resources := *target.HostResources
			signRequests[i].LsigResources = &resources
		default:
			// Non-cosigned original: sign mode over the canonical bytes. Resolve
			// the effective signer so a rekeyed account is signed by — and
			// budgeted against — its auth address, matching the plan request.
			effectiveSigner := s.authCache.ResolveEffectiveSigner(sender)
			signRequests[i] = signModeRequest(i, effectiveSigner, groupBytesHex[i], opts)
			nonCosigned = append(nonCosigned, i)
		}
	}
	return signRequests, nonCosigned, nil
}

// requestNonCosignedSignatures signs the non-cosigned original positions of a
// mixed cosigned group over the frozen canonical bytes, so every signature in
// the group commits to the same final transaction IDs. Cosigned targets and
// dummies are sent as foreign — cosigned with a LogicSig resource hint for the cosigned
// authorizer so the signer's budget accounting stays exact and honest — and
// only the non-cosigned originals are signed; the cosigned positions are
// assembled later via /sign/assemble. Returns signed-transaction hex keyed by
// group index. When there are no non-cosigned originals (the all-cosigned case)
// it makes no signer call.
func (s *Signer) requestNonCosignedSignatures(ctx context.Context, plannedTxns []types.Transaction, groupBytesHex []string, originalCount int, cosignedTargets map[int]cosignedTarget, opts clientsign.SubmitOptions) (map[int]string, error) {
	signRequests, nonCosigned, err := s.buildGroupSignRequests(plannedTxns, groupBytesHex, originalCount, cosignedTargets, opts)
	if err != nil {
		return nil, err
	}

	if len(nonCosigned) == 0 {
		return map[int]string{}, nil
	}

	signResp, err := s.conn.RequestGroupSignWithContext(ctx, signRequests)
	if err != nil {
		return nil, fmt.Errorf("signing non-cosigned group positions failed: %w", err)
	}
	if len(signResp.Signed) != len(signRequests) {
		return nil, fmt.Errorf("signer returned %d signed position(s), want %d", len(signResp.Signed), len(signRequests))
	}

	signed := make(map[int]string, len(nonCosigned))
	for _, i := range nonCosigned {
		if signResp.Signed[i] == "" {
			return nil, fmt.Errorf("signer returned no signature for the non-cosigned position at index %d", i)
		}
		signed[i] = signResp.Signed[i]
	}
	return signed, nil
}

// cosignedTargets are the positions signed through the component flow: every
// transaction from a sender with one that needs it. The sender's first
// transaction carries the cosigner's one signature for all of them, so the
// signer takes each as a base target, a path without a cosigner (a listed
// rekey) included, and the cosigner judges them all.
func (s *Signer) cosignedTargets(txns []types.Transaction) ([]cosignedTarget, error) {
	cosignedSenders := make(map[types.Address]bool)
	for _, txn := range txns {
		if s.txnUsesCosignedFlow(s.authCache.ResolveEffectiveSigner(txn.Sender.String()), txn) {
			cosignedSenders[txn.Sender] = true
		}
	}
	targets := make([]cosignedTarget, 0, len(txns))
	for i, txn := range txns {
		if !cosignedSenders[txn.Sender] {
			continue
		}
		sender := txn.Sender.String()
		account := s.authCache.ResolveEffectiveSigner(sender)
		flow := s.cache.SigningFlow(account)
		if routeForSigningFlow(flow) != flowRouteCosigned {
			return nil, fmt.Errorf("account %s requires signing flow %q, which this client does not support; upgrade the client", account, flow)
		}
		cosignerComponentKeyType, ok := s.cache.CosignerComponentKeyType(account)
		if !ok {
			return nil, fmt.Errorf("cosigned account %s is missing cosigner_component_key_type metadata; run keys refresh", account)
		}
		cosignerPublicKey, ok := s.cache.CosignerPublicKey(account)
		if !ok || cosignerPublicKey == "" {
			return nil, fmt.Errorf("cosigned account %s is missing cosigner_public_key metadata; run keys refresh", account)
		}
		canonicalPublicKey, err := normalizeCosignerPublicKeyHex(cosignerPublicKey)
		if err != nil {
			return nil, fmt.Errorf("cosigned account %s has invalid cosigner_public_key metadata: %w", account, err)
		}
		cosignerRequiredOn, ok := s.cache.CosignerRequiredOn(account)
		if !ok {
			return nil, fmt.Errorf("cosigned account %s is missing cosigner required_on metadata; run keys refresh", account)
		}
		ceiling, err := s.hostFeeCeiling(account, txn.Type)
		if err != nil {
			return nil, err
		}
		targets = append(targets, cosignedTarget{
			Index:                    i,
			Sender:                   sender,
			Account:                  account,
			CosignerComponentKeyType: cosignerComponentKeyType,
			CosignerPublicKey:        canonicalPublicKey,
			CosignerRequiredOn:       cosignerRequiredOn,
			HostFeeCeiling:           ceiling,
		})
	}
	return targets, nil
}

// hostFeeCeiling is a cosigned account's on-chain fee ceiling for a
// transaction of txType: bounded2 has one for every type; bounded3 has an
// optional max_fee for every type but a key registration and an optional
// keyreg_max_fee for a key registration; a plain host has none. Missing or
// contradictory metadata, or a contract this client doesn't know, fails
// closed.
func (s *Signer) hostFeeCeiling(account string, txType types.TxType) (*feeCeiling, error) {
	contract, found := s.cache.HostContract(account)
	if !found {
		return nil, fmt.Errorf("host account %s is missing contract metadata; run keys refresh", account)
	}
	_, hasKeyregMaxFee := s.cache.HostKeyregMaxFee(account)
	switch contract {
	case signerapi.HostContractBounded2:
		maxFee, found := s.cache.HostMaxFee(account)
		if !found {
			return nil, fmt.Errorf("bounded account %s is missing max_fee metadata; run keys refresh", account)
		}
		if hasKeyregMaxFee {
			return nil, fmt.Errorf("bounded2 account %s has a keyreg_max_fee, which bounded2 never has; run keys refresh", account)
		}
		return &feeCeiling{"max_fee", maxFee}, nil
	case signerapi.HostContractBounded3:
		name, lookup := "max_fee", s.cache.HostMaxFee
		if txType == types.KeyRegistrationTx {
			name, lookup = "keyreg_max_fee", s.cache.HostKeyregMaxFee
		}
		fee, found := lookup(account)
		if !found {
			return nil, nil
		}
		return &feeCeiling{name, fee}, nil
	case signerapi.HostContractPlain1:
		if _, found := s.cache.HostMaxFee(account); found || hasKeyregMaxFee {
			return nil, fmt.Errorf("plain host account %s has a fee ceiling, which a plain host never has; run keys refresh", account)
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("host account %s has contract %q, which this client does not support; upgrade the client", account, contract)
	}
}

func (t cosignedTarget) requestKey() cosignerRequestKey {
	return cosignerRequestKey{
		ComponentKeyType: t.CosignerComponentKeyType,
		PublicKey:        t.CosignerPublicKey,
	}
}

// normalizeCosignerPublicKeyHex canonicalizes a cosigner public key as lowercase
// hex. Component key types and public keys are runtime metadata, so no
// per-family size table is consulted: integrity comes from the Witness Key ID
// selector matching the advertising endpoint and, authoritatively, from the
// on-chain LogicSig.
func normalizeCosignerPublicKeyHex(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("cosigner public key is required")
	}
	trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "0x"), "0X")
	publicKey, err := hex.DecodeString(trimmed)
	if err != nil {
		return "", fmt.Errorf("cosigner public key must be hex: %w", err)
	}
	if len(publicKey) == 0 {
		return "", fmt.Errorf("cosigner public key is empty")
	}
	return hex.EncodeToString(publicKey), nil
}

func cosignerComponentSelector(componentKeyType string, cosignerPublicKey string) (string, error) {
	if componentKeyType == "" {
		return "", fmt.Errorf("cosigner component key type is required")
	}
	canonicalPublicKey, err := normalizeCosignerPublicKeyHex(cosignerPublicKey)
	if err != nil {
		return "", err
	}
	publicKey, err := hex.DecodeString(canonicalPublicKey)
	if err != nil {
		return "", err
	}
	return witness.DeriveID(componentKeyType, publicKey), nil
}

func cosignerComponentLabel(componentKeyType, cosignerPublicKey string) string {
	selector, err := cosignerComponentSelector(componentKeyType, cosignerPublicKey)
	if err == nil {
		return fmt.Sprintf("Witness Key ID %s (%s)", selector, componentKeyType)
	}
	return fmt.Sprintf("cosigner public key %s (%s)", shortCosignerPublicKeyHex(cosignerPublicKey), componentKeyType)
}

func shortCosignerPublicKeyHex(publicKeyHex string) string {
	trimmed := strings.TrimSpace(publicKeyHex)
	trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "0x"), "0X")
	if len(trimmed) <= 24 {
		return trimmed
	}
	return trimmed[:12] + "..." + trimmed[len(trimmed)-12:]
}

func encodeGroupHex(txns []types.Transaction) []string {
	groupHex := make([]string, len(txns))
	for i, txn := range txns {
		groupHex[i] = txnutil.EncodeWithPrefixHex(txn)
	}
	return groupHex
}

// signCosignedDummies signs the frozen group's budget dummies with the dummy
// LogicSig. The client signs these itself, so it checks them again here, with
// the canonical dummy check, right before it signs.
func signCosignedDummies(group frozenGroup) ([]string, error) {
	if len(group.Txns) == 0 || group.OriginalCount < 1 || group.OriginalCount > len(group.Txns) {
		return nil, fmt.Errorf("frozen group has %d position(s) for %d original(s)", len(group.Txns), group.OriginalCount)
	}
	// The dummies are checked again before they are signed: the frozen
	// group's must be exactly the planner's canonical ones.
	if err := clientsign.ValidateCanonicalGroupAndDummies(group.Txns[0], group.Txns, group.OriginalCount); err != nil {
		return nil, err
	}
	signedDummies, err := signing.SignDummyTransactions(group.Txns[group.OriginalCount:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign cosigned dummy transactions: %w", err)
	}
	signedHex := make([]string, len(signedDummies))
	for i, signed := range signedDummies {
		signedHex[i] = hex.EncodeToString(signed)
	}
	return signedHex, nil
}

func (s *Signer) requestCosignerComponentSignatures(ctx context.Context, w io.Writer, groupBytesHex []string, originalCount int, targets []cosignedTarget, appCallInfo []*signerapi.AppCallInfo) (map[int]string, map[cosignerRequestKey]string, error) {
	byCosigner := make(map[cosignerRequestKey][]int)
	for _, target := range targets {
		key := target.requestKey()
		byCosigner[key] = append(byCosigner[key], target.Index)
	}
	required := make([]cosignerRequestKey, 0, len(byCosigner))
	for key := range byCosigner {
		required = append(required, key)
	}
	snapshot, err := s.resolveCosignerEndpoints(ctx, required, w)
	if err != nil {
		return nil, nil, err
	}
	defer snapshot.close()
	signatures := make(map[int]string, len(targets))
	requestIDs := make(map[cosignerRequestKey]string, len(byCosigner))
	for _, cosignerKey := range snapshot.keys {
		requestID, err := s.requestOneCosignerComponentSignatureSet(ctx, snapshot.routes[cosignerKey], groupBytesHex, originalCount, cosignerKey, byCosigner[cosignerKey], signatures, appCallInfo)
		if err != nil {
			return nil, nil, err
		}
		requestIDs[cosignerKey] = requestID
	}
	return signatures, requestIDs, nil
}

// requestOneCosignerComponentSignatureSet collects component signatures from a
// cosigner endpoint without verifying them cryptographically: the client treats
// component signatures as opaque material. Invalid signatures are rejected by
// the signer during cosigned assembly and, authoritatively, by the cosigned
// LogicSig on-chain.
func (s *Signer) requestOneCosignerComponentSignatureSet(ctx context.Context, endpoint *resolvedCosignerEndpoint, groupBytesHex []string, originalCount int, cosignerKey cosignerRequestKey, indices []int, signatures map[int]string, appCallInfo []*signerapi.AppCallInfo) (string, error) {
	componentSelector, err := cosignerComponentSelector(cosignerKey.ComponentKeyType, cosignerKey.PublicKey)
	if err != nil {
		return "", fmt.Errorf("failed to derive Witness Key ID for cosigner public key %s: %w", shortCosignerPublicKeyHex(cosignerKey.PublicKey), err)
	}
	componentLabel := fmt.Sprintf("Witness Key ID %s (%s)", componentSelector, cosignerKey.ComponentKeyType)

	resp, err := endpoint.client.RequestComponentsWithContext(ctx, componentRequestForIndices(groupBytesHex, originalCount, indices, signerapi.ComponentTargetKindCosigner, componentSelector, appCallInfo))
	if err != nil {
		return "", fmt.Errorf("cosigner component signing failed for %s via %s: %w", componentLabel, endpoint.source, err)
	}
	if err := collectComponentSignatures(resp, indices, cosignerKey.ComponentKeyType, signatures); err != nil {
		return "", fmt.Errorf("cosigner component signing failed for %s via %s: %w", componentLabel, endpoint.source, err)
	}
	return resp.RequestID, nil
}

func componentRequestForIndices(groupBytesHex []string, originalCount int, indices []int, kind signerapi.ComponentTargetKind, key string, appCallInfo []*signerapi.AppCallInfo) signerapi.ComponentRequest {
	targetSet := make(map[int]bool, len(indices))
	request := signerapi.ComponentRequest{GroupBytesHex: groupBytesHex}
	for _, index := range indices {
		targetSet[index] = true
		target := signerapi.ComponentTarget{TargetIndex: index, Kind: kind, ComponentKey: key}
		if index < len(appCallInfo) {
			target.AppCallInfo = appCallInfo[index]
		}
		request.Targets = append(request.Targets, target)
	}
	for index := 0; index < originalCount; index++ {
		if !targetSet[index] {
			position := signerapi.ComponentContextPosition{TargetIndex: index}
			if index < len(appCallInfo) {
				position.AppCallInfo = appCallInfo[index]
			}
			request.ContextualPositions = append(request.ContextualPositions, position)
		}
	}
	for index := originalCount; index < len(groupBytesHex); index++ {
		request.DummyPositions = append(request.DummyPositions, signerapi.ComponentDummyPosition{TargetIndex: index})
	}
	return request
}

func collectComponentSignatures(resp *signerapi.ComponentResponse, expected []int, expectedScheme string, dst map[int]string) error {
	if resp == nil {
		return fmt.Errorf("empty component sign response")
	}
	expectedSet := make(map[int]bool, len(expected))
	for _, index := range expected {
		expectedSet[index] = true
	}
	seen := make(map[int]bool, len(resp.Components))
	for _, component := range resp.Components {
		if !expectedSet[component.TargetIndex] {
			return fmt.Errorf("unexpected signature for target index %d", component.TargetIndex)
		}
		if seen[component.TargetIndex] {
			return fmt.Errorf("duplicate signature for target index %d", component.TargetIndex)
		}
		if component.SignatureScheme != expectedScheme {
			return fmt.Errorf("signature for target index %d used scheme %s, want %s", component.TargetIndex, component.SignatureScheme, expectedScheme)
		}
		seen[component.TargetIndex] = true
		dst[component.TargetIndex] = component.Signature
	}
	for _, index := range expected {
		if !seen[index] {
			return fmt.Errorf("missing signature for target index %d", index)
		}
	}
	return nil
}

// decodeCosignedSignedGroup decodes the assembled group with
// clientsign.DecodeSignedTxnToSubmit: the raw bytes are submitted and the
// decoded transactions are what verifyAssembledAgainstFrozen checks.
func decodeCosignedSignedGroup(signedHex []string) ([][]byte, []types.SignedTxn, []types.Transaction, error) {
	signedBytes := make([][]byte, len(signedHex))
	signedObjects := make([]types.SignedTxn, len(signedHex))
	txns := make([]types.Transaction, len(signedHex))
	for i, item := range signedHex {
		decoded, err := hex.DecodeString(item)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to decode assembled signed transaction at index %d: %w", i, err)
		}
		signedBytes[i] = decoded
		stxn, err := clientsign.DecodeSignedTxnToSubmit(decoded)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("assembled signed transaction at index %d: %w", i, err)
		}
		signedObjects[i] = stxn
		txns[i] = stxn.Txn
	}
	return signedBytes, signedObjects, txns, nil
}
