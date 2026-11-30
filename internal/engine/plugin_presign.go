// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package engine

// Pre-sign planning: APlane canonicalizes an unsigned plugin-supplied group
// (/plan), verifies the plan made only its contracted mutations,
// asks the plugin to sign the slots it owns over the canonical bytes (by reference,
// never exporting key material), then submits with apsigner signing the managed
// slots (/sign) — passthrough for plugin-signed and dummy slots — and checks the
// signed group against the plan before it is broadcast.
//
// Scope: APlane-managed slots + plugin-callback-signed slots + budget dummies.
// Already-signed passthrough slots supplied in the draft (e.g. Mithras verifier
// LogicSigs) are a planned follow-on.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/clientsign"
	"github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// PluginSlotSigner signs the canonical (post-/plan) bytes for the plugin-owned
// slots. The dispatch layer supplies it (closing over the plugin manager's
// signTransactions callback). It must return exactly one signed entry per request.
type PluginSlotSigner func(requests []PluginSlotSignRequest) ([]PluginSlotSigned, error)

// PluginSlotSignRequest asks the plugin to sign one canonical slot it owns.
type PluginSlotSignRequest struct {
	Index     int
	Address   string
	SignerRef string
	Encoded   string // base64 canonical unsigned transaction msgpack
}

// PluginSlotSigned is one plugin-signed slot, keyed by request index.
type PluginSlotSigned struct {
	Index   int
	Encoded string // base64 signed transaction msgpack
}

// PluginSlotAuthorization declares the authorization shape a plugin will add
// to an unsigned slot. LogicSig resources and a native-PQ scheme are mutually
// exclusive; SignRequest.Validate enforces that shared wire invariant.
type PluginSlotAuthorization struct {
	LsigResources *signerapi.LogicSigResourceUsage
	PQScheme      string
}

// SignAndSubmitWithPluginSigners runs the pre-sign planning flow. pluginSignerRefs
// maps a slot sender address to its opaque signerRef; those slots are signed by the
// plugin via signSlots. All other slots are APlane-managed (apsigner sign-mode).
// pluginSlotAuthorizations maps plugin-owned addresses to the authorization the
// plugin will attach during the callback. LogicSig resources are forwarded to
// /plan without combining program bytes, argument bytes, and opcode cost; native
// PQ is forwarded as its scheme tag. An absent entry means ordinary authorization.
// Each managed slot gets the LogicSig arguments args gives its sender. A
// plugin-signed slot gets none: the plugin's sign request has no field for
// them, and the caller refuses a group whose arguments reach one
// (apshellapp.CheckPluginGroup).
func (e *Engine) SignAndSubmitWithPluginSigners(
	ctx context.Context,
	txns []types.Transaction,
	pluginSignerRefs map[string]string,
	pluginSlotAuthorizations map[string]PluginSlotAuthorization,
	signSlots PluginSlotSigner,
	args LsigArgs,
) (*PluginSubmitResult, error) {
	if len(pluginSignerRefs) == 0 {
		return nil, fmt.Errorf("pre-sign planning requires at least one plugin signer")
	}
	if len(managedPositions(txns, pluginSignerRefs)) == 0 {
		return nil, fmt.Errorf("pre-sign planning requires at least one APlane-managed slot; use pregrouped-signed for an all-plugin group")
	}
	// Every declared plugin signer must own a slot. Otherwise the plugin output is
	// malformed (presign-plan with no plugin-signed slot is just managed signing),
	// and the callback would silently no-op — reject instead of degrading.
	if err := assertPluginSignersMatched(txns, pluginSignerRefs); err != nil {
		return nil, err
	}
	lsigArgs := args.place(txns)
	if e.AlgodClient == nil {
		return nil, ErrNoAlgodClient
	}
	// The draft carries the plugin's genesis: it must be the active algod's
	// network before any of it is planned or signed. The check includes the
	// algod consensus validation; the engine's RequestGroupPlanWithContext
	// would only repeat both on these same transactions, so the plan request
	// below goes to the signer connection directly.
	if err := e.checkActiveNetwork(ctx, txns); err != nil {
		return nil, err
	}
	if err := e.checkManagedSlotsReady(ctx, txns, pluginSignerRefs, lsigArgs); err != nil {
		return nil, err
	}

	// --- Phase 1: /plan — plugin slots foreign, managed slots sign-mode ---
	planRequests := make([]signerapi.SignRequest, len(txns))
	for i, txn := range txns {
		if _, owned := pluginSignerRefs[txn.Sender.String()]; owned {
			request := signerapi.SignRequest{TxnBytesHex: txnutil.EncodeWithPrefixHex(txn)}
			if authorization, ok := pluginSlotAuthorizations[txn.Sender.String()]; ok {
				if authorization.LsigResources != nil {
					copy := *authorization.LsigResources
					request.LsigResources = &copy
				}
				request.PQScheme = authorization.PQScheme
			}
			planRequests[i] = request
		} else {
			planRequests[i] = e.managedSignRequest(txn, lsigArgsAt(lsigArgs, i))
		}
	}

	planResp, err := e.Connection.RequestGroupPlanWithContext(ctx, planRequests)
	if err != nil {
		return nil, fmt.Errorf("group planning failed: %w", err)
	}
	originalCount := len(txns)
	// Canonical, as the cosigned plan check requires: bytes that decode
	// leniently could differ from what the signer froze.
	canonicalTxns, err := clientsign.DecodePlannedGroup(planResp.Transactions)
	if err != nil {
		return nil, err
	}

	// --- Guardrail: /plan may only make its contracted mutations ---
	// Only the group id may change an original slot, and a reported fee
	// increase a managed one; appended slots must be the planner's canonical
	// budget dummies. For plugin-owned slots this protects the plugin's HPKE
	// envelope/proof, and the fee the plugin built, which it then signs without
	// the signer's approval. For APlane-managed slots it matters just as
	// much: a Falcon-funded Mithras deposit's funder payment + app-call carry
	// HPKE-bound fields (sender/firstValid/lastValid/lease/appId), so a re-stamp
	// here would silently mint an unspendable UTXO. Enforce it rather than trust
	// an emergent property of the planner.
	if err := validatePluginPlan(txns, canonicalTxns, planResp.Mutations, pluginSignerRefs); err != nil {
		return nil, fmt.Errorf("invalid group plan: %w", err)
	}
	// What the accepted plan changed goes into the command's output, as the
	// cosigned path reports it. The plan and its report were checked above, so
	// these lines say what the signer did. The output reaches the user when the
	// command ends: with the submission or simulation, or with the error of any
	// step after this one, which keeps it (failed below).
	var output bytes.Buffer
	if dummies := len(canonicalTxns) - originalCount; dummies > 0 {
		_, _ = fmt.Fprintf(&output, "[PLUGIN] Signer added %d dummy transaction(s) for LogicSig arguments/opcode budget\n", dummies)
	}
	if m := planResp.Mutations; m != nil && m.TotalFeesDelta > 0 {
		_, _ = fmt.Fprintf(&output, "[PLUGIN] Signer raised fees by %d microAlgos for authorization, on transaction(s) %v\n",
			m.TotalFeesDelta, oneBasedPositions(m.FeesModified))
	}
	// failed returns err from a step after the plan with the output so far,
	// as a failed submission returns its own.
	failed := func(err error) (*PluginSubmitResult, error) {
		if output.Len() == 0 {
			return nil, err
		}
		return &PluginSubmitResult{Output: output.String()}, errorWithSubmissionOutput(err, output.String())
	}

	// --- Phase 2: gather plugin slots for the callback; sign dummies locally ---
	passthrough := make(map[int]string) // index -> signed txn hex
	passthroughResources := make(map[int]*signerapi.LogicSigResourceUsage)
	var callbackReqs []PluginSlotSignRequest
	expected := make(map[int]types.Transaction)
	expectedAuthorization := make(map[int]PluginSlotAuthorization)
	for i, ctxn := range canonicalTxns {
		if i < originalCount {
			if ref, owned := pluginSignerRefs[ctxn.Sender.String()]; owned {
				callbackReqs = append(callbackReqs, PluginSlotSignRequest{
					Index:     i,
					Address:   ctxn.Sender.String(),
					SignerRef: ref,
					Encoded:   base64.StdEncoding.EncodeToString(msgpack.Encode(ctxn)),
				})
				expected[i] = ctxn
				expectedAuthorization[i] = clonePluginSlotAuthorization(pluginSlotAuthorizations[ctxn.Sender.String()])
			}
		} else {
			stxn, err := signing.SignDummyTransaction(ctxn)
			if err != nil {
				return failed(fmt.Errorf("failed to sign dummy transaction at index %d: %w", i, err))
			}
			passthrough[i] = hex.EncodeToString(msgpack.Encode(stxn))
			passthroughResources[i] = dummyLogicSigResourceUsage()
		}
	}

	// --- Plugin signs its slots over the canonical bytes ---
	signed, err := signSlots(callbackReqs)
	if err != nil {
		return failed(fmt.Errorf("plugin signing failed: %w", err))
	}
	if len(signed) != len(callbackReqs) {
		return failed(fmt.Errorf("plugin returned %d signed slot(s), want %d", len(signed), len(callbackReqs)))
	}
	for _, s := range signed {
		ctxn, ok := expected[s.Index]
		if !ok {
			return failed(fmt.Errorf("plugin signed an unexpected slot at index %d", s.Index))
		}
		if _, dup := passthrough[s.Index]; dup {
			return failed(fmt.Errorf("plugin returned a duplicate slot at index %d", s.Index))
		}
		authorization := expectedAuthorization[s.Index]
		signedHex, err := validatePluginSignedSlot(ctxn, s.Encoded, authorization)
		if err != nil {
			return failed(fmt.Errorf("plugin slot at index %d: %w", s.Index, err))
		}
		passthrough[s.Index] = signedHex
		if authorization.LsigResources != nil {
			passthroughResources[s.Index] = cloneLogicSigResourceUsage(authorization.LsigResources)
		}
	}

	// --- Phase 3: /sign — passthrough plugin+dummy, sign-mode managed ---
	signRequests := make([]signerapi.SignRequest, len(canonicalTxns))
	for i, ctxn := range canonicalTxns {
		if stxnHex, ok := passthrough[i]; ok {
			signRequests[i] = signerapi.SignRequest{
				SignedTxnHex: stxnHex,
				LsigResources: cloneLogicSigResourceUsage(
					passthroughResources[i],
				),
			}
			continue
		}
		signRequests[i] = e.managedSignRequest(ctxn, lsigArgsAt(lsigArgs, i))
	}

	signResp, err := e.RequestGroupSignWithContext(ctx, signRequests)
	if err != nil {
		return failed(fmt.Errorf("server signing failed: %w", err))
	}
	finalSignedTxns, err := decodeGroupSignResponse(signResp.Signed, len(signRequests))
	if err != nil {
		return failed(err)
	}
	if err := verifySignedAgainstPlan(canonicalTxns, passthrough, finalSignedTxns); err != nil {
		return failed(err)
	}

	if e.Simulate {
		signedObjects := make([]types.SignedTxn, len(finalSignedTxns))
		for i, signedBytes := range finalSignedTxns {
			if err := msgpack.Decode(signedBytes, &signedObjects[i]); err != nil {
				return failed(fmt.Errorf("failed to decode signed transaction at index %d: %w", i, err))
			}
		}
		txIDs, simErr := signing.SimulateSignedTransactionsWithContext(ctx, signedObjects, e.AlgodClient, &output)
		return &PluginSubmitResult{TxIDs: txIDs, Output: output.String()}, errorWithSubmissionOutput(simErr, output.String())
	}
	return e.submitPlannedPluginGroup(ctx, canonicalTxns, finalSignedTxns, &output)
}

// submitPlannedPluginGroup submits the checked signed group, waits for it to
// be confirmed, and then refreshes the auth cache for any rekey in it.
func (e *Engine) submitPlannedPluginGroup(ctx context.Context, canonicalTxns []types.Transaction, signed [][]byte, output *bytes.Buffer) (*PluginSubmitResult, error) {
	txIDs, err := signing.SubmitTransactionsWithContext(ctx, signed, e.AlgodClient, true, output)
	result := &PluginSubmitResult{TxIDs: txIDs, Output: output.String()}
	if err != nil {
		return result, errorWithSubmissionOutput(err, output.String())
	}
	result.AuthRefreshWarning = e.refreshAfterConfirmedSubmit(ctx, canonicalTxns)
	return result, nil
}

// checkManagedSlotsReady gives the slots APlane signs the preconditions the
// default flow gives every transaction it signs (checkReadyToSign; the
// network check already ran on the whole draft), so a sender this mode cannot
// sign for is refused here, by its slot, before /plan rather than late at the
// signer or algod: a connected signer; each managed sender's auth address,
// queried when the cache has none, and a fresh key list when a managed slot's
// effective signer is not in it (refreshSubmitSigningState); a rotating
// account refused, since it signs alone and the signer forms its group; a
// slot whose transaction path requires a cosigned flow (or an unknown flow)
// refused, since its signatures come from that flow, which presign-plan does
// not run (uncosigned paths such as rekey-only spends and Corridor listed
// rekeys sign through /sign and are admitted); and each slot's placed
// LogicSig arguments checked against its effective signer's declared ones.
// Plugin-owned slots are the plugin's to sign and are not judged.
func (e *Engine) checkManagedSlotsReady(ctx context.Context, txns []types.Transaction, pluginSignerRefs map[string]string, lsigArgs []map[string][]byte) error {
	if !e.IsConnected() {
		return ErrNotConnected
	}
	positions := managedPositions(txns, pluginSignerRefs)
	managed := make([]types.Transaction, len(positions))
	for j, i := range positions {
		managed[j] = txns[i]
	}
	if err := e.refreshSubmitSigningState(ctx, managed); err != nil {
		return err
	}
	cosigned := e.cosignedSigner()
	for j, i := range positions {
		txn := managed[j]
		sender := txn.Sender.String()
		if e.IsRotatingAccount(sender) {
			return fmt.Errorf("transaction %d: a rotating account's transaction must be sent alone; it cannot be grouped with other transactions", i+1)
		}
		if cosigned.HasCosignedEffectiveSigner(managed[j : j+1]) {
			signer := e.AuthCache.ResolveEffectiveSigner(sender)
			kind := "spend"
			if !txn.RekeyTo.IsZero() {
				kind = "rekey"
			}
			return fmt.Errorf("transaction %d: this %s of %s needs the %q signing flow, which a presign-plan group cannot use", i+1, kind, signer, e.SignerCacheSigningFlow(signer))
		}
		if err := e.validateSlotLsigArgs(txn, lsigArgsAt(lsigArgs, i)); err != nil {
			return fmt.Errorf("transaction %d: invalid LogicSig arguments: %w", i+1, err)
		}
	}
	return nil
}

// managedPositions lists the positions of txns that APlane signs: those whose
// sender no plugin signer owns.
func managedPositions(txns []types.Transaction, pluginSignerRefs map[string]string) []int {
	var positions []int
	for i, txn := range txns {
		if _, owned := pluginSignerRefs[txn.Sender.String()]; !owned {
			positions = append(positions, i)
		}
	}
	return positions
}

// managedSignRequest builds an apsigner sign-mode request for a managed slot,
// naming the sender's effective signer and attaching lsig args.
func (e *Engine) managedSignRequest(txn types.Transaction, lsigArgs map[string][]byte) signerapi.SignRequest {
	req := signerapi.SignRequest{
		AuthAddress: e.AuthCache.ResolveEffectiveSigner(txn.Sender.String()),
		TxnBytesHex: txnutil.EncodeWithPrefixHex(txn),
		AppCallInfo: pluginAppCallInfo(txn),
	}
	if len(lsigArgs) > 0 {
		req.LsigArgs = make(map[string]string, len(lsigArgs))
		for name, value := range lsigArgs {
			req.LsigArgs[name] = hex.EncodeToString(value)
		}
	}
	return req
}

// oneBasedPositions numbers group positions from one, as the prompts do.
func oneBasedPositions(indices []int) []int {
	numbers := make([]int, len(indices))
	for i, index := range indices {
		numbers[i] = index + 1
	}
	return numbers
}

func lsigArgsAt(lsigArgs []map[string][]byte, i int) map[string][]byte {
	if i < len(lsigArgs) {
		return lsigArgs[i]
	}
	return nil
}

// assertPluginSignersMatched verifies every declared plugin signer owns at least
// one transaction in the group (matched by sender). Senders are preserved by
// /plan, so this is checked up front on the draft.
func assertPluginSignersMatched(txns []types.Transaction, refs map[string]string) error {
	for addr := range refs {
		matched := false
		for _, txn := range txns {
			if txn.Sender.String() == addr {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("declared plugin signer %s matches no transaction in the group", addr)
		}
	}
	return nil
}

// validatePluginPlan permits only the planner's contracted mutations: a group
// id over the final group, reported fee increases on original slots, and
// canonical budget dummies appended after them. Any other change (sender,
// validity window, lease, genesis, amount, app id, args) could silently break a
// plugin slot's HPKE envelope or proof, or a managed funder slot's HPKE
// binding, so it is rejected. The check is every /plan answer's
// (clientsign.ValidateGroupPlan: the report's counts, then the ordinary /sign
// path's fee and field reconciliation, then the group ID and the dummies); a
// slot changed beyond its group ID and reported fee is named here as managed
// or plugin-owned.
//
// A reported fee raise is then allowed on managed slots only. A plugin-owned
// slot goes to /plan as foreign, so the signer never raises its fee: the
// authorization cost it declares is charged to the managed slots. The plugin
// signs the slot with no approval of the signer's, so a raise there would come
// out of the plugin's account unseen; any change to its fee is refused.
func validatePluginPlan(draft, planned []types.Transaction, mutations *signerapi.MutationReport, pluginSignerRefs map[string]string) error {
	err := clientsign.ValidateGroupPlan(draft, planned, mutations)
	var changed *clientsign.UnreportedChangeError
	if errors.As(err, &changed) {
		owner := "managed"
		if _, owned := pluginSignerRefs[draft[changed.Index].Sender.String()]; owned {
			owner = "plugin"
		}
		return fmt.Errorf("plan modified %s slot at index %d beyond its group id and reported fee", owner, changed.Index)
	}
	if err != nil {
		return err
	}
	pluginOwned := make(map[int]string)
	for i, txn := range draft {
		if _, owned := pluginSignerRefs[txn.Sender.String()]; owned {
			pluginOwned[i] = "plugin-owned"
		}
	}
	return clientsign.ValidateUnsignedFees(draft, planned, pluginOwned)
}

// verifySignedAgainstPlan checks the /sign response against the frozen plan
// before anything is broadcast: every slot must sign exactly the canonical
// transaction, and every passthrough slot (plugin-signed or dummy) must come
// back byte-for-byte as it was sent. A managed slot's bytes are submitted as
// returned, so they must be the canonical encoding of what is checked.
func verifySignedAgainstPlan(canonicalTxns []types.Transaction, passthrough map[int]string, signed [][]byte) error {
	if len(signed) != len(canonicalTxns) {
		return fmt.Errorf("signer returned %d signed transaction(s), want %d", len(signed), len(canonicalTxns))
	}
	for i, signedBytes := range signed {
		if sentHex, ok := passthrough[i]; ok {
			if hex.EncodeToString(signedBytes) != sentHex {
				return fmt.Errorf("signer altered the passthrough slot at index %d", i)
			}
			continue
		}
		stxn, err := clientsign.DecodeSignedTxnToSubmit(signedBytes)
		if err != nil {
			return fmt.Errorf("signed slot at index %d: %w", i, err)
		}
		if !bytes.Equal(msgpack.Encode(stxn.Txn), msgpack.Encode(canonicalTxns[i])) {
			return fmt.Errorf("signer signed a different transaction than was planned at index %d", i)
		}
	}
	return nil
}

// validatePluginSignedSlot decodes a plugin-signed blob and verifies it signs the
// EXACT canonical transaction APlane planned — never a substitute. Returns the
// signed transaction as hex for passthrough.
func validatePluginSignedSlot(planned types.Transaction, encoded string, authorization PluginSlotAuthorization) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("failed to decode signed bytes: %w", err)
	}
	// The signer forwards these bytes as given and refuses any that are not
	// the canonical encoding of what they decode to. The same decoder runs
	// here, so a slot is refused before the group goes to be signed.
	stxn, err := clientsign.DecodeSignedTxnToSubmit(raw)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(msgpack.Encode(stxn.Txn), msgpack.Encode(planned)) {
		return "", fmt.Errorf("signed transaction does not match the canonical bytes")
	}
	if err := validatePluginSignedAuthorization(stxn, authorization); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func validatePluginSignedAuthorization(stxn types.SignedTxn, authorization PluginSlotAuthorization) error {
	switch {
	case authorization.LsigResources != nil:
		if stxn.Sig != (types.Signature{}) || !stxn.Msig.Blank() || !stxn.PQsig.Blank() {
			return fmt.Errorf("declared LogicSig slot carries another top-level authorization")
		}
		if len(stxn.Lsig.Logic) == 0 {
			return fmt.Errorf("declared LogicSig slot returned no LogicSig program")
		}
		_, _, _, _, nestedCount := stxn.Lsig.SignatureCount()
		if nestedCount > 1 {
			return fmt.Errorf("declared LogicSig slot carries multiple delegated authorization mechanisms")
		}
		programBytes := uint64(len(stxn.Lsig.Logic))
		argumentBytes := uint64(0)
		for _, argument := range stxn.Lsig.Args {
			argumentBytes += uint64(len(argument))
		}
		if authorization.LsigResources.ProgramBytes != programBytes {
			return fmt.Errorf(
				"declared LogicSig program_bytes is %d, signed envelope contains %d",
				authorization.LsigResources.ProgramBytes,
				programBytes,
			)
		}
		if authorization.LsigResources.ArgumentBytes != argumentBytes {
			return fmt.Errorf(
				"declared LogicSig argument_bytes is %d, signed envelope contains %d",
				authorization.LsigResources.ArgumentBytes,
				argumentBytes,
			)
		}
		return nil
	case authorization.PQScheme != "":
		if stxn.PQsig.Blank() {
			return fmt.Errorf("declared native-PQ slot returned no native-PQ authorization")
		}
		if got := string(stxn.PQsig.Scheme[:]); got != authorization.PQScheme {
			return fmt.Errorf("declared native-PQ scheme is %q, signed envelope contains %q", authorization.PQScheme, got)
		}
		if stxn.Sig != (types.Signature{}) || !stxn.Msig.Blank() || !pluginLogicSigBlank(stxn.Lsig) {
			return fmt.Errorf("declared native-PQ slot carries another authorization mechanism")
		}
		return nil
	default:
		if !pluginLogicSigBlank(stxn.Lsig) {
			return fmt.Errorf("plugin returned LogicSig authorization without declaring lsig_resources")
		}
		if !stxn.PQsig.Blank() {
			return fmt.Errorf("plugin returned native-PQ authorization without declaring pq_scheme")
		}
		hasSignature := stxn.Sig != (types.Signature{})
		hasMultisig := !stxn.Msig.Blank()
		if hasSignature == hasMultisig {
			return fmt.Errorf("ordinary plugin slot must carry exactly one Ed25519 or multisig authorization")
		}
		return nil
	}
}

func pluginLogicSigBlank(lsig types.LogicSig) bool {
	return len(lsig.Logic) == 0 && lsig.Args == nil && lsig.Sig == (types.Signature{}) &&
		lsig.Msig.Blank() && lsig.LMsig.Blank() && lsig.PQsig.Blank()
}

func clonePluginSlotAuthorization(authorization PluginSlotAuthorization) PluginSlotAuthorization {
	authorization.LsigResources = cloneLogicSigResourceUsage(authorization.LsigResources)
	return authorization
}

func cloneLogicSigResourceUsage(usage *signerapi.LogicSigResourceUsage) *signerapi.LogicSigResourceUsage {
	if usage == nil {
		return nil
	}
	copy := *usage
	return &copy
}

func dummyLogicSigResourceUsage() *signerapi.LogicSigResourceUsage {
	return &signerapi.LogicSigResourceUsage{
		ProgramBytes:  uint64(len(signing.EmbeddedDummyTealTok)),
		ArgumentBytes: 0,
		MaxOpcodeCost: signing.DummyOpcodeCost,
	}
}
