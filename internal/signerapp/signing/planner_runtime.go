// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"fmt"
	"math"

	"github.com/aplane-algo/aplane/internal/algorithm"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	txsigning "github.com/aplane-algo/aplane/internal/signing"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// PlannerRuntimeSnapshot captures the product runtime's signer metadata needed for planning.
type PlannerRuntimeSnapshot struct {
	Revision    uint64
	KeyFiles    map[string]string
	KeyTypes    map[string]string
	KeyMetadata map[string]PlannerKeyMetadata
}

// PlannerKeyMetadata is public scan-time metadata used for dependency
// preflight. It never contains decrypted private material.
type PlannerKeyMetadata struct {
	Category          string
	BaseKeyType       string
	PublicKeyHex      string
	Parameters        map[string]string
	Host              *hostmeta.Metadata
	LogicSigResources *lsigresource.Profile
	// SigningArgs is a LogicSig key's declared runtime arguments. One that
	// declares no size is planned from the request's value.
	SigningArgs []lsigprovider.RuntimeArgDef
	// ValidRekeyTarget is the valid_rekey_target the aplane key recorded when
	// it was created.
	ValidRekeyTarget bool
}

// PlannerDeps supplies process-specific data needed by the package-owned planner.
type PlannerDeps interface {
	Snapshot() PlannerRuntimeSnapshot
}

// PlannerOptions configures non-environmental planner behavior.
type PlannerOptions struct {
	AuditLog               AuditLogger
	Console                Console
	GenerateTxnDescription DescribeTxnFunc
	GenesisHashResolver    apconfig.GenesisHashNetworkResolver
}

// NewPlanner constructs the canonical signer planner using package-owned planning logic.
func NewPlanner(deps PlannerDeps, opts PlannerOptions) *Planner {
	return &Planner{
		AuditLog:               opts.AuditLog,
		Console:                opts.Console,
		GenerateTxnDescription: opts.GenerateTxnDescription,
		GenesisHashResolver:    opts.GenesisHashResolver,
		VerifySignableKeys: func(snapshot PlannerRuntimeSnapshot, requests []signerapi.SignRequest, passthroughIndices, foreignIndices map[int]bool) (int, *ServiceError) {
			return verifySignableKeys(opts.Console, snapshot, requests, passthroughIndices, foreignIndices)
		},
		Snapshot: deps.Snapshot,
	}
}

func buildFinalGroupWithoutFees(console Console, txns []types.Transaction, dummiesNeeded int, isPreGrouped bool) (allTxns, dummyTxns []types.Transaction, needsRegroup bool, err *ServiceError) {
	if dummiesNeeded > 0 {
		firstTxn := txns[0]
		sp := types.SuggestedParams{
			Fee:             firstTxn.Fee,
			FirstRoundValid: firstTxn.FirstValid,
			LastRoundValid:  firstTxn.LastValid,
			GenesisID:       firstTxn.GenesisID,
			GenesisHash:     firstTxn.GenesisHash[:],
			FlatFee:         true,
		}
		var createErr error
		dummyTxns, createErr = txsigning.CreateDummyTransactions(dummiesNeeded, sp)
		if createErr != nil {
			return nil, nil, false, internal(fmt.Sprintf("failed to create dummy transactions: %v", createErr))
		}
		consoleOf(console).Printf("[GROUP] Added %d resource dummy transaction(s); final fee planning follows\n", dummiesNeeded)
	}
	allTxns = make([]types.Transaction, 0, len(txns)+len(dummyTxns))
	allTxns = append(allTxns, txns...)
	allTxns = append(allTxns, dummyTxns...)
	return allTxns, dummyTxns, dummiesNeeded > 0 || !isPreGrouped, nil
}

func calculateLogicSigResources(console Console, snapshot PlannerRuntimeSnapshot, requests []signerapi.SignRequest, txns []types.Transaction, hostItems []*hostPlanItem, roles map[int]groupRole, passthroughIndices, foreignIndices map[int]bool, passthroughSignedTxns map[int][]byte, hasPassthrough, isPreGrouped bool) (lsigresource.Plan, []int, map[int]lsigresource.Usage, *ServiceError) {
	profile, profileErr := lsigresource.CurrentConsensus()
	if profileErr != nil {
		return lsigresource.Plan{}, nil, nil, internal(fmt.Sprintf("load compiled v42 LogicSig contract: %v", profileErr))
	}
	if uint64(len(txns)) > profile.MaxGroupSize {
		return lsigresource.Plan{}, nil, nil, badRequest(fmt.Sprintf(
			"transaction group has %d members; compiled v42 maximum is %d",
			len(txns), profile.MaxGroupSize,
		))
	}
	usages := make([]lsigresource.Usage, 0, len(requests))
	lsigIndices := make([]int, 0, len(requests))
	// sized is each position's usage sized from the signer's records, which a
	// base component reports for its target.
	sized := make(map[int]lsigresource.Usage, len(requests))
	for i, request := range requests {
		if passthroughIndices[i] {
			usage, present, usageErr := passthroughLogicSigUsage(passthroughSignedTxns[i], request.LsigResources, i+1)
			if usageErr != nil {
				return lsigresource.Plan{}, nil, nil, usageErr
			}
			if present {
				usages = append(usages, usage)
			}
			continue
		}

		if foreignIndices[i] {
			if usage, present := foreignLogicSigUsage(request); present {
				usages = append(usages, usage)
			}
			continue
		}

		metadata := snapshot.KeyMetadata[request.AuthAddress]
		if metadata.LogicSigResources == nil {
			if metadata.Category == lsigprovider.CategoryDSALsig || metadata.Category == lsigprovider.CategoryGenericLsig {
				return lsigresource.Plan{}, nil, nil, badRequest(fmt.Sprintf("transaction %d: LogicSig key %s has no structured resource profile; regenerate this unpublished key", i+1, request.AuthAddress))
			}
			continue
		}

		// A follower leaves part of its arguments to its account's leader,
		// which is sized as any other program is.
		path := lsigresource.PathDefault
		if i < len(hostItems) && hostItems[i] != nil {
			var pathErr error
			path, pathErr = logicSigAuthorizationPath(hostItems[i].Path)
			if pathErr != nil {
				return lsigresource.Plan{}, nil, nil, internal(fmt.Sprintf("transaction %d: %v", i+1, pathErr))
			}
		}
		usage, usageErr := logicSigUsage(metadata, path, roles[i], lsigprovider.AuthorizesGroups(snapshot.KeyTypes[request.AuthAddress]))
		if usageErr != nil {
			return lsigresource.Plan{}, nil, nil, internal(fmt.Sprintf("transaction %d: invalid stored LogicSig resource profile: %v", i+1, usageErr))
		}
		// A plan, or a cosigner's release for a held position, must not accept a
		// request that /sign will refuse for a missing required argument.
		if metadata.Host == nil {
			if name, missing := missingRequiredRuntimeArg(metadata.SigningArgs, request.LsigArgs); missing {
				return lsigresource.Plan{}, nil, nil, badRequest(fmt.Sprintf("transaction %d: missing required arg: %s", i+1, name))
			}
		}
		usages = append(usages, usage)
		lsigIndices = append(lsigIndices, i)
		sized[i] = usage
	}
	if len(usages) == 0 {
		return lsigresource.Plan{
			TransactionCount: uint64(len(txns)),
			GroupSize:        uint64(len(txns)),
		}, nil, sized, nil
	}
	dummy := lsigresource.Usage{
		ProgramBytes:  uint64(len(txsigning.EmbeddedDummyTealTok)),
		MaxOpcodeCost: txsigning.DummyOpcodeCost,
	}
	resourcePlan, solveErr := lsigresource.Solve(profile, lsigresource.PlanInput{
		TransactionCount: uint64(len(txns)),
		LogicSigs:        usages,
		Dummy:            dummy,
	})
	if solveErr != nil {
		return lsigresource.Plan{}, nil, nil, badRequest(fmt.Sprintf("LogicSig resources do not fit the v42 consensus contract: %v", solveErr))
	}
	if resourcePlan.DummyCount > 0 && (isPreGrouped || hasPassthrough) {
		return lsigresource.Plan{}, nil, nil, badRequest(fmt.Sprintf("immutable group requires %d additional dummy transaction(s) for LogicSig arguments/opcode budget; submit an ungrouped unsigned group instead", resourcePlan.DummyCount))
	}

	if resourcePlan.DummyCount > 0 && len(lsigIndices) == 0 {
		for i := range requests {
			if !foreignIndices[i] && !passthroughIndices[i] {
				lsigIndices = append(lsigIndices, i)
				break
			}
		}
	}
	consoleOf(console).Printf("[GROUP] LogicSig resources: program=%d args=%d opcode<=%d, group=%d (%d dummy)\n",
		resourcePlan.TotalProgramBytes,
		resourcePlan.TotalArgumentBytes,
		resourcePlan.TotalMaxOpcodeCost,
		resourcePlan.GroupSize,
		resourcePlan.DummyCount,
	)
	if resourcePlan.ProgramFeeFactorUsage > 0 {
		consoleOf(console).Printf("[GROUP] LogicSig program pricing: %d charged byte(s), fee-factor contribution %d\n",
			resourcePlan.ChargedProgramBytes,
			resourcePlan.ProgramFeeFactorUsage,
		)
	}
	return resourcePlan, lsigIndices, sized, nil
}

func logicSigAuthorizationPath(path hostPath) (lsigresource.AuthorizationPath, error) {
	switch path {
	case hostPathPureSpend:
		return lsigresource.PathSpend, nil
	case hostPathSpendingKeyRekey:
		return lsigresource.PathSpendingRekey, nil
	case hostPathListedRekey:
		return lsigresource.PathListedRekey, nil
	default:
		return 0, fmt.Errorf("unknown host authorization path %q", path)
	}
}

func foreignLogicSigUsage(request signerapi.SignRequest) (lsigresource.Usage, bool) {
	if request.LsigResources != nil {
		return lsigresource.Usage{
			ProgramBytes:  request.LsigResources.ProgramBytes,
			ArgumentBytes: request.LsigResources.ArgumentBytes,
			MaxOpcodeCost: request.LsigResources.MaxOpcodeCost,
		}, true
	}
	return lsigresource.Usage{}, false
}

func passthroughLogicSigUsage(encoded []byte, declared *signerapi.LogicSigResourceUsage, txnIndex int) (lsigresource.Usage, bool, *ServiceError) {
	var signed types.SignedTxn
	if err := msgpack.Decode(encoded, &signed); err != nil {
		return lsigresource.Usage{}, false, badRequest(fmt.Sprintf("transaction %d (passthrough): invalid signed transaction msgpack", txnIndex))
	}
	if len(signed.Lsig.Logic) == 0 {
		if !signed.Lsig.Blank() || !signed.Lsig.PQsig.Blank() {
			return lsigresource.Usage{}, false, badRequest(fmt.Sprintf("transaction %d (passthrough): LogicSig authorization fields require a non-empty program", txnIndex))
		}
		if declared != nil {
			return lsigresource.Usage{}, false, badRequest(fmt.Sprintf("transaction %d (passthrough): lsig_resources was provided for a transaction without LogicSig authorization", txnIndex))
		}
		return lsigresource.Usage{}, false, nil
	}
	if declared == nil {
		return lsigresource.Usage{}, false, badRequest(fmt.Sprintf("transaction %d (passthrough): LogicSig authorization requires lsig_resources with a reviewed max_opcode_cost", txnIndex))
	}
	argumentBytes := uint64(0)
	for _, argument := range signed.Lsig.Args {
		if uint64(len(argument)) > math.MaxUint64-argumentBytes {
			return lsigresource.Usage{}, false, badRequest(fmt.Sprintf("transaction %d (passthrough): LogicSig argument size overflows resource calculation", txnIndex))
		}
		argumentBytes += uint64(len(argument))
	}
	programBytes := uint64(len(signed.Lsig.Logic))
	if declared.ProgramBytes != programBytes {
		return lsigresource.Usage{}, false, badRequest(fmt.Sprintf(
			"transaction %d (passthrough): lsig_resources program_bytes is %d, observed %d",
			txnIndex, declared.ProgramBytes, programBytes,
		))
	}
	if declared.ArgumentBytes != argumentBytes {
		return lsigresource.Usage{}, false, badRequest(fmt.Sprintf(
			"transaction %d (passthrough): lsig_resources argument_bytes is %d, observed %d",
			txnIndex, declared.ArgumentBytes, argumentBytes,
		))
	}
	// Program and argument bytes are observable in the immutable signed
	// envelope. Dynamic opcode cost is not, so callers must supply the reviewed
	// selected-path ceiling instead of letting the signer guess a minimum.
	return lsigresource.Usage{
		ProgramBytes:  programBytes,
		ArgumentBytes: argumentBytes,
		MaxOpcodeCost: declared.MaxOpcodeCost,
	}, true, nil
}

// logicSigUsage is a held LogicSig's usage on path. A follower, an account's
// later transaction in the group (planGroupAuthorization), carries the path's
// arguments less those only its first transaction carries: a group-signing
// key's base signature (groupSigning) and a cosigned account's cosigner
// signature. A group-signing follower runs under the follower ceiling; any
// other checks its own base signature, under the path's.
func logicSigUsage(metadata PlannerKeyMetadata, path lsigresource.AuthorizationPath, role groupRole, groupSigning bool) (lsigresource.Usage, error) {
	if role != groupFollower {
		return metadata.LogicSigResources.UsageForPath(path)
	}
	var leaderBytes uint64
	if host := metadata.Host; host != nil {
		// The slots the path's arguments were summed from: the stored
		// layout's.
		sources := []string{hostmeta.ArgSourceCosigner}
		if groupSigning {
			sources = append(sources, hostmeta.ArgSourceBaseSignature)
		}
		leaderBytes = uint64(host.SourceBytesForPath(hostmetaPath(path), sources...))
	} else if groupSigning {
		// The plain program's: its construction's.
		construction, ok := sigconstruction.ForBaseKeyType(metadata.BaseKeyType)
		if !ok {
			return lsigresource.Usage{}, fmt.Errorf("base key type %q has no signature construction", metadata.BaseKeyType)
		}
		for _, size := range construction.Layout().MaxSizes() {
			leaderBytes += uint64(size)
		}
	}
	return metadata.LogicSigResources.FollowerUsage(path, leaderBytes, groupSigning)
}

// hostmetaPath names a host authorization path as host metadata does.
func hostmetaPath(path lsigresource.AuthorizationPath) string {
	switch path {
	case lsigresource.PathSpend:
		return hostmeta.PathSpend
	case lsigresource.PathSpendingRekey:
		return hostmeta.PathSpendingRekey
	case lsigresource.PathListedRekey:
		return hostmeta.PathListedRekey
	default:
		return ""
	}
}

func verifySignableKeys(console Console, snapshot PlannerRuntimeSnapshot, requests []signerapi.SignRequest, passthroughIndices, foreignIndices map[int]bool) (signableCount int, err *ServiceError) {
	for i, txReq := range requests {
		if passthroughIndices[i] {
			consoleOf(console).Printf("[GROUP]   [%d] passthrough ok\n", i+1)
			continue
		}
		if foreignIndices[i] {
			if txReq.LsigResources != nil {
				consoleOf(console).Printf("[GROUP]   [%d] foreign (LogicSig resources declared) ok\n", i+1)
			} else {
				consoleOf(console).Printf("[GROUP]   [%d] foreign ok\n", i+1)
			}
			continue
		}

		if _, ok := snapshot.KeyFiles[txReq.AuthAddress]; !ok {
			return 0, badRequest(fmt.Sprintf("transaction %d: no key found for address: %s", i+1, txReq.AuthAddress))
		}

		keyType := snapshot.KeyTypes[txReq.AuthAddress]
		if keyType == "" {
			return 0, internal(fmt.Sprintf("transaction %d: missing key type metadata for auth address %s", i+1, txReq.AuthAddress))
		}
		// Planning is a prerequisite of cosigned signing: /plan freezes the
		// group before /sign/component and /sign/assemble run. Cosigned
		// accounts are therefore valid planning authorities even though the
		// ordinary /sign executor rejects them. Witness keys are not transaction
		// authorities at all and remain invalid here.
		if witness.IsKeyType(keyType) {
			return 0, badRequest(fmt.Sprintf("transaction %d: %s", i+1, cosignerComponentSignRejectMessage))
		}
		if err := rejectRotatingKeyType(i, keyType); err != nil {
			return 0, err
		}
		// LogicSig arguments go to a program. A native key signs the
		// transaction itself and has no program to give them to, so a request
		// that sends them for one is refused here, on /plan, /sign and
		// /sign/component alike, before planning or approval, rather than
		// signed with them dropped. The key type decides, so the refusal does
		// not depend on the key's metadata entry.
		if len(txReq.LsigArgs) > 0 && isNativeKeyType(keyType) {
			return 0, badRequest(fmt.Sprintf("transaction %d: lsig_args were given for %s, whose %s key is native and takes no LogicSig arguments",
				i+1, txReq.AuthAddress, keyType))
		}
		consoleOf(console).Printf("[GROUP]   [%d] auth=%s type=%s ok\n", i+1, txReq.AuthAddress[:8]+"...", keyType)
		signableCount++
	}

	return signableCount, nil
}

// isNativeKeyType reports whether a key of this type signs a transaction
// itself, with no program to pass LogicSig arguments to: an ed25519 or a
// native post-quantum (Falcon) key. It reads the authorization kind the key
// type's registered metadata declares (algorithm.GetMetadata), which /keytypes
// reports as authorization_kind and which resolves a native algorithm only by
// its exact key type. A key type with no registered metadata is not native.
func isNativeKeyType(keyType string) bool {
	meta, err := algorithm.GetMetadata(keyType)
	if err != nil {
		return false
	}
	kind := meta.AuthorizationKind()
	return kind == algorithm.AuthorizationEd25519 || kind == algorithm.AuthorizationNativePQ
}

// missingRequiredRuntimeArg names the first required runtime argument that
// lsigArgs leaves out.
func missingRequiredRuntimeArg(defs []lsigprovider.RuntimeArgDef, lsigArgs map[string]string) (string, bool) {
	for _, def := range defs {
		if !def.Required {
			continue
		}
		if _, ok := lsigArgs[def.Name]; !ok {
			return def.Name, true
		}
	}
	return "", false
}
