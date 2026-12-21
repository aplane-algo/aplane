// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	algocrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/merkleallowlist"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	coresigning "github.com/aplane-algo/aplane/internal/signing"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	nativefalcon1024signerops "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerops"
	"github.com/aplane-algo/aplane/internal/txnutil"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

type AuditFailLogger interface {
	LogSignFailed(authAddress, txnSender, reason string)
}

type signFailureEntry struct {
	authAddress string
	txnSender   string
	reason      string
}

type singleFailLogger struct {
	entry *signFailureEntry
}

func (l *singleFailLogger) LogSignFailed(authAddress, txnSender, reason string) {
	l.entry = &signFailureEntry{
		authAddress: authAddress,
		txnSender:   txnSender,
		reason:      reason,
	}
}

type execDeferred struct {
	lines   []string
	failure *signFailureEntry
}

func (d *execDeferred) flushConsole(c Console) {
	if d == nil || len(d.lines) == 0 {
		return
	}
	out := consoleOf(c)
	for _, line := range d.lines {
		out.Printf("%s", line)
	}
}

func (d *execDeferred) flushFailure(dst AuditFailLogger) {
	if d == nil || d.failure == nil || dst == nil {
		return
	}
	dst.LogSignFailed(d.failure.authAddress, d.failure.txnSender, d.failure.reason)
}

// decodeHexRuntimeArgs decodes a request's hex runtime arguments by name.
func decodeHexRuntimeArgs(lsigArgs map[string]string) (map[string][]byte, error) {
	if len(lsigArgs) == 0 {
		return nil, nil
	}
	decoded := make(map[string][]byte, len(lsigArgs))
	for name, hexValue := range lsigArgs {
		bytes, err := hex.DecodeString(hexValue)
		if errors.Is(err, hex.ErrLength) {
			return nil, fmt.Errorf("invalid hex for arg %s: %w", name, err)
		}
		if err != nil {
			// The decoder's other error quotes the byte it stopped at, and an
			// argument is a secret until it is spent.
			return nil, fmt.Errorf("invalid hex for arg %s", name)
		}
		decoded[name] = bytes
	}
	return decoded, nil
}

type Executor struct {
	AuditLog AuditFailLogger
	Console  Console
}

type ExecuteResult struct {
	SignedTxns []string
}

// executeGroupSigning runs group signing without writing to e.AuditLog or
// e.Console while loaded key material or a caller's key-use window is active;
// callers flush the returned console lines and failure entry only after
// releasing their key use. followerMasks holds each group leader's follower
// mask, which the caller built from the gates before key use opened
// (Service.approvedFollowerMasks).
func (e *Executor) executeGroupSigning(ctx context.Context, plan *PlanResult, req signerapi.GroupSignRequest, followerMasks map[int]uint64, session *keystore.KeySession) (*ExecuteResult, *execDeferred, *ServiceError) {
	failLog := &singleFailLogger{}
	deferred := &execDeferred{}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, deferred, canceledSignRequest(err)
	}
	inner := &Executor{AuditLog: failLog, Console: e.Console}
	allTxns := plan.AllTxns
	txns := allTxns[:len(req.Requests)]
	signedTxns := make([]string, len(allTxns))

	for i := 0; i < len(txns); i++ {
		if err := ctx.Err(); err != nil {
			return nil, deferred, canceledSignRequest(err)
		}
		if plan.PassthroughIndices[i] {
			signedTxns[i] = hex.EncodeToString(plan.PassthroughSignedTxns[i])
			deferred.lines = append(deferred.lines, fmt.Sprintf("  [%d] passthrough (included as-is)\n", i+1))
			continue
		}
		if plan.ForeignIndices[i] {
			signedTxns[i] = ""
			deferred.lines = append(deferred.lines, fmt.Sprintf("  [%d] foreign (not signed)\n", i+1))
			continue
		}

		txnSender := txns[i].Sender.String()
		// Layered on purpose. The planner refuses these key types, but the
		// frozen-component and rotating plans are built by hand, and this is
		// the last refusal before a key loads should one ever reach here.
		if i < len(plan.AuthKeyTypes) {
			if msg, ok := cosignerSignRejectMessage(plan.AuthKeyTypes[i]); ok {
				return nil, deferred, badRequest(fmt.Sprintf("transaction %d: %s", i+1, msg))
			}
			if err := rejectRotatingKeyType(i, plan.AuthKeyTypes[i]); err != nil {
				return nil, deferred, err
			}
		}
		role := plan.groupRole(i)
		var followerMask uint64
		if role == groupLeader {
			var maskErr *ServiceError
			if followerMask, maskErr = leaderFollowerMask(followerMasks, i); maskErr != nil {
				return nil, deferred, maskErr
			}
		}
		signedBytes, keyType, signErr := inner.signSingleTransaction(
			allTxns[i], req.Requests[i].AuthAddress, txnSender,
			req.Requests[i].LsigArgs, plan.hostItem(i), role, followerMask, session, ctx,
		)
		if signErr != nil {
			deferred.failure = failLog.entry
			// Forbidden and locked describe the whole request, not one slot,
			// so they keep their message without a per-transaction prefix.
			if signErr.Kind == ErrorForbidden || signErr.Kind == ErrorLocked {
				return nil, deferred, signErr
			}
			return nil, deferred, &ServiceError{Kind: signErr.Kind, Message: fmt.Sprintf("transaction %d: %s", i+1, signErr.Message)}
		}
		signedTxns[i] = hex.EncodeToString(signedBytes)
		if !lsigprovider.AuthorizesGroups(keyType) {
			role = groupRoleNone
		}
		switch role {
		case groupLeader:
			deferred.lines = append(deferred.lines, fmt.Sprintf("  [%d] signed (%s, for every transaction from %s in the group)\n", i+1, keyType, txnSender))
		case groupFollower:
			deferred.lines = append(deferred.lines, fmt.Sprintf("  [%d] covered by the group signature (%s)\n", i+1, keyType))
		default:
			deferred.lines = append(deferred.lines, fmt.Sprintf("  [%d] signed (%s)\n", i+1, keyType))
		}
	}

	if len(plan.DummyTxns) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, deferred, canceledSignRequest(err)
		}
		signedDummyBytes, err := coresigning.SignDummyTransactions(allTxns[len(txns):])
		if err != nil {
			return nil, deferred, internal(fmt.Sprintf("failed to sign dummy transactions: %v", err))
		}
		for i, stxnBytes := range signedDummyBytes {
			signedTxns[len(txns)+i] = hex.EncodeToString(stxnBytes)
			deferred.lines = append(deferred.lines, fmt.Sprintf("  [%d] signed (dummy)\n", len(txns)+i+1))
		}
	}

	return &ExecuteResult{SignedTxns: signedTxns}, deferred, nil
}

// signSingleTransaction signs one slot. followerMask is the follower mask a
// group leader's signature binds (approvedFollowerMask); other roles ignore it.
func (e *Executor) signSingleTransaction(txn types.Transaction, authAddr, txnSender string, lsigArgs map[string]string, hostItem *hostPlanItem, role groupRole, followerMask uint64, session *keystore.KeySession, ctx context.Context) (signedBytes []byte, keyType string, err *ServiceError) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, "", canceledSignRequest(err)
	}
	keyMaterial, loadErr := session.GetKeyWithContext(ctx, authAddr)
	if loadErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, "", canceledSignRequest(ctxErr)
		}
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("failed to load key: %v", loadErr))
		}
		if errors.Is(loadErr, keystore.ErrStoreLocked) {
			return nil, "", lockedError()
		}
		return nil, "", internal(fmt.Sprintf("failed to load key: %v", loadErr))
	}
	// Every exit from here zeroes the loaded key. The results are set before
	// a deferred call runs, so the key type returned is the loaded key's.
	defer zeroLoadedKeyMaterial(keyMaterial)
	if err := ctx.Err(); err != nil {
		return nil, "", canceledSignRequest(err)
	}
	if err := rejectCosignerSignKeyType(keyMaterial.Type); err != nil {
		return nil, keyMaterial.Type, err
	}
	if rotatingkey.IsRotatingKeyType(keyMaterial.Type) {
		return nil, keyMaterial.Type, rotatingSigningRequired()
	}
	if err := verifyHostPlanIntegrity(hostItem, keyMaterial); err != nil {
		return nil, keyMaterial.Type, err
	}
	if hostItem != nil && hostPathNeedsCosigner(keyMaterial.Host, hostItem.Path) {
		return nil, keyMaterial.Type, cosignerRequired()
	}
	// Layered on purpose: the planner gave every slot of an account that leads
	// its group a role from the snapshot, and the key loaded here must agree, so
	// a group-signing key never signs a raw transaction ID.
	if leadsGroups(keyMaterial.Type, keyMaterial.Host) != (role != groupRoleNone) {
		return nil, keyMaterial.Type, internal("the key's group signing changed after planning; retry the request")
	}

	if isGenericKeyMaterial(keyMaterial) {
		return e.signGenericLSig(txn, authAddr, txnSender, lsigArgs, keyMaterial)
	}

	return e.signCryptoKey(txn, authAddr, txnSender, lsigArgs, hostItem, role, followerMask, keyMaterial)
}

// verifyHostPlanIntegrity is the executor's single host-plan recheck. The
// authoritative classification ran once at the plan boundary against snapshot
// metadata and the finalized transactions; the executor signs those same
// transaction objects, so the only state that can drift before signing is the
// key file reloaded here. Requiring the loaded metadata to equal the planned
// metadata makes re-deriving the classification unnecessary: equal inputs
// give an equal path.
func verifyHostPlanIntegrity(item *hostPlanItem, keyMaterial *coresigning.KeyMaterial) *ServiceError {
	metadata := keyMaterial.Host
	if item == nil {
		if metadata != nil {
			return internal("key gained host metadata after planning; retry the request")
		}
		return nil
	}
	if metadata == nil {
		return internal("key lost host metadata after planning; retry the request")
	}
	if !item.Metadata.Equal(metadata) {
		return internal("host metadata changed after planning; retry the request")
	}
	return nil
}

func canceledSignRequest(err error) *ServiceError {
	return unavailable(fmt.Sprintf("sign request canceled: %v", err))
}

func (e *Executor) signGenericLSig(txn types.Transaction, authAddr, txnSender string, lsigArgs map[string]string, keyMaterial *coresigning.KeyMaterial) ([]byte, string, *ServiceError) {
	keyType := keyMaterial.Type
	decodedArgs, err := decodeHexRuntimeArgs(lsigArgs)
	if err != nil {
		return nil, keyType, badRequest(err.Error())
	}

	orderedArgsBytes, err := lsigprovider.ValidateAndOrderArgs(keyMaterial.SigningArgs, decodedArgs)
	if err != nil {
		return nil, keyType, badRequest(err.Error())
	}

	lsigAcct := crypto.LogicSigAccount{
		Lsig: types.LogicSig{
			Logic: keyMaterial.Bytecode,
			Args:  orderedArgsBytes,
		},
	}
	_, signedTxnBytes, err := crypto.SignLogicSigAccountTransaction(lsigAcct, txn)
	if err != nil {
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("generic lsig sign failed: %v", err))
		}
		return nil, keyType, internal(fmt.Sprintf("failed to sign: %v", err))
	}

	return signedTxnBytes, keyType, nil
}

func (e *Executor) signCryptoKey(txn types.Transaction, authAddr, txnSender string, lsigArgs map[string]string, hostItem *hostPlanItem, role groupRole, followerMask uint64, keyMaterial *coresigning.KeyMaterial) ([]byte, string, *ServiceError) {
	keyType := keyMaterial.Type
	provider := coresigning.GetProviderForKey(keyType, keyMaterial.BaseKeyType)
	if provider == nil {
		return nil, keyType, internal(fmt.Sprintf("unsupported key type: %s", keyType))
	}

	if keyMaterial.Bytecode == nil {
		if transactionAuthorizer, ok := provider.(coresigning.TransactionAuthorizer); ok {
			return e.authorizeStructured(transactionAuthorizer, txn, authAddr, txnSender, keyMaterial)
		}
	}

	// A cosigned account's role matters only in the cosigned flow: through
	// /sign its paths take no cosigner, and a base that signs each transaction
	// signs this one.
	groupSigning := lsigprovider.AuthorizesGroups(keyType)
	if groupSigning && role == groupFollower {
		return e.assembleGroupFollower(txn, authAddr, txnSender, hostItem, keyMaterial, keyType)
	}
	var messageBytes []byte
	if keyMaterial.Bytecode != nil {
		var txnID [32]byte
		copy(txnID[:], crypto.TransactionID(txn))
		if groupSigning && role == groupLeader {
			message := groupauth.Message(txnID, followerMask)
			messageBytes = message[:]
		} else {
			messageBytes = txnID[:]
		}
	} else {
		messageBytes = txnutil.EncodeWithPrefix(txn)
	}

	sig, err := provider.SignMessage(keyMaterial, messageBytes)
	if err != nil {
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("sign failed: %v", err))
		}
		return nil, keyType, internal(fmt.Sprintf("failed to sign: %v", err))
	}

	if keyMaterial.Bytecode != nil {
		return e.assembleDSALogicSig(txn, authAddr, txnSender, lsigArgs, hostItem, keyMaterial, sig, keyType)
	}

	var sigArr types.Signature
	copy(sigArr[:], sig)
	stxn := types.SignedTxn{
		Txn: txn,
		Sig: sigArr,
	}
	if authAddr != txnSender && txnSender != "" {
		authAddrDecoded, err := types.DecodeAddress(authAddr)
		if err != nil {
			if e.AuditLog != nil {
				e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("invalid auth address: %v", err))
			}
			return nil, keyType, badRequest(fmt.Sprintf("invalid auth address %q: %v", authAddr, err))
		}
		stxn.AuthAddr = authAddrDecoded
	}
	return msgpack.Encode(stxn), keyType, nil
}

// authorizeStructured signs with a provider that returns the whole signed
// transaction, which only native Falcon-1024 does, and checks what came back: it
// must authorize this transaction for this authorizer and be canonically
// encoded.
func (e *Executor) authorizeStructured(
	transactionAuthorizer coresigning.TransactionAuthorizer,
	txn types.Transaction,
	authAddr, txnSender string,
	keyMaterial *coresigning.KeyMaterial,
) ([]byte, string, *ServiceError) {
	keyType := keyMaterial.Type
	if keyType != nativefalcon1024.KeyType {
		return nil, keyType, internal(fmt.Sprintf("key type %s unexpectedly implements structured transaction authorization", keyType))
	}
	authorizer, err := types.DecodeAddress(authAddr)
	if err != nil {
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("invalid auth address: %v", err))
		}
		return nil, keyType, badRequest(fmt.Sprintf("invalid auth address %q: %v", authAddr, err))
	}
	stxn, err := transactionAuthorizer.AuthorizeTransaction(keyMaterial, txn, authorizer)
	if err != nil {
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("structured sign failed: %v", err))
		}
		return nil, keyType, internal(fmt.Sprintf("failed to sign: %v", err))
	}
	if err := nativefalcon1024signerops.ValidateTransaction(stxn, txn, authorizer); err != nil {
		return nil, keyType, internal(fmt.Sprintf("provider returned invalid authorization: %v", err))
	}
	encoded := msgpack.Encode(stxn)
	var decoded types.SignedTxn
	if err := msgpack.Decode(encoded, &decoded); err != nil {
		return nil, keyType, internal(fmt.Sprintf("failed to decode assembled authorization: %v", err))
	}
	if reencoded := msgpack.Encode(decoded); !bytes.Equal(reencoded, encoded) {
		return nil, keyType, internal("assembled authorization is not canonically encoded")
	}
	return encoded, keyType, nil
}

func zeroLoadedKeyMaterial(key *coresigning.KeyMaterial) {
	if key == nil {
		return
	}
	// A witness key is no provider's, whatever base it names: its material is
	// zeroed as it was loaded.
	provider := coresigning.GetProviderForKey(key.Type, key.BaseKeyType)
	if provider != nil && !witness.IsKeyType(key.Type) {
		provider.ZeroKey(key)
	} else {
		zeroKeyMaterialFallback(key)
	}
	if key.Bytecode != nil {
		algocrypto.ZeroBytes(key.Bytecode)
		key.Bytecode = nil
	}
	if key.PublicKey != nil {
		algocrypto.ZeroBytes(key.PublicKey)
		key.PublicKey = nil
	}
	key.Parameters = nil
	key.SigningArgs = nil
	key.Host = nil
}

func zeroGeneratedArgs(args [][]byte) {
	for _, arg := range args {
		algocrypto.ZeroBytes(arg)
	}
}

func zeroKeyMaterialFallback(key *coresigning.KeyMaterial) {
	if key == nil {
		return
	}
	switch value := key.Value.(type) {
	case []byte:
		algocrypto.ZeroBytes(value)
	case *coresigning.LsigKeyMaterial:
		if value != nil {
			algocrypto.ZeroBytes(value.PrivateKey)
			value.PrivateKey = nil
		}
	case *coresigning.WitnessKeyMaterial:
		if value != nil {
			algocrypto.ZeroBytes(value.PrivateKey)
			algocrypto.ZeroBytes(value.PublicKey)
			value.PrivateKey = nil
			value.PublicKey = nil
		}
	case *coresigning.RotatingKeyMaterial:
		value.Zero()
	case crypto.Account:
		algocrypto.ZeroBytes(value.PrivateKey[:])
		algocrypto.ZeroBytes(value.PublicKey[:])
	}
	key.Type = ""
	key.Value = nil
}

// assembleGroupFollower gives a later transaction from a group-signing account
// its program without the signature, which accepts it on the leader's. A host
// account's follower carries its own path's proofs, with the base signature
// slots empty; the plain program's carries none. The planner refused caller
// LogicSig arguments for it.
func (e *Executor) assembleGroupFollower(txn types.Transaction, authAddr, txnSender string, hostItem *hostPlanItem, keyMaterial *coresigning.KeyMaterial, keyType string) ([]byte, string, *ServiceError) {
	var args [][]byte
	if metadata := keyMaterial.Host; metadata != nil {
		derivedArgs, deriveErr := hostDerivedArgs(txn, keyMaterial, metadata, hostItem.Path)
		if deriveErr != nil {
			return nil, keyType, deriveErr
		}
		defer zeroDerivedArgs(derivedArgs)
		var assemblyErr *ServiceError
		if args, assemblyErr = assembleHostArgs(metadata, hostItem, leaderOnly{base: true, cosigner: true}, nil, derivedArgs); assemblyErr != nil {
			return nil, keyType, assemblyErr
		}
	}
	lsigAcct := crypto.LogicSigAccount{Lsig: types.LogicSig{Logic: keyMaterial.Bytecode, Args: args}}
	_, signedTxnBytes, err := crypto.SignLogicSigAccountTransaction(lsigAcct, txn)
	if err != nil {
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("group follower assembly failed: %v", err))
		}
		return nil, keyType, internal(fmt.Sprintf("failed to assemble group follower: %v", err))
	}
	return signedTxnBytes, keyType, nil
}

// assembleDSALogicSig attaches a DSA LogicSig key's signature to its program,
// through the key's base signature provider, with the key's runtime arguments
// or, for a host key, its stored argument layout. The key parser has
// checked the key's signing metadata version and that it names its base key
// type (keys.validateLogicSigFields).
func (e *Executor) assembleDSALogicSig(txn types.Transaction, authAddr, txnSender string, lsigArgs map[string]string, hostItem *hostPlanItem, keyMaterial *coresigning.KeyMaterial, sig []byte, keyType string) ([]byte, string, *ServiceError) {
	signatureProvider := lsigprovider.Get(keyMaterial.BaseKeyType)
	if signatureProvider == nil {
		return nil, keyType, internal(fmt.Sprintf("provider not found for base key type %s", keyMaterial.BaseKeyType))
	}

	signatureArgs, err := signatureProvider.BuildArgs(sig, nil)
	if err != nil {
		return nil, keyType, badRequest(err.Error())
	}
	if keyMaterial.Host != nil {
		return e.assembleHostLogicSig(txn, authAddr, txnSender, hostItem, keyMaterial, signatureArgs, keyType)
	}

	decodedArgs, err := decodeHexRuntimeArgs(lsigArgs)
	if err != nil {
		return nil, keyType, badRequest(err.Error())
	}
	runtimeArgs, err := lsigprovider.ValidateAndOrderArgs(keyMaterial.SigningArgs, decodedArgs)
	if err != nil {
		return nil, keyType, badRequest(err.Error())
	}

	lsigArgBytes := make([][]byte, 0, len(signatureArgs)+len(runtimeArgs))
	lsigArgBytes = append(lsigArgBytes, signatureArgs...)
	lsigArgBytes = append(lsigArgBytes, runtimeArgs...)

	lsigAcct := crypto.LogicSigAccount{
		Lsig: types.LogicSig{
			Logic: keyMaterial.Bytecode,
			Args:  lsigArgBytes,
		},
	}
	_, signedTxnBytes, err := crypto.SignLogicSigAccountTransaction(lsigAcct, txn)
	if err != nil {
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("lsig assembly failed: %v", err))
		}
		return nil, keyType, internal(fmt.Sprintf("failed to assemble lsig txn: %v", err))
	}

	return signedTxnBytes, keyType, nil
}

// assembleHostLogicSig assembles the spend-path host LogicSig. Policy
// checks (classification, fee ceiling, caller-args validation) ran at the plan
// boundary and were rechecked against the loaded key via
// verifyHostPlanIntegrity; only assembly-shape enforcement remains here.
func (e *Executor) assembleHostLogicSig(txn types.Transaction, authAddr, txnSender string, item *hostPlanItem, keyMaterial *coresigning.KeyMaterial, signatureArgs [][]byte, keyType string) ([]byte, string, *ServiceError) {
	// verifyHostPlanIntegrity refused a host key without a planned item.
	metadata := keyMaterial.Host
	if err := checkBaseSignatureLayout(metadata.BaseSignatureArgLayout, signatureArgs); err != nil {
		return nil, keyType, err
	}

	derivedArgs, deriveErr := hostDerivedArgs(txn, keyMaterial, metadata, item.Path)
	if deriveErr != nil {
		return nil, keyType, deriveErr
	}
	defer zeroDerivedArgs(derivedArgs)
	args, assemblyErr := assembleHostArgs(metadata, item, leaderOnly{}, signatureArgs, derivedArgs)
	if assemblyErr != nil {
		return nil, keyType, assemblyErr
	}

	lsigAcct := crypto.LogicSigAccount{
		Lsig: types.LogicSig{Logic: keyMaterial.Bytecode, Args: args},
	}
	_, signedTxnBytes, err := crypto.SignLogicSigAccountTransaction(lsigAcct, txn)
	if err != nil {
		if e.AuditLog != nil {
			e.AuditLog.LogSignFailed(authAddr, txnSender, fmt.Sprintf("host lsig assembly failed: %v", err))
		}
		return nil, keyType, internal(fmt.Sprintf("failed to assemble host lsig txn: %v", err))
	}
	return signedTxnBytes, keyType, nil
}

// checkBaseSignatureLayout checks base signature arguments against a host
// key's stored layout: its count, and each argument non-empty and within its
// stored maximum. The slot checks at assembly do not cover this: they test
// emptiness only where a slot is required, and read the slot's own maximum.
func checkBaseSignatureLayout(layout hostmeta.SignatureArgLayout, args [][]byte) *ServiceError {
	if len(args) != layout.Count {
		return internal(fmt.Sprintf("base provider emitted %d signature args, stored layout requires %d", len(args), layout.Count))
	}
	for i, arg := range args {
		if len(arg) == 0 || len(arg) > layout.MaxSizes[i] {
			return internal(fmt.Sprintf("base signature arg %d length %d violates stored maximum %d", i, len(arg), layout.MaxSizes[i]))
		}
	}
	return nil
}

// hostDerivedArgs returns the value of every declared derived argument by
// name, empty where the path or transaction takes none. Assembly places each
// in the layout slot of the same name, so the order of the declarations and
// the layout's slots never has to agree.
func hostDerivedArgs(txn types.Transaction, keyMaterial *coresigning.KeyMaterial, metadata *hostmeta.Metadata, path hostPath) (map[string][]byte, *ServiceError) {
	values := make(map[string][]byte, len(metadata.DerivedArgs))
	for _, arg := range metadata.DerivedArgs {
		values[arg.Name] = nil
	}
	if path == hostPathListedRekey {
		return listedRekeyDerivedArgs(txn, keyMaterial, metadata, values)
	}
	if path != hostPathPureSpend {
		return values, nil
	}
	for _, arg := range metadata.DerivedArgs {
		if arg.Kind == hostmeta.DerivedArgRekeyListProof {
			continue
		}
		if arg.Kind != hostmeta.DerivedArgMerkleProof {
			return nil, internal(fmt.Sprintf("unsupported derived argument kind %q", arg.Kind))
		}
		var receiver types.Address
		switch txn.Type {
		case types.PaymentTx:
			receiver = txn.Receiver
		case types.AssetTransferTx:
			receiver = txn.AssetReceiver
		case types.KeyRegistrationTx:
			// A bounded3 key registration accepts before Layer 3, so like a
			// self-transfer it takes no recipient proof.
			continue
		default:
			return nil, internal(fmt.Sprintf("bounded Merkle proof requested for transaction type %q", txn.Type))
		}
		if receiver == txn.Sender {
			continue
		}
		recipients := keyMaterial.Parameters[arg.Parameter]
		if recipients == "" {
			return nil, internal(fmt.Sprintf("key file is missing derived argument parameter %q", arg.Parameter))
		}
		proof, err := merkleallowlist.ProofForAddressParam(recipients, receiver)
		if err != nil {
			return nil, badRequest(fmt.Sprintf("bounded Merkle proof generation failed: %v", err))
		}
		values[arg.Name] = proof
	}
	return values, nil
}

func zeroDerivedArgs(args map[string][]byte) {
	for _, arg := range args {
		algocrypto.ZeroBytes(arg)
	}
}

// leaderOnly marks the slots a follower leaves empty because its account's
// first transaction in the group carries them (planGroupAuthorization): the
// base signature on a group-signing base, and a cosigned account's cosigner
// signature. Its program reads them only on that first transaction.
type leaderOnly struct {
	base, cosigner bool
}

func assembleHostArgs(metadata *hostmeta.Metadata, item *hostPlanItem, omit leaderOnly, baseArgs [][]byte, derivedArgs map[string][]byte) ([][]byte, *ServiceError) {
	return assembleHostArgsWithCosigner(metadata, item, omit, baseArgs, derivedArgs, nil)
}

// assembleHostArgsWithCosigner places every argument in its layout slot. The
// slots omit names stay empty, and their arguments are not given.
func assembleHostArgsWithCosigner(metadata *hostmeta.Metadata, item *hostPlanItem, omit leaderOnly, baseArgs [][]byte, derivedArgs map[string][]byte, cosignerSignature []byte) ([][]byte, *ServiceError) {
	args := make([][]byte, len(metadata.ArgumentLayout))
	baseIndex, derivedUsed := 0, 0
	for _, slot := range metadata.ArgumentLayout {
		var value []byte
		switch slot.Source {
		case hostmeta.ArgSourceBaseSignature:
			if omit.base {
				args[slot.Index] = []byte{}
				continue
			}
			if baseIndex >= len(baseArgs) {
				return nil, internal("base signature slot count changed during assembly")
			}
			value = baseArgs[baseIndex]
			baseIndex++
		case hostmeta.ArgSourceDerived:
			derived, ok := derivedArgs[slot.Name]
			if !ok {
				return nil, internal(fmt.Sprintf("derived slot %q has no derived argument during assembly", slot.Name))
			}
			value = derived
			derivedUsed++
		case hostmeta.ArgSourceRuntime:
			value = item.RuntimeArgs[slot.Name]
		case hostmeta.ArgSourceCosigner:
			if omit.cosigner {
				if cosignerSignature != nil {
					return nil, internal("a follower was given a cosigner signature during assembly")
				}
				args[slot.Index] = []byte{}
				continue
			}
			value = cosignerSignature
		default:
			return nil, internal(fmt.Sprintf("unsupported argument source %q", slot.Source))
		}
		rule := hostSlotRule(slot, item.Path)
		if rule == hostmeta.ArgRequired && len(value) == 0 {
			return nil, internal(fmt.Sprintf("required argument slot %q is empty during assembly", slot.Name))
		}
		if rule == hostmeta.ArgForbidden && len(value) != 0 {
			return nil, internal(fmt.Sprintf("forbidden argument slot %q is populated during assembly", slot.Name))
		}
		if len(value) > slot.MaxSize {
			return nil, internal(fmt.Sprintf("argument slot %q exceeds its stored maximum", slot.Name))
		}
		if value == nil {
			value = []byte{}
		}
		args[slot.Index] = value
	}
	if baseIndex != len(baseArgs) {
		return nil, internal("base signature arguments were not fully consumed during assembly")
	}
	if derivedUsed != len(derivedArgs) {
		return nil, internal("derived arguments were not fully consumed during assembly")
	}
	// Trailing empty slots are dropped, but a cosigned rekey on an account
	// with a rekey-to list keeps the list proof's slot: its program reads it to
	// choose the branch, and an empty proof takes the cosigner. On a follower
	// the cosigner's slot after it stays empty too.
	keep := 0
	if item.Path == hostPathSpendingKeyRekey {
		keep = rekeyListProofSlotEnd(metadata)
	}
	for len(args) > keep && len(args[len(args)-1]) == 0 {
		args = args[:len(args)-1]
	}
	return args, nil
}

// rekeyListProofSlotEnd is one past the rekey-to list proof's slot, or 0 for
// an account without the list.
func rekeyListProofSlotEnd(metadata *hostmeta.Metadata) int {
	for _, arg := range metadata.DerivedArgs {
		if arg.Kind != hostmeta.DerivedArgRekeyListProof {
			continue
		}
		for _, slot := range metadata.ArgumentLayout {
			if slot.Source == hostmeta.ArgSourceDerived && slot.Name == arg.Name {
				return slot.Index + 1
			}
		}
	}
	return 0
}

func isGenericKeyMaterial(keyMaterial *coresigning.KeyMaterial) bool {
	if keyMaterial == nil {
		return false
	}
	return keys.IsGenericKey(keyMaterial.Category)
}

// listedRekeyDerivedArgs fills the list proof for a listed rekey. The proof's
// salt comes from a seed derived from the spending private key, so only the
// account's own signer can build it; the recipient proofs stay empty, since no
// rekey reaches Layer 3.
func listedRekeyDerivedArgs(txn types.Transaction, keyMaterial *coresigning.KeyMaterial, metadata *hostmeta.Metadata, values map[string][]byte) (map[string][]byte, *ServiceError) {
	lsigKey, ok := keyMaterial.Value.(*coresigning.LsigKeyMaterial)
	if !ok || len(lsigKey.PrivateKey) == 0 {
		return nil, internal("listed rekey needs the spending private key")
	}
	for _, arg := range metadata.DerivedArgs {
		if arg.Kind != hostmeta.DerivedArgRekeyListProof {
			continue
		}
		entries, err := rekeylist.ParseEntries(keyMaterial.Parameters[arg.Parameter])
		if err != nil {
			return nil, internal(fmt.Sprintf("stored rekey-to list is invalid: %v", err))
		}
		list, err := rekeylist.FromSpendingKey(lsigKey.PrivateKey, entries)
		if err != nil {
			return nil, internal(fmt.Sprintf("rebuild rekey-to list: %v", err))
		}
		root := list.Root()
		proof, listed := list.Proof(txn.RekeyTo)
		list.Zero()
		// The proof is good only against the root the program compiled.
		if metadata.RekeyList == nil || metadata.RekeyList.RootHex != hex.EncodeToString(root[:]) {
			return nil, internal("the rebuilt rekey-to list does not match the account's stored root")
		}
		if !listed {
			return nil, &ServiceError{Kind: ErrorRekeyTargetNotListed, Message: fmt.Sprintf("%s is not on this account's rekey-to list", txn.RekeyTo)}
		}
		values[arg.Name] = proof
	}
	return values, nil
}
