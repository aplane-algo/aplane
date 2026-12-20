// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"

	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/genericlsig"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keyclass"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keymgmt"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/rekeylist"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/storemut"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Error aliases the unified signer service-error model so key-admin error
// kinds share the wire-code and HTTP-status mapping with the signing service.
type (
	ErrorKind = svcerr.Kind
	Error     = svcerr.Error
)

const (
	ErrorInvalidInput                  = svcerr.KindBadRequest
	ErrorInvalidPassphrase             = svcerr.KindInvalidPassphrase
	ErrorLocked                        = svcerr.KindLocked
	ErrorNotFound                      = svcerr.KindNotFound
	ErrorForbidden                     = svcerr.KindForbidden
	ErrorCacheRefresh                  = svcerr.KindCacheRefresh
	ErrorRecoveryBlocked               = svcerr.KindRecoveryBlocked
	ErrorSourceTokenNotSet             = svcerr.KindSourceTokenNotSet
	ErrorSourceTokenDestinationChanged = svcerr.KindSourceTokenDestinationChanged
	ErrorSourceTokenFileFull           = svcerr.KindSourceTokenFileFull
	ErrorLabelInUse                    = svcerr.KindLabelInUse
	ErrorKeyDeleteRefused              = svcerr.KindKeyDeleteRefused
	ErrorDeletedArchiveFull            = svcerr.KindDeletedArchiveFull
	ErrorInternal                      = svcerr.KindInternal
	ErrorUnavailable                   = svcerr.KindUnavailable
	ErrorUnauthorized                  = svcerr.KindUnauthorized
)

type GenerateResult struct {
	Address      string
	PublicKeyHex string
	KeyType      string
	IsWitnessKey bool
	Parameters   map[string]string
	// Warnings are the provider's and the signer's own advice about the account.
	// They refused nothing.
	Warnings []string
}

type DeleteResult struct {
	DeletedPath string
}

type AuditLogger interface {
	LogKeyExported(ctx context.Context, address, keyType, outcome string)
	LogKeyGenerated(ctx context.Context, address, keyType string)
	LogKeyDeleted(ctx context.Context, address, deletedPath string)
	LogKeyImported(ctx context.Context, address, keyType string)
}

type Locker interface {
	Lock()
	Unlock()
}

type Service struct {
	AuditLog     AuditLogger
	MutationLock Locker
	Runtime      *productruntime.Runtime
	// GenerateGenericLSig creates a generic LogicSig account. nil refuses
	// generic LogicSig key types.
	GenerateGenericLSig GenerateGenericLSigFunc
	// Networks is the signer's genesis-hash mapping, built-in and configured
	// networks both. Rotating key generation uses it to accept a network name
	// such as "localnet".
	Networks func() apconfig.GenesisHashNetworkResolver
}

type GenerateGenericLSigFunc func(ctx context.Context, keyType string, params map[string]string, provenance keys.Provenance) (string, error)

// resolvedCreation is a creation request after its references are resolved and
// its instance selected.
type resolvedCreation struct {
	keyType string
	params  map[string]string
	// provider and instance are nil for a key type no LogicSig provider
	// serves.
	provider lsigprovider.LSigProvider
	instance *lsigprovider.Instance
	// warnings are the provider's and the signer's own advice about the request.
	// They refuse nothing.
	warnings []string
	// perKey is set for a type whose contract varies by account (the general
	// type and the plain hosts), which the boundary requirements govern.
	perKey bool
}

// resolveCreation runs the checks generation and preparation share, so a
// reviewed request cannot be judged differently from the one that follows it.
// The caller holds the mutation lock, which template changes and cosigner
// reference changes also take, so the instance it selects, and the reference
// an agent's cosigner resolves to, are the ones every later check judges.
func (s Service) resolveCreation(keyType string, params map[string]string, agent bool) (*resolvedCreation, *Error) {
	ir := s.Runtime
	keyType = keytypecatalog.Canonicalize(keyType)
	if ir == nil {
		return nil, &Error{Kind: ErrorInternal, Message: "product runtime is nil"}
	}
	if keyType == "" {
		return nil, &Error{Kind: ErrorInvalidInput, Message: "key_type is required"}
	}
	if roleErr := keyclass.ValidateKeyTypeAllowedForNodeRole(ir.NodeRole(), keyType); roleErr != nil {
		return nil, &Error{Kind: ErrorInvalidInput, Message: roleErr.Error()}
	}
	if rotatingkey.IsRotatingKeyType(keyType) {
		params = s.resolveRotatingNetwork(params)
	}
	// A deprecated key type is still generated when asked for by name: the
	// operator is told, not refused.
	var warnings []string
	if keytypecatalog.Deprecated(keyType) {
		warnings = append(warnings, fmt.Sprintf("%s is deprecated.", keyType))
	}
	provider := lsigprovider.Get(keyType)
	params, ref, refErr := s.resolveCosignerReference(keyType, provider, params, agent)
	if refErr != nil {
		return nil, refErr
	}
	if provider == nil {
		return &resolvedCreation{keyType: keyType, params: params, warnings: warnings}, nil
	}
	_, perKey := provider.(lsigprovider.InstanceResolver)
	// Canonicalize at the admin boundary so persisted params and API responses
	// are stable; lower layers also normalize defensively.
	instance, err := lsigprovider.ResolveInstance(provider, params)
	if err != nil {
		return nil, &Error{Kind: ErrorInvalidInput, Message: err.Error()}
	}
	if agent {
		if err := checkAgentCosigner(instance, ref); err != nil {
			return nil, err
		}
	}
	params = instance.Values
	if advisor, ok := provider.(lsigprovider.CreationAdvisor); ok {
		advice, err := advisor.CreationWarnings(params)
		if err != nil {
			return nil, &Error{Kind: ErrorInvalidInput, Message: err.Error()}
		}
		warnings = append(warnings, advice...)
	}
	return &resolvedCreation{keyType: keyType, params: params, provider: provider, instance: instance, warnings: warnings, perKey: perKey}, nil
}

// resolveCosignerReference replaces a cosigner the request names, by
// reference or Witness Key ID, with the reference's key, for a key type that
// takes a cosigner, and returns the reference. An agent's named cosigner must
// resolve: on a key type that takes none it is refused rather than ignored,
// and a reference file that is not valid is not described to it, as
// /cosigners leaves such files out.
func (s Service) resolveCosignerReference(keyType string, provider lsigprovider.LSigProvider, params map[string]string, agent bool) (map[string]string, *cosignerrefs.Record, *Error) {
	var components []string
	takesCosigner := false
	if provider != nil {
		components, takesCosigner = lsigprovider.CosignerComponentKeyTypes(provider, params)
	}
	if !takesCosigner {
		if _, named := params[cosignerrefs.ParamCosignerName]; agent && named {
			return nil, nil, &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf("%s takes no cosigner", keyType)}
		}
		return params, nil, nil
	}
	resolved, ref, err := cosignerrefs.ResolveCreationParamsForComponents(s.Runtime.KeyPaths(), keyType, components, params)
	switch {
	case err != nil && agent && errors.Is(err, cosignerrefs.ErrInvalidRecord):
		return nil, nil, &Error{Kind: ErrorInvalidInput, Message: "no valid cosigner reference has the Witness Key ID the request names; some reference files are not valid, which the operator can see"}
	case err != nil:
		return nil, nil, &Error{Kind: ErrorInvalidInput, Message: err.Error()}
	}
	return resolved, ref, nil
}

// ReviewedValues are what PrepareGenerateKey returned for the request an operator
// reviewed. They are comparison values, not authorizations: approval and every
// other check apply whether or not a request carries them.
type ReviewedValues struct {
	Fingerprint    string
	BoundaryDigest string
}

// checkGenerationRequest applies the checks a generation request takes before
// the mutation lock: its label's form and, from an agent, the agent rules. It
// reports whether the caller is an agent.
func checkGenerationRequest(ctx context.Context, label string, params map[string]string) (bool, *Error) {
	if err := checkLabel(label); err != nil {
		return false, err
	}
	agent := agentCaller(ctx)
	if agent {
		if err := checkAgentRequest(label, params); err != nil {
			return false, err
		}
	}
	return agent, nil
}

// GenerateKey creates a key with no prior review. See GenerateReviewedKey.
func (s Service) GenerateKey(ctx context.Context, keyType string, params map[string]string, provenance keys.Provenance) (*GenerateResult, *Error) {
	return s.GenerateReviewedKey(ctx, keyType, params, ReviewedValues{}, provenance)
}

// GenerateReviewedKey creates a key that records provenance. A mismatch with
// reviewed means the definition or the resolved request changed after the
// operator reviewed it.
func (s Service) GenerateReviewedKey(ctx context.Context, keyType string, params map[string]string, reviewed ReviewedValues, provenance keys.Provenance) (*GenerateResult, *Error) {
	ir := s.Runtime
	agent, requestErr := checkGenerationRequest(ctx, provenance.Label, params)
	if requestErr != nil {
		return nil, requestErr
	}
	unlockMutation, lockErr := s.lockAdmittedMutation(ctx)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlockMutation()
	if err := checkLabelFree(ir, provenance.Label); err != nil {
		return nil, err
	}
	creation, resolveErr := s.resolveCreation(keyType, params, agent)
	if resolveErr != nil {
		return nil, resolveErr
	}
	keyType, params = creation.keyType, creation.params
	activeKeyPaths, activeErr := ir.ActiveKeyPaths()
	if activeErr != nil {
		return nil, mapGenerateError(activeErr)
	}

	activated, activationErr := activatedKeyTypes(activeKeyPaths)
	if activationErr != nil {
		return nil, activationErr
	}
	if err := checkGenerationAllowed(activeKeyPaths, keyType); err != nil {
		return nil, err
	}
	if err := s.checkGenerationRequirements(creation); err != nil {
		return nil, err
	}
	warnings, heldErr := s.checkAgainstHeldKeys(creation)
	if heldErr != nil {
		return nil, heldErr
	}
	if err := checkReviewedValues(creation, reviewed); err != nil {
		return nil, err
	}
	// A LogicSig key type compiles its TEAL on algod here, under the store
	// mutation lock that admin mutations, watcher reloads and the unlock
	// reconcile also take; the bound keeps a hung algod from holding it.
	// Nothing else in generation waits on the context.
	compileCtx, cancelCompile := context.WithTimeoutCause(ctx, tealCompileTimeout, errCompileTimeout)
	defer cancelCompile()
	if genericlsig.IsGenericLSigType(keyType) {
		if s.GenerateGenericLSig == nil {
			return nil, &Error{Kind: ErrorInternal, Message: "generic lsig generator not configured"}
		}
		address, err := s.GenerateGenericLSig(compileCtx, keyType, params, provenance)
		if err != nil && address == "" {
			return nil, mapCompileError(compileCtx, err)
		}
		// An address comes back only once the key is written; an error
		// beside it is the reload's after the write.
		recordGenericSessionKey(ctx, agent, activeKeyPaths, address)
		result := &GenerateResult{
			Address:    address,
			KeyType:    keyType,
			Parameters: params,
			Warnings:   warnings,
		}
		if err != nil {
			return result, mapGenerateError(err)
		}
		return result, nil
	}

	mut := storemut.New(activeKeyPaths)
	var genResult *keymgmt.GenerateResult
	err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		var genErr error
		genResult, genErr = mut.GenerateKeyWithActivatedContext(compileCtx, keyType, mk, params, activated, provenance)
		return genErr
	})
	if err != nil {
		return nil, mapCompileError(compileCtx, err)
	}
	// The key is written and stays written, whatever the reload after it
	// finds, so its connection may delete it and its audit event is recorded
	// first, and a failed reload is answered with the result beside it, naming
	// the key it created.
	recordSessionKey(ctx, agent, genResult.Address, "")
	if s.AuditLog != nil {
		s.AuditLog.LogKeyGenerated(ctx, genResult.Address, genResult.KeyType)
	}
	result := &GenerateResult{
		Address:      genResult.Address,
		PublicKeyHex: genResult.PublicKeyHex,
		KeyType:      genResult.KeyType,
		IsWitnessKey: genResult.IsWitnessKey,
		Parameters:   params,
		Warnings:     warnings,
	}
	if reloadErr := reloadKeys(ir); reloadErr != nil {
		return result, reloadErr
	}
	return result, nil
}

// recordSessionKey lets the client that generated a key delete it over the
// same connection (DeleteSessionKey). An agent deletes no key, and an
// administrator's session has no set. The caller holds the mutation lock.
// written is empty for a key with fresh random material, which its address
// names for good.
func recordSessionKey(ctx context.Context, agent bool, selector, written string) {
	if identity := auth.IdentityFromContext(ctx); identity != nil && !agent {
		identity.SessionKeys.Add(selector, written)
	}
}

// recordGenericSessionKey is recordSessionKey for a generic LogicSig. Its
// address follows from its parameters, so once it is deleted another
// connection can make it again, and only its file tells the two apart.
func recordGenericSessionKey(ctx context.Context, agent bool, paths storepaths.Paths, address string) {
	written, err := func() (string, error) {
		active, err := genstore.Resolve(paths)
		if err != nil {
			return "", err
		}
		keyFile, err := keys.CanonicalManagedCredentialPathActive(active, address, keys.CategoryGenericLsig)
		if err != nil {
			return "", err
		}
		return keyFileDigest(keyFile)
	}()
	if err != nil {
		// The key stays; only its connection can't delete it.
		fmt.Fprintf(os.Stderr, "Warning: key %s was generated but its connection may not delete it: %v\n", address, err)
		return
	}
	recordSessionKey(ctx, agent, address, written)
}

// keyFileDigest identifies one write of an encrypted key file: each is sealed
// under a fresh nonce, so the same key written again has another digest.
func keyFileDigest(keyFile string) (string, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return string(sum[:]), nil
}

// checkGenerationAllowed decides whether keyType may create an account. It must
// run under the mutation lock, on every creation route.
func checkGenerationAllowed(paths storepaths.Paths, keyType string) *Error {
	canGenerate, err := keytypestate.CanGenerate(paths, keyType)
	if err != nil {
		return &Error{Kind: ErrorInternal, Message: "failed to read key type state"}
	}
	if !canGenerate {
		return unavailableKeyTypeError(paths, keyType)
	}
	return nil
}

// checkReviewedValues compares what a review saw with the instance resolved
// under the lock, which also guards template changes.
func checkReviewedValues(creation *resolvedCreation, reviewed ReviewedValues) *Error {
	if reviewed == (ReviewedValues{}) {
		return nil
	}
	changed := &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf("key type %s changed after this request was reviewed; review it again", creation.keyType)}
	instance := creation.instance
	if instance == nil {
		return changed
	}
	if reviewed.Fingerprint != "" && reviewed.Fingerprint != instance.ReviewFingerprint {
		return changed
	}
	if reviewed.BoundaryDigest != "" && reviewed.BoundaryDigest != instance.BoundaryDigest {
		return changed
	}
	return nil
}

// checkGenerationRequirements applies the signer's generation settings to every
// per-key type, the plain hosts: an account whose parameters choose its
// contract. The plain program has no overlay contract, so
// it is neither contained nor cosigned. Expert templates, whose program the
// operator installed, and every other type pass through.
func (s Service) checkGenerationRequirements(creation *resolvedCreation) *Error {
	if !creation.perKey {
		return nil
	}
	metadata := creation.instance.Host
	requireContained, requireCosigner := s.Runtime.Config().GenerationRequirements()
	if requireContained && (metadata == nil || !metadata.Contained()) {
		return &Error{Kind: ErrorInvalidInput, Message: "this signer requires new accounts to pay only listed recipients and to refuse rekeys or take only listed ones (require_contained)"}
	}
	if requireCosigner && (metadata == nil || metadata.Cosigner == nil || !metadata.Cosigner.RequiresPath(hostmeta.PathSpend)) {
		return &Error{Kind: ErrorInvalidInput, Message: "this signer requires new accounts to require a cosigner on spends (require_cosigner)"}
	}
	return nil
}

// unavailableKeyTypeError explains why keyType cannot create keys on this
// node. A key type the binary carries, or a template the store has installed,
// names the step that enables it; any other key type is unknown here. Only
// the protocol-native key types are enabled by default.
func unavailableKeyTypeError(paths storepaths.Paths, keyType string) *Error {
	rec, recorded, err := keytypestate.Get(paths, keyType)
	if err == nil && (keytypecatalog.IsLibraryVisible(keyType) || (recorded && rec.State != keytypestate.StateEnabled)) {
		return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf(
			"key type %s is not enabled on this node; enable it with `apadmin keytype enable %s` or in the apadmin KeyType Library",
			keyType, keyType)}
	}
	return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf("invalid key type: %s", keyType)}
}

// resolveRotatingNetwork replaces a configured network name in the network
// parameter with that network's genesis hash. The generator itself knows only
// the built-in names, because it cannot see signer configuration.
func (s Service) resolveRotatingNetwork(params map[string]string) map[string]string {
	name := strings.TrimSpace(params[rotatingkey.RotatingNetworkParameter])
	if name == "" || s.Networks == nil {
		return params
	}
	hash, ok := s.Networks().GenesisHashForNetwork(name)
	if !ok {
		return params
	}
	resolved := make(map[string]string, len(params))
	for k, v := range params {
		resolved[k] = v
	}
	resolved[rotatingkey.RotatingNetworkParameter] = hash
	return resolved
}

// checkAgainstHeldKeys applies the generation checks that read this signer's key
// list: it refuses a rekey-to list naming a rotating account held here, and adds
// a warning when the cosigner key is one held here. The caller holds the
// mutation lock, so the list can't change between this and the write that
// follows.
//
// These are admission checks for a new LogicSig account. Nothing here runs when
// a stored account loads, and import takes no account of this kind.
//
// It returns the warnings to show with the account, the creation's own (a
// deprecation, then the provider's) first, and
// leaves the creation as it found it, so running it again gives the same answer.
func (s Service) checkAgainstHeldKeys(creation *resolvedCreation) ([]string, *Error) {
	warnings := slices.Clone(creation.warnings)
	if creation.instance == nil || creation.instance.Host == nil {
		return warnings, nil
	}
	host := creation.instance.Host
	if host.RekeyList != nil {
		if err := refuseRekeyToHeldRotatingAccount(s.Runtime, creation.params[hostmeta.RekeyListEntriesParameter]); err != nil {
			return nil, &Error{Kind: ErrorInvalidInput, Message: err.Error()}
		}
	}
	if host.Cosigner != nil {
		if warning := cosignerHeldWarning(s.Runtime, creation.params[hostmeta.CosignerPublicKeyParameter]); warning != "" {
			warnings = append(warnings, warning)
		}
		if warning := cosignerListedWarning(host.Cosigner, creation.params[hostmeta.CosignerPublicKeyParameter], creation.params[hostmeta.RekeyListEntriesParameter]); warning != "" {
			warnings = append(warnings, warning)
		}
	}
	return warnings, nil
}

// cosignerListedWarning says when the rekey-to list names the cosigner's own
// address, which only an Ed25519 cosigner key has. A listed rekey takes the
// spending key alone, and the cosigner never sees it, so the account could be
// handed to a key that signs only cosigner messages. That is the reviewer's
// choice, not a refusal.
//
// The first sentence stands alone: a review with no room shows only it.
func cosignerListedWarning(cosigner *hostmeta.CosignerAuthorization, cosignerPublicKeyHex, entries string) string {
	if cosigner == nil || strings.TrimSpace(entries) == "" {
		return ""
	}
	publicKey, err := hex.DecodeString(cosignerPublicKeyHex)
	if err != nil {
		return ""
	}
	address, hasAddress, err := witness.AccountAddress(cosigner.ComponentKeyType, publicKey)
	if err != nil || !hasAddress {
		return ""
	}
	targets, err := rekeylist.ParseEntries(entries)
	if err != nil || !slices.Contains(targets, types.Address(address)) {
		return ""
	}
	return "The rekey-to list names the cosigner's own address. " +
		"A rekey there would make the cosigner's key the account's authority, and a cosigner signs only cosigner messages, so the account could not spend again."
}

// cosignerHeldWarning says when an account's cosigner key is also a key this
// signer holds. That is the reviewer's choice, not a refusal: the two roles
// can't be confused, because a cosigner signs the hash of a domain-tagged
// message and an account key signs a transaction ID or the transaction itself,
// and no account key signs bytes a caller chooses. What it costs is
// independence, which the review should say.
//
// The first sentence stands alone: a review with no room shows only it.
func cosignerHeldWarning(ir *productruntime.Runtime, cosignerPublicKeyHex string) string {
	if ir == nil || ir.KeyStore() == nil {
		return ""
	}
	// The parameter is already canonical: the instance resolved it to lowercase
	// hex without a prefix.
	normalized := cosignerPublicKeyHex
	if normalized == "" {
		return ""
	}
	// The lowest selector, so the same request always names the same key.
	held := ""
	for selector, publicKeyHex := range ir.KeyStore().GetPublicKeyHexMap() {
		if strings.ToLower(strings.TrimSpace(publicKeyHex)) == normalized && (held == "" || selector < held) {
			held = selector
		}
	}
	if held == "" {
		return ""
	}
	return fmt.Sprintf("The cosigner is a key this signer holds. "+
		"It is the key of %s, so the cosigner isn't independent of this signer: whoever controls this signer's keys can give both signatures.", held)
}

// refuseRekeyToHeldRotatingAccount refuses a rekey-to list that names a rotating
// account this signer holds. The signer would never perform that rekey: a
// rotating account's address is a one-time stage key, so an account rekeyed to it
// would be stuck on that stage. Refusing here keeps an account from being created
// with a way out that doesn't exist.
//
// It catches only what it can see. An address doesn't reveal its type, so a
// rotating account held elsewhere passes. Only the account's own address is
// recognised: the addresses of its later stages are one-time keys too, and
// neither this nor the signing gate knows them. The signing gate still refuses a
// rekey to the account's address.
func refuseRekeyToHeldRotatingAccount(ir *productruntime.Runtime, entries string) error {
	if strings.TrimSpace(entries) == "" {
		return nil
	}
	// A list this can't read, or a signer whose keys it can't see, is refused:
	// passing it would leave the check to whatever runs later.
	if ir == nil || ir.KeyStore() == nil {
		return fmt.Errorf("%s: this signer's keys are unavailable, so the list can't be checked", hostmeta.RekeyListEntriesParameter)
	}
	targets, err := rekeylist.ParseEntries(entries)
	if err != nil {
		return fmt.Errorf("%s: %w", hostmeta.RekeyListEntriesParameter, err)
	}
	keyTypes := ir.KeyStore().GetKeyTypes()
	for _, target := range targets {
		if rotatingkey.IsRotatingKeyType(keyTypes[target.String()]) {
			return fmt.Errorf("%s: %s", hostmeta.RekeyListEntriesParameter, rotatingkey.RekeyTargetRefusal(target.String()))
		}
	}
	return nil
}

// DeleteKey deletes any key the node holds, for the administrator. A client's
// deletion is DeleteSessionKey.
func (s Service) DeleteKey(ctx context.Context, address string) (*DeleteResult, *Error) {
	held, unlockMutation, err := s.lockHeldKey(ctx, address)
	if err != nil {
		return nil, err
	}
	defer unlockMutation()
	return s.deleteHeldKey(ctx, held)
}

// heldKey is a key to delete, found under the store mutation lock.
type heldKey struct {
	selector string
	keyFile  string
	paths    storepaths.Paths // bound to the selected generation
}

// lockHeldKey admits a deletion and finds its key. On success the caller holds
// the store mutation lock and must release it.
func (s Service) lockHeldKey(ctx context.Context, address string) (heldKey, func(), *Error) {
	ir := s.Runtime
	if ir == nil {
		return heldKey{}, nil, &Error{Kind: ErrorInternal, Message: "product runtime is nil"}
	}
	if address == "" {
		return heldKey{}, nil, &Error{Kind: ErrorInvalidInput, Message: "address is required"}
	}
	selector, err := normalizeDeleteKeyID(address)
	if err != nil {
		return heldKey{}, nil, &Error{Kind: ErrorInvalidInput, Message: err.Error()}
	}

	unlockMutation, lockErr := s.lockAdmittedMutation(ctx)
	if lockErr != nil {
		return heldKey{}, nil, lockErr
	}
	paths, err := ir.ActiveKeyPaths()
	if err != nil {
		unlockMutation()
		return heldKey{}, nil, mapGenerateError(err)
	}
	keyFile, err := ir.FindKeyFile(selector)
	if err == nil {
		// A deletion whose reload failed leaves its key in the published
		// index, with no file.
		if _, statErr := os.Lstat(keyFile); errors.Is(statErr, os.ErrNotExist) {
			err = statErr
		}
	}
	if err != nil {
		unlockMutation()
		return heldKey{}, nil, &Error{Kind: ErrorNotFound, Message: "key not found: " + selector}
	}
	return heldKey{selector: selector, keyFile: keyFile, paths: paths}, unlockMutation, nil
}

func deletionFailed(err error) *Error {
	return &Error{Kind: ErrorInternal, Message: "key deletion failed: " + err.Error()}
}

// deleteHeldKey archives the key and everything that goes with it. A failed
// reload is answered with the result beside it: the key is archived. The
// caller holds the mutation lock.
func (s Service) deleteHeldKey(ctx context.Context, held heldKey) (*DeleteResult, *Error) {
	ir, address := s.Runtime, held.selector
	delResult, err := storemut.New(held.paths).DeleteKey(address, held.keyFile)
	if err != nil {
		return nil, deletionFailed(err)
	}
	// The key file is archived and stays archived, whatever the reload
	// after it finds, so its audit event is recorded first, and its stage
	// table goes whether or not the reload succeeds.
	if s.AuditLog != nil {
		s.AuditLog.LogKeyDeleted(ctx, address, delResult.DeletedPath)
	}
	reloadErr := reloadKeys(ir)
	// A rotating account's stage address table is a cache derived from the
	// key that just left; it goes with it. A reload that succeeded took the
	// key out of the published inventory, and one that found a defect
	// published none. A reload that failed for another reason leaves the old
	// snapshot, so a fill racing this deletion can rebuild the table until
	// the next reload. Nothing depends on the table, so that is harmless,
	// and a failure here is reported, not fatal.
	if tables := ir.StageTables(); tables != nil && storepaths.ValidateStageSelector(address) == nil {
		if tableErr := tables.Delete(address); tableErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: key %s was deleted but its stage table was not: %v\n", address, tableErr)
		}
	}
	return &DeleteResult{DeletedPath: delResult.DeletedPath}, reloadErr
}

func activatedKeyTypes(paths storepaths.Paths) ([]string, *Error) {
	records, err := keytypestate.List(paths)
	if err != nil {
		return nil, &Error{Kind: ErrorInternal, Message: "failed to read key type state"}
	}
	enabled := make([]string, 0, len(records))
	for _, rec := range records {
		if rec.State == keytypestate.StateEnabled {
			enabled = append(enabled, rec.KeyType)
		}
	}
	return enabled, nil
}

// lockUnlockedMutation takes the store mutation lock for an in-place write to
// the selected generation and rechecks, under the lock, that the runtime is
// still unlocked. A caller's earlier check is not enough: a request queued
// behind a generation commit can resume after that commit failed and set
// recovery, when the runtime may still be bound to the superseded, sealed
// generation.
func (s Service) lockUnlockedMutation() (func(), *Error) {
	unlock := s.lockMutation()
	if s.Runtime != nil && !s.Runtime.IsUnlocked() {
		unlock()
		return nil, &Error{Kind: ErrorLocked, Message: "signer is not unlocked"}
	}
	return unlock, nil
}

// lockAdmittedMutation is lockUnlockedMutation for a request whose caller
// ctx names: a request from an enrolled key's connection that has been
// revoked is refused. A revocation sets its connections' flags under the
// mutation lock, so a request admitted here commits before the revocation
// completes, and one admitted after it is refused, even when its key has
// been enrolled again since.
func (s Service) lockAdmittedMutation(ctx context.Context) (func(), *Error) {
	unlock, err := s.lockUnlockedMutation()
	if err != nil {
		return nil, err
	}
	if auth.IdentityFromContext(ctx).Revoked() {
		unlock()
		return nil, &Error{Kind: ErrorUnauthorized, Message: "the connection's key was revoked"}
	}
	return unlock, nil
}

func (s Service) lockMutation() func() {
	if s.MutationLock == nil {
		return func() {}
	}
	s.MutationLock.Lock()
	return s.MutationLock.Unlock
}

// tealCompileTimeout bounds key generation's TEAL compile on algod, which
// runs under the store mutation lock.
var tealCompileTimeout = 15 * time.Second

// errCompileTimeout is the cause of the compile context ending on the signer's
// own timer, which only it sets: a caller's deadline or cancellation has
// another cause.
var errCompileTimeout = errors.New("TEAL compile timed out")

// algodNotConfiguredMessage carries no cause, endpoint or token: it says
// what the operator sets.
const algodNotConfiguredMessage = "key generation failed: no algod for TEAL compilation; " +
	"set a valid networks.<network>.algod.server in the signer's config.yaml for the network that " +
	"teal_compile_network names, and restart the signer"

// mapCompileError answers a failure of generation under compileCtx. Only the
// signer's timer running out says algod did not answer in time; the caller's
// deadline or cancellation is answered as any other failure. A compile the
// timer cuts short fails with the timer's cause where it was reading algod's
// reply, and with context.DeadlineExceeded where it was waiting for one.
func mapCompileError(compileCtx context.Context, err error) *Error {
	if errors.Is(err, errCompileTimeout) ||
		(errors.Is(context.Cause(compileCtx), errCompileTimeout) && errors.Is(err, context.DeadlineExceeded)) {
		return &Error{Kind: ErrorUnavailable, Message: fmt.Sprintf("key generation failed: algod did not answer the TEAL compile within %s", tealCompileTimeout)}
	}
	return mapGenerateError(err)
}

func mapGenerateError(err error) *Error {
	var kinded *Error
	if errors.As(err, &kinded) {
		return kinded
	}
	if isLockedStateError(err) {
		return &Error{Kind: ErrorLocked, Message: "signer is locked"}
	}
	if errors.Is(err, lsigprovider.ErrAlgodNotConfigured) {
		return &Error{Kind: ErrorUnavailable, Message: algodNotConfiguredMessage}
	}
	if errors.Is(err, keygen.ErrInvalidParams) {
		return &Error{Kind: ErrorInvalidInput, Message: err.Error()}
	}
	if errors.Is(err, keys.ErrManagedCredentialExists) {
		// No advice to delete it: after a write whose reload failed, the
		// key is on disk but not yet in the index a delete reads.
		return &Error{Kind: ErrorInvalidInput, Message: "a key is written once, and the node already holds this one: " + err.Error()}
	}
	if errors.Is(err, errBadRequest) {
		return &Error{Kind: ErrorInvalidInput, Message: strings.TrimPrefix(err.Error(), errBadRequest.Error()+": ")}
	}
	return &Error{Kind: ErrorInternal, Message: "key generation failed"}
}

// reloadKeys reloads after a key change was written and answers a reload
// that failed. One that entered recovery, for a content defect in the
// selected generation or a store root that no longer authenticates, says so
// with the cause, since the operator has to repair the store and reconcile
// it; one that kept the view in service is a failed refresh.
func reloadKeys(ir *productruntime.Runtime) *Error {
	_, err := ir.Reload()
	switch {
	case err == nil:
		return nil
	case errors.Is(err, productruntime.ErrEnteredRecovery):
		return &Error{Kind: ErrorRecoveryBlocked, Message: "the change was written, but the reload after it entered recovery: " + err.Error()}
	case isLockedStateError(err):
		return &Error{Kind: ErrorLocked, Message: "signer is locked"}
	default:
		return &Error{Kind: ErrorCacheRefresh, Message: "failed to refresh signer key cache"}
	}
}

func isLockedStateError(err error) bool {
	return errors.Is(err, keystore.ErrStoreLocked)
}

func normalizeDeleteKeyID(address string) (string, error) {
	if witness.IsID(address) {
		selector, err := witness.NormalizeID(address)
		if err != nil {
			return "", err
		}
		return selector, nil
	}
	if _, err := types.DecodeAddress(strings.ToUpper(address)); err != nil {
		return "", fmt.Errorf("invalid key identifier")
	}
	return address, nil
}
