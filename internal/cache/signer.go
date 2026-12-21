// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package cache

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// NewSignerCache creates an empty SignerCache
func NewSignerCache() SignerCache {
	cache := SignerCache{
		SchemaVersion:             signerCachePayloadSchemaVersion,
		Keys:                      make(map[string]string),
		AuthorizationKinds:        make(map[string]string),
		GenericLsigs:              make(map[string]bool),
		LogicSigResources:         make(map[string]lsigresource.Profile),
		SigningArgs:               make(map[string][]SigningArgInfo),
		SigningFlows:              make(map[string]string),
		CosignerComponentKeyTypes: make(map[string]string),
		CosignerPublicKeys:        make(map[string]string),
		CosignerRequiredOn:        make(map[string][]string),
		HostMaxFees:               make(map[string]uint64),
		HostKeyregMaxFees:         make(map[string]uint64),
		HostContracts:             make(map[string]string),
	}
	return cache
}

// LoadSignerCacheFromStore loads the signer cache from the provided store.
func LoadSignerCacheFromStore(store *Store) SignerCache {
	cache := NewSignerCache()
	cache.bindStore(store)
	if err := loadSignedCacheWithKey(store, store.path("signer_cache.json"), &cache); err != nil {
		warnCacheLoadError("signer cache", err)
	}
	return cache
}

// SaveCacheLocked saves the signer cache while the caller already holds the
// APCLIENT_DATA mutation lock.
func (cache *SignerCache) SaveCacheLocked() error {
	return saveSignedCacheWithoutClientLock(cache.store, cache.store.path("signer_cache.json"), cache)
}

// HasAddress checks if Signer can sign for this address
func (cache *SignerCache) HasAddress(address string) bool {
	_, exists := cache.Keys[address]
	return exists
}

// GetKeyType returns the key type for an address ("aplane.falcon1024.v1" or "native.ed25519")
// Returns empty string if address is not in cache
func (cache *SignerCache) GetKeyType(address string) string {
	return cache.Keys[address]
}

// AddAddress adds an address to the signer cache with its key type and the
// authorization kind the signer reports for it, which may be empty: a witness
// key authorizes no transaction.
func (cache *SignerCache) AddAddress(address, keyType, authorizationKind string) {
	cache.Keys[address] = keyType
	if authorizationKind != "" {
		cache.AuthorizationKinds[address] = authorizationKind
	}
}

// AuthorizationKind returns the authorization kind the signer reported for
// an address when it is one of the closed set this client knows, and ""
// otherwise: the signer reported none (a witness key) or a kind outside the
// set. The client never derives a kind from the key type.
func (cache *SignerCache) AuthorizationKind(address string) algorithm.AuthorizationKind {
	switch kind := algorithm.AuthorizationKind(cache.AuthorizationKinds[address]); kind {
	case algorithm.AuthorizationEd25519, algorithm.AuthorizationNativePQ, algorithm.AuthorizationLogicSig:
		return kind
	default:
		return ""
	}
}

// Count returns the number of addresses in the cache
func (cache *SignerCache) Count() int {
	return len(cache.Keys)
}

// IsGenericLsig checks if an address is a generic LogicSig (no cryptographic signature needed)
func (cache *SignerCache) IsGenericLsig(address string) bool {
	return cache.GenericLsigs[address]
}

// SetGenericLsig marks an address as a generic LogicSig
func (cache *SignerCache) SetGenericLsig(address string, isGeneric bool) {
	if cache.GenericLsigs == nil {
		cache.GenericLsigs = make(map[string]bool)
	}
	if isGeneric {
		cache.GenericLsigs[address] = true
	} else {
		delete(cache.GenericLsigs, address)
	}
}

// LogicSigResourceProfile returns a defensive copy of the address's complete
// LogicSig resource profile.
func (cache *SignerCache) LogicSigResourceProfile(address string) (lsigresource.Profile, bool) {
	profile, ok := cache.LogicSigResources[address]
	if !ok {
		return lsigresource.Profile{}, false
	}
	return profile.Clone(), true
}

// SetLogicSigResourceProfile stores a defensive copy of a complete profile.
func (cache *SignerCache) SetLogicSigResourceProfile(address string, profile lsigresource.Profile) {
	if cache.LogicSigResources == nil {
		cache.LogicSigResources = make(map[string]lsigresource.Profile)
	}
	cache.LogicSigResources[address] = profile.Clone()
}

// SigningFlowForAddress returns the signing choreography label the signer
// inventory reported for an address (e.g. "cosigned2"). Empty means the
// ordinary /sign path.
func (cache *SignerCache) SigningFlowForAddress(address string) string {
	return cache.SigningFlows[address]
}

// IsRotating reports a rotating account the signer holds. A rotating account
// is authorized by its current stage, a program the signer derives from the
// account's own key and never lists. The signer holds the account, so it
// signs for it at any stage, whatever the chain shows as the auth address.
func (cache *SignerCache) IsRotating(address string) bool {
	return cache.HasAddress(address) && cache.SigningFlowForAddress(address) == signerapi.SigningFlowRotating1
}

// SetSigningFlowForAddress stores or clears the signing choreography label
// for an address.
func (cache *SignerCache) SetSigningFlowForAddress(address, flow string) {
	if cache.SigningFlows == nil {
		cache.SigningFlows = make(map[string]string)
	}
	if flow == "" {
		delete(cache.SigningFlows, address)
		return
	}
	cache.SigningFlows[address] = flow
}

// CosignerComponentKeyTypeForAddress returns the cosigner component key type the
// signer inventory reported for a cosigned account.
func (cache *SignerCache) CosignerComponentKeyTypeForAddress(address string) (string, bool) {
	value, ok := cache.CosignerComponentKeyTypes[address]
	return value, ok && value != ""
}

// SetCosignerComponentKeyTypeForAddress stores or clears the cosigner component
// key type for a cosigned account.
func (cache *SignerCache) SetCosignerComponentKeyTypeForAddress(address, componentKeyType string) {
	if cache.CosignerComponentKeyTypes == nil {
		cache.CosignerComponentKeyTypes = make(map[string]string)
	}
	if componentKeyType == "" {
		delete(cache.CosignerComponentKeyTypes, address)
		return
	}
	cache.CosignerComponentKeyTypes[address] = componentKeyType
}

// CosignerPublicKeyForAddress returns the cosigner public key embedded in a
// cosigned account LogicSig, when signer inventory exposed it.
func (cache *SignerCache) CosignerPublicKeyForAddress(address string) (string, bool) {
	value, ok := cache.CosignerPublicKeys[address]
	return value, ok && value != ""
}

// SetCosignerPublicKeyForAddress stores or clears the embedded cosigner public
// key for a cosigned account.
func (cache *SignerCache) SetCosignerPublicKeyForAddress(address, publicKeyHex string) {
	if cache.CosignerPublicKeys == nil {
		cache.CosignerPublicKeys = make(map[string]string)
	}
	if publicKeyHex == "" {
		delete(cache.CosignerPublicKeys, address)
		return
	}
	cache.CosignerPublicKeys[address] = publicKeyHex
}

// CosignerRequiredOnForAddress returns a defensive copy of the host paths that
// require the cosigner for a cosigned account, when signer inventory exposed them.
func (cache *SignerCache) CosignerRequiredOnForAddress(address string) ([]string, bool) {
	paths, ok := cache.CosignerRequiredOn[address]
	if !ok || len(paths) == 0 {
		return nil, false
	}
	return slices.Clone(paths), true
}

// SetCosignerRequiredOnForAddress stores a defensive copy of, or clears, the
// host paths that require the cosigner for a cosigned account.
func (cache *SignerCache) SetCosignerRequiredOnForAddress(address string, requiredOn []string) {
	if cache.CosignerRequiredOn == nil {
		cache.CosignerRequiredOn = make(map[string][]string)
	}
	if len(requiredOn) == 0 {
		delete(cache.CosignerRequiredOn, address)
		return
	}
	cache.CosignerRequiredOn[address] = slices.Clone(requiredOn)
}

// HostMaxFeeForAddress returns the on-chain fee ceiling advertised for a
// bounded account: on bounded3 the one for every transaction but a key
// registration. The boolean distinguishes a valid zero ceiling from missing
// metadata, or on bounded3 from no ceiling.
func (cache *SignerCache) HostMaxFeeForAddress(address string) (uint64, bool) {
	value, ok := cache.HostMaxFees[address]
	return value, ok
}

// SetHostMaxFeeForAddress stores a bounded host's advertised fee ceiling.
func (cache *SignerCache) SetHostMaxFeeForAddress(address string, maxFee uint64) {
	if cache.HostMaxFees == nil {
		cache.HostMaxFees = make(map[string]uint64)
	}
	cache.HostMaxFees[address] = maxFee
}

// HostKeyregMaxFeeForAddress returns the on-chain fee ceiling a bounded3
// account advertises for a key registration. The boolean distinguishes a
// valid zero ceiling from none.
func (cache *SignerCache) HostKeyregMaxFeeForAddress(address string) (uint64, bool) {
	value, ok := cache.HostKeyregMaxFees[address]
	return value, ok
}

// SetHostKeyregMaxFeeForAddress stores a bounded3 host's advertised keyreg
// ceiling.
func (cache *SignerCache) SetHostKeyregMaxFeeForAddress(address string, keyregMaxFee uint64) {
	if cache.HostKeyregMaxFees == nil {
		cache.HostKeyregMaxFees = make(map[string]uint64)
	}
	cache.HostKeyregMaxFees[address] = keyregMaxFee
}

// HostContractForAddress returns the host contract the
// signer inventory reported for an account: bounded2 or bounded3 for a bounded
// host, whose fee ceilings the contract governs, or plain1 for a plain host,
// which has none.
func (cache *SignerCache) HostContractForAddress(address string) (string, bool) {
	value, ok := cache.HostContracts[address]
	return value, ok && value != ""
}

// SetHostContractForAddress stores or clears an account's host contract.
func (cache *SignerCache) SetHostContractForAddress(address, contract string) {
	if cache.HostContracts == nil {
		cache.HostContracts = make(map[string]string)
	}
	if contract == "" {
		delete(cache.HostContracts, address)
		return
	}
	cache.HostContracts[address] = contract
}

// GetSigningArgs returns the key-file signing args schema for a LogicSig address.
// Returns nil if address is not in cache or has no signing args.
func (cache *SignerCache) GetSigningArgs(address string) []SigningArgInfo {
	return cache.SigningArgs[address]
}

// SetSigningArgs sets the key-file signing args schema for a LogicSig address.
func (cache *SignerCache) SetSigningArgs(address string, args []SigningArgInfo) {
	if cache.SigningArgs == nil {
		cache.SigningArgs = make(map[string][]SigningArgInfo)
	}
	if len(args) > 0 {
		cache.SigningArgs[address] = args
	} else {
		delete(cache.SigningArgs, address)
	}
}

// ValidateLsigArgs validates that provided lsig args match the schema for a generic lsig address.
// Returns nil if valid, or an error describing what's wrong.
// Checks:
//   - All required args are provided
//   - All provided arg names are valid (exist in schema)
func (cache *SignerCache) ValidateLsigArgs(address string, providedArgs map[string][]byte) error {
	schema := cache.GetSigningArgs(address)
	if schema == nil {
		// Not a generic LogicSig, or one with no args: the signer checks any
		// args given.
		return nil
	}

	// Build a set of valid arg names from schema
	validNames := make(map[string]bool)
	for _, arg := range schema {
		validNames[arg.Name] = true
	}

	// Check all provided args have valid names
	for name := range providedArgs {
		if !validNames[name] {
			return fmt.Errorf("unknown argument '%s' for this account type", name)
		}
	}

	// Check all required args are provided and validate byte lengths
	var missing []string
	for _, arg := range schema {
		val, provided := providedArgs[arg.Name]
		if arg.Required && !provided {
			missing = append(missing, arg.Name)
			continue
		}
		if provided && arg.ByteLength > 0 && len(val) != arg.ByteLength {
			return fmt.Errorf("argument '%s': expected %d bytes, got %d", arg.Name, arg.ByteLength, len(val))
		}
	}

	if len(missing) > 0 {
		if len(missing) == 1 {
			return fmt.Errorf("missing required argument: %s", missing[0])
		}
		return fmt.Errorf("missing required arguments: %s", strings.Join(missing, ", "))
	}

	return nil
}

// SigningAddress returns the address whose key signs for address: a rotating
// account the signer holds signs with its own key, since its current stage
// is in no cache; any other account signs with the auth address it is rekeyed
// to, or with its own when it is not rekeyed.
func SigningAddress(address string, signerCache *SignerCache, authCache *AuthAddressCache) string {
	if signerCache != nil && signerCache.IsRotating(address) {
		return address
	}
	return authCache.ResolveEffectiveSigner(address)
}

// IsAccountSignable is apshell's one rule for calling an account signable:
// the signer holds the key that signs for it (SigningAddress) and reports an
// authorization kind for that key this client knows. The signable listings
// and the display marker all use it, so they agree with the prepare path,
// which refuses a key without a known kind. An account rekeyed to a rotating
// account is not signable: the signer signs with a rotating key for its own
// account alone.
func IsAccountSignable(address string, signerCache *SignerCache, authCache *AuthAddressCache) bool {
	if signerCache == nil {
		return false
	}
	key := SigningAddress(address, signerCache, authCache)
	if key != address && signerCache.IsRotating(key) {
		return false
	}
	return signerCache.HasAddress(key) && signerCache.AuthorizationKind(key) != ""
}
