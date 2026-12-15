// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/aplane-algo/aplane/internal/asa"
	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/clientstate"
	"github.com/aplane-algo/aplane/internal/keytypeux"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/internal/txnreview"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// GetStatus returns the current engine status as structured data
func (e *Engine) GetStatus() *StatusResult {
	isConnected, connectionTarget := e.Connection.Snapshot()
	signingMode := "disconnected"
	if isConnected {
		signingMode = "remote"
	}

	asaCacheCount := 0
	if e.AsaCache.Assets != nil {
		asaCacheCount = len(e.AsaCache.Assets)
	}

	aliasCacheCount := 0
	if e.AliasCache.Aliases != nil {
		aliasCacheCount = len(e.AliasCache.Aliases)
	}

	setCacheCount := 0
	if e.SetCache.Sets != nil {
		setCacheCount = len(e.SetCache.Sets)
	}

	return &StatusResult{
		Network:          e.Network,
		IsConnected:      isConnected,
		ConnectionTarget: connectionTarget,
		SigningMode:      signingMode,
		WriteMode:        e.WriteMode,
		ASACacheCount:    asaCacheCount,
		AliasCacheCount:  aliasCacheCount,
		SetCacheCount:    setCacheCount,
		SignerCacheCount: e.SignerCacheCount(),
	}
}

// GetBalance is GetAccountBalanceRaw for an address or alias, with the
// account's alias. A missing algod client is reported before a bad address.
func (e *Engine) GetBalance(ctx context.Context, addressOrAlias string) (*BalanceResult, error) {
	if e.AlgodClient == nil {
		return nil, ErrNoAlgodClient
	}
	address, err := e.AliasCache.ResolveAddress(addressOrAlias)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidAddress, addressOrAlias)
	}
	result, err := e.GetAccountBalanceRaw(ctx, address)
	if err != nil {
		return nil, err
	}
	result.Alias = e.AliasCache.GetAliasForAddress(address)
	return result, nil
}

func (e *Core) GetAccountBalanceRaw(ctx context.Context, address string) (*BalanceResult, error) {
	if e.AlgodClient == nil {
		return nil, ErrNoAlgodClient
	}

	// Query algod for account info (no alias resolution)
	accountInfo, err := e.AlgodClient.AccountInformation(address).Do(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get account info: %w", err)
	}

	// Build result
	result := &BalanceResult{
		Address:     address,
		AlgoBalance: accountInfo.Amount,
		MinBalance:  accountInfo.MinBalance,
		AuthAddr:    accountInfo.AuthAddr,
	}

	// Process assets
	for _, holding := range accountInfo.Assets {
		ab := AssetBalance{
			AssetID:   holding.AssetId,
			Amount:    holding.Amount,
			IsFrozen:  holding.IsFrozen,
			IsOptedIn: true,
		}

		// Resolve metadata through the shared ASA system.
		if meta, err := e.ASAResolver().MetadataByID(holding.AssetId); err == nil && meta.Source != asa.SourceIDOnly {
			ab.UnitName = meta.UnitName
			ab.Decimals = meta.Decimals
		}

		result.Assets = append(result.Assets, ab)
	}

	return result, nil
}

// ListKeys lists the signer's keys. It reports a locked signer as an empty
// list, so it must not be used for a rekey decision; CurrentKeys is for that.
func (e *Engine) ListKeys(ctx context.Context) ([]KeyInfo, error) {
	if !e.IsConnected() {
		return nil, ErrNotConnected
	}

	keysResp, err := e.GetKeysWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list keys: %w", err)
	}

	var result []KeyInfo
	for _, k := range keysResp.Keys {
		result = append(result, keyInfoFromSigner(k))
	}
	return result, nil
}

// CurrentKeys fetches the signer's key list and returns its records. It reads
// and writes no cache, so a decision made from it uses the list the signer
// gave for that decision, whatever happens to the signer cache meanwhile. No
// signer client is ErrNotConnected, and a locked signer is ErrSignerLocked,
// never an empty list. An answer that disagrees with itself (a record with no
// address, an address listed twice) is an error, never a list. The signer
// answers as locked rather than send a list a lock cut short
// (rest.keysAnswer), so a decision never reads a short list as the signer
// holding fewer keys.
func (e *Engine) CurrentKeys(ctx context.Context) ([]KeyInfo, error) {
	keysResp, err := e.GetKeysWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch keys: %w", err)
	}
	if keysResp.Locked {
		return nil, ErrSignerLocked
	}
	seen := make(map[string]bool, len(keysResp.Keys))
	for i, k := range keysResp.Keys {
		if k.Address == "" {
			return nil, fmt.Errorf("signer's key list is inconsistent: record %d has no address", i)
		}
		if seen[k.Address] {
			return nil, fmt.Errorf("signer's key list is inconsistent: %s is listed twice", k.Address)
		}
		seen[k.Address] = true
	}
	keys := make([]KeyInfo, 0, len(keysResp.Keys))
	for _, k := range keysResp.Keys {
		keys = append(keys, keyInfoFromSigner(k))
	}
	return keys, nil
}

// SignableNow reports whether the signer can sign for address now, by
// IsAccountSignable's rule over a key list fetched from the signer for this
// decision and address's auth address read live from algod. It reads and
// writes no cache, so an account rekeyed away, or a key the signer no longer
// holds, since the caches were filled is not signable. A read that fails,
// a locked signer or no signer or algod client is an error, never false.
//
// That rule calls a rotating account signable whatever its authorizer,
// since its stages are in no cache: a spend from it is refused later by the
// signer if the authorizer is not one of them. A transfer to it is checked
// by nobody after this, so a rotating account is signable only when the
// signer's status classifies its live authorizer as one of its stages.
func (e *Engine) SignableNow(ctx context.Context, address string) (bool, error) {
	if !e.IsConnected() {
		return false, ErrNotConnected
	}
	if e.AlgodClient == nil {
		return false, errors.New("no node to read the account from")
	}
	keysResp, err := e.GetKeysWithContext(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to fetch keys: %w", err)
	}
	if keysResp.Locked {
		return false, ErrSignerLocked
	}
	signers, err := clientstate.SignerCacheFromKeys(keysResp.Keys)
	if err != nil {
		return false, fmt.Errorf("invalid signer key inventory: %w", err)
	}
	account, err := e.AlgodClient.AccountInformation(address).Do(ctx)
	if err != nil {
		return false, fmt.Errorf("could not read %s: %w", address, err)
	}
	auth := cache.AuthAddressCache{AuthAddresses: map[string]string{address: account.AuthAddr}}
	if !cache.IsAccountSignable(address, &signers, &auth) {
		return false, nil
	}
	if !signers.IsRotating(address) {
		return true, nil
	}
	return e.rotatingStageNow(ctx, address, account.AuthAddr)
}

// rotatingStageNow reports whether the signer's status classifies the
// authorizer algod reports now for a rotating account as one of its
// stages. An authorizer it classifies otherwise is not; one its status has
// not seen, or saw differently, cannot be checked yet, which is an error.
func (e *Engine) rotatingStageNow(ctx context.Context, address, authAddr string) (bool, error) {
	if authAddr == "" {
		authAddr = address
	}
	status, err := e.Connection.GetSignerStatusWithContext(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to read the signer's status: %w", err)
	}
	for _, r := range status.Rotating {
		if r.Account != address {
			continue
		}
		switch {
		case r.Authorizer != authAddr:
			return false, fmt.Errorf("the signer has not yet seen %s's authorizer %s, which the node reports now", address, authAddr)
		case r.Classification == signerapi.RotatingClassStage:
			return true, nil
		case r.Classification == signerapi.RotatingClassUnknown || r.Classification == signerapi.RotatingClassHeldKey:
			return false, nil
		}
		return false, fmt.Errorf("the signer has not classified %s's authorizer %s (%s)", address, authAddr, r.Classification)
	}
	return false, fmt.Errorf("the signer's status does not report the rotating account %s", address)
}

// RekeyTargetsFromKeys builds, from a key list, the two facts about rekey
// targets that apshell shares with the signer's prompt: every address the list
// has an aplane key for, of any key type (KnownAddresses), and, by address,
// those that are not valid rekey targets, with the key type and whether it is
// a generic LogicSig (InvalidRekeyTargets). An aplane key is not a valid rekey
// target when its record says so, and a rotating account never is, whatever
// its record says. That clause is broader than the signer's second line,
// which refuses a rekey to a rotating account by key type only at the
// positions the signer signs and not for an account's rekey to its own
// address: here a rotating key type is not a valid target at any position,
// the own address included, as its record already says. An account signable
// only through its auth address is not in the list, so it is not held. The
// signer's prompt also knows each account's rekey-to list; this does not.
func RekeyTargetsFromKeys(keys []KeyInfo) txnreview.FindingContext {
	held := make(map[string]bool, len(keys))
	invalid := make(map[string]txnreview.InvalidRekeyTarget)
	for _, key := range keys {
		held[key.Address] = true
		if !key.ValidRekeyTarget || rotatingkey.IsRotatingKeyType(key.KeyType) {
			invalid[key.Address] = txnreview.InvalidRekeyTarget{KeyType: key.KeyType, GenericLogicSig: key.IsGenericLsig}
		}
	}
	return txnreview.FindingContext{KnownAddresses: held, InvalidRekeyTargets: invalid}
}

func (e *Engine) RefreshKeys(ctx context.Context) ([]KeyInfo, error) {
	if !e.IsConnected() {
		return nil, ErrNotConnected
	}
	keysResp, err := e.GetKeysWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch keys: %w", err)
	}
	if keysResp.Locked {
		return nil, ErrSignerLocked
	}
	// Rebuild signer cache
	if err := e.withClientDataLock(func() error {
		return e.PopulateAndSaveSignerCacheLocked(keysResp.Keys)
	}); err != nil {
		if populateErr := e.PopulateSignerCache(keysResp.Keys); populateErr != nil {
			return nil, fmt.Errorf("invalid signer key inventory: %w", populateErr)
		}
		cache.Debug("failed to save signer cache", "error", err)
	}
	// Build result
	var result []KeyInfo
	for _, k := range keysResp.Keys {
		result = append(result, keyInfoFromSigner(k))
	}
	return result, nil
}

// ListSigners returns addresses we can actually sign for.
// This includes:
// - Signer addresses that are NOT rekeyed away
// - Alias addresses that ARE rekeyed TO a signer we control
// Returns a map of address -> key type (e.g., "native.ed25519", "aplane.falcon1024.v1").
func (e *Core) listSignersCached() map[string]string {
	result := make(map[string]string)

	addressSet := e.collectAllAddresses()

	// Filter to only addresses we can actually sign for
	for addr := range addressSet {
		if e.IsAccountSignable(addr) {
			result[addr] = e.SignerCacheAlgorithm(addr)
		}
	}

	return result
}

// ListSigners returns addresses we can actually sign for.
func (e *Engine) ListSigners() (map[string]string, error) {
	if err := e.EnsureSignerCache(context.Background()); err != nil {
		return nil, err
	}
	return e.listSignersCached(), nil
}

// ListAccounts returns all known accounts (aliases + signable addresses)
func (e *Engine) ListAccounts() ([]AccountInfo, error) {
	addressSet := e.collectAllAddresses()

	// Convert to sorted slice
	addresses := make([]string, 0, len(addressSet))
	for addr := range addressSet {
		addresses = append(addresses, addr)
	}
	sort.Strings(addresses)

	// Build result
	var accounts []AccountInfo
	for _, addr := range addresses {
		isSignable := e.IsAccountSignable(addr)
		algo := ""
		if isSignable {
			algo = e.SignerCacheAlgorithm(addr)
		}

		source := "signer"
		alias := e.AliasCache.GetAliasForAddress(addr)
		if alias != "" {
			source = "alias"
		}

		accounts = append(accounts, AccountInfo{
			Address:    addr,
			Alias:      alias,
			Source:     source,
			IsSignable: isSignable,
			KeyType:    algo,
		})
	}

	return accounts, nil
}

// GetSignableAddresses returns a list of all addresses that can be signed for
func (e *Engine) GetSignableAddresses() []string {
	addressSet := e.collectAllAddresses()

	// Filter to only signable addresses
	var signableAddresses []string
	for addr := range addressSet {
		if e.IsAccountSignable(addr) {
			signableAddresses = append(signableAddresses, addr)
		}
	}

	sort.Strings(signableAddresses)
	return signableAddresses
}

// HoldersResult is the accounts holding an asset: their addresses, the
// balances GetHolders read to find them, in the same order, and the accounts
// whose query failed, which it could not tell either way.
type HoldersResult struct {
	Addresses []string
	Balances  []*BalanceResult
	Failures  []AccountQueryFailure
}

// AccountQueryFailure is an account whose algod account query failed, with
// its alias, if it has one, to name it by.
type AccountQueryFailure struct {
	Address string
	Alias   string
	Err     error
}

// Label names the account as "alias (address)", or by its address alone when
// it has no alias.
func (f AccountQueryFailure) Label() string {
	if f.Alias == "" {
		return f.Address
	}
	return f.Alias + " (" + f.Address + ")"
}

// NoAccountQueriedError is the error of a read of several accounts in which
// every account's query failed: the count and the first failure, which it
// wraps. failures must not be empty.
func NoAccountQueriedError(failures []AccountQueryFailure) error {
	return fmt.Errorf("none of the %d account(s) could be queried: %s: %w", len(failures), failures[0].Label(), failures[0].Err)
}

// AccountsNotQueriedError is the error of a read of several accounts that must
// be complete, in which some accounts' queries failed: it names each of them
// and wraps the first failure. failures must not be empty.
func AccountsNotQueriedError(failures []AccountQueryFailure) error {
	labels := make([]string, len(failures))
	for i, failure := range failures {
		labels[i] = failure.Label()
	}
	return fmt.Errorf("could not query %d account(s), %s: %w", len(failures), strings.Join(labels, ", "), failures[0].Err)
}

// GetHolders returns the known accounts with a non-zero balance of the
// specified asset, with the balances it read, and the accounts whose query
// failed. It fails when no account could be queried, and when ctx ends.
// assetRef can be "algo", an ASA ID, or an ASA unit name.
func (e *Core) GetHolders(ctx context.Context, assetRef string) (*HoldersResult, error) {
	if e.AlgodClient == nil {
		return nil, ErrNoAlgodClient
	}

	// Get all known addresses
	addresses, err := e.ListAllAddresses()
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("no accounts found")
	}

	// Determine if checking ALGO or ASA
	isAlgo := assetRef == "" || asa.IsAlgoRef(assetRef)
	var asaID uint64

	if !isAlgo {
		var err error
		asaID, err = e.ResolveASAReference(assetRef)
		if err != nil {
			return nil, fmt.Errorf("unknown asset '%s': %w", assetRef, err)
		}
	}

	// Check each address for non-zero balance
	holders := &HoldersResult{}
	for _, addr := range addresses {
		result, err := e.GetAccountBalanceRaw(ctx, addr)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			holders.Failures = append(holders.Failures, AccountQueryFailure{Address: addr, Alias: e.AliasCache.GetAliasForAddress(addr), Err: err})
			continue
		}

		holds := isAlgo && result.AlgoBalance > 0
		if !isAlgo {
			for _, asset := range result.Assets {
				if asset.AssetID == asaID && asset.Amount > 0 {
					holds = true
					break
				}
			}
		}
		if holds {
			result.Alias = e.AliasCache.GetAliasForAddress(addr)
			holders.Addresses = append(holders.Addresses, addr)
			holders.Balances = append(holders.Balances, result)
		}
	}
	if len(holders.Failures) == len(addresses) {
		return nil, NoAccountQueriedError(holders.Failures)
	}

	return holders, nil
}

// GetParticipationStatus returns the consensus participation status for an address
func (e *Engine) GetParticipationStatus(ctx context.Context, addressOrAlias string) (*ParticipationResult, error) {
	if e.AlgodClient == nil {
		return nil, ErrNoAlgodClient
	}

	// Resolve alias to address
	address, err := e.AliasCache.ResolveAddress(addressOrAlias)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidAddress, addressOrAlias)
	}

	// Query algod for account info
	accountInfo, err := e.AlgodClient.AccountInformation(address).Do(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get account info: %w", err)
	}

	result := &ParticipationResult{
		Address:           address,
		IsOnline:          accountInfo.Status == "Online",
		IncentiveEligible: accountInfo.IncentiveEligible,
	}

	// Extract participation keys if online
	if result.IsOnline && len(accountInfo.Participation.VoteParticipationKey) > 0 {
		result.VoteKey = base64.StdEncoding.EncodeToString(accountInfo.Participation.VoteParticipationKey)
		result.SelectionKey = base64.StdEncoding.EncodeToString(accountInfo.Participation.SelectionParticipationKey)
		if len(accountInfo.Participation.StateProofKey) > 0 {
			result.StateProofKey = base64.StdEncoding.EncodeToString(accountInfo.Participation.StateProofKey)
		}
		result.VoteFirstValid = accountInfo.Participation.VoteFirstValid
		result.VoteLastValid = accountInfo.Participation.VoteLastValid
		result.VoteKeyDilution = accountInfo.Participation.VoteKeyDilution
	}

	return result, nil
}

// ResolveAddress resolves an alias or address to an address and returns both
func (e *Engine) ResolveAddress(addressOrAlias string) (address, alias string, err error) {
	resolved, err := e.AliasCache.ResolveAddress(addressOrAlias)
	if err != nil {
		return "", "", fmt.Errorf("%w: %s", ErrInvalidAddress, addressOrAlias)
	}

	foundAlias := e.AliasCache.GetAliasForAddress(resolved)
	return resolved, foundAlias, nil
}

func keyInfoFromSigner(k signerapi.KeyInfo) KeyInfo {
	info := KeyInfo{
		Address:                  k.Address,
		KeyType:                  k.KeyType,
		PublicKeyHex:             k.PublicKeyHex,
		Parameters:               maps.Clone(k.Parameters),
		TemplateProvenanceStatus: k.TemplateProvenanceStatus,
		TemplateProvenanceNote:   k.TemplateProvenanceNote,
		PolicyLabel:              keytypeux.HostLabel(k.Host),
		IsGenericLsig:            k.IsGenericLsig,
		ValidRekeyTarget:         k.ValidRekeyTarget,
	}
	if k.Host != nil && k.Host.Cosigner != nil {
		info.CosignerKeyID = k.Host.Cosigner.ComponentKeyID
	}
	return info
}
