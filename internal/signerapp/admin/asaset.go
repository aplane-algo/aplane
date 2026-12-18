// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/asasetstore"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/signerapp/chainread"
	"github.com/aplane-algo/aplane/internal/signerapp/policyapply"
	"github.com/aplane-algo/aplane/internal/signerapp/policyruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/storevalidate"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// The ASA set holds the assets the operator confirmed, beside the built-in
// table. Confirming an asset reads it from the node's own algod for the
// network, after checking that node serves the network's genesis hash; the
// operator confirms what it reported, and the node reads it again and adds it
// only if nothing changed. Adding and removing mint a generation under the
// store mutation lock, never holding it across network I/O, and reload the
// runtime from it, the way a policy apply does.

// ASAOperation is the operation an ASA set mint records.
const ASAOperation = "asa-set-update"

// maxBlockingReferences caps the references a refused removal reports, so
// the response fits one admin frame.
const maxBlockingReferences = 256

// asaLookupTimeout bounds one algod read.
const asaLookupTimeout = 15 * time.Second

// ASAChain is the node's view of its networks and their chains.
type ASAChain interface {
	// Networks is the node's genesis-hash mapping: the built-in networks
	// plus its configured custom ones.
	Networks() apconfig.GenesisHashNetworkResolver
	// ReadAsset reads an asset from the node serving genesisHash, after
	// checking that node's own genesis hash.
	ReadAsset(ctx context.Context, genesisHash []byte, assetID uint64) (models.AssetParams, error)
}

// ListASASet returns the node's effective ASA set: the built-ins and the
// operator's confirmations, each with the token that names its chain now.
func (s Service) ListASASet() adminproto.ListASASetResult {
	_, set := s.Runtime.PolicyState()
	if set == nil {
		return adminproto.ListASASetResult{Code: protocol.ResultCodePolicyUnavailable, Error: "policy is not loaded; unlock the signer, or reconcile the store in recovery"}
	}
	tokens := chainTokens(s.networks())
	var out []adminproto.ASAInfo
	builtins := map[asaset.Identity]bool{}
	for _, a := range asaset.Builtins() {
		builtins[a.Identity] = true
		out = append(out, adminproto.ASAInfo{
			Network: tokens[a.Genesis], GenesisHash: a.Genesis.String(), AssetID: a.AssetID,
			Name: a.Name, UnitName: a.UnitName, Decimals: a.Decimals, Origin: string(a.Origin),
		})
	}
	for _, e := range set.Entries() {
		out = append(out, asaInfo(e, tokens[e.Genesis], builtins[e.Identity]))
	}
	return adminproto.ListASASetResult{Assets: out}
}

// LookupASA reads an asset for the operator to confirm. Nothing is stored.
// The read ends when ctx does, or at asaLookupTimeout. An asset the node's
// algod does not have is not_found.
func (s Service) LookupASA(ctx context.Context, req adminproto.LookupASARequest) adminproto.LookupASAResult {
	_, set := s.Runtime.PolicyState()
	if set == nil {
		return adminproto.LookupASAResult{Code: protocol.ResultCodePolicyUnavailable, Error: "policy is not loaded; unlock the signer, or reconcile the store in recovery"}
	}
	genesis, err := s.chainFor(req.Network)
	if err != nil {
		return adminproto.LookupASAResult{Code: protocol.ResultCodeASAUnknownNetwork, Error: err.Error()}
	}
	id := asaset.Identity{Genesis: genesis, AssetID: req.AssetID}
	if err := addableIdentity(id, set); err != nil {
		return adminproto.LookupASAResult{Code: asaCode(err, protocol.ResultCodeASALookupFailed), Error: err.Error()}
	}
	obs, err := s.observe(ctx, req.Network, genesis, req.AssetID)
	if errors.Is(err, chainread.ErrAssetNotFound) {
		return adminproto.LookupASAResult{Code: protocol.ResultCodeNotFound, Error: err.Error()}
	}
	if err != nil {
		return adminproto.LookupASAResult{Code: protocol.ResultCodeASALookupFailed, Error: err.Error()}
	}
	return adminproto.LookupASAResult{Success: true, Asset: obs}
}

// AddASA adds the asset the operator confirmed, after reading it again,
// under the session's context, and finding every confirmed value
// unchanged.
func (s Service) AddASA(ctx context.Context, req adminproto.AddASARequest) adminproto.AddASAResult {
	confirmed := req.Confirmed
	// The second read happens before the store lock: network I/O is never
	// done while holding it.
	genesis, changed, err := s.confirmAsset(ctx, confirmed)
	switch {
	case err != nil:
		return adminproto.AddASAResult{Code: asaCode(err, protocol.ResultCodeASALookupFailed), Error: err.Error()}
	case len(changed) > 0:
		return adminproto.AddASAResult{Code: protocol.ResultCodeASAConfirmationStale, Error: fmt.Sprintf("the asset's %s changed since it was confirmed; look it up and confirm again", strings.Join(changed, ", "))}
	}
	entry := s.confirmedEntry(genesis, confirmed)
	generationID, uncertain, err := s.mutateASASet(s.addASAEntry(entry))
	if err != nil {
		return adminproto.AddASAResult{Code: asaCode(err, protocol.ResultCodeASAAddFailed), Error: err.Error(), CommitUncertain: uncertain, GenerationID: generationID}
	}
	return adminproto.AddASAResult{Success: true, GenerationID: generationID, Asset: asaInfo(entry, confirmed.Network, false)}
}

// confirmedEntry is the ASA set entry of the asset observed as obs on the
// chain genesis, confirmed now under the network obs names. Only the
// labels and the creator are kept: the issuer's other addresses can change.
func (s Service) confirmedEntry(genesis asaset.GenesisHash, obs adminproto.ASAObservation) asaset.Entry {
	return asaset.Entry{
		Identity:              asaset.Identity{Genesis: genesis, AssetID: obs.AssetID},
		Name:                  obs.Name,
		UnitName:              obs.UnitName,
		Decimals:              obs.Decimals,
		Creator:               obs.Creator,
		ConfirmedAt:           s.now(),
		NetworkAtConfirmation: obs.Network,
	}
}

// confirmAsset reads confirmed's asset again from the node's algod for the
// chain its network names, and names the fields that changed since it was
// observed. A network that no longer names the confirmed chain is refused
// without a read; a failed read is returned as the read's error.
func (s Service) confirmAsset(ctx context.Context, confirmed adminproto.ASAObservation) (asaset.GenesisHash, []string, error) {
	genesis, err := s.chainFor(confirmed.Network)
	if err != nil {
		return genesis, nil, asaError{protocol.ResultCodeASAUnknownNetwork, err.Error()}
	}
	if genesis.String() != confirmed.GenesisHash {
		return genesis, nil, asaError{protocol.ResultCodeASAConfirmationStale, fmt.Sprintf("network %q now names another chain than the one confirmed; look the asset up again", confirmed.Network)}
	}
	current, err := s.observe(ctx, confirmed.Network, genesis, confirmed.AssetID)
	if err != nil {
		return genesis, nil, err
	}
	return genesis, observationDiff(confirmed, current), nil
}

// observationDiff names the observed fields of an asset that differ
// between a and b, in the order the node reports them.
func observationDiff(a, b adminproto.ASAObservation) []string {
	var changed []string
	for _, field := range []struct {
		name string
		same bool
	}{
		{"name", a.Name == b.Name},
		{"unit_name", a.UnitName == b.UnitName},
		{"decimals", a.Decimals == b.Decimals},
		{"total", a.Total == b.Total},
		{"default_frozen", a.DefaultFrozen == b.DefaultFrozen},
		{"url", a.URL == b.URL},
		{"creator", a.Creator == b.Creator},
		{"manager", a.Manager == b.Manager},
		{"reserve", a.Reserve == b.Reserve},
		{"freeze", a.Freeze == b.Freeze},
		{"clawback", a.Clawback == b.Clawback},
	} {
		if !field.same {
			changed = append(changed, field.name)
		}
	}
	return changed
}

// addASAEntry is the ASA set change that adds entry. The mapping and the
// set are checked again under the lock: a concurrent change is a
// conflict, not a silent retry.
func (s Service) addASAEntry(entry asaset.Entry) asaSetChange {
	return func(_ *crypto.Keyring, _ storepaths.GenPaths, set *asaset.Set) (*asaset.Set, error) {
		again, err := s.chainFor(entry.NetworkAtConfirmation)
		if err != nil || again != entry.Genesis {
			return nil, asaError{protocol.ResultCodeASAConfirmationStale, fmt.Sprintf("network %q changed while the asset was being confirmed; look it up again", entry.NetworkAtConfirmation)}
		}
		if err := addableIdentity(entry.Identity, set); err != nil {
			return nil, err
		}
		return set.With(entry)
	}
}

// RemoveASA removes an operator entry, refusing while any stored document
// explicitly names the asset.
func (s Service) RemoveASA(req adminproto.RemoveASARequest) adminproto.RemoveASAResult {
	var genesis asaset.GenesisHash
	var err error
	switch {
	case req.GenesisHash != "":
		genesis, err = asaset.ParseGenesisHash(req.GenesisHash)
	default:
		genesis, err = s.chainFor(req.Network)
	}
	if err != nil {
		return adminproto.RemoveASAResult{Code: protocol.ResultCodeASAUnknownNetwork, Error: err.Error()}
	}
	id := asaset.Identity{Genesis: genesis, AssetID: req.AssetID}
	var blocking []adminproto.ASAReference
	var blockingOmitted int
	generationID, uncertain, err := s.mutateASASet(func(kr *crypto.Keyring, active storepaths.GenPaths, set *asaset.Set) (*asaset.Set, error) {
		next, found := set.Without(id)
		if !found {
			if builtinIdentity(id) {
				return nil, asaError{protocol.ResultCodeASABuiltin, fmt.Sprintf("%s is built in and cannot be removed", id)}
			}
			return nil, asaError{protocol.ResultCodeNotFound, fmt.Sprintf("%s is not in this node's ASA set", id)}
		}
		// A confirmation a later release made built-in is shadowed: the
		// built-in entry is the one used, so removing the confirmation
		// leaves the effective table unchanged, and references to the
		// asset stay valid.
		if builtinIdentity(id) {
			return next, nil
		}
		current, err := policyruntime.Load(s.Runtime.NodeRole(), s.Deps.Config(), active, kr)
		if err != nil {
			return nil, fmt.Errorf("verify active policy: %w", err)
		}
		blocking, err = referencesTo(current, id, s.networks())
		if err != nil {
			return nil, err
		}
		if len(blocking) > 0 {
			total := len(blocking)
			if total > maxBlockingReferences {
				blockingOmitted = total - maxBlockingReferences
				blocking = blocking[:maxBlockingReferences]
			}
			for i := range blocking {
				blocking[i].Pointer = policyapply.TruncateText(blocking[i].Pointer, policyapply.MaxProblemTextBytes)
			}
			return nil, asaError{protocol.ResultCodeASAReferenced, fmt.Sprintf("%s is named by %d policy reference(s); change those documents first", id, total)}
		}
		return next, nil
	})
	if err != nil {
		return adminproto.RemoveASAResult{Code: asaCode(err, protocol.ResultCodeASARemoveFailed), Error: err.Error(), Blocking: blocking, BlockingOmitted: blockingOmitted, CommitUncertain: uncertain, GenerationID: generationID, GenesisHash: genesis.String()}
	}
	return adminproto.RemoveASAResult{Success: true, GenerationID: generationID, GenesisHash: genesis.String()}
}

// asaSetChange produces the next ASA set from the current one, or refuses.
type asaSetChange func(*crypto.Keyring, storepaths.GenPaths, *asaset.Set) (*asaset.Set, error)

// mutateASASet runs mutateASASetLocked under the store mutation lock, for
// the operator's own change, which carries no operation ID.
func (s Service) mutateASASet(change asaSetChange) (generationID string, uncertain bool, err error) {
	err = s.Deps.WithStoreMutation(func() error {
		var err error
		generationID, uncertain, err = s.mutateASASetLocked("", change)
		return err
	})
	if errors.Is(err, keystore.ErrStoreLocked) {
		return generationID, uncertain, asaError{protocol.ErrCodeSignerLocked, "identity is locked; unlock the signer before changing the ASA set"}
	}
	return generationID, uncertain, err
}

// mutateASASetLocked loads the current set, lets change produce the next
// one, mints a generation carrying it under operationID (asa- and the
// generation ID when empty), and reloads the runtime from that generation.
// The caller holds the store mutation lock. A signer locked since the
// caller was admitted is keystore.ErrStoreLocked, with nothing minted.
// uncertain reports a commit that may have landed without the runtime
// following it, which has entered recovery.
func (s Service) mutateASASetLocked(operationID string, change asaSetChange) (generationID string, uncertain bool, err error) {
	ir := s.Runtime
	if ir.IsRecovery() {
		return "", false, asaError{protocol.ResultCodeRecoveryBlocked, "the store is in recovery mode; reconcile, roll back, or restore it before changing the ASA set"}
	}
	// An open keyring does not mean an unlocked signer: see
	// commitAndReload.
	if !ir.IsUnlocked() {
		return "", false, fmt.Errorf("signer is not unlocked: %w", keystore.ErrStoreLocked)
	}
	err = ir.WithKeyring(func(kr *crypto.Keyring) error {
		active, err := genstore.ResolveStoreRootWithKeyring(s.Deps.KeyPaths(), kr)
		if err != nil {
			return fmt.Errorf("resolve active generation: %w", err)
		}
		set, err := asasetstore.Load(active, kr)
		if err != nil {
			return fmt.Errorf("verify active asa set: %w", err)
		}
		next, err := change(kr, active, set)
		if err != nil {
			return err
		}
		id, mintErr := s.mintGeneration(active, ASAOperation, "asa-", operationID, kr, func(staged storepaths.GenPaths, now time.Time) error {
			return asasetstore.Write(staged, next, kr, now)
		})
		generationID = id
		if mintErr != nil {
			if genstore.MintOutcomeOf(mintErr) != genstore.NotCommitted {
				uncertain = true
				return asaError{protocol.ResultCodeASACommitUncertain, fmt.Sprintf("the ASA set may have committed as generation %s; signing is blocked pending reconciliation: %v", id, mintErr)}
			}
			generationID = ""
			return fmt.Errorf("asa set change failed before commit: %w", mintErr)
		}
		return nil
	})
	if uncertain {
		_, _ = ir.FollowCommit(genstore.Uncertain)
		return generationID, true, err
	}
	if err != nil {
		return generationID, false, err
	}
	if _, err := ir.FollowCommit(genstore.Committed); err != nil {
		return generationID, true, asaError{protocol.ResultCodeASAReloadFailed, "the ASA set committed as generation " + generationID + " but runtime reload failed; signing is blocked pending recovery: " + err.Error()}
	}
	return generationID, false, nil
}

// mintGeneration mints the successor of active that write makes, recorded
// as operation with operationID, or idPrefix and the generation ID when
// it is empty, and checked by the node's standard candidate validation:
// the commit of an ASA set or policy preset change.
func (s Service) mintGeneration(active storepaths.GenPaths, operation, idPrefix, operationID string, kr *crypto.Keyring, write func(staged storepaths.GenPaths, now time.Time) error) (string, error) {
	now := s.now()
	generationID, err := genstore.NewGenerationID(now)
	if err != nil {
		return "", err
	}
	if operationID == "" {
		operationID = idPrefix + generationID
	}
	_, err = genstore.Mint(s.Deps.KeyPaths(), genstore.MintRequest{
		GenerationID: generationID,
		Parent:       active.GenerationID(),
		Operation:    operation,
		OperationID:  operationID,
		CreatedAt:    now,
		Integrity:    kr,
		Apply: func(staged storepaths.GenPaths) error {
			return write(staged, now)
		},
		ValidateCandidate: storevalidate.StandardCandidate(s.Deps.KeyPaths(), s.Runtime.NodeRole(), s.Deps.DataDir(), s.Deps.Config(), kr),
	})
	return generationID, err
}

// observe reads an asset from the node's algod for network.
func (s Service) observe(ctx context.Context, network string, genesis asaset.GenesisHash, assetID uint64) (adminproto.ASAObservation, error) {
	if assetID == 0 {
		return adminproto.ASAObservation{}, errors.New("asset ID must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, asaLookupTimeout)
	defer cancel()
	params, err := s.ASAChain.ReadAsset(ctx, genesis[:], assetID)
	if err != nil {
		return adminproto.ASAObservation{}, err
	}
	return adminproto.ASAObservation{
		Network: network, GenesisHash: genesis.String(), AssetID: assetID,
		Name: params.Name, UnitName: params.UnitName, Decimals: params.Decimals,
		Total: params.Total, DefaultFrozen: params.DefaultFrozen, URL: params.Url,
		Creator: params.Creator, Manager: params.Manager, Reserve: params.Reserve,
		Freeze: params.Freeze, Clawback: params.Clawback,
	}, nil
}

// chainFor resolves a network token to the chain it names on this node.
func (s Service) chainFor(network string) (asaset.GenesisHash, error) {
	for hash, token := range s.networks().Map() {
		if token == network {
			return asaset.ParseGenesisHash(hash)
		}
	}
	return asaset.GenesisHash{}, fmt.Errorf("network %q is not one this node knows", network)
}

// networks is the node's genesis-hash mapping.
func (s Service) networks() apconfig.GenesisHashNetworkResolver {
	return s.ASAChain.Networks()
}

func (s Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// addableIdentity refuses a built-in asset and one already confirmed.
func addableIdentity(id asaset.Identity, set *asaset.Set) error {
	if builtinIdentity(id) {
		return asaError{protocol.ResultCodeASABuiltin, fmt.Sprintf("%s is built in; it needs no confirmation", id)}
	}
	if _, ok := set.Lookup(id); ok {
		return asaError{protocol.ResultCodeASAAlreadyConfirmed, fmt.Sprintf("%s is already in this node's ASA set", id)}
	}
	return nil
}

func builtinIdentity(id asaset.Identity) bool {
	for _, a := range asaset.Builtins() {
		if a.Identity == id {
			return true
		}
	}
	return false
}

// referencesTo lists every explicit reference to id in the node's stored
// documents. A direct asa:<id> route term under several networks or "*" is
// expanded over the networks it applies to now, so a document that would
// fail admission today still blocks removal.
func referencesTo(np *policyruntime.NodePolicy, id asaset.Identity, networks apconfig.GenesisHashNetworkResolver) ([]adminproto.ASAReference, error) {
	byToken := map[string]asaset.GenesisHash{}
	for hash, token := range networks.Map() {
		genesis, err := asaset.ParseGenesisHash(hash)
		if err != nil {
			return nil, err
		}
		byToken[token] = genesis
	}
	names := func(network string) bool { return byToken[network] == id.Genesis }
	var out []adminproto.ASAReference
	for _, stored := range np.Documents {
		doc, err := policy.DecodePolicyV1(stored.Bytes, stored.Key, np.Role)
		if err != nil {
			return nil, fmt.Errorf("decode stored policy %s: %w", stored.Key, err)
		}
		refs := doc.References()
		seen := map[string]bool{}
		add := func(pointer string) {
			if !seen[pointer] {
				seen[pointer] = true
				out = append(out, adminproto.ASAReference{Document: stored.Key, Pointer: pointer})
			}
		}
		for _, a := range refs.Assets {
			if a.AssetID == id.AssetID && names(a.Network) {
				add(a.Pointer)
			}
		}
		for _, d := range refs.DirectRouteAssets {
			if d.AssetID != id.AssetID {
				continue
			}
			applies := d.Networks
			if d.NetworkWildcard {
				applies = nil
				for token := range byToken {
					applies = append(applies, token)
				}
			}
			for _, network := range applies {
				if names(network) {
					add(d.Pointer)
					break
				}
			}
		}
	}
	return out, nil
}

// chainTokens maps each chain to the token that names it now.
func chainTokens(networks apconfig.GenesisHashNetworkResolver) map[asaset.GenesisHash]string {
	out := map[asaset.GenesisHash]string{}
	for hash, token := range networks.Map() {
		if genesis, err := asaset.ParseGenesisHash(hash); err == nil {
			out[genesis] = token
		}
	}
	return out
}

func asaInfo(e asaset.Entry, network string, shadowed bool) adminproto.ASAInfo {
	return adminproto.ASAInfo{
		Network: network, GenesisHash: e.Genesis.String(), AssetID: e.AssetID,
		Name: e.Name, UnitName: e.UnitName, Decimals: e.Decimals, Origin: string(asaset.OriginOperator),
		Shadowed: shadowed, Creator: e.Creator, ConfirmedAt: e.ConfirmedAt.UTC().Format(time.RFC3339),
		NetworkAtConfirmation: e.NetworkAtConfirmation,
	}
}

// asaError is an ASA set failure with a protocol result code.
type asaError struct{ code, msg string }

func (e asaError) Error() string { return e.msg }

func asaCode(err error, fallback string) string {
	var ae asaError
	if errors.As(err, &ae) {
		return ae.code
	}
	return fallback
}
