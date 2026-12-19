// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/protocol"
	signeradmin "github.com/aplane-algo/aplane/internal/signerapp/admin"
	"github.com/aplane-algo/aplane/internal/signerapp/chainread"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// PolicyContext answers GET /policy/context: the context the node evaluates
// policy in, with the digests a change names as its base.
func (s Service) PolicyContext(ir *productruntime.Runtime) (*signerapi.PolicyContextResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	view := s.Deps.Policy.GetPolicyContext()
	if !view.Success {
		return nil, policyReadError(view.Code)
	}
	response := &signerapi.PolicyContextResponse{
		NodeRole:        view.NodeRole,
		RulesVersion:    view.RulesVersion,
		Networks:        make([]signerapi.PolicyNetwork, len(view.Networks)),
		Assets:          make([]signerapi.PolicyAsset, len(view.Assets)),
		ContextSHA256:   view.ContextSHA256,
		PolicySetSHA256: view.PolicySetSHA256,
		SnapshotSHA256:  view.SnapshotSHA256,
	}
	for i, network := range view.Networks {
		response.Networks[i] = signerapi.PolicyNetwork{Network: network.Network, GenesisHash: network.GenesisHash}
	}
	for i, asset := range view.Assets {
		response.Assets[i] = signerapi.PolicyAsset{
			Network: asset.Network, GenesisHash: asset.GenesisHash, AssetID: asset.AssetID,
			Name: asset.Name, UnitName: asset.UnitName, Decimals: asset.Decimals, Origin: asset.Origin,
		}
	}
	return response, nil
}

// DefaultPolicy answers GET /policy/default: the node default, at the
// snapshot the caller names, if it names one.
func (s Service) DefaultPolicy(ir *productruntime.Runtime, snapshot string) (*signerapi.PolicyDocumentResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	return s.governingDocument(policy.DefaultKey, snapshot)
}

// KeyPolicy answers GET /policy/keys/{selector}: the document that governs
// a held key, its own or the default, at the snapshot the caller names, if
// it names one. An agent reads only the keys it generated.
func (s Service) KeyPolicy(ctx context.Context, ir *productruntime.Runtime, selector, snapshot string) (*signerapi.PolicyDocumentResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	if err := checkOwnKey(ctx, ir, selector); err != nil {
		return nil, err
	}
	return s.governingDocument(selector, snapshot)
}

func (s Service) governingDocument(selector, snapshot string) (*signerapi.PolicyDocumentResponse, *svcerr.Error) {
	if snapshot != "" {
		if digest, err := hex.DecodeString(snapshot); err != nil || len(digest) != 32 {
			return nil, &svcerr.Error{Kind: svcerr.KindBadRequest, Message: "snapshot must be a SHA-256 digest in hex"}
		}
	}
	result := s.Deps.Policy.GetGoverningPolicyDocument(adminproto.GetPolicyDocumentRequest{Key: selector, ExpectedSnapshotSHA256: snapshot})
	if !result.Success {
		return nil, policyReadError(result.Code)
	}
	source := signerapi.PolicySourceOwn
	if result.Source == adminproto.PolicyKeyDefault {
		source = signerapi.PolicySourceDefault
	}
	return &signerapi.PolicyDocumentResponse{
		Selector: selector, Source: source, Document: result.Document, SHA256: result.SHA256, SnapshotSHA256: result.SnapshotSHA256,
	}, nil
}

// checkOwnKey refuses a read for a key the node does not hold, and an agent
// one for a key it did not generate (KeyOwnership): the rule of the policy
// reads and the authorizer reads.
func checkOwnKey(ctx context.Context, ir *productruntime.Runtime, selector string) *svcerr.Error {
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return &svcerr.Error{Kind: svcerr.KindInternal, Message: "request has no identity"}
	}
	held, owned := signeradmin.KeyOwnership(ir, identity, selector)
	if !held {
		return &svcerr.Error{Kind: svcerr.KindNotFound, Message: "the node holds no such key"}
	}
	if !owned {
		return &svcerr.Error{Kind: svcerr.KindForbidden, Message: "an agent may name only keys it generated"}
	}
	return nil
}

// AssetLookup answers POST /assets/lookup: one observation, from the node's
// algod, of an asset the node's ASA set could add. Each lookup counts one
// against the principal's chain-read budget, since each may read the
// network; every lookup that passes its request checks counts, one the
// signer then refuses included. The read ends when the request does.
func (s Service) AssetLookup(ctx context.Context, ir *productruntime.Runtime, req signerapi.AssetLookupRequest) (*signerapi.AssetLookupResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, &svcerr.Error{Kind: svcerr.KindBadRequest, Message: err.Error()}
	}
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return nil, &svcerr.Error{Kind: svcerr.KindInternal, Message: "request has no identity"}
	}
	if err := s.chargeChainReads(ctx, 1); err != nil {
		return nil, err
	}
	result := s.Deps.Policy.LookupASA(ctx, adminproto.LookupASARequest{Network: req.Network, AssetID: req.AssetID})
	if !result.Success {
		return nil, assetLookupError(result.Code, result.Error)
	}
	return &signerapi.AssetLookupResponse{Asset: wireAssetObservation(result.Asset)}, nil
}

// accountReadTimeout bounds one authorizer read, as asaLookupTimeout
// bounds an asset lookup's.
const accountReadTimeout = 15 * time.Second

// AccountAuthorizers answers POST /accounts/authorizers: each account's
// authorizer, from one read through the node's algod for the network. The
// key the caller names, one it generated, admits the caller; it does not
// scope the accounts. Each account counts one against the principal's
// chain-read budget, which asset lookups share. A request counts once it
// passes its checks, the network's mapping and the key's included, so a
// read the node then fails is counted too. The node keeps nothing, and the
// read ends when the request does.
func (s Service) AccountAuthorizers(ctx context.Context, ir *productruntime.Runtime, req signerapi.AccountAuthorizersRequest) (*signerapi.AccountAuthorizersResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, &svcerr.Error{Kind: svcerr.KindBadRequest, Message: err.Error()}
	}
	accounts := make([]types.Address, len(req.Accounts))
	for i, text := range req.Accounts {
		account, err := types.DecodeAddress(text)
		if err != nil {
			return nil, &svcerr.Error{Kind: svcerr.KindBadRequest, Message: fmt.Sprintf("accounts[%d] is not an Algorand address", i)}
		}
		accounts[i] = account
	}
	genesisHash, ok := s.networks().GenesisHashForNetwork(req.Network)
	if !ok {
		return nil, &svcerr.Error{Kind: svcerr.KindBadRequest, Message: "the node has no chain for that network"}
	}
	if err := checkOwnKey(ctx, ir, req.Key); err != nil {
		return nil, err
	}
	if err := s.chargeChainReads(ctx, len(accounts)); err != nil {
		return nil, err
	}
	// A mapping holds only canonical base64 (config.CanonicalGenesisHash).
	raw, _ := base64.StdEncoding.DecodeString(genesisHash)
	readCtx, cancel := context.WithTimeout(ctx, accountReadTimeout)
	defer cancel()
	view, err := s.Deps.Chain.ReadAccounts(readCtx, raw, accounts)
	s.logFailedReads(req.Network, accounts, view, err)
	if err != nil || len(view.Accounts) == 0 {
		// The read's detail names the node's algod: the operator's log
		// has it, the agent does not.
		return nil, &svcerr.Error{Kind: svcerr.KindUnavailable, Message: "the node could not read the accounts; try again later"}
	}
	response := &signerapi.AccountAuthorizersResponse{
		Network: req.Network, GenesisHash: genesisHash, Round: view.Round,
		Accounts: []signerapi.AccountAuthorizer{}, Unread: []string{},
	}
	for i, account := range accounts {
		read, ok := view.Accounts[account]
		if !ok {
			response.Unread = append(response.Unread, req.Accounts[i])
			continue
		}
		response.Accounts = append(response.Accounts, signerapi.AccountAuthorizer{Address: req.Accounts[i], Authorizer: read.Authorizer.String()})
	}
	return response, nil
}

// logFailedReads tells the operator why an authorizer read failed: the
// node as a whole, or each account that was not read.
func (s Service) logFailedReads(network string, accounts []types.Address, view chainread.AccountsView, err error) {
	if err != nil {
		s.warnf("authorizer read on %s failed: %v", network, err)
		return
	}
	for _, account := range accounts {
		if reason, failed := view.Failed[account]; failed {
			s.warnf("authorizer read of %s on %s failed: %v", account, network, reason)
		}
	}
}

func wireAssetObservation(asset adminproto.ASAObservation) signerapi.AssetObservation {
	return signerapi.AssetObservation{
		Network: asset.Network, GenesisHash: asset.GenesisHash, AssetID: asset.AssetID,
		Name: asset.Name, UnitName: asset.UnitName, Decimals: asset.Decimals, Total: strconv.FormatUint(asset.Total, 10),
		DefaultFrozen: asset.DefaultFrozen, URL: asset.URL, Creator: asset.Creator,
		Manager: asset.Manager, Reserve: asset.Reserve, Freeze: asset.Freeze, Clawback: asset.Clawback,
	}
}

// policyReadError maps a policy read's admin code to the HTTP error model,
// with a fixed message: the admin detail can name store state an agent has
// no business with.
func policyReadError(code string) *svcerr.Error {
	switch code {
	case protocol.ResultCodePolicySnapshotChanged:
		return &svcerr.Error{Kind: svcerr.KindPolicySnapshotChanged, Message: "the node's policy or its context changed since the snapshot; read it again"}
	case protocol.ResultCodePolicyUnavailable, protocol.ResultCodePolicyContextUnavailable:
		return &svcerr.Error{Kind: svcerr.KindUnavailable, Message: "the node's policy cannot be read now"}
	default:
		return &svcerr.Error{Kind: svcerr.KindInternal, Message: "policy read failed"}
	}
}

// assetLookupError maps an asset lookup's admin code to the HTTP error
// model. A failed read's detail names the node's algod, so it gets a fixed
// message; the operator's lookup_asa keeps it.
func assetLookupError(code, message string) *svcerr.Error {
	switch code {
	case protocol.ResultCodeASAUnknownNetwork:
		return &svcerr.Error{Kind: svcerr.KindBadRequest, Message: "the node has no chain for that network"}
	case protocol.ResultCodeASABuiltin, protocol.ResultCodeASAAlreadyConfirmed:
		return &svcerr.Error{Kind: svcerr.KindAssetInSet, Message: message}
	case protocol.ResultCodeNotFound:
		return &svcerr.Error{Kind: svcerr.KindNotFound, Message: "the node's algod has no such asset"}
	case protocol.ResultCodeASALookupFailed, protocol.ResultCodePolicyUnavailable:
		return &svcerr.Error{Kind: svcerr.KindUnavailable, Message: "the node could not read the asset; try again later"}
	default:
		return &svcerr.Error{Kind: svcerr.KindInternal, Message: "asset lookup failed"}
	}
}
