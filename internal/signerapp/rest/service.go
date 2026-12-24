// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/keystore"
	signeradmin "github.com/aplane-algo/aplane/internal/signerapp/admin"
	"github.com/aplane-algo/aplane/internal/signerapp/chainread"
	"github.com/aplane-algo/aplane/internal/signerapp/keyadmin"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signersigning "github.com/aplane-algo/aplane/internal/signerapp/signing"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

type SigningService interface {
	SignGroupWithContext(ctx context.Context, req signerapi.GroupSignRequest, session *keystore.KeySession) (*signersigning.SignGroupResult, *signersigning.ServiceError)
	SignComponentsWithContext(ctx context.Context, req signerapi.ComponentRequest, session *keystore.KeySession) (*signerapi.ComponentResponse, *signersigning.ServiceError)
	AssembleWithContext(ctx context.Context, req signerapi.AssemblyRequest, session *keystore.KeySession) (*signersigning.AssemblyResult, *signersigning.ServiceError)
}

type Dependencies struct {
	NewSigningService func(*productruntime.Runtime) SigningService
	PlanGroup         func(signerapi.GroupSignRequest) (*signersigning.PlanResult, *signersigning.ServiceError)
	EncodeTxnHex      func(types.Transaction) string
	KeyAdmin          keyadmin.Service
	// Policy answers the policy reads and asset lookups of the
	// deployment routes.
	Policy signeradmin.Service
	// Chain is the node's networks and their algods: rotating key
	// generation offers the networks' names, and an authorizer read maps
	// its network and reads the accounts with it. Optional: without it no
	// network is known.
	Chain Chain
	// Budgets bounds each principal's chain reads and change writes.
	Budgets     *ClientBudgets
	StoreHealth *StoreHealthCache // optional; bounds the health and status endpoints' store inspection
	// Warnf logs a listing that fails, and why an authorizer read failed.
	// Optional.
	Warnf func(format string, args ...any)
	// ReportInvalidCosignerReferences receives the cosigner reference entries
	// a key type list leaves out, on every list. Optional.
	ReportInvalidCosignerReferences func([]cosignerrefs.InvalidRecord)
}

// Chain is the node's view of its networks and their chains.
type Chain interface {
	// Networks is the node's genesis-hash mapping: the built-in networks
	// plus its configured custom ones.
	Networks() apconfig.GenesisHashNetworkResolver
	// ReadAccounts reads accounts from the node serving genesisHash, after
	// checking that node's own genesis hash.
	ReadAccounts(ctx context.Context, genesisHash []byte, accounts []types.Address) (chainread.AccountsView, error)
}

type Service struct {
	Deps Dependencies
}

// networks is the node's genesis-hash mapping; with no Chain it maps none.
func (s Service) networks() apconfig.GenesisHashNetworkResolver {
	if s.Deps.Chain == nil {
		return apconfig.GenesisHashNetworkResolver{}
	}
	return s.Deps.Chain.Networks()
}

func (s Service) warnf(format string, args ...any) {
	if s.Deps.Warnf != nil {
		s.Deps.Warnf(format, args...)
	}
}
