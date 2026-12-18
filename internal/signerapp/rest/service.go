// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"

	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/keystore"
	signeradmin "github.com/aplane-algo/aplane/internal/signerapp/admin"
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
	// Policy answers the policy reads and asset lookups of an agent's
	// routes.
	Policy signeradmin.Service
	// Budgets bounds each principal's asset lookups and change writes.
	Budgets     *AgentBudgets
	StoreHealth *StoreHealthCache // optional; bounds the health and status endpoints' store inspection
	// NetworkGenesisHashes lists the networks the signer knows; rotating key
	// generation offers their names. Optional.
	NetworkGenesisHashes func() map[string]string
	// Warnf logs a listing that fails. Optional.
	Warnf func(format string, args ...any)
	// ReportInvalidCosignerReferences receives the cosigner reference entries
	// a key type list leaves out, on every list. Optional.
	ReportInvalidCosignerReferences func([]cosignerrefs.InvalidRecord)
}

type Service struct {
	Deps Dependencies
}

func (s Service) warnf(format string, args ...any) {
	if s.Deps.Warnf != nil {
		s.Deps.Warnf(format, args...)
	}
}
