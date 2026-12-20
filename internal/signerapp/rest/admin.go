// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package rest

import (
	"context"

	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/svcerr"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// AdminGenerate generates a key for the authenticated caller principal, which
// the key records as generated_by.
func (s Service) AdminGenerate(ctx context.Context, ir *productruntime.Runtime, principal string, req signerapi.AdminGenerateRequest) (signerapi.AdminGenerateResponse, *svcerr.Error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return signerapi.AdminGenerateResponse{}, err
	}

	result, err := s.Deps.KeyAdmin.GenerateKey(ctx, req.KeyType, req.Parameters, keys.Provenance{GeneratedBy: principal, Label: req.Label})
	if err != nil {
		return signerapi.AdminGenerateResponse{}, sanitizeKeyAdminError(err, "key generation failed")
	}

	return signerapi.AdminGenerateResponse{
		Address:      result.Address,
		PublicKeyHex: result.PublicKeyHex,
		KeyType:      result.KeyType,
		IsWitnessKey: result.IsWitnessKey,
		Parameters:   result.Parameters,
		Warnings:     result.Warnings,
	}, nil
}

// AdminGeneratePrepare runs generation's checks for req without generating
// anything, under the rules ctx's caller generates under.
func (s Service) AdminGeneratePrepare(ctx context.Context, ir *productruntime.Runtime, req signerapi.AdminGenerateRequest) (signerapi.AdminGeneratePrepareResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return signerapi.AdminGeneratePrepareResponse{}, err
	}
	prepared, err := s.Deps.KeyAdmin.PrepareGenerateKey(ctx, req.KeyType, req.Parameters, req.Label)
	if err != nil {
		return signerapi.AdminGeneratePrepareResponse{}, sanitizeKeyAdminError(err, "generation preparation failed")
	}
	host := hostInfo(prepared.Host)
	if host != nil && host.Cosigner != nil {
		// The definition's contract has no key; the request supplies it.
		host.Cosigner.ComponentKeyID = prepared.CosignerKeyID
	}
	return signerapi.AdminGeneratePrepareResponse{
		KeyType:    prepared.KeyType,
		Parameters: prepared.Parameters,
		Host:       host,
		Warnings:   prepared.Warnings,
	}, nil
}

// AdminGenerateCompare compares the held key req names with the account req's
// generation would create, under the rules ctx's caller generates under,
// without generating anything.
func (s Service) AdminGenerateCompare(ctx context.Context, ir *productruntime.Runtime, req signerapi.AdminGenerateCompareRequest) (signerapi.AdminGenerateCompareResponse, *svcerr.Error) {
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return signerapi.AdminGenerateCompareResponse{}, err
	}
	comparison, err := s.Deps.KeyAdmin.CompareGenerateKey(ctx, req.KeyType, req.Parameters, req.Label, req.Address)
	if err != nil {
		return signerapi.AdminGenerateCompareResponse{}, sanitizeKeyAdminError(err, "generation comparison failed")
	}
	response := signerapi.AdminGenerateCompareResponse{Result: string(comparison.Result)}
	for _, difference := range comparison.Differences {
		response.Differences = append(response.Differences, signerapi.ComparisonDifference{Fact: string(difference.Fact), Name: difference.Name})
	}
	return response, nil
}

// AdminDelete deletes a key for the client ctx names, under the rules
// keyadmin.Service.DeleteSessionKey applies.
func (s Service) AdminDelete(ctx context.Context, ir *productruntime.Runtime, address string) *svcerr.Error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ensureRuntimeUnlocked(ir); err != nil {
		return err
	}
	// Deliberately layered with DeleteSessionKey's empty-address check:
	// REST owns the HTTP query parameter and reports its query-parameter-specific
	// message without branching on keyadmin's error text.
	if address == "" {
		return &svcerr.Error{Kind: svcerr.KindBadRequest, Message: "address query parameter is required"}
	}

	if _, err := s.Deps.KeyAdmin.DeleteSessionKey(ctx, address); err != nil {
		return sanitizeKeyAdminError(err, "key deletion failed")
	}
	return nil
}

// sanitizeKeyAdminError passes kinded errors through to the wire and hides
// internal failure detail behind a stable per-operation message. A change
// whose reload entered recovery answers as the HTTP API's cache_refresh,
// without the store detail the admin answer names.
func sanitizeKeyAdminError(err *svcerr.Error, internalMessage string) *svcerr.Error {
	switch {
	case err == nil:
		return nil
	case err.Kind == svcerr.KindInternal:
		return &svcerr.Error{Kind: svcerr.KindInternal, Message: internalMessage}
	case err.Kind == svcerr.KindRecoveryBlocked:
		return &svcerr.Error{Kind: svcerr.KindCacheRefresh, Message: "failed to refresh signer key cache: the signer entered recovery"}
	default:
		return err
	}
}
