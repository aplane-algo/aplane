// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package cosigned implements the client-side orchestration of APlane's
// two-party cosigned (cosigner) signing flow: building the canonical group,
// collecting user and cosigner component signatures, requesting non-cosigned
// signatures over the frozen bytes, and assembling the final signed group.
//
// It is deliberately isolated from internal/engine so the safety-critical
// cosigned path has a small, checkable dependency surface (pinned by
// test/arch). It reaches client state only through the narrow SignerCacheView
// and the concrete connection/cache/algod values passed in Deps; it must not
// import internal/engine.
package cosigned

import (
	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/engine/connect"
	"github.com/aplane-algo/aplane/internal/lsigresource"
)

const (
	authorizationLogicSig = "logic_sig"
	authorizationNativePQ = "native_pq"
)

// SignerCacheView is the read-only view of the signer key cache that cosigned
// orchestration needs: per-address signer-advertised metadata used to detect
// cosigned targets and size LogicSig budgets. It is implemented by the engine
// over its concurrency-guarded signer cache.
type SignerCacheView interface {
	// AuthorizationKind returns the cached authorization envelope and whether
	// the address is present. A present address with an empty kind is invalid.
	AuthorizationKind(address string) (string, bool)
	// SigningFlow returns the signer-advertised signing_flow for an address,
	// or "" if the address is not a cosigned key.
	SigningFlow(address string) string
	// CosignerComponentKeyType returns the cosigner component key type advertised
	// for a cosigned account.
	CosignerComponentKeyType(address string) (string, bool)
	// CosignerPublicKey returns the cosigner public key embedded in a cosigned
	// account's LogicSig, as advertised in inventory.
	CosignerPublicKey(address string) (string, bool)
	// CosignerRequiredOn returns the host paths that require the cosigner for a
	// cosigned account, as advertised in inventory.
	CosignerRequiredOn(address string) ([]string, bool)
	// HostContract returns the advertised host contract:
	// bounded2 has a fee ceiling, bounded3 up to two, plain1 none.
	HostContract(address string) (string, bool)
	// HostMaxFee returns the advertised on-chain fee ceiling for a bounded
	// account: on bounded3 the one for every transaction but a key
	// registration, which it may not have.
	HostMaxFee(address string) (uint64, bool)
	// HostKeyregMaxFee returns the advertised on-chain fee ceiling a
	// bounded3 account has for a key registration, if any.
	HostKeyregMaxFee(address string) (uint64, bool)
	// LogicSigResourceProfile returns the split resource contract derived from
	// the final compiled program and reviewed authorization paths.
	LogicSigResourceProfile(address string) (lsigresource.Profile, bool)
}

// Deps are the collaborators cosigned orchestration needs from the client.
type Deps struct {
	Conn             *connect.ConnectionState
	Algod            *algod.Client
	AuthCache        *cache.AuthAddressCache
	EndpointRegistry config.ClientEndpointRegistry
	Cache            SignerCacheView
	HostKeyApproval  connect.HostKeyApproval
}

// Signer orchestrates the client side of cosigned signing. Construct one per
// operation with New; it holds no mutable state of its own.
type Signer struct {
	conn             *connect.ConnectionState
	algod            *algod.Client
	authCache        *cache.AuthAddressCache
	endpointRegistry config.ClientEndpointRegistry
	cache            SignerCacheView
	probeEndpoint    cosignerEndpointProbe
	hostKeyApproval  connect.HostKeyApproval
}

// New builds a Signer from the given dependencies.
func New(d Deps) *Signer {
	return &Signer{
		conn:             d.Conn,
		algod:            d.Algod,
		authCache:        d.AuthCache,
		endpointRegistry: d.EndpointRegistry.Clone(),
		cache:            d.Cache,
		hostKeyApproval:  d.HostKeyApproval,
	}
}
