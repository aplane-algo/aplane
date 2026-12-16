// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package falcon provides Falcon-1024 post-quantum signature support.
//
// This package provides a convenient single import for client-safe Falcon-1024
// DSA metadata, LogicSig derivation, and algorithm metadata.
// Signer-side key generation, mnemonic handling, and signing
// are registered by lsig/falcon1024/signerreg.
//
// Usage:
//
//	import "github.com/aplane-algo/aplane/lsig/falcon1024"
//
//	func init() {
//	    falcon.RegisterClient()
//	}
//
// Registrations:
//   - Falcon1024V1 registers with internal/logicsigdsa (unified DSA, versioned key type)
//   - Supporting registries use "aplane.falcon1024" (keygen, mnemonic, signing, algorithm)
package falcon1024

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/dsafamily"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
	v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

var (
	registerClientOnce sync.Once
)

// RegisterClient registers client-safe Falcon-1024 metadata and derivation.
// This is idempotent and safe to call multiple times.
//
// Registration includes:
// - LogicSigDSA metadata and derivation
// - Algorithm metadata for display
func RegisterClient() {
	registerClientOnce.Do(func() {
		dsafamily.RegisterClient(dsafamily.ClientRegistration{
			Metadata: &FalconMetadata{},
			KeyTypes: []dsafamily.KeyType{{
				KeyType: family.KeyTypeV1,
				// The plain host: the plain program with no parameters, and
				// plain1 with a cosigner and an optional rekey-to list.
				DSA: plainhost.MustWrap(&v1.Falcon1024V1{}, plainhost.Base{
					Ops:       v1.NewFalconOps(),
					SaltStyle: lsigsalt.StyleAlgodAutoSalt,
					// Two signature checks and, on a listed rekey, the list
					// proof, within one transaction's budget.
					OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling,
					DefaultMaxFee: boundary.DefaultMaxFee,
				}),
			}},
			Extra: []func(){func() {
				composeddsa.RegisterBase(composeddsa.BaseRegistration{
					BaseKeyType: family.KeyTypeV1,
					FamilyName:  family.Name,
					Version:     1,
					Ops:         v1.NewFalconOps(),
				})
			}},
		})
	})
}
