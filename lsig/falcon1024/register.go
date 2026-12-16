// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package falcon1024 provides Falcon-1024 post-quantum signature support.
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
//	    falcon1024.RegisterClient()
//	}
//
// Registrations:
//   - v1.NewProvider, wrapped in the plain host, registers with internal/logicsigdsa,
//     and is the base YAML templates compose over
//   - Supporting registries use "aplane.falcon1024" (keygen, mnemonic, signing, algorithm)
package falcon1024

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/dsafamily"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
	v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

const (
	FamilyName = family.Name
	KeyTypeV1  = family.KeyTypeV1
)

type metadata struct{}

func (metadata) RoutingFamily() string        { return FamilyName }
func (metadata) CryptoSignatureSize() int     { return family.MaxSignatureSize }
func (metadata) MnemonicWordCount() int       { return family.MnemonicWordCount }
func (metadata) SupportsMnemonicImport() bool { return false }
func (metadata) MnemonicScheme() string       { return family.MnemonicScheme }
func (metadata) AuthorizationKind() algorithm.AuthorizationKind {
	return algorithm.AuthorizationLogicSig
}
func (metadata) CurrentLsigVersion() int      { return 1 }
func (metadata) SupportedLsigVersions() []int { return []int{1} }
func (metadata) DefaultDerivation() string    { return "bip39-standard" }
func (metadata) DisplayColor() string         { return family.DisplayColor }

var registerClientOnce sync.Once

// RegisterClient registers client-safe Falcon-1024 metadata and derivation.
// This is idempotent and safe to call multiple times.
//
// Registration includes:
// - LogicSigDSA metadata and derivation
// - Algorithm metadata for display
func RegisterClient() {
	registerClientOnce.Do(func() {
		plain := v1.NewProvider()
		dsafamily.RegisterClient(dsafamily.ClientRegistration{
			Metadata: metadata{},
			DSAs: []logicsigdsa.LogicSigDSA{
				// The plain host: the plain program with no parameters, and
				// plain1 with a cosigner and an optional rekey-to list.
				plainhost.MustWrap(plain, plainhost.Base{
					// Two signature checks and, on a listed rekey, the list
					// proof, within one transaction's budget.
					OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling,
					DefaultMaxFee: boundary.DefaultMaxFee,
				}),
			},
			Extra: []func(){func() { composeddsa.RegisterBase(plain) }},
		})
	})
}
