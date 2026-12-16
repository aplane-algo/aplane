// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package ed25519lsig registers the Ed25519 LogicSig DSA family.
package ed25519lsig

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/dsafamily"
	"github.com/aplane-algo/aplane/lsig/ed25519lsig/family"
	v1 "github.com/aplane-algo/aplane/lsig/ed25519lsig/v1"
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
func (metadata) DefaultDerivation() string    { return "algorand-standard" }
func (metadata) DisplayColor() string         { return family.DisplayColor }

var registerClientOnce sync.Once

func RegisterClient() {
	registerClientOnce.Do(func() {
		plain := v1.NewProvider()
		dsafamily.RegisterClient(dsafamily.ClientRegistration{
			Metadata: metadata{},
			DSAs: []logicsigdsa.LogicSigDSA{
				// The plain host: the plain program with no parameters, and
				// plain1 with a cosigner and an optional rekey-to list.
				plainhost.MustWrap(plain, plainhost.Base{
					// As the Falcon-1024 plain host: within one transaction's budget.
					OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling,
					DefaultMaxFee: boundary.DefaultMaxFee,
				}),
			},
			Extra: []func(){func() { composeddsa.RegisterBase(plain) }},
		})
	})
}
