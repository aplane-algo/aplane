// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package leansphincsbeta registers the leanSPHINCS (beta) LogicSig DSA family.
package leansphincsbeta

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/dsafamily"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	v1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	v2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

const (
	FamilyName = family.Name
	KeyTypeV1  = family.KeyTypeV1
	KeyTypeV2  = family.KeyTypeV2
)

type metadata struct{}

func (metadata) RoutingFamily() string        { return FamilyName }
func (metadata) CryptoSignatureSize() int     { return family.SignatureSize }
func (metadata) MnemonicWordCount() int       { return family.MnemonicWordCount }
func (metadata) SupportsMnemonicImport() bool { return false }
func (metadata) MnemonicScheme() string       { return family.MnemonicScheme }
func (metadata) AuthorizationKind() algorithm.AuthorizationKind {
	return algorithm.AuthorizationLogicSig
}

// v2 is current for new keys; v1, deprecated, still signs.
func (metadata) CurrentLsigVersion() int      { return 2 }
func (metadata) SupportedLsigVersions() []int { return []int{1, 2} }
func (metadata) DefaultDerivation() string    { return "algorand-standard" }
func (metadata) DisplayColor() string         { return family.DisplayColor }

var registerClientOnce sync.Once

// RegisterClient registers the plain hosts v1 and v2, which signs once per
// group per account. Neither is a composition base for YAML templates.
func RegisterClient() {
	registerClientOnce.Do(func() {
		dsafamily.RegisterClient(dsafamily.ClientRegistration{
			Metadata: metadata{},
			KeyTypes: []dsafamily.KeyType{{
				KeyType: KeyTypeV1,
				DSA: plainhost.MustWrap(v1.NewProvider(), plainhost.Base{
					Ops:           v1.NewOps(),
					SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
					OpcodeCeiling: v1.HostOpcodeCeiling,
					DefaultMaxFee: v1.DefaultMaxFee,
				}),
			}, {
				KeyType: KeyTypeV2,
				DSA: plainhost.MustWrap(v2.NewProvider(), plainhost.Base{
					Ops:                   v2.NewOps(),
					SaltStyle:             lsigsalt.StyleAlgodAutoSalt,
					OpcodeCeiling:         v2.HostOpcodeCeiling,
					DefaultMaxFee:         v1.DefaultMaxFee,
					FollowerOpcodeCeiling: v2.HostFollowerOpcodeCeiling,
				}),
			}},
		})
	})
}
