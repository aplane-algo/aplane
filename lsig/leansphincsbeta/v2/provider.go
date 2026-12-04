// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"context"

	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

const (
	displayName = "LogicSig leanSPHINCS (beta), group signing"
	description = "leanSPHINCS over Keccak-256 (beta: the parameters of leanVM daa95928, not a standard and not yet definitive) verified inside a LogicSig, one signature for all of an account's transactions in a group"
)

// LeanSPHINCSBetaV2 is the plain program: the group authorization around the
// leanSPHINCS check, and nothing else.
type LeanSPHINCSBetaV2 struct {
	inner *composeddsa.ComposedDSA
}

func NewProvider() *LeanSPHINCSBetaV2 {
	return &LeanSPHINCSBetaV2{inner: newComposed()}
}

func newComposed() *composeddsa.ComposedDSA {
	return composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       family.KeyTypeV2,
		BaseKeyType:   family.KeyTypeV2,
		FamilyName:    family.Name,
		Version:       2,
		DisplayName:   displayName,
		Description:   description,
		Ops:           NewOps(),
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.OpcodeProfile{Default: MaxOpcodeCost, Follower: FollowerOpcodeCost},
	})
}

// AuthorizesGroups marks the program as signing once per group per account.
func (p *LeanSPHINCSBetaV2) AuthorizesGroups() {}

func (p *LeanSPHINCSBetaV2) SetAlgodClient(client *algod.Client) {
	p.inner.SetAlgodClient(client)
}

func (p *LeanSPHINCSBetaV2) KeyType() string       { return family.KeyTypeV2 }
func (p *LeanSPHINCSBetaV2) BaseKeyType() string   { return family.KeyTypeV2 }
func (p *LeanSPHINCSBetaV2) RoutingFamily() string { return family.Name }
func (p *LeanSPHINCSBetaV2) Version() int          { return 2 }
func (p *LeanSPHINCSBetaV2) Category() string      { return lsigprovider.CategoryDSALsig }
func (p *LeanSPHINCSBetaV2) DisplayName() string   { return displayName }
func (p *LeanSPHINCSBetaV2) Description() string   { return description }
func (p *LeanSPHINCSBetaV2) DisplayColor() string  { return family.DisplayColor }
func (p *LeanSPHINCSBetaV2) CryptoSignatureSize() int {
	return family.SignatureSize
}
func (p *LeanSPHINCSBetaV2) MnemonicScheme() string                      { return family.MnemonicScheme }
func (p *LeanSPHINCSBetaV2) MnemonicWordCount() int                      { return family.MnemonicWordCount }
func (p *LeanSPHINCSBetaV2) CreationParams() []lsigprovider.ParameterDef { return nil }

// ValidateCreationParams refuses every parameter: the plain program takes
// none. v1 relies on plainhost for this; v2 is registered raw.
func (p *LeanSPHINCSBetaV2) ValidateCreationParams(params map[string]string) error {
	return p.inner.ValidateCreationParams(params)
}
func (p *LeanSPHINCSBetaV2) RuntimeArgs() []lsigprovider.RuntimeArgDef { return nil }

func (p *LeanSPHINCSBetaV2) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return p.inner.LogicSigOpcodeProfile()
}

func (p *LeanSPHINCSBetaV2) BuildArgs(signature []byte, runtimeArgs map[string][]byte) ([][]byte, error) {
	return p.inner.BuildArgs(signature, runtimeArgs)
}

func (p *LeanSPHINCSBetaV2) GenerateTEAL(publicKey []byte, params map[string]string) (string, error) {
	return p.inner.GenerateTEAL(publicKey, params)
}

func (p *LeanSPHINCSBetaV2) DeriveLsig(ctx context.Context, publicKey []byte, params map[string]string) ([]byte, string, error) {
	return p.inner.DeriveLsig(ctx, publicKey, params)
}

func (p *LeanSPHINCSBetaV2) DeriveLsigWithSalt(ctx context.Context, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	return p.inner.DeriveLsigWithSalt(ctx, publicKey, params)
}

var (
	_ logicsigdsa.LogicSigDSA            = (*LeanSPHINCSBetaV2)(nil)
	_ logicsigdsa.TEALGenerator          = (*LeanSPHINCSBetaV2)(nil)
	_ logicsigdsa.SaltedDeriver          = (*LeanSPHINCSBetaV2)(nil)
	_ lsigprovider.LSigProvider          = (*LeanSPHINCSBetaV2)(nil)
	_ lsigprovider.SigningProvider       = (*LeanSPHINCSBetaV2)(nil)
	_ lsigprovider.AlgodConfigurable     = (*LeanSPHINCSBetaV2)(nil)
	_ lsigprovider.GroupAuthorizer       = (*LeanSPHINCSBetaV2)(nil)
	_ lsigprovider.OpcodeProfileProvider = (*LeanSPHINCSBetaV2)(nil)
)
