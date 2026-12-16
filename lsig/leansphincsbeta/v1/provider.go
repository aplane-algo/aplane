// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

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
	displayName = "LogicSig leanSPHINCS (beta)"
	description = "leanSPHINCS over Keccak-256 (beta: the parameters of leanVM daa95928, not a standard and not yet definitive) verified inside a LogicSig"
)

// LeanSPHINCSBetaV1 is the plain program: the leanSPHINCS check of the
// transaction ID and nothing else.
type LeanSPHINCSBetaV1 struct {
	inner *composeddsa.ComposedDSA
}

func NewProvider() *LeanSPHINCSBetaV1 {
	return &LeanSPHINCSBetaV1{inner: newComposed()}
}

func newComposed() *composeddsa.ComposedDSA {
	return composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       family.KeyTypeV1,
		BaseKeyType:   family.KeyTypeV1,
		FamilyName:    family.Name,
		Version:       1,
		DisplayName:   displayName,
		Description:   description,
		Ops:           NewOps(),
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.DefaultOpcodeProfile(MaxOpcodeCost),
	})
}

func (p *LeanSPHINCSBetaV1) SetAlgodClient(client *algod.Client) {
	p.inner.SetAlgodClient(client)
}

func (p *LeanSPHINCSBetaV1) KeyType() string       { return family.KeyTypeV1 }
func (p *LeanSPHINCSBetaV1) BaseKeyType() string   { return family.KeyTypeV1 }
func (p *LeanSPHINCSBetaV1) RoutingFamily() string { return family.Name }
func (p *LeanSPHINCSBetaV1) Version() int          { return 1 }
func (p *LeanSPHINCSBetaV1) Category() string      { return lsigprovider.CategoryDSALsig }
func (p *LeanSPHINCSBetaV1) DisplayName() string   { return displayName }
func (p *LeanSPHINCSBetaV1) Description() string   { return description }
func (p *LeanSPHINCSBetaV1) DisplayColor() string  { return family.DisplayColor }
func (p *LeanSPHINCSBetaV1) CryptoSignatureSize() int {
	return family.SignatureSize
}
func (p *LeanSPHINCSBetaV1) MnemonicScheme() string                      { return family.MnemonicScheme }
func (p *LeanSPHINCSBetaV1) MnemonicWordCount() int                      { return family.MnemonicWordCount }
func (p *LeanSPHINCSBetaV1) CreationParams() []lsigprovider.ParameterDef { return nil }

// ValidateCreationParams refuses every parameter: the plain program takes
// none. The plain host answers for its arrangements and shapes.
func (p *LeanSPHINCSBetaV1) ValidateCreationParams(params map[string]string) error {
	return p.inner.ValidateCreationParams(params)
}
func (p *LeanSPHINCSBetaV1) RuntimeArgs() []lsigprovider.RuntimeArgDef { return nil }

func (p *LeanSPHINCSBetaV1) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return p.inner.LogicSigOpcodeProfile()
}

func (p *LeanSPHINCSBetaV1) BuildArgs(signature []byte, runtimeArgs map[string][]byte) ([][]byte, error) {
	return p.inner.BuildArgs(signature, runtimeArgs)
}

func (p *LeanSPHINCSBetaV1) GenerateTEAL(publicKey []byte, params map[string]string) (string, error) {
	return p.inner.GenerateTEAL(publicKey, params)
}

func (p *LeanSPHINCSBetaV1) DeriveLsig(ctx context.Context, publicKey []byte, params map[string]string) ([]byte, string, error) {
	return p.inner.DeriveLsig(ctx, publicKey, params)
}

func (p *LeanSPHINCSBetaV1) DeriveLsigWithSalt(ctx context.Context, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	return p.inner.DeriveLsigWithSalt(ctx, publicKey, params)
}

var (
	_ logicsigdsa.LogicSigDSA            = (*LeanSPHINCSBetaV1)(nil)
	_ logicsigdsa.TEALGenerator          = (*LeanSPHINCSBetaV1)(nil)
	_ logicsigdsa.SaltedDeriver          = (*LeanSPHINCSBetaV1)(nil)
	_ lsigprovider.LSigProvider          = (*LeanSPHINCSBetaV1)(nil)
	_ lsigprovider.SigningProvider       = (*LeanSPHINCSBetaV1)(nil)
	_ lsigprovider.AlgodConfigurable     = (*LeanSPHINCSBetaV1)(nil)
	_ lsigprovider.OpcodeProfileProvider = (*LeanSPHINCSBetaV1)(nil)
)
