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
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

const (
	displayName = "LogicSig SLH-DSA-SHA2-128s"
	description = "SLH-DSA-SHA2-128s (FIPS 205) signature scheme verified inside a LogicSig"
)

// SLHDSA128sV1 is the plain program: the SLH-DSA-SHA2-128s check of the
// transaction ID and nothing else.
type SLHDSA128sV1 struct {
	inner *composeddsa.ComposedDSA
}

func NewProvider() *SLHDSA128sV1 {
	return &SLHDSA128sV1{inner: newComposed()}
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

func (p *SLHDSA128sV1) SetAlgodClient(client *algod.Client) {
	p.inner.SetAlgodClient(client)
}

func (p *SLHDSA128sV1) KeyType() string       { return family.KeyTypeV1 }
func (p *SLHDSA128sV1) BaseKeyType() string   { return family.KeyTypeV1 }
func (p *SLHDSA128sV1) RoutingFamily() string { return family.Name }
func (p *SLHDSA128sV1) Version() int          { return 1 }
func (p *SLHDSA128sV1) Category() string      { return lsigprovider.CategoryDSALsig }
func (p *SLHDSA128sV1) DisplayName() string   { return displayName }
func (p *SLHDSA128sV1) Description() string   { return description }
func (p *SLHDSA128sV1) DisplayColor() string  { return family.DisplayColor }
func (p *SLHDSA128sV1) CryptoSignatureSize() int {
	return family.SignatureSize
}
func (p *SLHDSA128sV1) MnemonicScheme() string                      { return family.MnemonicScheme }
func (p *SLHDSA128sV1) MnemonicWordCount() int                      { return family.MnemonicWordCount }
func (p *SLHDSA128sV1) CreationParams() []lsigprovider.ParameterDef { return nil }

// ValidateCreationParams refuses every parameter: the plain program takes
// none. The plain host answers for its arrangements and shapes.
func (p *SLHDSA128sV1) ValidateCreationParams(params map[string]string) error {
	return p.inner.ValidateCreationParams(params)
}
func (p *SLHDSA128sV1) RuntimeArgs() []lsigprovider.RuntimeArgDef { return nil }

func (p *SLHDSA128sV1) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return p.inner.LogicSigOpcodeProfile()
}

func (p *SLHDSA128sV1) BuildArgs(signature []byte, runtimeArgs map[string][]byte) ([][]byte, error) {
	return p.inner.BuildArgs(signature, runtimeArgs)
}

func (p *SLHDSA128sV1) GenerateTEAL(publicKey []byte, params map[string]string) (string, error) {
	return p.inner.GenerateTEAL(publicKey, params)
}

func (p *SLHDSA128sV1) DeriveLsig(ctx context.Context, publicKey []byte, params map[string]string) ([]byte, string, error) {
	return p.inner.DeriveLsig(ctx, publicKey, params)
}

func (p *SLHDSA128sV1) DeriveLsigWithSalt(ctx context.Context, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	return p.inner.DeriveLsigWithSalt(ctx, publicKey, params)
}

var (
	_ logicsigdsa.LogicSigDSA            = (*SLHDSA128sV1)(nil)
	_ logicsigdsa.TEALGenerator          = (*SLHDSA128sV1)(nil)
	_ logicsigdsa.SaltedDeriver          = (*SLHDSA128sV1)(nil)
	_ lsigprovider.LSigProvider          = (*SLHDSA128sV1)(nil)
	_ lsigprovider.SigningProvider       = (*SLHDSA128sV1)(nil)
	_ lsigprovider.AlgodConfigurable     = (*SLHDSA128sV1)(nil)
	_ lsigprovider.OpcodeProfileProvider = (*SLHDSA128sV1)(nil)
)
