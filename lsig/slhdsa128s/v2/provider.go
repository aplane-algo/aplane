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
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

const (
	displayName = "LogicSig SLH-DSA-SHA2-128s, group signing"
	description = "SLH-DSA-SHA2-128s (FIPS 205) signature scheme verified inside a LogicSig, one signature for all of an account's transactions in a group"
)

// SLHDSA128sV2 is the plain program: the group authorization around the
// SLH-DSA-SHA2-128s check, and nothing else.
type SLHDSA128sV2 struct {
	inner *composeddsa.ComposedDSA
}

func NewProvider() *SLHDSA128sV2 {
	return &SLHDSA128sV2{inner: newComposed()}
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
func (p *SLHDSA128sV2) AuthorizesGroups() {}

func (p *SLHDSA128sV2) SetAlgodClient(client *algod.Client) {
	p.inner.SetAlgodClient(client)
}

func (p *SLHDSA128sV2) KeyType() string       { return family.KeyTypeV2 }
func (p *SLHDSA128sV2) BaseKeyType() string   { return family.KeyTypeV2 }
func (p *SLHDSA128sV2) RoutingFamily() string { return family.Name }
func (p *SLHDSA128sV2) Version() int          { return 2 }
func (p *SLHDSA128sV2) Category() string      { return lsigprovider.CategoryDSALsig }
func (p *SLHDSA128sV2) DisplayName() string   { return displayName }
func (p *SLHDSA128sV2) Description() string   { return description }
func (p *SLHDSA128sV2) DisplayColor() string  { return family.DisplayColor }
func (p *SLHDSA128sV2) CryptoSignatureSize() int {
	return family.SignatureSize
}
func (p *SLHDSA128sV2) MnemonicScheme() string                      { return family.MnemonicScheme }
func (p *SLHDSA128sV2) MnemonicWordCount() int                      { return family.MnemonicWordCount }
func (p *SLHDSA128sV2) CreationParams() []lsigprovider.ParameterDef { return nil }

// ValidateCreationParams refuses every parameter: the plain program takes
// none. v1 relies on plainhost for this; v2 is registered raw.
func (p *SLHDSA128sV2) ValidateCreationParams(params map[string]string) error {
	return p.inner.ValidateCreationParams(params)
}
func (p *SLHDSA128sV2) RuntimeArgs() []lsigprovider.RuntimeArgDef { return nil }

func (p *SLHDSA128sV2) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return p.inner.LogicSigOpcodeProfile()
}

func (p *SLHDSA128sV2) BuildArgs(signature []byte, runtimeArgs map[string][]byte) ([][]byte, error) {
	return p.inner.BuildArgs(signature, runtimeArgs)
}

func (p *SLHDSA128sV2) GenerateTEAL(publicKey []byte, params map[string]string) (string, error) {
	return p.inner.GenerateTEAL(publicKey, params)
}

func (p *SLHDSA128sV2) DeriveLsig(ctx context.Context, publicKey []byte, params map[string]string) ([]byte, string, error) {
	return p.inner.DeriveLsig(ctx, publicKey, params)
}

func (p *SLHDSA128sV2) DeriveLsigWithSalt(ctx context.Context, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	return p.inner.DeriveLsigWithSalt(ctx, publicKey, params)
}

var (
	_ logicsigdsa.LogicSigDSA            = (*SLHDSA128sV2)(nil)
	_ logicsigdsa.TEALGenerator          = (*SLHDSA128sV2)(nil)
	_ logicsigdsa.SaltedDeriver          = (*SLHDSA128sV2)(nil)
	_ lsigprovider.LSigProvider          = (*SLHDSA128sV2)(nil)
	_ lsigprovider.SigningProvider       = (*SLHDSA128sV2)(nil)
	_ lsigprovider.AlgodConfigurable     = (*SLHDSA128sV2)(nil)
	_ lsigprovider.GroupAuthorizer       = (*SLHDSA128sV2)(nil)
	_ lsigprovider.OpcodeProfileProvider = (*SLHDSA128sV2)(nil)
)
