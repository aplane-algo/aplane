// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"context"
	"sync"

	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

// Falcon1024V1 implements LogicSigDSA for Falcon-1024 with version 1 derivation.
//
// This is the canonical Falcon-1024 implementation using the ComposedDSA architecture
// with zero constraints. It uses runtime TEAL compilation via algod for maximum safety.
//
// An algod client must be configured (via SetAlgodClient or server startup) before
// calling DeriveLsig.
type Falcon1024V1 struct {
	family.FalconCore
	algodClient *algod.Client
	algodMu     sync.RWMutex
}

// SetAlgodClient sets the algod client for runtime TEAL compilation.
// This must be called before DeriveLsig (typically done automatically at server startup).
func (f *Falcon1024V1) SetAlgodClient(client *algod.Client) {
	f.algodMu.Lock()
	defer f.algodMu.Unlock()
	f.algodClient = client
}

// KeyType returns the full identifier including version.
func (f *Falcon1024V1) KeyType() string {
	return family.KeyTypeV1
}

// RoutingFamily returns the algorithm family without version.
func (f *Falcon1024V1) RoutingFamily() string {
	return family.Name
}

// Version returns the derivation version number.
func (f *Falcon1024V1) Version() int {
	return 1
}

// DeriveLsig derives the LogicSig bytecode and address from a Falcon public key
// through the composer, which checks for an algod client, then the parameters
// and the public key.
func (f *Falcon1024V1) DeriveLsig(ctx context.Context, publicKey []byte, params map[string]string) (lsigBytecode []byte, address string, err error) {
	return f.composerWithClient().DeriveLsig(ctx, publicKey, params)
}

// DeriveLsigWithSalt derives the LogicSig bytecode and its off-curve address,
// which algod's TEAL v13 auto-salting assembler chose.
func (f *Falcon1024V1) DeriveLsigWithSalt(ctx context.Context, publicKey []byte, params map[string]string) (lsigsalt.FindResult, error) {
	return f.composerWithClient().DeriveLsigWithSalt(ctx, publicKey, params)
}

// composerWithClient returns the plain program's composer holding this
// provider's algod client, or none.
func (f *Falcon1024V1) composerWithClient() *ComposedFalcon {
	f.algodMu.RLock()
	client := f.algodClient
	f.algodMu.RUnlock()
	comp := newFalconV1Composed()
	comp.SetAlgodClient(client)
	return comp
}

// newFalconV1Composed creates the canonical Falcon-1024 ComposedDSA. The
// configured algod compiler owns TEAL v13 auto-salting, so the compiler's final
// bytecode is the authoritative address-bearing artifact. With no suffix, the
// generated source is:
//
//	#pragma version 13
//	txn TxID
//	arg 0
//	byte 0x<pubkey>
//	falcon_verify
func newFalconV1Composed() *ComposedFalcon {
	return NewComposedFalcon(ComposedFalconConfig{
		KeyType:       family.KeyTypeV1,
		FamilyName:    family.Name,
		Version:       1,
		DisplayName:   "LogicSig Falcon-1024",
		Description:   "Falcon-1024 signature scheme",
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling),
		// No TEALSuffix, no Params, no RuntimeArgs = pure Falcon-1024
	})
}

// GenerateTEAL generates the TEAL source for this Falcon-1024 LogicSig.
func (f *Falcon1024V1) GenerateTEAL(publicKey []byte, params map[string]string) (string, error) {
	return newFalconV1Composed().GenerateTEAL(publicKey, params)
}

// Category returns the LSig category for Falcon-1024.
func (f *Falcon1024V1) Category() string {
	return lsigprovider.CategoryDSALsig
}

// LogicSigOpcodeProfile returns the reviewed ceiling for the fixed Falcon
// verification program.
func (f *Falcon1024V1) LogicSigOpcodeProfile() lsigresource.OpcodeProfile {
	return lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling)
}

// DisplayName returns the human-readable name.
func (f *Falcon1024V1) DisplayName() string {
	return "LogicSig Falcon-1024"
}

// Description returns a short description for UI display.
func (f *Falcon1024V1) Description() string {
	return "Falcon-1024 signature scheme"
}

// CreationParams returns parameter definitions for LSig creation.
// Pure Falcon has no creation parameters (public key is the only input).
func (f *Falcon1024V1) CreationParams() []lsigprovider.ParameterDef {
	return nil
}

// ValidateCreationParams refuses every parameter: the plain program takes
// none. The plain host answers for its arrangements and shapes.
func (f *Falcon1024V1) ValidateCreationParams(params map[string]string) error {
	return newFalconV1Composed().ValidateCreationParams(params)
}

// RuntimeArgs returns argument definitions needed at transaction signing time.
// Falcon signatures are generated automatically, so no runtime args are needed.
func (f *Falcon1024V1) RuntimeArgs() []lsigprovider.RuntimeArgDef {
	return nil
}

// BuildArgs assembles the LogicSig Args array: the signature alone, since the
// plain program declares no runtime arguments and refuses any it is given.
func (f *Falcon1024V1) BuildArgs(signature []byte, runtimeArgs map[string][]byte) ([][]byte, error) {
	return newFalconV1Composed().BuildArgs(signature, runtimeArgs)
}

// Compile-time interface checks
var (
	_ logicsigdsa.LogicSigDSA      = (*Falcon1024V1)(nil)
	_ logicsigdsa.TEALGenerator    = (*Falcon1024V1)(nil)
	_ logicsigdsa.SaltedDeriver    = (*Falcon1024V1)(nil)
	_ lsigprovider.LSigProvider    = (*Falcon1024V1)(nil)
	_ lsigprovider.SigningProvider = (*Falcon1024V1)(nil)
)
