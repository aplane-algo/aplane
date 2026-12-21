// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package leansphincsbeta

import (
	"maps"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	v1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

func plainHost(t *testing.T) *plainhost.Provider {
	t.Helper()
	RegisterClient()
	provider, ok := lsigprovider.Get(KeyTypeV1).(*plainhost.Provider)
	if !ok {
		t.Fatalf("%s is not registered as a plain host", KeyTypeV1)
	}
	return provider
}

// The key type is a plain host over its own base, with no mnemonic, and not a
// base for composed templates.
func TestRegisterClientRegistersThePlainHost(t *testing.T) {
	provider := plainHost(t)
	if provider.BaseKeyType() != KeyTypeV1 || provider.RoutingFamily() != FamilyName {
		t.Fatalf("base %q, family %q", provider.BaseKeyType(), provider.RoutingFamily())
	}
	if composeddsa.IsBaseRegistered(KeyTypeV1) {
		t.Fatal("the key type is registered as a composed template base")
	}
	meta, err := algorithm.GetMetadata(KeyTypeV1)
	if err != nil {
		t.Fatal(err)
	}
	if meta.SupportsMnemonicImport() || meta.MnemonicWordCount() != 0 || meta.MnemonicScheme() != "" || !algorithm.RequiresLogicSig(meta) {
		t.Fatalf("metadata = %+v", meta)
	}
	if got := provider.LogicSigOpcodeProfile().Default; got != v1.MaxOpcodeCost {
		t.Fatalf("plain program ceiling = %d, want %d", got, v1.MaxOpcodeCost)
	}
	if got := provider.HostLogicSigOpcodeProfile(); got.Spend != v1.HostOpcodeCeiling || got.SpendingRekey != v1.HostOpcodeCeiling || got.ListedRekey != v1.HostOpcodeCeiling {
		t.Fatalf("overlay ceilings = %+v, want %d on every path", got, v1.HostOpcodeCeiling)
	}
}

// Every preset resolves over this base to bounded3 with no fee ceiling. With
// key registrations left out it is bounded2, at this base's default of 50,000
// microAlgos.
func TestPresetsResolveToBounded3WithoutAFeeCeiling(t *testing.T) {
	provider := plainHost(t)
	values := map[string]string{
		boundary.ParameterRecipients: types.Address{1}.String(),
		boundary.ParameterRekeyTo:    types.Address{2}.String(),
		boundary.ParameterCosigner:   strings.Repeat("44", hostmeta.DefaultCosignerPublicKeySize),
	}
	for _, preset := range boundary.Presets() {
		params := maps.Clone(preset.Fixed)
		for _, field := range preset.Fields {
			name := field
			if field == boundary.ParameterCosigner {
				name = hostmeta.CosignerPublicKeyParameter
			}
			params[name] = values[field]
		}
		instance, err := provider.ResolveInstance(params)
		if err != nil {
			t.Fatalf("%s: %v", preset.Name, err)
		}
		if instance.Host.Contract != hostmeta.Bounded3Contract || instance.Host.FeeCeilingFor(types.PaymentTx) != nil || instance.Host.FeeCeilingFor(types.KeyRegistrationTx) != nil {
			t.Fatalf("%s: contract %s, bounds %+v, want bounded3 without a fee ceiling", preset.Name, instance.Host.Contract, instance.Host.Bounds)
		}
		params[boundary.ParameterSpendEffects] = "pay,axfer,asset_opt_in"
		instance, err = provider.ResolveInstance(params)
		if err != nil {
			t.Fatalf("%s without keyreg: %v", preset.Name, err)
		}
		if instance.Host.Contract != hostmeta.Bounded2Contract {
			t.Fatalf("%s without keyreg: contract %s", preset.Name, instance.Host.Contract)
		}
		if fee := instance.Host.FeeCeilingFor(types.PaymentTx); fee == nil || *fee != v1.DefaultMaxFee || provider.DefaultMaxFee() != v1.DefaultMaxFee {
			t.Fatalf("%s without keyreg: fee ceiling %v, want %d", preset.Name, fee, v1.DefaultMaxFee)
		}
		if _, persisted := instance.Values[boundary.ParameterMaxFee]; persisted {
			t.Fatalf("%s without keyreg: the default ceiling is persisted", preset.Name)
		}
	}
}
