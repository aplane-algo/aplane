// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package engine

import (
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// TestCosignedSignerCacheViewDelegation pins the engine→cosigned cache-view
// wiring: each SignerCacheView method must surface the matching signer-cache
// field. A transposed or mistargeted delegation here would only fail at
// cosigned submit time ("missing cosigner_component_key_type metadata" or wrong
// dummy budgeting), so it is asserted directly.
func TestCosignedSignerCacheViewDelegation(t *testing.T) {
	addr := testAddress(1).String()
	nativeFalconAddr := testAddress(2).String()
	cosignerHex := testCosignerPublicKeyHex(0xd6)
	nativefalcon1024.RegisterClient()

	signerCache := cache.NewSignerCache()
	signerCache.AddAddress(addr, "aplane.falcon1024.v1", "logic_sig")
	signerCache.SetSigningFlowForAddress(addr, signerapi.SigningFlowCosigned2)
	signerCache.SetHostContractForAddress(addr, signerapi.HostContractBounded3)
	signerCache.SetHostMaxFeeForAddress(addr, 10_000)
	signerCache.SetHostKeyregMaxFeeForAddress(addr, 2_010_000)
	signerCache.SetCosignerComponentKeyTypeForAddress(addr, witness.Falcon1024V1)
	signerCache.SetCosignerPublicKeyForAddress(addr, cosignerHex)
	signerCache.SetCosignerRequiredOnForAddress(addr, []string{signerapi.ComponentPathSpend})
	signerCache.SetLogicSigResourceProfile(addr, lsigresource.Profile{ProgramBytes: 1_500, Default: &lsigresource.PathProfile{MaxOpcodeCost: 1}})
	signerCache.AddAddress(nativeFalconAddr, nativefalcon1024.KeyType, "native_pq")

	eng := NewEngine("testnet", WithSignerCache(signerCache))
	view := cosignedSignerCacheView{eng.Core}
	if got, ok := view.AuthorizationKind(nativeFalconAddr); !ok || got != string(algorithm.AuthorizationNativePQ) {
		t.Fatalf("AuthorizationKind(native Falcon) = %q/%v, want %s/true", got, ok, algorithm.AuthorizationNativePQ)
	}

	if got := view.SigningFlow(addr); got != signerapi.SigningFlowCosigned2 {
		t.Fatalf("SigningFlow() = %q, want %q", got, signerapi.SigningFlowCosigned2)
	}
	if got, ok := view.HostContract(addr); !ok || got != signerapi.HostContractBounded3 {
		t.Fatalf("HostContract() = %q/%v", got, ok)
	}
	if got, ok := view.HostMaxFee(addr); !ok || got != 10_000 {
		t.Fatalf("HostMaxFee() = %d/%v", got, ok)
	}
	if got, ok := view.HostKeyregMaxFee(addr); !ok || got != 2_010_000 {
		t.Fatalf("HostKeyregMaxFee() = %d/%v, want 2010000/true", got, ok)
	}
	if got, ok := view.CosignerComponentKeyType(addr); !ok || got != witness.Falcon1024V1 {
		t.Fatalf("CosignerComponentKeyType() = %q/%v, want %s/true", got, ok, witness.Falcon1024V1)
	}
	if got, ok := view.CosignerPublicKey(addr); !ok || got != cosignerHex {
		t.Fatalf("CosignerPublicKey() = %q/%v, want %s/true", got, ok, cosignerHex)
	}
	if got, ok := view.CosignerRequiredOn(addr); !ok || !slices.Equal(got, []string{signerapi.ComponentPathSpend}) {
		t.Fatalf("CosignerRequiredOn() = %v/%v, want [spend]/true", got, ok)
	}
	if profile, ok := view.LogicSigResourceProfile(addr); !ok || profile.ProgramBytes != 1_500 {
		t.Fatalf("LogicSigResourceProfile() = %+v/%v, want profile", profile, ok)
	}

	unknown := testAddress(9).String()
	if got := view.SigningFlow(unknown); got != "" {
		t.Fatalf("SigningFlow(unknown) = %q, want empty", got)
	}
	if _, ok := view.HostKeyregMaxFee(unknown); ok {
		t.Fatal("HostKeyregMaxFee(unknown) ok = true, want false")
	}
	if _, ok := view.CosignerComponentKeyType(unknown); ok {
		t.Fatal("CosignerComponentKeyType(unknown) ok = true, want false")
	}
	if _, ok := view.LogicSigResourceProfile(unknown); ok {
		t.Fatal("LogicSigResourceProfile(unknown) ok = true, want false")
	}
}
