// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package registry_test pins the registry-family invariant introduced by the
// qualified-family refactor: the native "native.ed25519" key type and the APlane
// Ed25519 LogicSig base "aplane.ed25519.v1" must coexist in one process without
// competing for the same keygen/mnemonic/metadata/signing registry slot. Before
// the refactor the LogicSig base used the bare family "ed25519lsig"; it now uses
// the qualified family "aplane.ed25519", distinct from native "native.ed25519".
package registry_test

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/mnemonic"

	"github.com/aplane-algo/aplane/internal/signing"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	nativefalcon "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	nativefalconsignerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
	lsigsignerreg "github.com/aplane-algo/aplane/lsig/signerreg"
)

func registerAll() {
	// Same order as cmd/apsigner/providers.go. All are idempotent.
	lsigsignerreg.RegisterSigner()
	ed25519signerreg.RegisterSigner()
	nativefalconsignerreg.RegisterSigner()
}

const (
	nativeEd25519 = "native.ed25519"
	lsigEd25519   = "aplane.ed25519.v1"

	nativeEd25519Family = "native.ed25519"
	lsigEd25519Family   = "aplane.ed25519"
)

// TestNativeEd25519AndLogicSigBaseCoexist is the core guard for the refactor:
// the two Ed25519-flavored key types resolve to distinct generators, mnemonic
// handlers, and metadata, with the LogicSig base on the qualified family.
func TestNativeEd25519AndLogicSigBaseCoexist(t *testing.T) {
	registerAll()

	// RoutingFamily keeps them in separate registry slots.
	if got := lsigprovider.RoutingFamily(lsigEd25519); got != lsigEd25519Family {
		t.Fatalf("RoutingFamily(%q) = %q, want %q", lsigEd25519, got, lsigEd25519Family)
	}

	// Key generators resolve, and to different families (no collision).
	nativeGen, err := keygen.GetGenerator(nativeEd25519)
	if err != nil {
		t.Fatalf("GetGenerator(%q): %v", nativeEd25519, err)
	}
	lsigGen, err := keygen.GetGenerator(lsigEd25519)
	if err != nil {
		t.Fatalf("GetGenerator(%q): %v", lsigEd25519, err)
	}
	if nativeGen.RoutingFamily() != nativeEd25519Family {
		t.Errorf("native generator RoutingFamily() = %q, want %q", nativeGen.RoutingFamily(), nativeEd25519Family)
	}
	if lsigGen.RoutingFamily() != lsigEd25519Family {
		t.Errorf("lsig generator RoutingFamily() = %q, want %q", lsigGen.RoutingFamily(), lsigEd25519Family)
	}
	if nativeGen.RoutingFamily() == lsigGen.RoutingFamily() {
		t.Fatalf("native and lsig generators share family %q — collision", nativeGen.RoutingFamily())
	}

	// Metadata resolves to distinct families.
	nativeMeta, err := algorithm.GetMetadata(nativeEd25519)
	if err != nil {
		t.Fatalf("GetMetadata(%q): %v", nativeEd25519, err)
	}
	lsigMeta, err := algorithm.GetMetadata(lsigEd25519)
	if err != nil {
		t.Fatalf("GetMetadata(%q): %v", lsigEd25519, err)
	}
	if nativeMeta.RoutingFamily() != nativeEd25519Family || lsigMeta.RoutingFamily() != lsigEd25519Family {
		t.Fatalf("metadata families = (%q, %q), want (%q, %q)",
			nativeMeta.RoutingFamily(), lsigMeta.RoutingFamily(), nativeEd25519Family, lsigEd25519Family)
	}

	// Mnemonic handlers resolve for both; native mnemonic import still works.
	nativeHandler, err := mnemonic.GetHandler(nativeEd25519)
	if err != nil {
		t.Fatalf("GetHandler(%q): %v", nativeEd25519, err)
	}
	lsigHandler, err := mnemonic.GetHandler(lsigEd25519)
	if err != nil {
		t.Fatalf("GetHandler(%q): %v", lsigEd25519, err)
	}
	if nativeHandler.RoutingFamily() == lsigHandler.RoutingFamily() {
		t.Fatalf("native and lsig mnemonic handlers share family %q — collision", nativeHandler.RoutingFamily())
	}
}

// TestOldEd25519LsigKeyTypeIsGone confirms the renamed key type is no longer
// registered under its pre-refactor identifier.
func TestOldEd25519LsigKeyTypeIsGone(t *testing.T) {
	registerAll()

	if logicsigdsa.IsLogicSigType("aplane.ed25519lsig.v1") {
		t.Fatal("aplane.ed25519lsig.v1 is still registered; it was renamed to aplane.ed25519.v1")
	}
	if !logicsigdsa.IsLogicSigType(lsigEd25519) {
		t.Fatalf("%q is not registered", lsigEd25519)
	}
}

// TestNativeKeyTypesResolveOnlyByTheirPrefixedNames pins that the native key
// types resolve in every family-keyed registry under "native.<scheme>", and
// that the bare names they had before, or a versioned or unknown native name,
// resolve in none: there are no aliases.
func TestNativeKeyTypesResolveOnlyByTheirPrefixedNames(t *testing.T) {
	registerAll()

	for _, keyType := range []string{algorithm.Ed25519KeyType, nativefalcon.KeyType} {
		if _, err := algorithm.GetMetadata(keyType); err != nil {
			t.Errorf("GetMetadata(%q) error = %v", keyType, err)
		}
		if _, err := keygen.GetGenerator(keyType); err != nil {
			t.Errorf("GetGenerator(%q) error = %v", keyType, err)
		}
		if _, err := mnemonic.GetHandler(keyType); err != nil {
			t.Errorf("GetHandler(%q) error = %v", keyType, err)
		}
		if signing.GetProvider(keyType) == nil {
			t.Errorf("GetProvider(%q) = nil", keyType)
		}
	}
	for _, keyType := range []string{"ed25519", "falcon1024", "native.ed25519.v1", "native.falcon1024.v1", "native.foo"} {
		if _, err := algorithm.GetMetadata(keyType); err == nil {
			t.Errorf("GetMetadata(%q) resolved", keyType)
		}
		if _, err := keygen.GetGenerator(keyType); err == nil {
			t.Errorf("GetGenerator(%q) resolved", keyType)
		}
		if _, err := mnemonic.GetHandler(keyType); err == nil {
			t.Errorf("GetHandler(%q) resolved", keyType)
		}
		if signing.GetProvider(keyType) != nil {
			t.Errorf("GetProvider(%q) resolved", keyType)
		}
	}
}
