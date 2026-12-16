// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package registry_test pins the registry-family invariant introduced by the
// qualified-family refactor: each native key type ("native.ed25519",
// "native.falcon1024") and its APlane LogicSig base ("aplane.ed25519.v1",
// "aplane.falcon1024.v1") must coexist in one process without competing for
// the same keygen/mnemonic/metadata/signing registry slot. Before the refactor
// the Ed25519 LogicSig base used the bare family "ed25519lsig"; it now uses the
// qualified family "aplane.ed25519", distinct from native "native.ed25519".
package registry_test

import (
	"testing"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keymgmt"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/mnemonic"

	"github.com/aplane-algo/aplane/internal/signing"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	nativefalcon1024signerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
	lsigsignerreg "github.com/aplane-algo/aplane/lsig/signerreg"
)

func registerAll() {
	// Same order as cmd/apsigner/providers.go. All are idempotent.
	lsigsignerreg.RegisterSigner()
	ed25519signerreg.RegisterSigner()
	nativefalcon1024signerreg.RegisterSigner()
}

const (
	nativeEd25519 = "native.ed25519"
	lsigEd25519   = "aplane.ed25519.v1"

	nativeEd25519Family = "native.ed25519"
	lsigEd25519Family   = "aplane.ed25519"

	nativeFalcon = "native.falcon1024"
	lsigFalcon   = "aplane.falcon1024.v1"

	nativeFalconFamily = "native.falcon1024"
	lsigFalconFamily   = "aplane.falcon1024"
)

// TestNativeAndLogicSigFamiliesCoexist is the core guard for the refactor:
// each scheme's native key type and its APlane LogicSig base resolve, in one
// process, to distinct signing providers, generators, mnemonic handlers and
// metadata, with the LogicSig base on its qualified family. Only the native
// type takes a recovery phrase: a LogicSig account is recovered from its
// encrypted credential, whatever seed handler generates it.
func TestNativeAndLogicSigFamiliesCoexist(t *testing.T) {
	registerAll()

	for _, pair := range []struct {
		scheme                   string
		native, lsig             string
		nativeFamily, lsigFamily string
	}{
		{"Ed25519", nativeEd25519, lsigEd25519, nativeEd25519Family, lsigEd25519Family},
		{"Falcon-1024", nativeFalcon, lsigFalcon, nativeFalconFamily, lsigFalconFamily},
	} {
		t.Run(pair.scheme, func(t *testing.T) {
			for _, side := range []struct {
				keyType, family string
				logicSig        bool
			}{
				{pair.native, pair.nativeFamily, false},
				{pair.lsig, pair.lsigFamily, true},
			} {
				checkFamilySide(t, side.keyType, side.family, side.logicSig)
			}

			nativeProvider, lsigProvider := signing.GetProvider(pair.native), signing.GetProvider(pair.lsig)
			if nativeProvider == nil || lsigProvider == nil {
				t.Fatalf("GetProvider(%q, %q) = (%v, %v)", pair.native, pair.lsig, nativeProvider, lsigProvider)
			}
			if nativeProvider == lsigProvider {
				t.Fatalf("%q and %q share one signing provider", pair.native, pair.lsig)
			}
			if _, ok := nativeProvider.(*signing.LogicSigProvider); ok {
				t.Errorf("GetProvider(%q) is a LogicSig provider", pair.native)
			}
			if _, ok := lsigProvider.(*signing.LogicSigProvider); !ok {
				t.Errorf("GetProvider(%q) = %T, want *signing.LogicSigProvider", pair.lsig, lsigProvider)
			}
		})
	}
}

// checkFamilySide checks that every family-keyed registry resolves keyType to
// family, and that recovery-phrase import and the LogicSig registry hold it
// only on its own side.
func checkFamilySide(t *testing.T, keyType, family string, logicSig bool) {
	t.Helper()

	if got := lsigprovider.RoutingFamily(keyType); got != family {
		t.Errorf("RoutingFamily(%q) = %q, want %q", keyType, got, family)
	}
	if gen, err := keygen.GetGenerator(keyType); err != nil {
		t.Errorf("GetGenerator(%q): %v", keyType, err)
	} else if gen.RoutingFamily() != family {
		t.Errorf("generator RoutingFamily() for %q = %q, want %q", keyType, gen.RoutingFamily(), family)
	}
	meta, err := algorithm.GetMetadata(keyType)
	if err != nil {
		t.Fatalf("GetMetadata(%q): %v", keyType, err)
	}
	if meta.RoutingFamily() != family {
		t.Errorf("metadata RoutingFamily() for %q = %q, want %q", keyType, meta.RoutingFamily(), family)
	}
	if got := algorithm.RequiresLogicSig(meta); got != logicSig {
		t.Errorf("RequiresLogicSig(%q) = %v, want %v", keyType, got, logicSig)
	}
	if handler, err := mnemonic.GetHandler(keyType); err != nil {
		t.Errorf("GetHandler(%q): %v", keyType, err)
	} else if handler.RoutingFamily() != family {
		t.Errorf("mnemonic handler RoutingFamily() for %q = %q, want %q", keyType, handler.RoutingFamily(), family)
	}
	if provider := signing.GetProvider(keyType); provider != nil && provider.RoutingFamily() != family {
		t.Errorf("signing provider RoutingFamily() for %q = %q, want %q", keyType, provider.RoutingFamily(), family)
	}
	if got := meta.SupportsMnemonicImport(); got == logicSig {
		t.Errorf("metadata SupportsMnemonicImport(%q) = %v, want %v", keyType, got, !logicSig)
	}
	if got := keymgmt.SupportsMnemonicImport(keyType); got == logicSig {
		t.Errorf("keymgmt.SupportsMnemonicImport(%q) = %v, want %v", keyType, got, !logicSig)
	}
	if got := lsigprovider.Get(keyType) != nil; got != logicSig {
		t.Errorf("lsigprovider.Get(%q) registered = %v, want %v", keyType, got, logicSig)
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

	for _, keyType := range []string{algorithm.Ed25519KeyType, nativefalcon1024.KeyType} {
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
