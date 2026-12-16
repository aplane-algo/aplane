// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	ed25519v1 "github.com/aplane-algo/aplane/lsig/ed25519lsig/v1"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	leanv1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	leanv2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
	slhv2 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v2"
)

// plainProviders are the six plain providers the families register, each as
// the bare value a host wraps.
func plainProviders() []plainhost.Plain {
	return []plainhost.Plain{
		&falcon1024v1.Falcon1024V1{},
		ed25519v1.NewProvider(),
		slhv1.NewProvider(),
		slhv2.NewProvider(),
		leanv1.NewProvider(),
		leanv2.NewProvider(),
	}
}

// TestPlainProviderMetadata pins what each bare plain provider answers through
// the Plain interface, the only view a host has of it. The values come from
// family constants today and from the composer's configuration and the
// version's operations once the provider structs are replaced; this test
// holds them equal across that change.
func TestPlainProviderMetadata(t *testing.T) {
	const (
		leanDescription = "leanSPHINCS over Keccak-256 (beta: the parameters of leanVM daa95928, not a standard and not yet definitive) verified inside a LogicSig"
		slhDescription  = "SLH-DSA-SHA2-128s (FIPS 205) signature scheme verified inside a LogicSig"
		groupSuffix     = ", one signature for all of an account's transactions in a group"
	)
	want := []struct {
		keyType, family          string
		version                  int
		displayName, description string
		color, mnemonicScheme    string
		mnemonicWords, sigSize   int
		argSizes                 []int
		// shortSignature reports whether BuildArgs accepts a one-byte
		// signature: Falcon's are variable-length, the rest fixed.
		shortSignature bool
		profile        lsigresource.OpcodeProfile
	}{
		{"aplane.falcon1024.v1", "aplane.falcon1024", 1, "LogicSig Falcon-1024", "Falcon-1024 signature scheme",
			"33", "bip39", 24, 1423, []int{1423}, true, lsigresource.OpcodeProfile{Default: 20000}},
		{"aplane.ed25519.v1", "aplane.ed25519", 1, "LogicSig Ed25519", "Ed25519 signature scheme verified inside a LogicSig",
			"36", "algorand", 25, 64, []int{64}, false, lsigresource.OpcodeProfile{Default: 20000}},
		{"aplane.slhdsa128s.v1", "aplane.slhdsa128s", 1, "LogicSig SLH-DSA-SHA2-128s", slhDescription,
			"32", "", 0, 7856, []int{2928, 2816, 2112}, false, lsigresource.OpcodeProfile{Default: 155949}},
		{"aplane.slhdsa128s.v2", "aplane.slhdsa128s", 2, "LogicSig SLH-DSA-SHA2-128s, group signing", slhDescription + groupSuffix,
			"32", "", 0, 7856, []int{2928, 2816, 2112}, false, lsigresource.OpcodeProfile{Default: 155957, Follower: 400}},
		{"aplane.leansphincs-beta.v1", "aplane.leansphincs-beta", 1, "LogicSig leanSPHINCS (beta)", leanDescription,
			"34", "", 0, 7740, []int{2128, 2112, 3500}, false, lsigresource.OpcodeProfile{Default: 91438}},
		{"aplane.leansphincs-beta.v2", "aplane.leansphincs-beta", 2, "LogicSig leanSPHINCS (beta), group signing", leanDescription + groupSuffix,
			"34", "", 0, 7740, []int{2128, 2112, 3500}, false, lsigresource.OpcodeProfile{Default: 91815, Follower: 400}},
	}

	providers := plainProviders()
	if len(providers) != len(want) {
		t.Fatalf("%d plain providers, want %d", len(providers), len(want))
	}
	for i, p := range providers {
		w := want[i]
		t.Run(w.keyType, func(t *testing.T) {
			for _, field := range []struct {
				name      string
				got, want any
			}{
				{"KeyType", p.KeyType(), w.keyType},
				{"RoutingFamily", p.RoutingFamily(), w.family},
				{"Version", p.Version(), w.version},
				{"Category", p.Category(), lsigprovider.CategoryDSALsig},
				{"DisplayName", p.DisplayName(), w.displayName},
				{"Description", p.Description(), w.description},
				{"DisplayColor", p.DisplayColor(), w.color},
				{"MnemonicScheme", p.MnemonicScheme(), w.mnemonicScheme},
				{"MnemonicWordCount", p.MnemonicWordCount(), w.mnemonicWords},
				{"CryptoSignatureSize", p.CryptoSignatureSize(), w.sigSize},
				{"RuntimeArgs", len(p.RuntimeArgs()), 0},
				{"LogicSigOpcodeProfile", p.LogicSigOpcodeProfile(), w.profile},
			} {
				if field.got != field.want {
					t.Errorf("%s() = %v, want %v", field.name, field.got, field.want)
				}
			}

			signature := bytes.Repeat([]byte{0x5a}, w.sigSize)
			args, err := p.BuildArgs(signature, nil)
			if err != nil {
				t.Fatalf("BuildArgs(full-size signature): %v", err)
			}
			sizes := make([]int, len(args))
			for j, arg := range args {
				sizes[j] = len(arg)
			}
			if !slices.Equal(sizes, w.argSizes) {
				t.Errorf("BuildArgs arg sizes = %v, want %v", sizes, w.argSizes)
			}
			if joined := bytes.Join(args, nil); !bytes.Equal(joined, signature) {
				t.Errorf("BuildArgs args do not concatenate to the signature")
			}
			if _, err := p.BuildArgs([]byte{0x5a}, nil); (err == nil) != w.shortSignature {
				t.Errorf("BuildArgs(one-byte signature) error = %v, want accepted=%v", err, w.shortSignature)
			}
		})
	}
}

// TestPlainProvidersRefuseUndeclaredInputs checks each bare plain provider
// against inputs it does not declare. None takes a creation parameter or a
// runtime argument, so validation refuses any parameter, TEAL generation
// refuses an unknown one or an overlay, and BuildArgs refuses a runtime
// argument and packs the same arguments for nil or empty ones. The host in
// front of it answers for overlays and bounds, and for the rekey-to list's
// root, which TEAL generation sets aside before it checks parameters.
func TestPlainProvidersRefuseUndeclaredInputs(t *testing.T) {
	for _, p := range plainProviders() {
		t.Run(p.KeyType(), func(t *testing.T) {
			signature := bytes.Repeat([]byte{0x5a}, p.CryptoSignatureSize())
			withNil, err := p.BuildArgs(signature, nil)
			if err != nil {
				t.Fatalf("BuildArgs(signature, nil): %v", err)
			}
			withEmpty, err := p.BuildArgs(signature, map[string][]byte{})
			if err != nil || !slices.EqualFunc(withNil, withEmpty, bytes.Equal) {
				t.Errorf("BuildArgs(signature, empty) = %d args, %v; want the nil case's %d args", len(withEmpty), err, len(withNil))
			}
			if _, err := p.BuildArgs(signature, map[string][]byte{"extra": {1}}); errText(err) != "error: unknown arg: extra" {
				t.Errorf("BuildArgs(undeclared runtime arg) = %q, want %q", errText(err), "error: unknown arg: extra")
			}

			for _, c := range []struct {
				name   string
				params map[string]string
				want   string
			}{
				{"nil", nil, "ok"},
				{"empty", map[string]string{}, "ok"},
				{"unknown", map[string]string{"unknown": "x"}, "error: unknown parameter: unknown"},
				{"overlay", map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyRefused}, "error: unknown parameter: rekey_authority"},
			} {
				if got := errText(p.ValidateCreationParams(c.params)); got != c.want {
					t.Errorf("ValidateCreationParams(%s) = %q, want %q", c.name, got, c.want)
				}
				// TEAL generation checks parameters before the public key,
				// so it refuses these even with no key.
				if c.want == "ok" {
					continue
				}
				if _, err := p.GenerateTEAL(nil, c.params); errText(err) != c.want {
					t.Errorf("GenerateTEAL(%s) = %q, want %q", c.name, errText(err), c.want)
				}
			}
		})
	}
}
