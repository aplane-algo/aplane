// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package registry_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

// plainHostParams is every registered plain host's creation grammar, in order.
var plainHostParams = []string{
	"spend_effects", "recipients", "recipient_scope", "list_encoding", "max_fee",
	"cosigner", "cosigner_key_type", "cosigner_scope", "rekey_authority", "rekey_to",
	"cosigner_public_key",
}

// TestRegisteredPlainHosts pins each plain host as the signer registers it,
// with the family's own base configuration: its base identity, creation
// grammar and the inputs it accepts, default fee ceiling, group
// authorization and opcode profile, and what an overlay and a bound resolve
// to. The plain-host characterization covers the hosts in depth but wraps its
// own providers; this test covers the registration, which the provider
// replacement and the registration changes rewrite.
func TestRegisteredPlainHosts(t *testing.T) {
	registerAll()

	cosigner := strings.Repeat("44", hostmeta.DefaultCosignerPublicKeySize)
	overlay := map[string]string{
		boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
		hostmeta.CosignerPublicKeyParameter: cosigner,
	}
	bound := map[string]string{
		boundary.ParameterSpendEffects:   "pay",
		boundary.ParameterRekeyAuthority: boundary.RekeyRefused,
		boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
	}

	for _, w := range []struct {
		keyType     string
		maxFee      uint64
		groups      bool
		hostProfile lsigresource.OpcodeProfile
		grammar     string
		// Each resolved instance's fingerprint and boundary digest.
		overlay, overlayDigest string
		bound, boundDigest     string
	}{
		{"aplane.falcon1024.v1", 10000, false,
			lsigresource.OpcodeProfile{Spend: 20000, SpendingRekey: 20000, ListedRekey: 20000},
			"1:681b48cfdbbcc590aafc4b4ae556612e949d4c0ff466a277de7dddc489ad85a1",
			"1:63401868a5962dea60903e78f2b978c841ad938044a271b3386c957d7051a1a0", "31df2c225d37a02ca835c4e74c281a192775f86f0725c0c86c42e74779129096",
			"1:9f8bae39879c87530df6da3c2d6dd7b1dadd650a6edd4fd9135f9d1f6b9dfd75", "875ce6be8c2eb73f905ec6f22a800d26e6c4517289f32603c0dbf4768d35c52a"},
		{"aplane.ed25519.v1", 10000, false,
			lsigresource.OpcodeProfile{Spend: 20000, SpendingRekey: 20000, ListedRekey: 20000},
			"1:746bdc9c2f2fde211330627e63d6b265e177d8e168258f1523d527f4657df3eb",
			"1:ffd3821a1f0666b34fc98943da74f0c6ff712b01c0c4d7dfbdbb85aa88599d0d", "6664c02414d6ba29b5d7e8c84a7694c7b6f656775d757da9dea30d7a2d0b27bb",
			"1:5c38259d41309406d6822e232619eecc2e6a24bd2fb714e8bc0436550a181e66", "3f464635d965f8ae9dbe7229367e0c00ac31cbba8ff0817ad23fcfa845568c63"},
		{"aplane.slhdsa128s.v1", 50000, false,
			lsigresource.OpcodeProfile{Spend: 159948, SpendingRekey: 159948, ListedRekey: 159948},
			"1:aed606f7acfc0710952b0b03d4c2b25ee6645c594059ea97479eb27eb819b518",
			"1:bb7c2323363172b26fb0f87902070241674dd1bff31aed7bd66a2f42e1ed3d66", "e448fc9523d583add3246b796cc9e212bc0097a11eed44a99e0cc6bf7e228af4",
			"1:b860b271575d76f36069a1c0488bd17da1f3f48d8990481e6b70fffd33b65d7d", "56201871538d2994fde3457aa3947ba3ff4a849bb9094e82dcbc8d230bca35a7"},
		{"aplane.slhdsa128s.v2", 50000, true,
			lsigresource.OpcodeProfile{Spend: 159956, SpendingRekey: 159956, ListedRekey: 159956, Follower: 4399},
			"1:c8d5024b6337e5464a09f3844791254f0b3799396b8fb39e8c58cb6e834b06a8",
			"1:7dc3379d630687d994f9581a4f1f8d64e1212e22ba4bc74e786eccc99d348cce", "ea2dc656754d192faf9237841903fd56f10ec46c6a56a10f58a6c75b4fb16518",
			"1:12c2565e8746d1d1ca40916cd6aba9c95e8e1061fc84e209edcad9f67575bc27", "6f086751f90a07724912e1abd0e8503e9d8e2b89dd7cb66005e7eac9187e79eb"},
		{"aplane.leansphincs-beta.v1", 50000, false,
			lsigresource.OpcodeProfile{Spend: 95437, SpendingRekey: 95437, ListedRekey: 95437},
			"1:2e02c439d75f8b56ffbe95abe80fc37323bbe68a48484c841cfa443ff31e37ce",
			"1:9ddf8621109e40c22bff023b3f7cb386c8c3cca0c7edfb7b51cf44bad9a6d441", "8ba80e839bdbc59fc18641bc6e0008ed4a2e95efa1e521470fd400febe392759",
			"1:54134ac889996e2eb80086e9871029b5bbaaacbc865fb1af926e5d773bc7f985", "87352432b44f04bb9c7c5a041eb14fcc7444a1165902baafc01032eacff41c2c"},
		{"aplane.leansphincs-beta.v2", 50000, true,
			lsigresource.OpcodeProfile{Spend: 95814, SpendingRekey: 95814, ListedRekey: 95814, Follower: 4399},
			"1:e34a4b4470b909f0a03d2bd053fb7ceccd650d0a613a801a34758514f0a556fc",
			"1:8c456e09d9eb9c38188c3ada2b07712c429965b0cc87b81aee85addfbe52c9bc", "15dd2d66b0c34bc6b95ff0af5f7c4f98eb76597088afabd98d9acabd92e76efd",
			"1:86460c9b590316974b340800b549ce0e5aaeeecb51def3120afd16d3a177189a", "69ad027286c0484fd17280b6758478ef4b5bc920f311bbaf4bc67eb1b948d7a5"},
	} {
		t.Run(w.keyType, func(t *testing.T) {
			host, ok := lsigprovider.Get(w.keyType).(*plainhost.Provider)
			if !ok {
				t.Fatalf("lsigprovider.Get(%q) = %T, want *plainhost.Provider", w.keyType, lsigprovider.Get(w.keyType))
			}
			if got := host.BaseKeyType(); got != w.keyType {
				t.Errorf("BaseKeyType() = %q, want %q", got, w.keyType)
			}
			var params []string
			for _, def := range host.CreationParams() {
				params = append(params, def.Name)
			}
			if !slices.Equal(params, plainHostParams) {
				t.Errorf("CreationParams() = %v, want %v", params, plainHostParams)
			}
			if got := len(host.RuntimeArgs()); got != 0 {
				t.Errorf("RuntimeArgs() has %d entries, want none", got)
			}
			for _, request := range []struct {
				name   string
				params map[string]string
				want   string
			}{
				{"overlay", overlay, "<nil>"},
				{"bound", bound, "<nil>"},
				{"unknown", map[string]string{"unknown": "x"}, `unknown parameter "unknown"`},
			} {
				if got := fmt.Sprint(host.ValidateCreationParams(request.params)); got != request.want {
					t.Errorf("ValidateCreationParams(%s) = %s, want %s", request.name, got, request.want)
				}
			}
			signature := bytes.Repeat([]byte{0x5a}, host.CryptoSignatureSize())
			if _, err := host.BuildArgs(signature, map[string][]byte{"extra": {1}}); fmt.Sprint(err) != "unknown arg: extra" {
				t.Errorf("BuildArgs(undeclared runtime arg) = %v, want unknown arg: extra", err)
			}
			if got := host.DefaultMaxFee(); got != w.maxFee {
				t.Errorf("DefaultMaxFee() = %d, want %d", got, w.maxFee)
			}
			if got := host.AuthorizesGroups(); got != w.groups {
				t.Errorf("AuthorizesGroups() = %v, want %v", got, w.groups)
			}
			if got := host.HostLogicSigOpcodeProfile(); got != w.hostProfile {
				t.Errorf("HostLogicSigOpcodeProfile() = %+v, want %+v", got, w.hostProfile)
			}
			if got := host.GrammarFingerprint(); got != w.grammar {
				t.Errorf("GrammarFingerprint() = %s, want %s", got, w.grammar)
			}
			if fingerprint, ok := lsigprovider.CompatibilityFingerprintOf(host); ok {
				t.Errorf("CompatibilityFingerprintOf() = %q, want none", fingerprint)
			}

			plain, err := host.ResolveInstance(nil)
			if err != nil {
				t.Fatalf("ResolveInstance(nil): %v", err)
			}
			if plain.Host != nil || plain.Fingerprint != "" || len(plain.Values) != 0 {
				t.Errorf("ResolveInstance(nil) = %+v, want the plain program with no host contract", plain)
			}
			for _, request := range []struct {
				name                string
				params              map[string]string
				fingerprint, digest string
			}{
				{"overlay", overlay, w.overlay, w.overlayDigest},
				{"bound", bound, w.bound, w.boundDigest},
			} {
				instance, err := host.ResolveInstance(request.params)
				if err != nil {
					t.Errorf("ResolveInstance(%s): %v", request.name, err)
					continue
				}
				if instance.Host == nil {
					t.Errorf("ResolveInstance(%s) has no host contract", request.name)
				}
				if instance.Fingerprint != request.fingerprint {
					t.Errorf("ResolveInstance(%s).Fingerprint = %s, want %s", request.name, instance.Fingerprint, request.fingerprint)
				}
				if instance.ReviewFingerprint != w.grammar {
					t.Errorf("ResolveInstance(%s).ReviewFingerprint = %s, want the grammar's %s", request.name, instance.ReviewFingerprint, w.grammar)
				}
				if instance.BoundaryDigest != request.digest {
					t.Errorf("ResolveInstance(%s).BoundaryDigest = %s, want %s", request.name, instance.BoundaryDigest, request.digest)
				}
			}
		})
	}
}
