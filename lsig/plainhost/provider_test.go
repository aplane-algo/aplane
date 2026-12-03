// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/witness"
	ed25519v1 "github.com/aplane-algo/aplane/lsig/ed25519lsig/v1"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
	falconv1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	leanv1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
)

type base struct {
	name        string
	provider    *plainhost.Provider
	spendingKey []byte
	// defaultMaxFee is the base's fee ceiling when a request names none.
	defaultMaxFee uint64
}

func bases(t *testing.T) []base {
	t.Helper()
	falcon, err := plainhost.Wrap(&falconv1.Falcon1024V1{}, plainhost.Base{Ops: falconv1.NewFalconOps(), SaltStyle: lsigsalt.StyleAlgodAutoSalt, OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling, DefaultMaxFee: boundary.DefaultMaxFee})
	if err != nil {
		t.Fatal(err)
	}
	ed, err := plainhost.Wrap(ed25519v1.NewProvider(), plainhost.Base{Ops: ed25519v1.NewOps(), SaltStyle: lsigsalt.StyleAlgodAutoSalt, OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling, DefaultMaxFee: boundary.DefaultMaxFee})
	if err != nil {
		t.Fatal(err)
	}
	slh, err := plainhost.Wrap(slhv1.NewProvider(), plainhost.Base{Ops: slhv1.NewOps(), SaltStyle: lsigsalt.StyleAlgodAutoSalt, OpcodeCeiling: slhv1.HostOpcodeCeiling, DefaultMaxFee: slhv1.DefaultMaxFee})
	if err != nil {
		t.Fatal(err)
	}
	lean, err := plainhost.Wrap(leanv1.NewProvider(), plainhost.Base{Ops: leanv1.NewOps(), SaltStyle: lsigsalt.StyleAlgodAutoSalt, OpcodeCeiling: leanv1.HostOpcodeCeiling, DefaultMaxFee: leanv1.DefaultMaxFee})
	if err != nil {
		t.Fatal(err)
	}
	return []base{
		{"falcon", falcon, bytes.Repeat([]byte{0x22}, family.PublicKeySize), boundary.DefaultMaxFee},
		{"ed25519", ed, bytes.Repeat([]byte{0x22}, 32), boundary.DefaultMaxFee},
		{"slhdsa128s", slh, bytes.Repeat([]byte{0x22}, 32), slhv1.DefaultMaxFee},
		{"leansphincs", lean, bytes.Repeat([]byte{0x22}, 32), leanv1.DefaultMaxFee},
	}
}

// falconCosigner is the default cosigner key type, Falcon-1024.
const falconCosigner = hostmeta.DefaultCosignerComponentKeyType

var (
	testCosigner = strings.Repeat("44", hostmeta.DefaultCosignerPublicKeySize)
	testListKey  = bytes.Repeat([]byte{0x77}, 64)
)

func testRekeyTo() string {
	var a, b types.Address
	a[0], b[0] = 0x31, 0x32
	return b.String() + "," + a.String()
}

func request(rekey string) map[string]string {
	return requestFor(plainhost.Arrangement{Rekey: rekey, Cosigner: falconCosigner})
}

// testCosignerFor is a test cosigner key of componentKeyType's size.
func testCosignerFor(componentKeyType string) string {
	size, _, ok := hostmeta.CosignerSizes(componentKeyType)
	if !ok {
		panic("no test cosigner for " + componentKeyType)
	}
	return strings.Repeat("44", size)
}

// legacyArrangement prints an arrangement as the goldens printed it when the
// cosigner was a flag, so a default-cosigner arrangement hashes as it did.
func legacyArrangement(a plainhost.Arrangement) string {
	return fmt.Sprintf("{Rekey:%s Cosigner:%t}", a.Rekey, a.Cosigner != "")
}

func requestFor(arrangement plainhost.Arrangement) map[string]string {
	params := map[string]string{boundary.ParameterRekeyAuthority: arrangement.Rekey}
	if arrangement.Cosigner != "" {
		params[hostmeta.CosignerPublicKeyParameter] = testCosignerFor(arrangement.Cosigner)
		if arrangement.Cosigner != hostmeta.DefaultCosignerComponentKeyType {
			params[hostmeta.CosignerKeyTypeParameter] = arrangement.Cosigner
		}
	}
	if arrangement.CosignerScope != "" {
		params[boundary.ParameterCosignerScope] = arrangement.CosignerScope
	}
	if arrangement.Rekey == boundary.RekeyOnlyThese || arrangement.Rekey == boundary.RekeyPlusCosigned {
		params[boundary.ParameterRekeyTo] = testRekeyTo()
	}
	return params
}

// With no parameters the key type is the plain program it was, with no overlay
// contract; it can be created as an account like any other.
func TestNoParametersIsThePlainProgram(t *testing.T) {
	for _, b := range bases(t) {
		t.Run(b.name, func(t *testing.T) {
			instance, err := b.provider.ResolveInstance(nil)
			if err != nil {
				t.Fatal(err)
			}
			if instance.Host != nil || instance.Fingerprint != "" {
				t.Fatalf("instance = %+v", instance)
			}
			got, err := b.provider.GenerateTEAL(b.spendingKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			want, err := b.provider.Plain.GenerateTEAL(b.spendingKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("plain program changed:\n%s\nwant\n%s", got, want)
			}
			metadata, err := b.provider.BuildHostMetadata(b.spendingKey, nil, []byte{1})
			if err != nil || metadata != nil {
				t.Fatalf("plain program metadata = %+v, %v", metadata, err)
			}
			if _, ok := b.provider.CosignerComponentKeyTypes(nil); ok {
				t.Fatal("the plain program asks for a cosigner")
			}
			if err := b.provider.ValidateCreationParams(nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Every arrangement, with or without a cosigner, renders plain1 with no envelope
// and records a fingerprint its stored metadata leads back to.
func TestEveryArrangementResolvesToPlain1(t *testing.T) {
	if got := len(plainhost.Arrangements()); got != 15 {
		t.Fatalf("%d arrangements, want 15: four spend-cosigned and two rekey-only settings with each of two cosigner types, plus three without", got)
	}
	for _, b := range bases(t) {
		t.Run(b.name, func(t *testing.T) {
			seen := map[string]bool{}
			for _, arrangement := range plainhost.Arrangements() {
				rekey := fmt.Sprintf("%s/cosigner=%v", arrangement.Rekey, arrangement.Cosigner)
				params := requestFor(arrangement)
				instance, err := b.provider.ResolveInstance(params)
				if err != nil {
					t.Fatalf("%s: %v", rekey, err)
				}
				metadata := instance.Host
				if metadata == nil || metadata.Contract != hostmeta.PlainContract || metadata.Bounds != nil ||
					(metadata.Cosigner != nil) != (arrangement.Cosigner != "") {
					t.Fatalf("%s: instance = %+v", rekey, instance)
				}
				wantList := arrangement.Rekey == boundary.RekeyOnlyThese || arrangement.Rekey == boundary.RekeyPlusCosigned
				wantSpendingKey := arrangement.Rekey == boundary.RekeySpendingKey || arrangement.Rekey == boundary.RekeyPlusCosigned
				if (metadata.RekeyList != nil) != wantList || (metadata.Rekey == hostmeta.RekeySpendingKey) != wantSpendingKey {
					t.Fatalf("%s: rekey %s, list %v", rekey, metadata.Rekey, metadata.RekeyList)
				}
				if instance.ReviewFingerprint != b.provider.GrammarFingerprint() || instance.BoundaryDigest == "" || seen[instance.Fingerprint] {
					t.Fatalf("%s: fingerprints %+v", rekey, instance)
				}
				seen[instance.Fingerprint] = true
				if metadata.Cosigner != nil && metadata.Cosigner.ComponentKeyType != arrangement.Cosigner {
					t.Fatalf("%s: cosigner type %s", rekey, metadata.Cosigner.ComponentKeyType)
				}
				if components, ok := b.provider.CosignerComponentKeyTypes(params); ok != (arrangement.Cosigner != "") || (ok && !slices.Equal(components, plainhost.CosignerKeyTypes)) {
					t.Fatalf("%s: cosigner components %v, %v", rekey, components, ok)
				}

				prepared, err := b.provider.PrepareRekeyList(testListKey, params)
				if err != nil {
					t.Fatalf("%s: %v", rekey, err)
				}
				teal, err := b.provider.GenerateTEAL(b.spendingKey, prepared)
				if err != nil {
					t.Fatalf("%s: GenerateTEAL() error = %v", rekey, err)
				}
				if !strings.Contains(teal, "plain host: rekey dispatch") || strings.Contains(teal, "txn Fee") {
					t.Fatalf("%s: not a plain1 program:\n%s", rekey, teal)
				}
				stored, err := b.provider.BuildHostMetadata(b.spendingKey, prepared, make([]byte, 3_000))
				if err != nil {
					t.Fatalf("%s: %v", rekey, err)
				}
				if err := stored.Validate(); err != nil {
					t.Fatalf("%s: stored metadata: %v", rekey, err)
				}
				fingerprint, err := b.provider.StoredFingerprint(nil, stored)
				if err != nil || fingerprint != instance.Fingerprint {
					t.Fatalf("%s: stored fingerprint %s, %v; want %s", rekey, fingerprint, err, instance.Fingerprint)
				}
			}
		})
	}
}

func TestOverlayRequestsFailClosed(t *testing.T) {
	provider := bases(t)[0].provider
	withList := request(boundary.RekeyOnlyThese)
	for _, tc := range []struct {
		name   string
		params map[string]string
		want   string
	}{
		{"plus cosigned without a cosigner", map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyPlusCosigned, boundary.ParameterRekeyTo: testRekeyTo()}, "without one it is rekey_authority=spending_key"},
		{"a misspelled overlay parameter", map[string]string{"rekey_authorty": boundary.RekeyOnlyThese, "rekey_too": testRekeyTo()}, "unknown parameter"},
		{"no rekey authority", map[string]string{hostmeta.CosignerPublicKeyParameter: testCosigner}, "rekey_authority must be"},
		{"unknown rekey authority", map[string]string{boundary.ParameterRekeyAuthority: "admin_key", hostmeta.CosignerPublicKeyParameter: testCosigner}, "rekey_authority"},
		{"a list without only_these", func() map[string]string {
			params := request(boundary.RekeySpendingKey)
			params[boundary.ParameterRekeyTo] = testRekeyTo()
			return params
		}(), "rekey_to needs"},
		{"only_these without a list", func() map[string]string {
			params := request(boundary.RekeyOnlyThese)
			delete(params, boundary.ParameterRekeyTo)
			return params
		}(), "needs the addresses"},
		{"an unresolved cosigner name", map[string]string{boundary.ParameterCosigner: "corp", boundary.ParameterRekeyAuthority: boundary.RekeyRefused}, "not resolved"},
		{"bounds without a recipient list", map[string]string{boundary.ParameterSpendEffects: "pay", boundary.ParameterRekeyAuthority: boundary.RekeyRefused, hostmeta.CosignerPublicKeyParameter: testCosigner}, "recipients is required"},
		{"bounds without transfer kinds", map[string]string{boundary.ParameterRecipientScope: boundary.RecipientScopeAny, boundary.ParameterRekeyAuthority: boundary.RekeyRefused}, "spend_effects is required"},
		{"a generated root", map[string]string{hostmeta.RekeyListRootParameter: strings.Repeat("ab", 32), boundary.ParameterRekeyAuthority: boundary.RekeyOnlyThese, hostmeta.CosignerPublicKeyParameter: testCosigner, boundary.ParameterRekeyTo: withList[boundary.ParameterRekeyTo]}, "unknown parameter"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := provider.ResolveInstance(tc.params); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ResolveInstance() error = %v, want %q", err, tc.want)
			}
			if err := provider.ValidateCreationParams(tc.params); err == nil {
				t.Fatal("ValidateCreationParams() accepted it")
			}
		})
	}
}

// The cosigner's key type rules: the default type is never recorded, another
// is, and a type is refused when it means nothing, is not one a plain host
// takes, or doesn't fit the key. Each holds for a bounds request too.
func TestCosignerKeyTypeRules(t *testing.T) {
	for _, b := range bases(t) {
		for _, bounded := range []bool{false, true} {
			withBounds := func(params map[string]string) map[string]string {
				if bounded {
					params[boundary.ParameterSpendEffects] = "pay"
					params[boundary.ParameterRecipients] = testAddress(1)
				}
				return params
			}
			name := fmt.Sprintf("%s bounded=%t", b.name, bounded)
			falcon := withBounds(request(boundary.RekeySpendingKey))
			explicit := withBounds(request(boundary.RekeySpendingKey))
			explicit[hostmeta.CosignerKeyTypeParameter] = falconCosigner
			implicit, err := b.provider.ResolveInstance(falcon)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			named, err := b.provider.ResolveInstance(explicit)
			if err != nil {
				t.Fatalf("%s: explicit default: %v", name, err)
			}
			if _, recorded := named.Values[hostmeta.CosignerKeyTypeParameter]; recorded || named.Fingerprint != implicit.Fingerprint {
				t.Fatalf("%s: an explicit default type is recorded or selects another program: %v", name, named.Values)
			}

			ed := withBounds(requestFor(plainhost.Arrangement{Rekey: boundary.RekeySpendingKey, Cosigner: witness.Ed25519V1}))
			instance, err := b.provider.ResolveInstance(ed)
			if err != nil {
				t.Fatalf("%s: Ed25519 cosigner: %v", name, err)
			}
			if instance.Values[hostmeta.CosignerKeyTypeParameter] != witness.Ed25519V1 || instance.Host.Cosigner.ComponentKeyType != witness.Ed25519V1 ||
				instance.Host.Cosigner.SignatureMaxSize != witness.Ed25519SignatureSize || instance.Fingerprint == implicit.Fingerprint {
				t.Fatalf("%s: Ed25519 cosigner = %v, %+v", name, instance.Values, instance.Host.Cosigner)
			}

			// A stored account is looked up by its recorded type, at its own
			// fee ceiling too: never as the default-cosigned program.
			if bounded {
				custom := maps.Clone(ed)
				custom[boundary.ParameterMaxFee] = "20000"
				customFalcon := maps.Clone(falcon)
				customFalcon[boundary.ParameterMaxFee] = "20000"
				edInstance, err := b.provider.ResolveInstance(custom)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				falconInstance, err := b.provider.ResolveInstance(customFalcon)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				stored, err := b.provider.BuildHostMetadata(b.spendingKey, edInstance.Values, make([]byte, 3_000))
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				fingerprint, err := b.provider.StoredFingerprint(edInstance.Values, stored)
				if err != nil || fingerprint != edInstance.Fingerprint || fingerprint == falconInstance.Fingerprint {
					t.Fatalf("%s: stored fingerprint %s, %v; want %s, not the Falcon-cosigned %s", name, fingerprint, err, edInstance.Fingerprint, falconInstance.Fingerprint)
				}
			}

			for _, tc := range []struct {
				name string
				edit func(map[string]string)
				want string
			}{
				{"a type without a cosigner", func(p map[string]string) { delete(p, hostmeta.CosignerPublicKeyParameter) }, "needs a cosigner"},
				{"an unknown type", func(p map[string]string) { p[hostmeta.CosignerKeyTypeParameter] = "aplane.witness-rsa.v1" }, "cosigner_key_type"},
				{"a Falcon key named Ed25519", func(p map[string]string) {
					p[hostmeta.CosignerPublicKeyParameter] = testCosignerFor(falconCosigner)
				}, "a aplane.witness-ed25519.v1 key is 32"},
				{"an Ed25519 key with no type", func(p map[string]string) { delete(p, hostmeta.CosignerKeyTypeParameter) }, "for a aplane.witness-ed25519.v1 key, set cosigner_key_type=aplane.witness-ed25519.v1"},
			} {
				params := maps.Clone(ed)
				tc.edit(params)
				if _, err := b.provider.ResolveInstance(params); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: %s: error = %v, want %q", name, tc.name, err, tc.want)
				}
				if err := b.provider.ValidateCreationParams(params); err == nil {
					t.Errorf("%s: %s: ValidateCreationParams() accepted it", name, tc.name)
				}
			}
		}
	}
}

// The boundary digest binds the cosigner and the rekey-to list, the two external
// authorities a review compares.
func TestBoundaryDigestBindsTheOverlays(t *testing.T) {
	provider := bases(t)[0].provider
	digest := func(params map[string]string) string {
		t.Helper()
		instance, err := provider.ResolveInstance(params)
		if err != nil {
			t.Fatal(err)
		}
		return instance.BoundaryDigest
	}
	base := request(boundary.RekeyPlusCosigned)
	otherCosigner := request(boundary.RekeyPlusCosigned)
	otherCosigner[hostmeta.CosignerPublicKeyParameter] = strings.Repeat("45", hostmeta.DefaultCosignerPublicKeySize)
	var c types.Address
	c[0] = 0x33
	otherList := request(boundary.RekeyPlusCosigned)
	otherList[boundary.ParameterRekeyTo] = c.String()
	reordered := request(boundary.RekeyPlusCosigned)
	parts := strings.Split(reordered[boundary.ParameterRekeyTo], ",")
	reordered[boundary.ParameterRekeyTo] = parts[1] + "," + parts[0]
	if digest(base) == digest(otherCosigner) || digest(base) == digest(otherList) {
		t.Fatal("the digest does not bind the cosigner and the list")
	}
	if digest(base) != digest(reordered) {
		t.Fatal("the digest depends on the list's order")
	}
	if digest(base) == digest(request(boundary.RekeyOnlyThese)) {
		t.Fatal("the digest does not bind the arrangement")
	}
}

func TestStoredFingerprintRefusesAnotherContract(t *testing.T) {
	provider := bases(t)[0].provider
	if _, err := provider.StoredFingerprint(nil, &hostmeta.Metadata{Contract: hostmeta.BoundedContract}); err == nil {
		t.Fatal("a bounded2 account resolved to a plain host arrangement")
	}
	if _, err := provider.StoredFingerprint(nil, nil); err == nil {
		t.Fatal("an account without metadata resolved to an arrangement")
	}
}

func TestHostOpcodeProfileIsSeparate(t *testing.T) {
	provider := bases(t)[0].provider
	plain, err := lsigprovider.ResolveOpcodeProfile(provider, false)
	if err != nil {
		t.Fatal(err)
	}
	bounded, err := lsigprovider.ResolveOpcodeProfile(provider, true)
	if err != nil {
		t.Fatal(err)
	}
	if plain.Default == 0 || bounded.Spend == 0 || bounded.ListedRekey == 0 || bounded.Default != 0 {
		t.Fatalf("profiles plain %+v, bounded %+v", plain, bounded)
	}
}

// The grammar fingerprints hash configuration, so a rendering change must be
// declared by a revision; these goldens make that review unavoidable. They moved
// when the framework timelock left the grammar: the fingerprint is over every
// program in order, and 147 timelock shapes are no longer among them. No
// remaining program changed. They moved again when plain hosts took Ed25519
// cosigners: 88 programs joined (4 arrangements, 84 shapes), and no existing
// one changed. They moved a third time (grammarRevision 3) when rekey-only
// cosigning joined: 88 more programs (4 arrangements, 84 shapes), and no
// existing one changed, as TestArrangementGoldens and TestBoundsFingerprintGoldens show.
func TestPlainHostGrammarGoldens(t *testing.T) {
	want := map[string]string{
		"falcon":      "1:4a3c4ac379b5ef34013081b077e13ad745f511bfcb9ee85d926f06e7a1606def",
		"ed25519":     "1:779cad46cce84d1ce1044a338e12b3adac9b07e6b7bcf43f92ff04c870fd770e",
		"slhdsa128s":  "1:92ee0d3f46b9afdf1a7420212a729ffca1650fb5984b94632e92637df4b16977",
		"leansphincs": "1:f3fda177fb8cc0d789c18c292630857f054383ede41193bfc62066bab2afc7d6",
	}
	for _, b := range bases(t) {
		if got := b.provider.GrammarFingerprint(); got != want[b.name] {
			t.Errorf("%s grammar fingerprint = %s, want %s", b.name, got, want[b.name])
		}
	}
}

// These values freeze what each plain1 arrangement renders and the provenance it
// reports. A failure is a review obligation, not a fixture to refresh: a changed
// program means arrangementRendererRevision (listRendererRevision for the
// listed-rekey path, arrangementResolverRevision for request handling) must be
// raised for the arrangements it touches; a changed fingerprint with no intended
// behavior change would give existing accounts a provenance conflict.
func TestArrangementGoldens(t *testing.T) {
	// The default cosigner's arrangements, and those without one, hash as they
	// did before accounts could take another cosigner type: their programs and
	// fingerprints must not have moved. Each other type has its own values.
	type golden struct{ programs, fingerprints string }
	want := map[string]map[string]golden{
		"falcon": {
			"": {
				programs:     "644ffc120e9210f5b20eef7c0e0d2cac450027eb4c7e9025be5cffeba16a1c82",
				fingerprints: "ad4f02137c8810182d545a18894a94ed3cae2c8ac91cff155b007553db771a03",
			},
			witness.Ed25519V1: {
				programs:     "3f96db42c2a6ce3389ec653d74b7188dd12297d4f1a63e371d8e5e5338f4ca5e",
				fingerprints: "b99583f66e0ae23af5cc3f90bc30ff7a09c90132974739302ff2f1b9fed9e0bc",
			},
			boundary.CosignerScopeRekeyOnly: {
				programs:     "baa7dbb194faa621cdae7468e56f4230c86a1a71ad88cdc5dd4586d3770c6ed0",
				fingerprints: "20cc57d34abdb6ad910be8e00018eb36995ea67ca3e331d4e73253409d846037",
			},
		},
		"ed25519": {
			"": {
				programs:     "8a7dd8014f1e120630d9c2988b7fbdd7caff757b1bda9c4da414073bbc5d15b4",
				fingerprints: "639c4c3b124117e326b9e4ca336e5eef74ec47fe4eb27d31a7ce4d70ca2bf6ad",
			},
			witness.Ed25519V1: {
				programs:     "d0a89a199b81fd0614c498713fe2eea1a7bebde66fbdc6dea0254c8790344b74",
				fingerprints: "a901515e486589e7432c6f4c083f4b9b3c5f971a025911748c137d3c3c72528c",
			},
			boundary.CosignerScopeRekeyOnly: {
				programs:     "bf4a7a7b702738338f8d74d8d872334eb4a8ee406b506e224b2a4c1353d21e51",
				fingerprints: "7c5841a351a3d7b44e47ebebffc16a746360d5e7bf2d025ed28022b8cbe74425",
			},
		},
		"leansphincs": {
			"": {
				programs:     "2d389fb486557f3cc41cdb983023f245b6f823a91137ac96586bb20200c16c43",
				fingerprints: "f53d5d71b0ab9c7bab6494fbcd5a23e54932e688e40a93a0448721b52abee958",
			},
			witness.Ed25519V1: {
				programs:     "a8f426c0163b248ad1217210f26aeec949e8a15d273d0049a8bb7c4574eb3ca3",
				fingerprints: "bb9d722c710586eff7d6dfdb1db60d89b7fac8123d0d9e8bdb314d1a104361d9",
			},
			boundary.CosignerScopeRekeyOnly: {
				programs:     "63e6662db45b8e954f96cf52c7e0e271ebd1552b56403774bc8b4ff5902a5d27",
				fingerprints: "711169025924c8abaf866dc21023a95d0954e372c1c4f9cefc0be92ab265c020",
			},
		},
		"slhdsa128s": {
			"": {
				programs:     "336c3cfc677cf216fd0b73399859eec153e54df834a792c5b0530ec41cf18d55",
				fingerprints: "177b4a0d9ba530bd8a4a189e55ac9ad967c096c242b06ebad63f34f9f07696b3",
			},
			witness.Ed25519V1: {
				programs:     "3bbb8283708c27e011e14b2c4b3c3cd6d21f44a22ea1b141465e5442ffb37613",
				fingerprints: "c55341b9a950c269e37050a796916a3bdc3ca24755b357555b66aeab5fff877a",
			},
			boundary.CosignerScopeRekeyOnly: {
				programs:     "9afb33335a633ce7518cc951a010e00e5c90161b8f5e7c48c2db312650ee561e",
				fingerprints: "ad14d7fd51e14b5abe72e6a10d6b32d6ebe3ca31b3478c383111f2789ab39cc8",
			},
		},
	}
	for _, b := range bases(t) {
		programs, fingerprints := map[string]hash.Hash{}, map[string]hash.Hash{}
		for _, arrangement := range plainhost.Arrangements() {
			set, label := "", legacyArrangement(arrangement)
			switch {
			case arrangement.CosignerScope == boundary.CosignerScopeRekeyOnly:
				set, label = boundary.CosignerScopeRekeyOnly, fmt.Sprintf("%+v", arrangement)
			case arrangement.Cosigner != "" && arrangement.Cosigner != hostmeta.DefaultCosignerComponentKeyType:
				set, label = arrangement.Cosigner, fmt.Sprintf("{Rekey:%s Cosigner:%s}", arrangement.Rekey, arrangement.Cosigner)
			}
			if programs[set] == nil {
				programs[set], fingerprints[set] = sha256.New(), sha256.New()
			}
			params := requestFor(arrangement)
			teal, err := b.provider.GenerateTEAL(b.spendingKey, withRoot(t, b.provider, params))
			if err != nil {
				t.Fatalf("%s %+v: %v", b.name, arrangement, err)
			}
			resolved, err := b.provider.ResolveInstance(params)
			if err != nil {
				t.Fatalf("%s %+v: %v", b.name, arrangement, err)
			}
			if _, err := fmt.Fprintf(programs[set], "%s\n%d\n%s\n", label, len(teal), teal); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(fingerprints[set], "%s\n%s\n%s\n", label, resolved.Fingerprint, resolved.BoundaryDigest); err != nil {
				t.Fatal(err)
			}
		}
		for set, wantSet := range want[b.name] {
			if programs[set] == nil {
				t.Errorf("%s: no arrangements for cosigner set %q", b.name, set)
				continue
			}
			got := golden{hex.EncodeToString(programs[set].Sum(nil)), hex.EncodeToString(fingerprints[set].Sum(nil))}
			if got != wantSet {
				t.Errorf("%s arrangements (cosigner set %q): programs %s, fingerprints %s; want %+v", b.name, set, got.programs, got.fingerprints, wantSet)
			}
		}
	}
}

// No parameters is the plain program; a parameter with an empty value is
// refused rather than read as absent, so a mistyped request never selects a
// weaker program.
func TestEmptyParametersAreRefused(t *testing.T) {
	provider := bases(t)[0].provider
	instance, err := provider.ResolveInstance(map[string]string{})
	if err != nil || instance.Host != nil {
		t.Fatalf("no parameters: instance = %+v, %v; want the plain program", instance, err)
	}
	if err := provider.ValidateCreationParams(map[string]string{"recipients": "X"}); err == nil {
		t.Fatal("the plain program accepted a parameter")
	}
	for _, name := range []string{boundary.ParameterRekeyTo, boundary.ParameterCosigner, hostmeta.CosignerPublicKeyParameter, boundary.ParameterRekeyAuthority} {
		named := map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyRefused, name: " "}
		if _, err := provider.ResolveInstance(named); err == nil || !strings.Contains(err.Error(), name+" is empty") {
			t.Fatalf("ResolveInstance(empty %s) error = %v", name, err)
		}
		if err := provider.ValidateCreationParams(named); err == nil {
			t.Fatalf("ValidateCreationParams accepted an empty %s", name)
		}
		if _, err := provider.GenerateTEAL(make([]byte, 32), named); err == nil {
			t.Fatalf("GenerateTEAL accepted an empty %s", name)
		}
	}
}

// Every entry point refuses a request that names only parameters no program
// reads, as validation does: deriving without validating first must not give
// the plain program, which is weaker than any account the caller meant.
func TestMisspelledParametersAreRefusedEverywhere(t *testing.T) {
	for _, b := range bases(t) {
		for _, params := range []map[string]string{{"rekey_authorty": boundary.RekeyRefused}, {"cosigner_pubkey": testCosigner}} {
			if _, err := b.provider.GenerateTEAL(b.spendingKey, params); err == nil || !strings.Contains(err.Error(), "unknown parameter") {
				t.Fatalf("%s GenerateTEAL(%v) error = %v", b.name, params, err)
			}
			if _, _, err := b.provider.DeriveLsig(t.Context(), b.spendingKey, params); err == nil {
				t.Fatalf("%s DeriveLsig(%v) accepted it", b.name, params)
			}
			if _, err := b.provider.DeriveLsigWithSalt(t.Context(), b.spendingKey, params); err == nil {
				t.Fatalf("%s DeriveLsigWithSalt(%v) accepted it", b.name, params)
			}
			if _, err := b.provider.PrepareRekeyList(testListKey, params); err == nil {
				t.Fatalf("%s PrepareRekeyList(%v) accepted it", b.name, params)
			}
			if _, err := b.provider.BuildHostMetadata(b.spendingKey, params, nil); err == nil {
				t.Fatalf("%s BuildHostMetadata(%v) accepted it", b.name, params)
			}
		}
		// No parameters is still the plain program.
		if _, err := b.provider.GenerateTEAL(b.spendingKey, nil); err != nil {
			t.Fatalf("%s plain program: %v", b.name, err)
		}
	}
}

// Building every shape costs more than a process start should, so a host builds
// them on first use, and a request without bounds doesn't need them.
func TestShapesAreBuiltOnFirstUse(t *testing.T) {
	for _, b := range bases(t) {
		if b.provider.ShapesBuiltForTest() {
			t.Fatalf("%s built its shapes at registration", b.name)
		}
		if err := b.provider.ValidateCreationParams(request(boundary.RekeyRefused)); err != nil || b.provider.ShapesBuiltForTest() {
			t.Fatalf("%s: an overlays-only check built the shapes (err %v)", b.name, err)
		}
		if b.provider.GrammarFingerprint() == "" || !b.provider.ShapesBuiltForTest() {
			t.Fatalf("%s: the grammar fingerprint did not build the shapes", b.name)
		}
	}
}
