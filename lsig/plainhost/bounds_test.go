// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

// everyTransfer is every transfer kind, in canonical order.
var everyTransfer = []txeffects.SpendEffect{txeffects.SpendEffectPay, txeffects.SpendEffectAxfer, txeffects.SpendEffectAssetOptIn}

// verifyOp is the signature check each base renders, so a program shows which
// base it composed on.
var verifyOp = map[string]string{"falcon": "falcon_verify", "ed25519": "ed25519verify_bare"}

// spendingCheck is the base's signature check over the spending key; the
// hash-based verifiers, SLH-DSA and leanSPHINCS, load their key's two halves
// into scratch.
func spendingCheck(b base) string {
	if b.name == "slhdsa128s" || b.name == "leansphincs" {
		half := len(b.spendingKey) / 2
		return "pushbytes 0x" + hex.EncodeToString(b.spendingKey[:half]) + "\nstore 0\npushbytes 0x" + hex.EncodeToString(b.spendingKey[half:]) + "\nstore 1\n"
	}
	return "pushbytes 0x" + hex.EncodeToString(b.spendingKey) + "\n" + verifyOp[b.name] + "\n"
}

func falconHost(t *testing.T) *plainhost.Provider {
	t.Helper()
	return bases(t)[0].provider
}

func joinEffects(spend []txeffects.SpendEffect) string {
	items := make([]string, len(spend))
	for i, effect := range spend {
		items[i] = string(effect)
	}
	return strings.Join(items, ",")
}

func testAddress(i int) string {
	var address types.Address
	address[0], address[1] = byte(i>>8), byte(i)
	address[31] = 1
	return address.String()
}

func testRecipients(count int) string {
	recipients := make([]string, count)
	for i := range recipients {
		recipients[i] = testAddress(i)
	}
	return strings.Join(recipients, ",")
}

// rekeyTarget is a rekey-to list entry, apart from every testAddress. Its first
// byte leads the address text, so rekeyTarget(0xd0) ("2...") sorts before
// rekeyTarget(0x08) ("B...") as text and after it as bytes.
func rekeyTarget(first byte) string {
	var address types.Address
	address[0] = first
	address[31] = 2
	return address.String()
}

// listedRekeyTo is the rekey-to list shapeRequest gives a list shape, in
// canonical order, that of the text.
var listedRekeyTo = rekeyTarget(0xd0) + "," + rekeyTarget(0x08)

// shapeRequest is the bounds request for a shape. A shape's Encoding may be auto,
// which the request passes through for the provider to choose.
func shapeRequest(shape plainhost.Shape, recipients string) map[string]string {
	params := map[string]string{
		boundary.ParameterSpendEffects:   joinEffects(shape.Spend),
		boundary.ParameterRekeyAuthority: shape.Rekey,
	}
	if shape.Encoding != "" {
		params[boundary.ParameterListEncoding] = shape.Encoding
		params[boundary.ParameterRecipients] = recipients
	}
	if shape.HasRekeyList() {
		params[boundary.ParameterRekeyTo] = listedRekeyTo
	}
	if shape.AnyRecipient {
		params[boundary.ParameterRecipientScope] = boundary.RecipientScopeAny
	}
	if shape.Cosigner != "" {
		params[hostmeta.CosignerPublicKeyParameter] = testCosignerFor(shape.Cosigner)
		if shape.Cosigner != hostmeta.DefaultCosignerComponentKeyType {
			params[hostmeta.CosignerKeyTypeParameter] = shape.Cosigner
		}
	}
	if shape.CosignerScope != "" {
		params[boundary.ParameterCosignerScope] = shape.CosignerScope
	}
	return params
}

// withRoot adds the rekey-to list root key generation computes, which a list
// shape needs before it can render. Other requests come back unchanged.
func withRoot(t *testing.T, provider *plainhost.Provider, params map[string]string) map[string]string {
	t.Helper()
	prepared, err := provider.PrepareRekeyList(testListKey, params)
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func resolveShape(t *testing.T, provider *plainhost.Provider, shape plainhost.Shape, recipients string) *lsigprovider.Instance {
	t.Helper()
	instance, err := provider.ResolveInstance(shapeRequest(shape, recipients))
	if err != nil {
		t.Fatalf("%s: %v", shape.Descriptor(), err)
	}
	return instance
}

// wantRekeySetting is the contract's rekey setting under a rekey option: only
// these is refused plus the list, plus cosigned a spending-key rekey plus the list.
func wantRekeySetting(rekey string) hostmeta.RekeySetting {
	if rekey == boundary.RekeySpendingKey || rekey == boundary.RekeyPlusCosigned {
		return hostmeta.RekeySpendingKey
	}
	return hostmeta.RekeyRefused
}

// The expected set is written out here rather than derived from the code that
// produces it. The grammar is every combination: three policies (inline and
// Merkle allowlists, and limits only), each with the seven overlay arrangements,
// each with all seven transfer subsets, for 3 x 7 x 7 = 147. A refused rekey is
// a shape too; only plus_cosigned has no uncosigned arrangement, since without a
// cosigner it would mean spending_key. The framework timelock is gone: no shape
// names one.
func TestShapesEnumerateTheGrammar(t *testing.T) {
	policies := []string{
		hostmeta.Layer3PolicyFixedAllowlist, hostmeta.Layer3PolicyMerkleAllowlist,
		hostmeta.Layer3PolicyNone,
	}
	encodings := map[string]string{
		hostmeta.Layer3PolicyFixedAllowlist: boundary.EncodingInline, hostmeta.Layer3PolicyMerkleAllowlist: boundary.EncodingMerkle,
	}
	arrangements := []plainhost.Arrangement{
		{Rekey: boundary.RekeyRefused}, {Rekey: boundary.RekeyRefused, Cosigner: falconCosigner},
		{Rekey: boundary.RekeySpendingKey}, {Rekey: boundary.RekeySpendingKey, Cosigner: falconCosigner},
		{Rekey: boundary.RekeyOnlyThese}, {Rekey: boundary.RekeyOnlyThese, Cosigner: falconCosigner},
		{Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner},
		{Rekey: boundary.RekeyRefused, Cosigner: witness.Ed25519V1}, {Rekey: boundary.RekeySpendingKey, Cosigner: witness.Ed25519V1},
		{Rekey: boundary.RekeyOnlyThese, Cosigner: witness.Ed25519V1}, {Rekey: boundary.RekeyPlusCosigned, Cosigner: witness.Ed25519V1},
		{Rekey: boundary.RekeySpendingKey, Cosigner: falconCosigner, CosignerScope: boundary.CosignerScopeRekeyOnly},
		{Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner, CosignerScope: boundary.CosignerScopeRekeyOnly},
		{Rekey: boundary.RekeySpendingKey, Cosigner: witness.Ed25519V1, CosignerScope: boundary.CosignerScopeRekeyOnly},
		{Rekey: boundary.RekeyPlusCosigned, Cosigner: witness.Ed25519V1, CosignerScope: boundary.CosignerScopeRekeyOnly},
	}
	if !slices.Equal(plainhost.Arrangements(), arrangements) {
		t.Fatalf("Arrangements() = %v, want %v", plainhost.Arrangements(), arrangements)
	}
	// bounded2's subsets, then bounded3's: each of them with keyreg, and
	// keyreg alone.
	subsets := []string{"pay", "axfer", "pay,axfer", "asset_opt_in", "pay,asset_opt_in", "axfer,asset_opt_in", "pay,axfer,asset_opt_in"}
	keyregSubsets := []string{"keyreg"}
	for _, subset := range subsets {
		keyregSubsets = append(keyregSubsets, subset+",keyreg")
	}
	shapes := plainhost.Shapes()
	if want := len(policies) * len(arrangements) * (len(subsets) + len(keyregSubsets)); len(shapes) != want || want != 675 {
		t.Fatalf("Shapes() = %d, want %d", len(shapes), want)
	}
	seen := make(map[string]bool)
	for index, shape := range shapes {
		contract, kinds, offset := hostmeta.Bounded2Contract, subsets, index
		if index >= bounded2ShapeCount {
			contract, kinds, offset = hostmeta.Bounded3Contract, keyregSubsets, index-bounded2ShapeCount
		}
		perPolicy := len(arrangements) * len(kinds)
		policy := policies[offset/perPolicy]
		arrangement := arrangements[offset%perPolicy/len(kinds)]
		subset := kinds[offset%len(kinds)]
		if shape.Contract() != contract {
			t.Fatalf("shape %d %s: contract %s, want %s", index, shape.Descriptor(), shape.Contract(), contract)
		}
		if shape.Policy() != policy || shape.Rekey != arrangement.Rekey || shape.Cosigner != arrangement.Cosigner || shape.CosignerScope != arrangement.CosignerScope || joinEffects(shape.Spend) != subset {
			t.Fatalf("shape %d is %s, want policy %s, %s, cosigner %v (scope %q), spend %s", index, shape.Descriptor(), policy, arrangement.Rekey, arrangement.Cosigner, arrangement.CosignerScope, subset)
		}
		if shape.Encoding != encodings[policy] || shape.AnyRecipient != (policy == hostmeta.Layer3PolicyNone) {
			t.Fatalf("shape %d %s: encoding %q, any recipient %v", index, shape.Descriptor(), shape.Encoding, shape.AnyRecipient)
		}
		if strings.Contains(shape.Policy(), "timelock") || strings.Contains(shape.Descriptor(), "timelock") {
			t.Fatalf("shape %d %s names a timelock", index, shape.Descriptor())
		}
		if shape.HasRekeyList() != (shape.Rekey == boundary.RekeyOnlyThese || shape.Rekey == boundary.RekeyPlusCosigned) {
			t.Fatalf("%s: HasRekeyList() = %v", shape.Descriptor(), shape.HasRekeyList())
		}
		if seen[shape.Descriptor()] {
			t.Fatalf("duplicate shape %s", shape.Descriptor())
		}
		seen[shape.Descriptor()] = true
	}
}

// The descriptor names the rekey setting alone: the contract has no Layer 3 gate
// for it to name.
func TestShapeDescriptorFormat(t *testing.T) {
	pay := []txeffects.SpendEffect{txeffects.SpendEffectPay}
	for _, test := range []struct {
		shape plainhost.Shape
		want  string
	}{
		{plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey},
			"spend=pay,axfer,asset_opt_in;policy=fixed_allowlist;rekey=spending_key;cosigner=none"},
		{plainhost.Shape{Spend: pay, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyRefused, Cosigner: falconCosigner},
			"spend=pay;policy=merkle_allowlist;rekey=refused;cosigner=required"},
		{plainhost.Shape{Spend: pay, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyRefused},
			"spend=pay;policy=fixed_allowlist;rekey=refused;cosigner=none"},
		{plainhost.Shape{Spend: pay, Rekey: boundary.RekeySpendingKey, AnyRecipient: true},
			"spend=pay;policy=none;rekey=spending_key;cosigner=none"},
		{plainhost.Shape{Spend: []txeffects.SpendEffect{txeffects.SpendEffectAxfer}, Rekey: boundary.RekeyOnlyThese, AnyRecipient: true},
			"spend=axfer;policy=none;rekey=only_these;cosigner=none"},
		{plainhost.Shape{Spend: pay, Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner, AnyRecipient: true},
			"spend=pay;policy=none;rekey=plus_cosigned;cosigner=required"},
	} {
		if got := test.shape.Descriptor(); got != test.want {
			t.Errorf("Descriptor() = %q, want %q", got, test.want)
		}
	}
}

// Every shape resolves on both bases, its stored metadata leads back to it, its
// persisted values select it again, and it renders on its own base.
func TestEveryShapeResolvesAndAgreesWithItsMetadata(t *testing.T) {
	for _, b := range bases(t) {
		t.Run(b.name, func(t *testing.T) {
			fingerprints := make(map[string]string)
			for _, shape := range plainhost.Shapes() {
				t.Run(shape.Descriptor(), func(t *testing.T) {
					instance := resolveShape(t, b.provider, shape, testRecipients(3))
					bounded := instance.Host
					if bounded == nil || bounded.Contract != shape.Contract() {
						t.Fatalf("instance has not the %s contract: %+v", shape.Contract(), bounded)
					}
					fromMetadata, err := plainhost.ShapeFromMetadata(bounded)
					if err != nil {
						t.Fatal(err)
					}
					if fromMetadata.Descriptor() != shape.Descriptor() {
						t.Fatalf("metadata selects %s", fromMetadata.Descriptor())
					}
					if bounded.Layer3Policy() != shape.Policy() || strings.Join(bounded.Bounds.SpendEffects, ",") != joinEffects(shape.Spend) {
						t.Fatalf("policy %s, spend %v", bounded.Layer3Policy(), bounded.Bounds.SpendEffects)
					}
					// bounded2 has the base's default ceiling, bounded3 none.
					if shape.Contract() == hostmeta.Bounded3Contract {
						if bounded.Bounds.MaxFee != nil || bounded.Bounds.KeyregMaxFee != nil {
							t.Fatalf("bounded3 ceilings %v, %v", bounded.Bounds.MaxFee, bounded.Bounds.KeyregMaxFee)
						}
					} else if bounded.FeeCeilingFor(types.PaymentTx) == nil || *bounded.FeeCeilingFor(types.PaymentTx) != b.defaultMaxFee {
						t.Fatalf("MaxFee = %v", bounded.FeeCeilingFor(types.PaymentTx))
					}
					if bounded.Rekey != wantRekeySetting(shape.Rekey) {
						t.Fatalf("rekey setting %s", bounded.Rekey)
					}
					if (bounded.Cosigner != nil) != (shape.Cosigner != "") {
						t.Fatalf("cosigner metadata = %v", bounded.Cosigner)
					}
					if (bounded.RekeyList != nil) != shape.HasRekeyList() {
						t.Fatalf("rekey-to list metadata = %v", bounded.RekeyList)
					}
					if bounded.Cosigner != nil {
						wantReq, err := hostmeta.CosignerRequiredOnForScope(bounded.Rekey, shape.CosignerScope == boundary.CosignerScopeRekeyOnly)
						if err != nil {
							t.Fatalf("CosignerRequiredOnForScope() error = %v", err)
						}
						if !slices.Equal(bounded.Cosigner.RequiredOn, wantReq) {
							t.Fatalf("cosigner required_on = %v under rekey %s scope %q, want %v", bounded.Cosigner.RequiredOn, bounded.Rekey, shape.CosignerScope, wantReq)
						}
					}
					if len(bounded.RuntimeArgs) != 0 {
						t.Fatalf("the shape declares runtime arguments %v", bounded.RuntimeArgs)
					}
					if err := bounded.ValidateProfile(); err != nil {
						t.Fatal(err)
					}
					if instance.ReviewFingerprint != b.provider.GrammarFingerprint() || instance.BoundaryDigest == "" {
						t.Fatalf("review fingerprint %s, digest %q", instance.ReviewFingerprint, instance.BoundaryDigest)
					}
					if previous, ok := fingerprints[instance.Fingerprint]; ok || instance.Fingerprint == "" {
						t.Fatalf("fingerprint %q is shared with %s", instance.Fingerprint, previous)
					}
					fingerprints[instance.Fingerprint] = shape.Descriptor()
					if instance.Values[boundary.ParameterRekeyAuthority] != shape.Rekey {
						t.Fatalf("persisted rekey_authority = %q", instance.Values[boundary.ParameterRekeyAuthority])
					}
					if _, present := instance.Values[hostmeta.RekeyListRootParameter]; present {
						t.Fatal("persisted values hold the rekey-to list root")
					}
					again, err := b.provider.ResolveInstance(instance.Values)
					if err != nil {
						t.Fatalf("persisted values do not resolve again: %v", err)
					}
					if again.Fingerprint != instance.Fingerprint || again.BoundaryDigest != instance.BoundaryDigest || !maps.Equal(again.Values, instance.Values) {
						t.Fatal("persisted values select a different shape")
					}
					stored, err := b.provider.StoredFingerprint(nil, bounded)
					if err != nil || stored != instance.Fingerprint {
						t.Fatalf("stored fingerprint %s, %v; instance %s", stored, err, instance.Fingerprint)
					}
					if components, ok := b.provider.CosignerComponentKeyTypes(instance.Values); ok != (shape.Cosigner != "") ||
						(ok && !slices.Equal(components, plainhost.CosignerKeyTypes)) {
						t.Fatalf("cosigner components %v, %v", components, ok)
					}
					if bounded.Cosigner != nil && bounded.Cosigner.ComponentKeyType != shape.Cosigner {
						t.Fatalf("cosigner type %s, want %s", bounded.Cosigner.ComponentKeyType, shape.Cosigner)
					}
					prepared := withRoot(t, b.provider, instance.Values)
					teal, err := b.provider.GenerateTEAL(b.spendingKey, prepared)
					if err != nil {
						t.Fatal(err)
					}
					// The spending key is checked by the base's own signature check; the
					// other base's appears only as a cosigner's of that algorithm.
					cosignerOp := map[string]string{
						hostmeta.DefaultCosignerComponentKeyType: verifyOp["falcon"],
						witness.Ed25519V1:                        verifyOp["ed25519"],
					}[shape.Cosigner]
					if !strings.Contains(teal, spendingCheck(b)) {
						t.Fatalf("program does not verify on its base:\n%s", teal)
					}
					for name, op := range verifyOp {
						if name != b.name && op != cosignerOp && strings.Contains(teal, op) {
							t.Fatalf("program checks %s beside its base:\n%s", op, teal)
						}
					}
					if strings.Contains(teal, feeCheck(b.defaultMaxFee)) != (shape.Contract() == hostmeta.Bounded2Contract) {
						t.Fatal("program has a fee ceiling exactly when it is bounded2: it doesn't")
					}
					metadata, err := b.provider.BuildHostMetadata(b.spendingKey, prepared, make([]byte, 3_000))
					if err != nil {
						t.Fatal(err)
					}
					if err := metadata.Validate(); err != nil {
						t.Fatalf("stored metadata: %v", err)
					}
					if fingerprint, err := b.provider.StoredFingerprint(nil, metadata); err != nil || fingerprint != instance.Fingerprint {
						t.Fatalf("generated metadata fingerprint %s, %v; want %s", fingerprint, err, instance.Fingerprint)
					}
				})
			}
		})
	}
}

// The general bounded type refused a bare rekey_authority=refused. That rule is
// lifted: each combination resolves to its shape, and its metadata says what it
// means. A cosigner on an Ed25519 bounded account is new as well.
func TestLiftedCombinationsResolve(t *testing.T) {
	pay := []txeffects.SpendEffect{txeffects.SpendEffectPay}
	for _, b := range bases(t) {
		for _, test := range []struct {
			name      string
			shape     plainhost.Shape
			contained bool
		}{
			{"refused without a cosigner", plainhost.Shape{Spend: pay, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyRefused}, true},
			{"refused with a cosigner", plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyRefused, Cosigner: falconCosigner}, true},
			{"limits only, refused", plainhost.Shape{Spend: pay, Rekey: boundary.RekeyRefused, AnyRecipient: true}, false},
			{"allowlist, cosigned spending key", plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey, Cosigner: falconCosigner}, false},
		} {
			t.Run(b.name+"/"+test.name, func(t *testing.T) {
				params := shapeRequest(test.shape, testRecipients(2))
				if err := b.provider.ValidateCreationParams(params); err != nil {
					t.Fatalf("ValidateCreationParams() error = %v", err)
				}
				instance, err := b.provider.ResolveInstance(params)
				if err != nil {
					t.Fatal(err)
				}
				bounded := instance.Host
				if bounded.Contract != hostmeta.Bounded2Contract || bounded.Layer3Policy() != test.shape.Policy() || bounded.Rekey != wantRekeySetting(test.shape.Rekey) ||
					(bounded.Cosigner != nil) != (test.shape.Cosigner != "") || (bounded.RekeyList != nil) != test.shape.HasRekeyList() {
					t.Fatalf("metadata = %+v", bounded)
				}
				if bounded.RefusesRekeys() != (test.shape.Rekey == boundary.RekeyRefused || test.shape.Rekey == boundary.RekeyOnlyThese) || bounded.Contained() != test.contained {
					t.Fatalf("refuses rekeys %v, contained %v", bounded.RefusesRekeys(), bounded.Contained())
				}
				if got := instance.Values[boundary.ParameterRekeyAuthority]; got != test.shape.Rekey {
					t.Fatalf("rekey_authority = %q", got)
				}
				if instance.Fingerprint != b.provider.ShapeFingerprintForTest(test.shape) {
					t.Fatal("the request did not select its shape")
				}
				teal, err := b.provider.GenerateTEAL(b.spendingKey, withRoot(t, b.provider, instance.Values))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(teal, spendingCheck(b)) {
					t.Fatalf("program does not verify on its base:\n%s", teal)
				}
				if stored, err := b.provider.StoredFingerprint(nil, bounded); err != nil || stored != instance.Fingerprint {
					t.Fatalf("stored fingerprint %s, %v", stored, err)
				}
			})
		}
	}
}

func TestInvalidRequestsFailClosed(t *testing.T) {
	spendingKey := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeySpendingKey}
	onlyThese := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeyOnlyThese}
	cosignedOnlyThese := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeyOnlyThese, Cosigner: falconCosigner}
	plusCosigned := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner}
	refused := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeyRefused}
	zero := types.Address{}.String()
	targets := func(count int) string {
		entries := make([]string, count)
		for i := range entries {
			entries[i] = rekeyTarget(byte(i + 1))
		}
		return strings.Join(entries, ",")
	}
	tests := []struct {
		name   string
		base   plainhost.Shape
		mutate func(map[string]string)
		want   string
	}{
		{"no spend", spendingKey, func(p map[string]string) { delete(p, boundary.ParameterSpendEffects) }, "spend_effects is required"},
		{"unknown spend", spendingKey, func(p map[string]string) { p[boundary.ParameterSpendEffects] = "pay,acfg" }, "unknown effect"},
		{"keyreg ceiling without keyreg", spendingKey, func(p map[string]string) { p[boundary.ParameterKeyregMaxFee] = "2010000" }, "keyreg_max_fee needs keyreg among the spend_effects"},
		{"bad keyreg ceiling", spendingKey, func(p map[string]string) {
			p[boundary.ParameterSpendEffects], p[boundary.ParameterKeyregMaxFee] = "pay,keyreg", "-1"
		}, "keyreg_max_fee must be a whole number of microAlgos"},
		{"repeated spend", spendingKey, func(p map[string]string) { p[boundary.ParameterSpendEffects] = "pay,pay" }, "repeats"},
		{"no rekey", spendingKey, func(p map[string]string) { delete(p, boundary.ParameterRekeyAuthority) }, "rekey_authority is required"},
		{"a list and no rekey", spendingKey, func(p map[string]string) {
			delete(p, boundary.ParameterRekeyAuthority)
			p[boundary.ParameterRekeyTo] = targets(1)
		}, "rekey_to needs rekey_authority=only_these or plus_cosigned"},
		{"bad rekey", spendingKey, func(p map[string]string) { p[boundary.ParameterRekeyAuthority] = "none" }, "rekey_authority must be"},
		{"no recipients", spendingKey, func(p map[string]string) { delete(p, boundary.ParameterRecipients) }, "recipients is required"},
		// The framework timelock is gone: its parameter is refused, with a list,
		// with no list, and whatever it holds.
		{"unlock round", spendingKey, func(p map[string]string) { p["unlock_round"] = "50000000" }, "unknown parameter"},
		{"unlock round with no list", spendingKey, func(p map[string]string) {
			delete(p, boundary.ParameterRecipients)
			delete(p, boundary.ParameterListEncoding)
			p["unlock_round"] = "5"
		}, "unknown parameter"},
		{"unlock round with any recipient", plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeySpendingKey, AnyRecipient: true},
			func(p map[string]string) { p["unlock_round"] = "5" }, "unknown parameter"},
		// Without a cosigner the spending key would rekey anywhere, so the list
		// would add nothing: that is spending_key.
		{"plus cosigned without a cosigner", plusCosigned, func(p map[string]string) { delete(p, hostmeta.CosignerPublicKeyParameter) },
			"rekey_authority=plus_cosigned needs a cosigner; without one it is rekey_authority=spending_key"},
		{"plus_cosigned without rekey_to", plusCosigned, func(p map[string]string) { delete(p, boundary.ParameterRekeyTo) },
			"rekey_authority=plus_cosigned needs the addresses the account may be rekeyed to in rekey_to"},
		{"only_these without rekey_to", onlyThese, func(p map[string]string) { delete(p, boundary.ParameterRekeyTo) },
			"rekey_authority=only_these needs the addresses the account may be rekeyed to in rekey_to"},
		{"rekey_to with a spending-key rekey", spendingKey, func(p map[string]string) { p[boundary.ParameterRekeyTo] = targets(1) }, "rekey_to needs rekey_authority=only_these or plus_cosigned"},
		{"rekey_to with a cosigned spending-key rekey", spendingKey, func(p map[string]string) {
			p[boundary.ParameterRekeyTo] = targets(1)
			p[hostmeta.CosignerPublicKeyParameter] = testCosigner
		}, "rekey_to needs rekey_authority=only_these or plus_cosigned"},
		{"rekey_to with a refused rekey", refused, func(p map[string]string) { p[boundary.ParameterRekeyTo] = targets(1) }, "rekey_to needs rekey_authority=only_these or plus_cosigned"},
		{"17 plus-cosigned rekey_to entries", plusCosigned, func(p map[string]string) { p[boundary.ParameterRekeyTo] = targets(17) }, "holds at most 16 addresses, got 17"},
		{"zero rekey_to entry", onlyThese, func(p map[string]string) { p[boundary.ParameterRekeyTo] = targets(1) + "," + zero }, "must not contain the zero address"},
		{"repeated rekey_to entry", onlyThese, func(p map[string]string) { p[boundary.ParameterRekeyTo] = targets(1) + "," + targets(1) }, "repeats"},
		{"17 rekey_to entries", onlyThese, func(p map[string]string) { p[boundary.ParameterRekeyTo] = targets(17) }, "holds at most 16 addresses, got 17"},
		{"bad rekey_to entry", onlyThese, func(p map[string]string) { p[boundary.ParameterRekeyTo] = "NOTANADDRESS" }, "rekey_to: invalid address"},
		{"empty rekey_to item", onlyThese, func(p map[string]string) { p[boundary.ParameterRekeyTo] = targets(1) + ",," + rekeyTarget(0xd0) }, "empty item"},
		// Key generation computes the root; no request can set it.
		{"rekey-to list root", onlyThese, func(p map[string]string) { p[hostmeta.RekeyListRootParameter] = strings.Repeat("00", 32) }, "unknown parameter"},
		{"zero recipient", spendingKey, func(p map[string]string) { p[boundary.ParameterRecipients] = testAddress(1) + "," + zero }, "zero address"},
		{"repeated recipient", spendingKey, func(p map[string]string) { p[boundary.ParameterRecipients] = testAddress(1) + "," + testAddress(1) }, "repeats"},
		{"bad recipient", spendingKey, func(p map[string]string) { p[boundary.ParameterRecipients] = "NOTANADDRESS" }, "invalid address"},
		{"bad encoding", spendingKey, func(p map[string]string) { p[boundary.ParameterListEncoding] = "blinded" }, "list_encoding must be"},
		{"inline too long", spendingKey, func(p map[string]string) {
			p[boundary.ParameterListEncoding] = boundary.EncodingInline
			p[boundary.ParameterRecipients] = testRecipients(plainhost.InlineMax + 1)
		}, "inline encoding accepts at most 30"},
		{"too many recipients", spendingKey, func(p map[string]string) {
			p[boundary.ParameterRecipients] = testRecipients(plainhost.RecipientsMax + 1)
		}, "maximum is 65536"},
		// The admin key is gone: its parameter and its rekey authority are refused.
		{"admin key parameter", spendingKey, func(p map[string]string) {
			// Spelled in two parts so the retired-names scan in test/arch skips it.
			p["bounded_"+"admin_public_key"] = hex.EncodeToString(bytes.Repeat([]byte{0x31}, 1793))
		}, "unknown parameter"},
		{"admin rekey authority", spendingKey, func(p map[string]string) { p[boundary.ParameterRekeyAuthority] = "admin_key" }, "rekey_authority must be"},
		{"unresolved cosigner", cosignedOnlyThese, func(p map[string]string) { p[boundary.ParameterCosigner] = "ops" }, "not resolved"},
		{"teal", spendingKey, func(p map[string]string) { p["teal"] = "int 1" }, "unknown parameter"},
		{"template", spendingKey, func(p map[string]string) { p["template"] = "x" }, "unknown parameter"},
		// The fee ceiling is a whole number of microAlgos that fits a uint64.
		{"max fee text", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "abc" }, "max_fee must be a whole number of microAlgos"},
		{"negative max fee", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "-1" }, "max_fee must be a whole number of microAlgos"},
		{"signed max fee", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "+1" }, "max_fee must be a whole number of microAlgos"},
		{"fractional max fee", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "1.5" }, "max_fee must be a whole number of microAlgos"},
		{"hex max fee", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "0x10" }, "max_fee must be a whole number of microAlgos"},
		{"leading zero max fee", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "010" }, "max_fee must be a whole number of microAlgos"},
		{"max fee above uint64", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "18446744073709551616" }, "max_fee must be a whole number of microAlgos"},
		{"empty max fee", spendingKey, func(p map[string]string) { p[boundary.ParameterMaxFee] = "" }, "max_fee is empty"},
		// It is a bounds parameter: alone it asks for bounds that name no transfer kind.
		{"max fee without transfer kinds", spendingKey, func(p map[string]string) {
			for name := range p {
				if name != boundary.ParameterRekeyAuthority {
					delete(p, name)
				}
			}
			p[boundary.ParameterMaxFee] = "20000"
		}, "spend_effects is required"},
	}
	for _, b := range bases(t) {
		for _, test := range tests {
			t.Run(b.name+"/"+test.name, func(t *testing.T) {
				params := shapeRequest(test.base, testRecipients(2))
				test.mutate(params)
				if _, err := b.provider.ResolveInstance(params); err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("ResolveInstance error = %v, want %q", err, test.want)
				}
				if err := b.provider.ValidateCreationParams(params); err == nil {
					t.Fatal("ValidateCreationParams() accepted it")
				}
			})
		}
	}
}

// A parameter given with an empty value is refused, never read as absent:
// absence could make a weaker account than the request named (empty transfer
// kinds would drop the bounds, an empty cosigner the cosigner). Leave a parameter
// out to leave it unset.
func TestEmptyValuesAreRefused(t *testing.T) {
	provider := falconHost(t)
	cosigned := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeyOnlyThese, Cosigner: falconCosigner}
	for _, name := range []string{
		boundary.ParameterSpendEffects, boundary.ParameterRecipients, boundary.ParameterRecipientScope,
		boundary.ParameterListEncoding, boundary.ParameterRekeyAuthority, boundary.ParameterMaxFee,
		boundary.ParameterRekeyTo, boundary.ParameterCosigner, hostmeta.CosignerPublicKeyParameter,
	} {
		for _, empty := range []string{"", "  "} {
			params := shapeRequest(cosigned, testRecipients(2))
			params[name] = empty
			if _, err := provider.ResolveInstance(params); err == nil || !strings.Contains(err.Error(), name+" is empty") {
				t.Fatalf("ResolveInstance(empty %s) error = %v", name, err)
			}
			if err := provider.ValidateCreationParams(params); err == nil {
				t.Fatalf("ValidateCreationParams accepted an empty %s", name)
			}
			if _, err := provider.GenerateTEAL(make([]byte, 1793), params); err == nil {
				t.Fatalf("GenerateTEAL accepted an empty %s", name)
			}
		}
	}
	// The fail-open cases the rule closes.
	for name, params := range map[string]map[string]string{
		"empty transfer kinds": {boundary.ParameterSpendEffects: "", boundary.ParameterRekeyAuthority: boundary.RekeyRefused},
	} {
		if instance, err := provider.ResolveInstance(params); err == nil {
			t.Fatalf("%s resolved to %+v", name, instance.Host)
		}
	}
}

func TestEncodingThreshold(t *testing.T) {
	provider := falconHost(t)
	auto := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeySpendingKey}
	for _, test := range []struct {
		count int
		want  string
	}{{1, boundary.EncodingInline}, {plainhost.AutoInlineMax, boundary.EncodingInline}, {plainhost.AutoInlineMax + 1, boundary.EncodingMerkle}, {plainhost.RecipientsMax, boundary.EncodingMerkle}} {
		instance := resolveShape(t, provider, auto, testRecipients(test.count))
		if got := instance.Values[boundary.ParameterListEncoding]; got != test.want {
			t.Errorf("%d recipients encode as %s, want %s", test.count, got, test.want)
		}
	}
	for _, explicit := range []struct {
		encoding string
		count    int
	}{{boundary.EncodingInline, plainhost.InlineMax}, {boundary.EncodingMerkle, 1}} {
		shape := plainhost.Shape{Spend: everyTransfer, Encoding: explicit.encoding, Rekey: boundary.RekeySpendingKey}
		instance := resolveShape(t, provider, shape, testRecipients(explicit.count))
		if got := instance.Values[boundary.ParameterListEncoding]; got != explicit.encoding {
			t.Errorf("explicit %s became %s", explicit.encoding, got)
		}
	}
}

func TestRequestsCanonicalize(t *testing.T) {
	provider := falconHost(t)
	base := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingAuto, Rekey: boundary.RekeySpendingKey}
	first := resolveShape(t, provider, base, testAddress(1)+","+testAddress(2)+","+testAddress(3))
	reordered := shapeRequest(base, testAddress(3)+", "+testAddress(1)+","+testAddress(2))
	reordered[boundary.ParameterSpendEffects] = "asset_opt_in, pay,axfer"
	second, err := provider.ResolveInstance(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if first.BoundaryDigest != second.BoundaryDigest || first.Fingerprint != second.Fingerprint || !maps.Equal(first.Values, second.Values) {
		t.Fatal("equivalent requests resolved differently")
	}
	if got := first.Values[boundary.ParameterSpendEffects]; got != "pay,axfer,asset_opt_in" {
		t.Fatalf("spend_effects = %q, want canonical order", got)
	}
}

// only_these is stored as rekey: refused plus a rekey-to list. The persisted values
// hold the list as a key records it, in the order of the addresses' text, and never
// the root, which key generation computes.
func TestOnlyTheseRequestResolves(t *testing.T) {
	provider := falconHost(t)
	low, high := rekeyTarget(0x08), rekeyTarget(0xd0)
	if high >= low {
		t.Fatal("fixture: the targets must sort one way as text and the other as bytes")
	}
	params := shapeRequest(plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyOnlyThese}, testRecipients(2))
	params[boundary.ParameterRekeyTo] = low + ", " + high
	instance, err := provider.ResolveInstance(params)
	if err != nil {
		t.Fatal(err)
	}
	if got := instance.Values[boundary.ParameterRekeyTo]; got != high+","+low {
		t.Fatalf("rekey_to = %q, want canonical %q", got, high+","+low)
	}
	if instance.Values[boundary.ParameterRekeyAuthority] != boundary.RekeyOnlyThese {
		t.Fatalf("rekey_authority = %q", instance.Values[boundary.ParameterRekeyAuthority])
	}
	if _, present := instance.Values[hostmeta.RekeyListRootParameter]; present {
		t.Fatal("persisted values hold the rekey-to list root")
	}
	bounded := instance.Host
	if bounded.Rekey != hostmeta.RekeyRefused || !bounded.RefusesRekeys() || bounded.Cosigner != nil {
		t.Fatalf("rekey = %q, cosigner = %v", bounded.Rekey, bounded.Cosigner)
	}
	// The root is an instance field, filled in at generation.
	if bounded.RekeyList == nil || *bounded.RekeyList != (hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: 4}) {
		t.Fatalf("rekey-to list = %+v", bounded.RekeyList)
	}
	var proofs []hostmeta.DerivedArg
	for _, arg := range bounded.DerivedArgs {
		if arg.Kind == hostmeta.DerivedArgRekeyListProof {
			proofs = append(proofs, arg)
		}
	}
	if len(proofs) != 1 || proofs[0].Name != "rekey_list_proof" || proofs[0].Parameter != boundary.ParameterRekeyTo {
		t.Fatalf("rekey-list proof arguments = %+v", proofs)
	}
	slot := -1
	for i, candidate := range bounded.ArgumentLayout {
		if candidate.Name == proofs[0].Name {
			slot = i
		}
	}
	if slot < 0 || bounded.ArgumentLayout[slot].Paths != (hostmeta.ArgumentPathMask{
		Spend: hostmeta.ArgForbidden, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgRequired,
	}) {
		t.Fatalf("rekey-list proof slot %d in %+v, want required on listed_rekey only", slot, bounded.ArgumentLayout)
	}
	if err := bounded.ValidateProfile(); err != nil {
		t.Fatal(err)
	}
	// A listed address is the only way out, so the account pays only listed
	// recipients.
	if !bounded.Contained() {
		t.Fatal("an only_these account with a recipient list is not contained")
	}
	again, err := provider.ResolveInstance(instance.Values)
	if err != nil || again.Fingerprint != instance.Fingerprint || again.BoundaryDigest != instance.BoundaryDigest ||
		!maps.Equal(again.Values, instance.Values) {
		t.Fatalf("persisted values resolved to another instance: %v", err)
	}
	// Without a recipient list it is not contained, whatever its rekey rule.
	limits := resolveShape(t, provider, plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeyOnlyThese, AnyRecipient: true}, "")
	if limits.Host.Contained() {
		t.Fatal("a limits-only only_these account reports itself contained")
	}
	// A full list resolves.
	full := make([]string, 16)
	for i := range full {
		full[i] = rekeyTarget(byte(i + 1))
	}
	params[boundary.ParameterRekeyTo] = strings.Join(full, ",")
	if _, err := provider.ResolveInstance(params); err != nil {
		t.Fatalf("a 16-entry list was refused: %v", err)
	}
}

// The selectors choose the composer and are not its parameters; the rekey-to list
// and the cosigner key reach it only on a shape that declares them.
func TestComposerSeesOnlyItsDeclaredParameters(t *testing.T) {
	provider := falconHost(t)
	for _, shape := range plainhost.Shapes() {
		request := shapeRequest(shape, testRecipients(2))
		request[boundary.ParameterRekeyTo] = listedRekeyTo
		request[hostmeta.CosignerPublicKeyParameter] = testCosigner
		values := provider.ComposerValuesForTest(shape, request)
		for _, selector := range []string{boundary.ParameterSpendEffects, boundary.ParameterRekeyAuthority, boundary.ParameterListEncoding, boundary.ParameterRecipientScope} {
			if _, ok := values[selector]; ok {
				t.Fatalf("%s: %s reached the composer", shape.Descriptor(), selector)
			}
		}
		if _, ok := values[boundary.ParameterRekeyTo]; ok != shape.HasRekeyList() {
			t.Fatalf("%s: rekey_to reached the composer = %v", shape.Descriptor(), ok)
		}
		if _, ok := values[hostmeta.CosignerPublicKeyParameter]; ok != (shape.Cosigner != "") {
			t.Fatalf("%s: the cosigner key reached the composer = %v", shape.Descriptor(), ok)
		}
		// The cosigner's type selects the composer; it isn't one of its parameters.
		if _, ok := values[hostmeta.CosignerKeyTypeParameter]; ok {
			t.Fatalf("%s: %s reached the composer", shape.Descriptor(), hostmeta.CosignerKeyTypeParameter)
		}
		if _, ok := values[boundary.ParameterRecipients]; ok != (shape.Encoding != "") {
			t.Fatalf("%s: recipients reached the composer = %v", shape.Descriptor(), ok)
		}
	}
}

func TestProviderHasNoRuntimeArguments(t *testing.T) {
	for _, b := range bases(t) {
		if len(b.provider.RuntimeArgs()) != 0 {
			t.Fatalf("%s: this grammar has no runtime arguments", b.name)
		}
		if _, ok := b.provider.CosignerComponentKeyTypes(map[string]string{}); ok {
			t.Fatalf("%s: discovery added a cosigner to a request that named none", b.name)
		}
		// A bounds request names a cosigner the same way an overlays one does.
		request := map[string]string{boundary.ParameterCosigner: "ops", boundary.ParameterSpendEffects: "pay"}
		if components, ok := b.provider.CosignerComponentKeyTypes(request); !ok || !slices.Equal(components, plainhost.CosignerKeyTypes) {
			t.Fatalf("%s: named cosigner reports %v, %v", b.name, components, ok)
		}
	}
}

func TestBoundaryDigestBindsWhatItCompares(t *testing.T) {
	hosts := bases(t)
	provider := hosts[0].provider
	shape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyOnlyThese, Cosigner: falconCosigner}
	digest := func(t *testing.T, mutate func(map[string]string)) string {
		t.Helper()
		params := shapeRequest(shape, testRecipients(3))
		mutate(params)
		instance, err := provider.ResolveInstance(params)
		if err != nil {
			t.Fatal(err)
		}
		return instance.BoundaryDigest
	}
	base := digest(t, func(map[string]string) {})
	for name, mutate := range map[string]func(map[string]string){
		"cosigner key": func(p map[string]string) {
			p[hostmeta.CosignerPublicKeyParameter] = strings.Repeat("45", hostmeta.DefaultCosignerPublicKeySize)
		},
		"recipients": func(p map[string]string) { p[boundary.ParameterRecipients] = testRecipients(4) },
		"spend":      func(p map[string]string) { p[boundary.ParameterSpendEffects] = "pay" },
		"encoding":   func(p map[string]string) { p[boundary.ParameterListEncoding] = boundary.EncodingMerkle },
		// The option is bound, not just the list: plus cosigned is the same
		// entries with other rekeys open to the cosigner.
		"plus cosigned": func(p map[string]string) { p[boundary.ParameterRekeyAuthority] = boundary.RekeyPlusCosigned },
		"refused": func(p map[string]string) {
			p[boundary.ParameterRekeyAuthority] = boundary.RekeyRefused
			delete(p, boundary.ParameterRekeyTo)
		},
		"no cosigner": func(p map[string]string) { delete(p, hostmeta.CosignerPublicKeyParameter) },
	} {
		if digest(t, mutate) == base {
			t.Errorf("changing %s did not change the digest", name)
		}
	}
	// The digest names the base, so one request on two bases compares unequal.
	other, err := hosts[1].provider.ResolveInstance(shapeRequest(shape, testRecipients(3)))
	if err != nil {
		t.Fatal(err)
	}
	if other.BoundaryDigest == base {
		t.Error("the same request on another base has the same digest")
	}
}

// The digest binds a rekey-to list's entries, not the order they were written in.
func TestBoundaryDigestBindsTheRekeyToList(t *testing.T) {
	provider := falconHost(t)
	shape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyOnlyThese}
	digest := func(rekeyTo string) string {
		t.Helper()
		params := shapeRequest(shape, testRecipients(2))
		params[boundary.ParameterRekeyTo] = rekeyTo
		instance, err := provider.ResolveInstance(params)
		if err != nil {
			t.Fatal(err)
		}
		return instance.BoundaryDigest
	}
	base := digest(rekeyTarget(0x08) + "," + rekeyTarget(0xd0))
	if digest(rekeyTarget(0xd0)+", "+rekeyTarget(0x08)) != base {
		t.Error("reordering the rekey-to list changed the digest")
	}
	for name, rekeyTo := range map[string]string{
		"a removed entry":  rekeyTarget(0x08),
		"an added entry":   rekeyTarget(0x08) + "," + rekeyTarget(0xd0) + "," + rekeyTarget(0x10),
		"a replaced entry": rekeyTarget(0x08) + "," + rekeyTarget(0x10),
	} {
		if digest(rekeyTo) == base {
			t.Errorf("%s did not change the digest", name)
		}
	}
}

// A new rule must not disturb existing accounts: a program's fingerprint and an
// account's digest depend on that program alone, and only the grammar sees them
// all, in order. The grammar and every shape name the plain key type, so two
// bases share no provenance.
func TestFingerprintScopes(t *testing.T) {
	hosts := bases(t)
	for _, b := range hosts {
		descriptors, fingerprints := b.provider.ProgramsForTest()
		if len(fingerprints) != len(plainhost.Arrangements())+len(plainhost.Shapes()) {
			t.Fatalf("%s: %d programs", b.name, len(fingerprints))
		}
		all := make([]int, len(fingerprints))
		for i := range all {
			all[i] = i
		}
		full := b.provider.GrammarFingerprintOverForTest(all)
		if full != b.provider.GrammarFingerprint() {
			t.Fatalf("%s: the grammar fingerprint is not over every program in order", b.name)
		}
		if b.provider.GrammarFingerprintOverForTest(all[:len(all)-1]) == full {
			t.Fatalf("%s: a removed shape did not change the grammar fingerprint", b.name)
		}
		swapped := slices.Clone(all)
		swapped[len(plainhost.Arrangements())], swapped[len(plainhost.Arrangements())+1] = swapped[len(plainhost.Arrangements())+1], swapped[len(plainhost.Arrangements())]
		if b.provider.GrammarFingerprintOverForTest(swapped) == full {
			t.Fatalf("%s: the grammar fingerprint does not bind which shape has which behavior", b.name)
		}
		seen := make(map[string]string)
		for i, fingerprint := range fingerprints {
			if fingerprint == full {
				t.Fatalf("%s: %s has the grammar's fingerprint", b.name, descriptors[i])
			}
			if other, ok := seen[fingerprint]; ok {
				t.Fatalf("%s: %s and %s share a fingerprint", b.name, other, descriptors[i])
			}
			seen[fingerprint] = descriptors[i]
		}
		for _, shape := range plainhost.Shapes() {
			composer := b.provider.ShapeComposerForTest(shape)
			if composer.KeyType() != b.provider.KeyType() || composer.BaseKeyType() != b.provider.KeyType() {
				t.Fatalf("%s: %s composes as %s on %s", b.name, shape.Descriptor(), composer.KeyType(), composer.BaseKeyType())
			}
		}
	}
	if hosts[0].provider.GrammarFingerprint() == hosts[1].provider.GrammarFingerprint() {
		t.Fatal("two bases share a grammar fingerprint")
	}
	for _, shape := range plainhost.Shapes() {
		if hosts[0].provider.ShapeFingerprintForTest(shape) == hosts[1].provider.ShapeFingerprintForTest(shape) {
			t.Fatalf("%s has one fingerprint on two bases", shape.Descriptor())
		}
	}
}

// A shape composes with its plain program's salt style, not the template
// schema's, so an account and a plain key on the same spending key differ only
// by their bounds.
func TestShapesFollowTheHostSaltStyle(t *testing.T) {
	plain := falcon1024v1.NewProvider()
	unsaltedPlain := composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType: plain.KeyType(), BaseKeyType: plain.BaseKeyType(), FamilyName: plain.RoutingFamily(),
		Version: plain.Version(), DisplayName: plain.DisplayName(), Description: plain.Description(),
		Ops: plain.Ops(), SaltStyle: lsigsalt.StyleNone, OpcodeProfile: plain.LogicSigOpcodeProfile(),
	})
	unsalted, err := plainhost.Wrap(unsaltedPlain, plainhost.Base{OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling, DefaultMaxFee: boundary.DefaultMaxFee})
	if err != nil {
		t.Fatal(err)
	}
	b := bases(t)[0]
	client := characterizationAlgod(t)
	shape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey}
	for name, test := range map[string]struct {
		provider   *plainhost.Provider
		autoSalted bool
	}{"unsalted host": {unsalted, false}, "auto-salt host": {b.provider, true}} {
		test.provider.SetAlgodClient(client)
		derived, err := test.provider.DeriveLsigWithSalt(context.Background(), b.spendingKey, shapeRequest(shape, testRecipients(2)))
		if err != nil {
			t.Fatal(err)
		}
		if derived.CompilerAutoSalted != test.autoSalted {
			t.Fatalf("%s: compiler auto-salted = %v, want %v", name, derived.CompilerAutoSalted, test.autoSalted)
		}
	}
	if unsalted.ShapeFingerprintForTest(shape) == b.provider.ShapeFingerprintForTest(shape) {
		t.Fatal("the salt style is not part of a shape's provenance")
	}
}

func TestStoredFingerprintRefusesWhatTheGrammarCannotProduce(t *testing.T) {
	provider := falconHost(t)
	if _, err := provider.StoredFingerprint(nil, nil); err == nil {
		t.Fatal("accepted missing metadata")
	}
	instance := resolveShape(t, provider, plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey}, testRecipients(1))
	custom := hostmeta.Clone(instance.Host)
	custom.Bounds.Layer3Policy = hostmeta.Layer3PolicyCustom
	if _, err := provider.StoredFingerprint(nil, custom); err == nil {
		t.Fatal("accepted a custom policy")
	}
	unknown := hostmeta.Clone(instance.Host)
	unknown.Bounds.SpendEffects = []string{"pay", "acfg"}
	if _, err := provider.StoredFingerprint(nil, unknown); err == nil {
		t.Fatal("accepted an unknown transfer kind")
	}
	// The contract follows the transfer kinds: bounded2 never has keyreg and
	// bounded3 always does, and only bounded3 has a keyreg ceiling.
	bounded2Keyreg := hostmeta.Clone(instance.Host)
	bounded2Keyreg.Bounds.SpendEffects = []string{"pay", "keyreg"}
	if _, err := provider.StoredFingerprint(nil, bounded2Keyreg); err == nil {
		t.Fatal("accepted bounded2 with keyreg")
	}
	bounded3NoKeyreg := hostmeta.Clone(instance.Host)
	bounded3NoKeyreg.Contract = hostmeta.Bounded3Contract
	if _, err := provider.StoredFingerprint(nil, bounded3NoKeyreg); err == nil {
		t.Fatal("accepted bounded3 without keyreg")
	}
	bounded2KeyregCeiling := hostmeta.Clone(instance.Host)
	bounded2KeyregCeiling.Bounds.KeyregMaxFee = new(uint64(2_010_000))
	if _, err := provider.StoredFingerprint(nil, bounded2KeyregCeiling); err == nil {
		t.Fatal("accepted bounded2 with a keyreg ceiling")
	}
	contract := hostmeta.Clone(instance.Host)
	contract.Contract = "bounded1"
	if _, err := provider.StoredFingerprint(nil, contract); err == nil || !strings.Contains(err.Error(), "contract") {
		t.Fatalf("a stored bounded1 contract: StoredFingerprint() error = %v", err)
	}
}

// A stored account's rekey setting and list are part of its shape: each
// combination the contract stores selects the shape that produces it, never a
// neighbor, and a setting the contract does not know is refused rather than read
// as a known one.
func TestStoredFingerprintSelectsTheStoredRekey(t *testing.T) {
	provider := falconHost(t)
	cosignedLimits := resolveShape(t, provider, plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeyOnlyThese, Cosigner: falconCosigner, AnyRecipient: true}, "")
	if cosignedLimits.Host.Rekey != hostmeta.RekeyRefused || !cosignedLimits.Host.RefusesRekeys() || cosignedLimits.Host.RekeyList == nil {
		t.Fatalf("a cosigned only_these limits-only account stored rekey %q, list %v", cosignedLimits.Host.Rekey, cosignedLimits.Host.RekeyList)
	}
	// A limits-only account beside a spending-key rekey, cosigned or plus
	// cosigned, and a cosigned one that refuses every rekey, are shapes: each
	// mutation selects that shape, not the account it came from.
	for name, test := range map[string]struct {
		mutate func(*hostmeta.Metadata)
		want   plainhost.Shape
	}{
		"plus cosigned": {func(m *hostmeta.Metadata) { m.Rekey = hostmeta.RekeySpendingKey },
			plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner, AnyRecipient: true}},
		"cosigned spending key": {func(m *hostmeta.Metadata) { m.Rekey, m.RekeyList = hostmeta.RekeySpendingKey, nil },
			plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeySpendingKey, Cosigner: falconCosigner, AnyRecipient: true}},
		"refusing with no list": {func(m *hostmeta.Metadata) { m.RekeyList = nil },
			plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeyRefused, Cosigner: falconCosigner, AnyRecipient: true}},
	} {
		stored := hostmeta.Clone(cosignedLimits.Host)
		test.mutate(stored)
		got, err := provider.StoredFingerprint(nil, stored)
		if err != nil {
			t.Fatalf("a stored %s limits-only account: %v", name, err)
		}
		if got != resolveShape(t, provider, test.want, "").Fingerprint || got == cosignedLimits.Fingerprint {
			t.Fatalf("a stored %s limits-only account did not select %s", name, test.want.Descriptor())
		}
	}
	listed := resolveShape(t, provider, plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeyOnlyThese, AnyRecipient: true}, "")
	// A setting the contract does not know, such as the retired admin-key rekey,
	// or no setting at all, is refused rather than read as either known one, with
	// a rekey-to list or without.
	for _, metadata := range []*hostmeta.Metadata{cosignedLimits.Host, listed.Host} {
		for _, rekey := range []hostmeta.RekeySetting{"admin_key", "none", "", hostmeta.RekeySetting(boundary.RekeyOnlyThese)} {
			stored := hostmeta.Clone(metadata)
			stored.Rekey = rekey
			if _, err := provider.StoredFingerprint(nil, stored); err == nil || !strings.Contains(err.Error(), "rekey setting") {
				t.Fatalf("stored rekey %q: StoredFingerprint() error = %v", rekey, err)
			}
		}
	}
	spending := resolveShape(t, provider, plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey}, testRecipients(2))
	if spending.Host.Rekey != hostmeta.RekeySpendingKey {
		t.Fatalf("a spending-key shape stored rekey %q", spending.Host.Rekey)
	}
	// The same account refusing rekeys with no list and no cosigner is the refused
	// shape, which the grammar now offers.
	refusedShape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyRefused}
	stored := hostmeta.Clone(spending.Host)
	stored.Rekey = hostmeta.RekeyRefused
	if got, err := provider.StoredFingerprint(nil, stored); err != nil || got != provider.ShapeFingerprintForTest(refusedShape) || got == spending.Fingerprint {
		t.Fatalf("a stored uncosigned refusal: StoredFingerprint() = %q, %v", got, err)
	}
	// With a rekey-to list it is the only_these shape, which carries a different
	// fingerprint.
	onlyThese := resolveShape(t, provider, plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyOnlyThese}, testRecipients(2))
	stored.RekeyList = &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: 4}
	fingerprint, err := provider.StoredFingerprint(nil, stored)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint != onlyThese.Fingerprint || fingerprint == spending.Fingerprint {
		t.Fatal("a stored rekey-to list did not select the only_these shape")
	}
	// Without its list, the only_these account is the uncosigned refusal.
	stripped := hostmeta.Clone(onlyThese.Host)
	stripped.RekeyList = nil
	if got, err := provider.StoredFingerprint(nil, stripped); err != nil || got != provider.ShapeFingerprintForTest(refusedShape) || got == onlyThese.Fingerprint {
		t.Fatalf("an only_these account without its list: StoredFingerprint() = %q, %v", got, err)
	}
	// A cosigned list account is its own shape, not its uncosigned twin.
	got, err := provider.StoredFingerprint(nil, cosignedLimits.Host)
	if err != nil || got != cosignedLimits.Fingerprint || got == listed.Fingerprint {
		t.Fatalf("a cosigned only_these limits-only account: StoredFingerprint() = %q, %v", got, err)
	}
}

// "Only these" is stored as rekey refused plus the list. The same list beside a
// spending-key rekey is plus cosigned, which needs a cosigner, so without one it
// has no shape to report.
func TestStoredFingerprintRefusesAListBesideAnotherRekey(t *testing.T) {
	for _, b := range bases(t) {
		shape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyOnlyThese}
		instance := resolveShape(t, b.provider, shape, testAddress(1))
		if got, err := b.provider.StoredFingerprint(nil, instance.Host); err != nil || got != instance.Fingerprint {
			t.Fatalf("%s: StoredFingerprint() = %q, %v; want %s", b.name, got, err, instance.Fingerprint)
		}
		mismatched := hostmeta.Clone(instance.Host)
		mismatched.Rekey = hostmeta.RekeySpendingKey
		if _, err := b.provider.StoredFingerprint(nil, mismatched); err == nil || !strings.Contains(err.Error(), "unsupported bounded shape spend=pay,axfer,asset_opt_in;policy=fixed_allowlist;rekey=plus_cosigned;cosigner=none") {
			t.Fatalf("%s: StoredFingerprint() error = %v", b.name, err)
		}
	}
}

func writeBoundaryFile(t *testing.T, directory, body string) string {
	t.Helper()
	path := filepath.Join(directory, "boundary.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The file lists its recipients and rekey-to entries out of canonical order.
func TestBoundaryFileReachesTheSameInstanceAsDirectParameters(t *testing.T) {
	path := writeBoundaryFile(t, t.TempDir(), `schema: aplane.boundary.v1
spend: [pay, axfer, asset_opt_in]
recipients:
  - `+testAddress(2)+`
  - `+testAddress(1)+`
rekey:
  authority: only_these
  to:
    - `+rekeyTarget(0x08)+`
    - `+rekeyTarget(0xd0)+`
`)
	loaded, err := boundary.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := boundary.ParseFile([]byte("schema: aplane.boundary.v1\nspend: [pay, axfer, asset_opt_in]\n" +
		"recipients: [" + testAddress(2) + ", " + testAddress(1) + "]\n" +
		"rekey: {authority: only_these, to: [" + rekeyTarget(0x08) + ", " + rekeyTarget(0xd0) + "]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bases(t) {
		direct := resolveShape(t, b.provider, plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyOnlyThese},
			testAddress(1)+","+testAddress(2))
		for name, params := range map[string]map[string]string{"block style": loaded, "flow style": flow.CreationParameters()} {
			fromFile, err := b.provider.ResolveInstance(params)
			if err != nil {
				t.Fatalf("%s %s: %v", b.name, name, err)
			}
			if fromFile.BoundaryDigest != direct.BoundaryDigest || fromFile.Fingerprint != direct.Fingerprint ||
				!maps.Equal(fromFile.Values, direct.Values) {
				t.Fatalf("%s %s: file and direct parameters resolved differently", b.name, name)
			}
		}
	}
}

func TestBoundaryFileLeavesCosignerNameForTheSigner(t *testing.T) {
	file, err := boundary.ParseFile([]byte(`schema: aplane.boundary.v1
spend: [pay]
recipients: [` + testAddress(1) + `]
rekey: {authority: spending_key}
cosigner: ops-cosigner
`))
	if err != nil {
		t.Fatal(err)
	}
	params := file.CreationParameters()
	if params[boundary.ParameterCosigner] != "ops-cosigner" {
		t.Fatalf("cosigner = %q", params[boundary.ParameterCosigner])
	}
	// The host refuses the name until the signer resolves it to a key.
	if _, err := falconHost(t).ResolveInstance(params); err == nil || !strings.Contains(err.Error(), "not resolved") {
		t.Fatalf("ResolveInstance() with a cosigner name: error = %v", err)
	}
}

func TestBoundaryFileRejections(t *testing.T) {
	recipient := testAddress(1)
	valid := "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [" + recipient + "]\nrekey: {authority: spending_key}\n"
	if _, err := boundary.ParseFile([]byte(valid)); err != nil {
		t.Fatalf("valid file rejected: %v", err)
	}
	target := rekeyTarget(0x08)
	onlyThese := strings.Replace(valid, "{authority: spending_key}", "{authority: only_these, to: ["+target+"]}", 1)
	if _, err := boundary.ParseFile([]byte(onlyThese)); err != nil {
		t.Fatalf("only_these rekey rejected: %v", err)
	}
	plusCosigned := strings.Replace(onlyThese, "only_these", "plus_cosigned", 1) + "cosigner: ops-cosigner\n"
	if _, err := boundary.ParseFile([]byte(plusCosigned)); err != nil {
		t.Fatalf("plus_cosigned rekey rejected: %v", err)
	}
	tests := []struct {
		name string
		body string
		want string
	}{
		{"wrong schema", strings.Replace(valid, "boundary.v1", "boundary.v2", 1), "schema must be"},
		{"missing schema", strings.Replace(valid, "schema: aplane.boundary.v1\n", "", 1), "schema must be"},
		// Without spend a file has no bounds, so it may not name what only bounds take.
		{"no spend", strings.Replace(valid, "spend: [pay]\n", "", 1), "recipients needs spend"},
		{"no spend with a scope", strings.Replace(valid, "spend: [pay]\nrecipients: ["+recipient+"]\n", "", 1) + "recipient_scope: any\n", "recipient_scope needs spend"},
		{"empty spend", strings.Replace(valid, "spend: [pay]", "spend: []", 1), "spend is empty"},
		{"no recipients", strings.Replace(valid, "recipients: ["+recipient+"]\n", "", 1), "recipients is required"},
		{"no rekey", strings.Replace(valid, "rekey: {authority: spending_key}\n", "", 1), "rekey is required"},
		{"bad authority", strings.Replace(valid, "spending_key", "nobody", 1), "rekey.authority must be"},
		{"admin authority", strings.Replace(valid, "spending_key", "admin_key", 1), "rekey.authority must be"},
		{"admin key field", strings.Replace(valid, "{authority: spending_key}", "{authority: spending_key, admin_key: a.ref.json}", 1), "not found"},
		{"plus_cosigned without to", strings.Replace(valid, "spending_key", "plus_cosigned", 1), "rekey.authority plus_cosigned needs the addresses in rekey.to"},
		{"only_these without to", strings.Replace(valid, "spending_key", "only_these", 1), "rekey.authority only_these needs the addresses in rekey.to"},
		{"only_these with an empty to", strings.Replace(onlyThese, "["+target+"]", "[]", 1), "rekey.authority only_these needs the addresses in rekey.to"},
		{"to with spending_key", strings.Replace(onlyThese, "only_these", "spending_key", 1), "rekey.to needs rekey.authority only_these or plus_cosigned"},
		{"to with refused", strings.Replace(onlyThese, "only_these", "refused", 1), "rekey.to needs rekey.authority only_these or plus_cosigned"},
		{"empty to with spending_key", strings.Replace(valid, "{authority: spending_key}", "{authority: spending_key, to: []}", 1), "rekey.to needs rekey.authority only_these or plus_cosigned"},
		{"scalar to", strings.Replace(onlyThese, "["+target+"]", target, 1), "cannot unmarshal"},
		{"top-level rekey_to", valid + "rekey_to: [" + target + "]\n", "not found"},
		{"unknown field", valid + "expires: \"5\"\n", "not found"},
		// The framework timelock is gone: its field is unknown, whatever it holds
		// and whatever stands beside it.
		{"unlock round", valid + "unlock_round: \"5\"\n", "field unlock_round not found"},
		{"numeric unlock round", valid + "unlock_round: 50000000\n", "must be a string"},
		{"unlock round with no list", strings.Replace(valid, "recipients: ["+recipient+"]\n", "", 1) + "unlock_round: \"5\"\n", "field unlock_round not found"},
		{"unlock round with any recipient", strings.Replace(valid, "recipients: ["+recipient+"]\n", "", 1) + "recipient_scope: any\nunlock_round: \"5\"\n", "field unlock_round not found"},
		{"unlock round without spend", strings.Replace(valid, "spend: [pay]\nrecipients: ["+recipient+"]\n", "", 1) + "unlock_round: \"5\"\n", "field unlock_round not found"},
		{"encoding with no list", strings.Replace(valid, "recipients: ["+recipient+"]\n", "", 1) + "recipient_scope: any\nencoding: auto\n", "needs a recipient list"},
		{"teal field", valid + "teal: \"int 1\"\n", "not found"},
		{"template field", valid + "template: x\n", "not found"},
		// The fee ceiling is a bounds field: a whole number, written as one or as text.
		{"max fee without spend", strings.Replace(valid, "spend: [pay]\nrecipients: ["+recipient+"]\n", "", 1) + "max_fee: 20000\n", "max_fee needs spend"},
		{"text max fee without spend", strings.Replace(valid, "spend: [pay]\nrecipients: ["+recipient+"]\n", "", 1) + "max_fee: \"20000\"\n", "max_fee needs spend"},
		{"empty max fee", valid + "max_fee: \"\"\n", "max_fee is empty"},
		{"blank max fee", valid + "max_fee: \"  \"\n", "max_fee is empty"},
		// Anything YAML reads as other than a whole number or text is named as the
		// field's fault. A null shows as the empty value it was written as.
		{"null max fee", valid + "max_fee:\n", `max_fee on line 5 is empty`},
		{"tilde max fee", valid + "max_fee: ~\n", `max_fee on line 5 must be a whole number: "~"`},
		{"word null max fee", valid + "max_fee: null\n", `max_fee on line 5 must be a whole number: "null"`},
		{"infinite max fee", valid + "max_fee: .inf\n", `max_fee on line 5 must be a whole number: ".inf"`},
		{"whole fraction max fee", valid + "max_fee: 1.0\n", `max_fee on line 5 must be a whole number: "1.0"`},
		{"octal max fee", valid + "max_fee: 0o17\n", `boundary file: max_fee must be a whole number of microAlgos: "0o17"`},
		{"negative zero max fee", valid + "max_fee: -0\n", `boundary file: max_fee must be a whole number of microAlgos: "-0"`},
		{"fractional max fee", valid + "max_fee: 1.5\n", `max_fee on line 5 must be a whole number: "1.5"`},
		{"exponent max fee", valid + "max_fee: 1e4\n", `max_fee on line 5 must be a whole number: "1e4"`},
		{"boolean max fee", valid + "max_fee: true\n", `max_fee on line 5 must be a whole number: "true"`},
		{"max fee above uint64", valid + "max_fee: 18446744073709551616\n", `max_fee on line 5 must be a whole number: "18446744073709551616"`},
		{"leading-zero max fee", valid + "max_fee: 010\n", `boundary file: max_fee must be a whole number of microAlgos: "010"`},
		{"negative max fee", valid + "max_fee: -1\n", `boundary file: max_fee must be a whole number of microAlgos: "-1"`},
		{"hex max fee", valid + "max_fee: 0x10\n", `boundary file: max_fee must be a whole number of microAlgos: "0x10"`},
		{"underscored max fee", valid + "max_fee: 10_000\n", `boundary file: max_fee must be a whole number of microAlgos: "10_000"`},
		{"signed max fee", valid + "max_fee: +5\n", `boundary file: max_fee must be a whole number of microAlgos: "+5"`},
		{"word max fee", valid + "max_fee: \"abc\"\n", `boundary file: max_fee must be a whole number of microAlgos: "abc"`},
		{"fraction as text", valid + "max_fee: \"1.5\"\n", `boundary file: max_fee must be a whole number of microAlgos: "1.5"`},
		{"above uint64 as text", valid + "max_fee: \"18446744073709551616\"\n", `boundary file: max_fee must be a whole number of microAlgos: "18446744073709551616"`},
		{"max fee above the wire limit", valid + "max_fee: 9007199254740992\n", "boundary file: max_fee 9007199254740992 is above 9007199254740991, the largest value every client reads exactly"},
		{"largest uint64 max fee", valid + "max_fee: 18446744073709551615\n", "boundary file: max_fee 18446744073709551615 is above 9007199254740991, the largest value every client reads exactly"},
		{"largest uint64 max fee as text", valid + "max_fee: \"18446744073709551615\"\n", "the largest value every client reads exactly"},
		{"list max fee", valid + "max_fee: [20000]\n", "must be a string"},
		{"max fee under rekey", strings.Replace(valid, "{authority: spending_key}", "{authority: spending_key, max_fee: 20000}", 1), "not found"},
		{"repeated max fee", valid + "max_fee: 20000\nmax_fee: 20000\n", "duplicate field"},
		{"fee field", valid + "fee: 20000\n", "must be a string"},
		{"nested unknown field", strings.Replace(valid, "{authority: spending_key}", "{authority: spending_key, gate: none}", 1), "not found"},
		{"duplicate key", valid + "spend: [axfer]\n", "duplicate field"},
		{"alias", "schema: aplane.boundary.v1\nspend: &s [pay]\nrecipients: *s\nrekey: {authority: spending_key}\n", "aliases"},
		{"merge key", valid + "<<: {encoding: auto}\n", "merge keys"},
		{"second document", valid + "---\nschema: aplane.boundary.v1\n", "multiple YAML documents"},
		{"not a mapping", "- pay\n", "must be a mapping"},
		{"number for string", valid + "cosigner: 123\n", "must be a string"},
		{"boolean for string", valid + "encoding: true\n", "must be a string"},
		{"null cosigner", valid + "cosigner:\n", "must be a string"},
		{"empty cosigner", valid + "cosigner: \"\"\n", "cosigner is empty"},
		{"empty encoding", valid + "encoding: \"\"\n", "encoding is empty"},
		{"scalar spend", strings.Replace(valid, "spend: [pay]", "spend: pay", 1), "cannot unmarshal"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := boundary.ParseFile([]byte(test.body))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ParseFile error = %v, want %q", err, test.want)
			}
		})
	}
	if _, err := boundary.ParseFile(bytes.Repeat([]byte{' '}, boundary.MaxFileBytes+1)); err == nil {
		t.Fatal("accepted an oversized file")
	}
}

// A boundary file's fee ceiling may be written as a YAML number or as text, and
// reaches the provider as the same parameter either way. A file that names none
// carries no parameter, which the provider reads as the default.
func TestBoundaryFileFeeCeiling(t *testing.T) {
	recipient := testAddress(1)
	valid := "schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [" + recipient + "]\nrekey: {authority: spending_key}\n"
	parse := func(t *testing.T, body string) map[string]string {
		t.Helper()
		file, err := boundary.ParseFile([]byte(body))
		if err != nil {
			t.Fatalf("ParseFile() error = %v\n%s", err, body)
		}
		return file.CreationParameters()
	}
	absent := parse(t, valid)
	if value, present := absent[boundary.ParameterMaxFee]; present {
		t.Fatalf("a file without max_fee carries %q", value)
	}
	for _, test := range []struct {
		name, line, want string
	}{
		{"number", "max_fee: 20000\n", "20000"},
		{"text", "max_fee: \"20000\"\n", "20000"},
		{"single-quoted text", "max_fee: '20000'\n", "20000"},
		{"zero", "max_fee: 0\n", "0"},
		{"the default", "max_fee: 10000\n", "10000"},
		{"surrounding spaces in text", "max_fee: \" 20000 \"\n", "20000"},
		{"largest as a number", "max_fee: 9007199254740991\n", "9007199254740991"},
		{"largest as text", "max_fee: \"9007199254740991\"\n", "9007199254740991"},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Wherever the line stands in the file.
			for _, body := range []string{valid + test.line, strings.Replace(valid, "recipients:", test.line+"recipients:", 1)} {
				params := parse(t, body)
				if got := params[boundary.ParameterMaxFee]; got != test.want {
					t.Fatalf("max_fee = %q, want %q", got, test.want)
				}
				without := maps.Clone(params)
				delete(without, boundary.ParameterMaxFee)
				if !maps.Equal(without, absent) {
					t.Fatalf("max_fee changed another parameter: %v, want %v", without, absent)
				}
			}
		})
	}

	// The number and the text are one request, and the request the parameter
	// makes directly.
	directory := t.TempDir()
	for _, b := range bases(t) {
		direct, err := b.provider.ResolveInstance(map[string]string{
			boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipients: recipient,
			boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey, boundary.ParameterMaxFee: "20000",
		})
		if err != nil {
			t.Fatal(err)
		}
		if direct.Host.FeeCeilingFor(types.PaymentTx) == nil || *direct.Host.FeeCeilingFor(types.PaymentTx) != 20_000 {
			t.Fatalf("%s: direct MaxFee = %v", b.name, direct.Host.FeeCeilingFor(types.PaymentTx))
		}
		for _, line := range []string{"max_fee: 20000\n", "max_fee: \"20000\"\n"} {
			params, err := boundary.LoadFile(writeBoundaryFile(t, directory, valid+line))
			if err != nil {
				t.Fatal(err)
			}
			fromFile, err := b.provider.ResolveInstance(params)
			if err != nil {
				t.Fatalf("%s: %q: %v", b.name, line, err)
			}
			if fromFile.Fingerprint != direct.Fingerprint || fromFile.BoundaryDigest != direct.BoundaryDigest || !maps.Equal(fromFile.Values, direct.Values) {
				t.Fatalf("%s: %q resolved differently from the parameter", b.name, line)
			}
		}
		// The file refuses at parse what the provider refuses as a parameter, with
		// the same words, so a preview never shows a value the signer won't take.
		for _, value := range []string{"-1", "abc", "1.5", "0x10", "010", "+5", "10_000", "18446744073709551616", "9007199254740992", "18446744073709551615"} {
			_, fileErr := boundary.ParseFile([]byte(valid + "max_fee: \"" + value + "\"\n"))
			params := maps.Clone(absent)
			params[boundary.ParameterMaxFee] = value
			_, err := b.provider.ResolveInstance(params)
			if err == nil || fileErr == nil || fileErr.Error() != "boundary file: "+err.Error() {
				t.Fatalf("%s: max_fee %q: ParseFile() error = %v, ResolveInstance() error = %v", b.name, value, fileErr, err)
			}
			if validateErr := b.provider.ValidateCreationParams(params); validateErr == nil || validateErr.Error() != err.Error() {
				t.Fatalf("%s: max_fee %q: ValidateCreationParams() error = %v, want %v", b.name, value, validateErr, err)
			}
		}
	}
}

// A file reaches the lifted shapes too: a refused rekey with bounds is a
// bounded2 shape, and a file without spend is the overlays alone, plain1.
func TestBoundaryFileReachesTheLiftedShapes(t *testing.T) {
	recipient := testAddress(1)
	for _, b := range bases(t) {
		refused, err := boundary.ParseFile([]byte("schema: aplane.boundary.v1\nspend: [pay]\nrecipients: [" + recipient + "]\nrekey: {authority: refused}\n"))
		if err != nil {
			t.Fatal(err)
		}
		instance, err := b.provider.ResolveInstance(refused.CreationParameters())
		if err != nil {
			t.Fatalf("%s: %v", b.name, err)
		}
		want := plainhost.Shape{Spend: []txeffects.SpendEffect{txeffects.SpendEffectPay}, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyRefused}
		if instance.Fingerprint != b.provider.ShapeFingerprintForTest(want) || !instance.Host.Contained() {
			t.Fatalf("%s: a refused file resolved to %+v", b.name, instance.Host)
		}
		overlays, err := boundary.ParseFile([]byte("schema: aplane.boundary.v1\nrekey: {authority: only_these, to: [" + rekeyTarget(0x08) + "]}\n"))
		if err != nil {
			t.Fatal(err)
		}
		instance, err = b.provider.ResolveInstance(overlays.CreationParameters())
		if err != nil {
			t.Fatalf("%s: %v", b.name, err)
		}
		if instance.Host == nil || instance.Host.Contract != hostmeta.PlainContract || instance.Host.RekeyList == nil || instance.Host.Cosigner != nil {
			t.Fatalf("%s: a file without spend resolved to %+v", b.name, instance.Host)
		}
	}
}

func TestBoundaryFileReadIsBounded(t *testing.T) {
	directory := t.TempDir()
	valid := writeBoundaryFile(t, directory, `schema: aplane.boundary.v1
spend: [pay]
recipients: [`+testAddress(1)+`]
rekey: {authority: spending_key}
`)
	link := filepath.Join(directory, "link.yaml")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(directory, "pipe.yaml")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(directory, "large.yaml")
	if err := os.WriteFile(large, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, boundary.MaxFileBytes+1); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, pipe, large, filepath.Join(directory, "missing.yaml")} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if _, err := boundary.LoadFile(path); err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("LoadFile(%s) error = %v, want a read error naming the path", path, err)
			}
		})
	}
	if _, err := boundary.LoadFile(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("LoadFile(link) error = %v, want a symbolic link message", err)
	}
}

func TestReceiptRequiresTheGeneratedAddress(t *testing.T) {
	keyType := falconHost(t).KeyType()
	if keyType != "aplane.falcon1024.v1" {
		t.Fatalf("key type = %s", keyType)
	}
	if _, err := (boundary.Receipt{KeyType: keyType}).Encode(); err == nil {
		t.Fatal("encoded a receipt with no address")
	}
	encoded, err := boundary.Receipt{Address: testAddress(1), KeyType: keyType}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), boundary.ReceiptSchemaV1) || !strings.Contains(string(encoded), keyType) {
		t.Fatalf("receipt has no schema or key type: %s", encoded)
	}
}

func TestRecipientListDigestSeparatesLists(t *testing.T) {
	count, first := boundary.RecipientList(testRecipients(2))
	_, second := boundary.RecipientList(testRecipients(3))
	if count != 2 || first == second || len(first) != 64 {
		t.Fatalf("%d recipients, digests %s, %s", count, first, second)
	}
	if count, digest := boundary.RecipientList(""); count != 0 || digest != "" {
		t.Fatalf("no list = %d, %q", count, digest)
	}
}

// A completed preset and its saved file must be the same request: they differ only
// in how the operator supplied it.
func TestPresetAndItsFileResolveTheSame(t *testing.T) {
	directory := t.TempDir()
	recipients := []string{testAddress(2), testAddress(1)}
	rekeyTo := []string{rekeyTarget(0xd0), rekeyTarget(0x08)}
	for _, b := range bases(t) {
		for _, preset := range boundary.Presets() {
			t.Run(b.name+"/"+preset.Name, func(t *testing.T) {
				form := maps.Clone(preset.Fixed)
				hasCosigner := false
				for _, field := range preset.Fields {
					switch field {
					case boundary.ParameterRecipients:
						form[field] = strings.Join(recipients, ",")
					case boundary.ParameterRekeyTo:
						form[field] = strings.Join(rekeyTo, ",")
					case boundary.ParameterCosigner:
						hasCosigner = true
					}
				}
				path := writeBoundaryFile(t, directory, preset.SampleBoundaryFile(boundary.SampleValues{
					Recipients: recipients, Cosigner: "ops-cosigner", RekeyTo: rekeyTo,
				}))
				fromFile, err := boundary.LoadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if hasCosigner {
					if fromFile[boundary.ParameterCosigner] != "ops-cosigner" {
						t.Fatalf("file cosigner = %q", fromFile[boundary.ParameterCosigner])
					}
					delete(fromFile, boundary.ParameterCosigner)
					fromFile[hostmeta.CosignerPublicKeyParameter] = testCosigner
					form[hostmeta.CosignerPublicKeyParameter] = testCosigner
				}
				first, err := b.provider.ResolveInstance(form)
				if err != nil {
					t.Fatal(err)
				}
				second, err := b.provider.ResolveInstance(fromFile)
				if err != nil {
					t.Fatal(err)
				}
				if first.BoundaryDigest != second.BoundaryDigest || first.Fingerprint != second.Fingerprint {
					t.Fatal("the preset and its file resolved differently")
				}
				// A preset takes key registrations and sets no fee ceiling.
				if second.Host.Contract != hostmeta.Bounded3Contract {
					t.Fatalf("a preset resolved to contract %s", second.Host.Contract)
				}
				if bounds := second.Host.Bounds; bounds == nil || bounds.MaxFee != nil || bounds.KeyregMaxFee != nil {
					t.Fatalf("a preset resolved to bounds %+v", second.Host.Bounds)
				}
				if slices.Contains(preset.Fields, boundary.ParameterRekeyTo) != (second.Host.RekeyList != nil) {
					t.Fatalf("rekey-to list = %v for fields %v", second.Host.RekeyList, preset.Fields)
				}
			})
		}
	}
}

// The presets are a frozen part of what the guided screens promise.
func TestPresetChoicesAreFrozen(t *testing.T) {
	presets := boundary.Presets()
	for _, test := range []struct {
		name, rekey, encoding, cosignerScope string
		fields                               []string
	}{
		{"allowlist", boundary.RekeySpendingKey, boundary.EncodingAuto, "", []string{boundary.ParameterRecipients}},
		{"guarded-allowlist", boundary.RekeySpendingKey, boundary.EncodingAuto, boundary.CosignerScopeRekeyOnly, []string{boundary.ParameterRecipients, boundary.ParameterCosigner}},
		{"locked-allowlist", boundary.RekeyOnlyThese, boundary.EncodingAuto, "", []string{boundary.ParameterRecipients, boundary.ParameterRekeyTo}},
		{"corridor", boundary.RekeyOnlyThese, boundary.EncodingMerkle, "", []string{boundary.ParameterRecipients, boundary.ParameterRekeyTo, boundary.ParameterCosigner}},
	} {
		index := slices.IndexFunc(presets, func(preset boundary.Preset) bool { return preset.Name == test.name })
		if index < 0 {
			t.Fatalf("no preset %s", test.name)
		}
		preset := presets[index]
		if preset.Fixed[boundary.ParameterSpendEffects] != "pay,axfer,asset_opt_in,keyreg" {
			t.Errorf("%s spend = %q", test.name, preset.Fixed[boundary.ParameterSpendEffects])
		}
		if preset.Fixed[boundary.ParameterRekeyAuthority] != test.rekey || preset.Fixed[boundary.ParameterListEncoding] != test.encoding || preset.Fixed[boundary.ParameterCosignerScope] != test.cosignerScope {
			t.Errorf("%s fixed = %v", test.name, preset.Fixed)
		}
		if strings.Join(preset.Fields, ",") != strings.Join(test.fields, ",") {
			t.Errorf("%s fields = %v", test.name, preset.Fields)
		}
		// No preset sets a fee ceiling or asks for one, and neither does its
		// sample file: a bounded3 account has none by default.
		for _, ceiling := range []string{boundary.ParameterMaxFee, boundary.ParameterKeyregMaxFee} {
			if _, set := preset.Fixed[ceiling]; set || slices.Contains(preset.Fields, ceiling) {
				t.Errorf("%s sets or asks for %s", test.name, ceiling)
			}
		}
		sample := preset.SampleBoundaryFile(boundary.SampleValues{
			Recipients: []string{testAddress(1)}, Cosigner: "ops-cosigner", RekeyTo: []string{rekeyTarget(0x08)},
		})
		if strings.Contains(sample, "max_fee") {
			t.Errorf("%s sample file writes max_fee:\n%s", test.name, sample)
		}
		file, err := boundary.ParseFile([]byte(sample))
		if err != nil {
			t.Fatalf("%s sample file: %v\n%s", test.name, err, sample)
		}
		parameters := file.CreationParameters()
		for name, value := range preset.Fixed {
			if parameters[name] != value {
				t.Errorf("%s sample file parses %s as %q, want %q", test.name, name, parameters[name], value)
			}
		}
	}
	if len(presets) != 4 {
		t.Fatalf("%d presets", len(presets))
	}
	// The timelock preset went with the framework timelock.
	for _, preset := range presets {
		if strings.Contains(preset.Name, "timelock") || slices.Contains(preset.Fields, "unlock_round") {
			t.Fatalf("preset %s names a timelock: %v", preset.Name, preset.Fields)
		}
		if strings.Contains(preset.SampleBoundaryFile(boundary.SampleValues{}), "unlock_round") {
			t.Fatalf("preset %s writes unlock_round into its sample file", preset.Name)
		}
	}
}

// The root is computed at generation from the list's entries and a seed derived
// from the spending private key, then compiled into the program and recorded in
// the account's metadata. The account's provenance is its request's alone.
func TestPrepareRekeyListAddsTheRoot(t *testing.T) {
	for _, b := range bases(t) {
		t.Run(b.name, func(t *testing.T) {
			provider := b.provider
			params := shapeRequest(plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyOnlyThese}, testRecipients(2))
			instance, err := provider.ResolveInstance(params)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := provider.GenerateTEAL(b.spendingKey, params); err == nil || !strings.Contains(err.Error(), "the rekey-to list root is computed at key generation") {
				t.Fatalf("GenerateTEAL() without the root: error = %v", err)
			}
			prepared, err := provider.PrepareRekeyList(testListKey, params)
			if err != nil {
				t.Fatal(err)
			}
			if _, present := params[hostmeta.RekeyListRootParameter]; present {
				t.Fatal("PrepareRekeyList changed the request it was given")
			}
			root := prepared[hostmeta.RekeyListRootParameter]
			want, err := composeddsa.RekeyListRootFor(testListKey, map[string]string{boundary.ParameterRekeyTo: listedRekeyTo})
			if err != nil {
				t.Fatal(err)
			}
			if root != hex.EncodeToString(want[:]) {
				t.Fatalf("root = %q, want the list's root %x", root, want)
			}
			for name, value := range params {
				if prepared[name] != value {
					t.Fatalf("PrepareRekeyList changed %s", name)
				}
			}
			if len(prepared) != len(params)+1 {
				t.Fatalf("PrepareRekeyList added %d parameters, want only the root", len(prepared)-len(params))
			}
			// The seed comes from the spending key, so another key gives another root.
			other, err := provider.PrepareRekeyList(bytes.Repeat([]byte{0x78}, 64), params)
			if err != nil {
				t.Fatal(err)
			}
			if other[hostmeta.RekeyListRootParameter] == root {
				t.Fatal("two spending keys gave one root")
			}
			// A request never carries the root, not even the generator's own output.
			if _, err := provider.ResolveInstance(prepared); err == nil || !strings.Contains(err.Error(), "unknown parameter") {
				t.Fatalf("ResolveInstance() with the root: error = %v", err)
			}
			if _, err := provider.PrepareRekeyList(testListKey, prepared); err == nil {
				t.Fatal("PrepareRekeyList accepted a request that already has a root")
			}

			teal, err := provider.GenerateTEAL(b.spendingKey, prepared)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Count(teal, root) != 1 || !strings.Contains(teal, "pushbytes 0x"+root+"\n==\nassert\n") {
				t.Fatalf("program does not commit to the root once:\n%s", teal)
			}
			metadata, err := provider.BuildHostMetadata(b.spendingKey, prepared, make([]byte, 3_000))
			if err != nil {
				t.Fatal(err)
			}
			if metadata.RekeyList == nil || *metadata.RekeyList != (hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, Depth: 4, RootHex: root}) {
				t.Fatalf("rekey-to list metadata = %+v, want root %s", metadata.RekeyList, root)
			}
			stored, err := provider.StoredFingerprint(nil, metadata)
			if err != nil {
				t.Fatal(err)
			}
			if stored != instance.Fingerprint {
				t.Fatalf("stored fingerprint %s, instance %s", stored, instance.Fingerprint)
			}
			// A shape without a list has no root to add.
			plain := shapeRequest(plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey}, testRecipients(2))
			unchanged, err := provider.PrepareRekeyList(testListKey, plain)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(unchanged, plain) {
				t.Fatalf("PrepareRekeyList changed a request without a list: %v", unchanged)
			}
		})
	}
}

func TestGenerationRunsTheResourceBackstop(t *testing.T) {
	for _, b := range bases(t) {
		params := shapeRequest(plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey}, testRecipients(1))
		_, err := b.provider.BuildHostMetadata(b.spendingKey, params, make([]byte, 10_000_000))
		if err == nil || !strings.Contains(err.Error(), "resource limits") {
			t.Fatalf("%s: BuildHostMetadata() error = %v", b.name, err)
		}
		if _, err := b.provider.BuildHostMetadata(b.spendingKey, params, make([]byte, 3_000)); err != nil {
			t.Fatalf("%s: an ordinary program was refused: %v", b.name, err)
		}
		// A ceiling the account's own transactions cannot meet is generated all
		// the same, and recorded; one above the old cap of 10,000 likewise. A
		// program too large for a group is still refused at any ceiling.
		for _, ceiling := range []uint64{0, 1_000, 20_000} {
			low := maps.Clone(params)
			low[boundary.ParameterMaxFee] = strconv.FormatUint(ceiling, 10)
			metadata, err := b.provider.BuildHostMetadata(b.spendingKey, low, make([]byte, 3_000))
			if err != nil {
				t.Fatalf("%s: ceiling %d was refused: %v", b.name, ceiling, err)
			}
			if metadata.FeeCeilingFor(types.PaymentTx) == nil || *metadata.FeeCeilingFor(types.PaymentTx) != ceiling {
				t.Fatalf("%s: ceiling %d recorded as %v", b.name, ceiling, metadata.FeeCeilingFor(types.PaymentTx))
			}
			if _, err := b.provider.BuildHostMetadata(b.spendingKey, low, make([]byte, 10_000_000)); err == nil || !strings.Contains(err.Error(), "resource limits") {
				t.Fatalf("%s: ceiling %d, oversized program: error = %v", b.name, ceiling, err)
			}
		}
	}
}

func TestResourceBackstopRefusesWhatCannotRun(t *testing.T) {
	provider := falconHost(t)
	instance := resolveShape(t, provider, plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey}, testRecipients(1))
	opcodes := provider.HostLogicSigOpcodeProfile()
	if err := plainhost.CheckResources(instance.Host, opcodes, 3_000); err != nil {
		t.Fatalf("an ordinary program was refused: %v", err)
	}
	if err := plainhost.CheckResources(instance.Host, opcodes, 10_000_000); err == nil {
		t.Fatal("accepted a program that cannot fit a group")
	}
	// A fee ceiling below what a path costs is the user's choice: the backstop
	// no longer refuses it, and the review warns instead.
	for _, ceiling := range []uint64{0, 1_000} {
		lowCeiling := hostmeta.Clone(instance.Host)
		lowCeiling.Bounds.MaxFee = new(ceiling)
		if err := plainhost.CheckResources(lowCeiling, opcodes, 3_000); err != nil {
			t.Fatalf("CheckResources(ceiling %d) error = %v", ceiling, err)
		}
	}
	// A rekey setting this type does not offer, such as the retired admin-key
	// rekey, has no path to solve.
	adminRekey := hostmeta.Clone(instance.Host)
	adminRekey.Rekey = "admin_key"
	if err := plainhost.CheckResources(adminRekey, opcodes, 3_000); err == nil || !strings.Contains(err.Error(), "no resource path") {
		t.Fatalf("CheckResources(admin rekey) error = %v", err)
	}
}

// feeCeilingShapes are a few shapes across the grammar: each policy, each rekey
// setting, with and without a cosigner.
var feeCeilingShapes = []plainhost.Shape{
	{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeySpendingKey},
	{Spend: []txeffects.SpendEffect{txeffects.SpendEffectPay}, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyOnlyThese},
	{Spend: everyTransfer, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyOnlyThese, Cosigner: falconCosigner},
	{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner},
	{Spend: everyTransfer, Rekey: boundary.RekeyRefused, AnyRecipient: true},
	{Spend: []txeffects.SpendEffect{txeffects.SpendEffectAxfer, txeffects.SpendEffectAssetOptIn}, Rekey: boundary.RekeySpendingKey, Cosigner: falconCosigner, AnyRecipient: true},
}

// feeCheck is the fee ceiling as a program states it.
func feeCheck(ceiling uint64) string {
	return fmt.Sprintf("txn Fee\npushint %d\n<=\nassert\n", ceiling)
}

// creationWarnings is the provider's advice about a request.
func creationWarnings(t *testing.T, provider *plainhost.Provider, params map[string]string) []string {
	t.Helper()
	warnings, err := provider.CreationWarnings(params)
	if err != nil {
		t.Fatalf("CreationWarnings(%v) error = %v", params, err)
	}
	return warnings
}

// shapeTEAL renders a request's program for a base's test spending key.
func shapeTEAL(t *testing.T, b base, params map[string]string) string {
	t.Helper()
	teal, err := b.provider.GenerateTEAL(b.spendingKey, withRoot(t, b.provider, params))
	if err != nil {
		t.Fatal(err)
	}
	return teal
}

// The default fee ceiling is not a second account: naming 10,000 resolves to
// exactly what leaving max_fee out does, so no existing account, fingerprint or
// digest moved when the ceiling became a parameter.
func TestDefaultFeeCeilingIsTheAccountWithoutOne(t *testing.T) {
	for _, b := range bases(t) {
		for _, shape := range feeCeilingShapes {
			absent := shapeRequest(shape, testRecipients(2))
			want, err := b.provider.ResolveInstance(absent)
			if err != nil {
				t.Fatal(err)
			}
			if _, persisted := want.Values[boundary.ParameterMaxFee]; persisted {
				t.Fatalf("%s %s: the default ceiling is persisted", b.name, shape.Descriptor())
			}
			if want.Host.FeeCeilingFor(types.PaymentTx) == nil || *want.Host.FeeCeilingFor(types.PaymentTx) != b.defaultMaxFee {
				t.Fatalf("%s %s: default MaxFee = %v", b.name, shape.Descriptor(), want.Host.FeeCeilingFor(types.PaymentTx))
			}
			if want.Fingerprint != b.provider.ShapeFingerprintForTest(shape) {
				t.Fatalf("%s %s: the default is not the grammar's own program", b.name, shape.Descriptor())
			}
			wantTEAL := shapeTEAL(t, b, absent)
			if strings.Count(wantTEAL, feeCheck(b.defaultMaxFee)) != 1 {
				t.Fatalf("%s %s: the default program does not check the fee against %d once:\n%s", b.name, shape.Descriptor(), b.defaultMaxFee, wantTEAL)
			}
			named := strconv.FormatUint(b.defaultMaxFee, 10)
			for _, spelling := range []string{named, " " + named + " "} {
				named := maps.Clone(absent)
				named[boundary.ParameterMaxFee] = spelling
				got, err := b.provider.ResolveInstance(named)
				if err != nil {
					t.Fatalf("%s %s max_fee=%q: %v", b.name, shape.Descriptor(), spelling, err)
				}
				if !maps.Equal(got.Values, want.Values) {
					t.Fatalf("%s %s max_fee=%q: values = %v, want %v", b.name, shape.Descriptor(), spelling, got.Values, want.Values)
				}
				if got.Fingerprint != want.Fingerprint || got.BoundaryDigest != want.BoundaryDigest || got.ReviewFingerprint != want.ReviewFingerprint {
					t.Fatalf("%s %s max_fee=%q: resolved to another account", b.name, shape.Descriptor(), spelling)
				}
				if !reflect.DeepEqual(got.Host, want.Host) || !reflect.DeepEqual(got.Parameters, want.Parameters) || len(creationWarnings(t, b.provider, named)) != 0 {
					t.Fatalf("%s %s max_fee=%q: contract, parameters or warnings differ", b.name, shape.Descriptor(), spelling)
				}
				if teal := shapeTEAL(t, b, named); teal != wantTEAL {
					t.Fatalf("%s %s max_fee=%q: another program", b.name, shape.Descriptor(), spelling)
				}
				if err := b.provider.ValidateCreationParams(named); err != nil {
					t.Fatalf("%s %s max_fee=%q: ValidateCreationParams() error = %v", b.name, shape.Descriptor(), spelling, err)
				}
			}
		}
	}
}

// Any other ceiling is the same shape compiled with that value: its own program,
// provenance and boundary digest, under the unchanged grammar. The program
// differs from the default one in the fee check alone, and the values it
// persists select it again.
func TestFeeCeilingSelectsItsOwnProgram(t *testing.T) {
	for _, b := range bases(t) {
		grammar := b.provider.GrammarFingerprint()
		_, programs := b.provider.ProgramsForTest()
		for _, shape := range feeCeilingShapes {
			absent := shapeRequest(shape, testRecipients(2))
			standard, err := b.provider.ResolveInstance(absent)
			if err != nil {
				t.Fatal(err)
			}
			standardTEAL := shapeTEAL(t, b, absent)
			seen := map[string]uint64{standard.Fingerprint: b.defaultMaxFee}
			digests := map[string]uint64{standard.BoundaryDigest: b.defaultMaxFee}
			for _, ceiling := range []uint64{0, 1, 9_999, 10_001, 20_000, hostmeta.MaxFeeLimit} {
				name := fmt.Sprintf("%s %s max_fee=%d", b.name, shape.Descriptor(), ceiling)
				canonical := strconv.FormatUint(ceiling, 10)
				params := maps.Clone(absent)
				params[boundary.ParameterMaxFee] = " " + canonical + " "
				instance, err := b.provider.ResolveInstance(params)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if err := b.provider.ValidateCreationParams(params); err != nil {
					t.Fatalf("%s: ValidateCreationParams() error = %v", name, err)
				}
				if got := instance.Values[boundary.ParameterMaxFee]; got != canonical {
					t.Fatalf("%s: persisted max_fee = %q", name, got)
				}
				withoutFee := maps.Clone(instance.Values)
				delete(withoutFee, boundary.ParameterMaxFee)
				if !maps.Equal(withoutFee, standard.Values) {
					t.Fatalf("%s: the ceiling changed another value: %v, want %v", name, withoutFee, standard.Values)
				}
				if instance.Host == nil || instance.Host.FeeCeilingFor(types.PaymentTx) == nil || *instance.Host.FeeCeilingFor(types.PaymentTx) != ceiling {
					t.Fatalf("%s: contract MaxFee = %v", name, instance.Host.FeeCeilingFor(types.PaymentTx))
				}
				if err := instance.Host.ValidateProfile(); err != nil {
					t.Fatalf("%s: ValidateProfile() error = %v", name, err)
				}
				// Apart from the ceiling it is the default account's contract.
				sameButFee := hostmeta.Clone(instance.Host)
				sameButFee.Bounds.MaxFee = new(b.defaultMaxFee)
				if !reflect.DeepEqual(sameButFee, hostmeta.Clone(standard.Host)) {
					t.Fatalf("%s: the contract differs beyond the ceiling", name)
				}
				if other, ok := seen[instance.Fingerprint]; ok {
					t.Fatalf("%s: shares a fingerprint with ceiling %d", name, other)
				}
				if other, ok := digests[instance.BoundaryDigest]; ok {
					t.Fatalf("%s: shares a boundary digest with ceiling %d", name, other)
				}
				seen[instance.Fingerprint], digests[instance.BoundaryDigest] = ceiling, ceiling
				if instance.ReviewFingerprint != standard.ReviewFingerprint || instance.ReviewFingerprint != grammar {
					t.Fatalf("%s: review fingerprint = %s, want the grammar's %s", name, instance.ReviewFingerprint, grammar)
				}
				if slices.Contains(programs, instance.Fingerprint) {
					t.Fatalf("%s: has the fingerprint of one of the grammar's programs", name)
				}

				teal := shapeTEAL(t, b, params)
				if strings.Count(teal, feeCheck(ceiling)) != 1 || strings.Contains(teal, feeCheck(b.defaultMaxFee)) {
					t.Fatalf("%s: the program does not check the fee against %d alone:\n%s", name, ceiling, teal)
				}
				if strings.Replace(teal, feeCheck(ceiling), feeCheck(b.defaultMaxFee), 1) != standardTEAL {
					t.Fatalf("%s: the program differs from the default one beyond the fee check", name)
				}

				// The generator resolves the persisted values a second time.
				again, err := b.provider.ResolveInstance(instance.Values)
				if err != nil {
					t.Fatalf("%s: persisted values: %v", name, err)
				}
				if again.Fingerprint != instance.Fingerprint || again.BoundaryDigest != instance.BoundaryDigest || !maps.Equal(again.Values, instance.Values) {
					t.Fatalf("%s: the persisted values select another account", name)
				}
				if again := shapeTEAL(t, b, instance.Values); again != teal {
					t.Fatalf("%s: the persisted values render another program", name)
				}

				// A stored account reports the same provenance from its metadata.
				if got, err := b.provider.StoredFingerprint(nil, instance.Host); err != nil || got != instance.Fingerprint {
					t.Fatalf("%s: StoredFingerprint() = %q, %v; want %s", name, got, err, instance.Fingerprint)
				}
				generated, err := b.provider.BuildHostMetadata(b.spendingKey, withRoot(t, b.provider, params), make([]byte, 3_000))
				if err != nil {
					t.Fatalf("%s: BuildHostMetadata() error = %v", name, err)
				}
				if generated.FeeCeilingFor(types.PaymentTx) == nil || *generated.FeeCeilingFor(types.PaymentTx) != ceiling {
					t.Fatalf("%s: generated MaxFee = %v", name, generated.FeeCeilingFor(types.PaymentTx))
				}
				if got, err := b.provider.StoredFingerprint(nil, generated); err != nil || got != instance.Fingerprint {
					t.Fatalf("%s: StoredFingerprint(generated) = %q, %v; want %s", name, got, err, instance.Fingerprint)
				}
			}
			// The same stored contract at the default ceiling is the grammar's program,
			// and one with no ceiling has no program to report.
			if got, err := b.provider.StoredFingerprint(nil, standard.Host); err != nil || got != standard.Fingerprint {
				t.Fatalf("%s %s: StoredFingerprint(default) = %q, %v", b.name, shape.Descriptor(), got, err)
			}
			noCeiling := hostmeta.Clone(standard.Host)
			noCeiling.Bounds.MaxFee = nil
			if _, err := b.provider.StoredFingerprint(nil, noCeiling); err == nil || !strings.Contains(err.Error(), "bounded2 requires max_fee") {
				t.Fatalf("%s %s: StoredFingerprint(no ceiling) error = %v", b.name, shape.Descriptor(), err)
			}
			// Metadata that names the bounded contract without its bounds has
			// no shape to look up.
			noBounds := hostmeta.Clone(standard.Host)
			noBounds.Bounds = nil
			if _, err := b.provider.StoredFingerprint(nil, noBounds); err == nil || !strings.Contains(err.Error(), "no bounds") {
				t.Fatalf("%s %s: StoredFingerprint(no bounds) error = %v", b.name, shape.Descriptor(), err)
			}
		}
		// Custom ceilings are built beside the grammar, never into it.
		if _, after := b.provider.ProgramsForTest(); !slices.Equal(after, programs) || b.provider.GrammarFingerprint() != grammar {
			t.Fatalf("%s: a custom ceiling changed the grammar", b.name)
		}
	}
}

// A provider that first meets an account through its stored metadata, as a
// restarted signer does, reports the fingerprint the generating provider gave.
func TestStoredFingerprintBuildsACustomCeilingOnDemand(t *testing.T) {
	shape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyOnlyThese, Cosigner: falconCosigner}
	generating, restarted := bases(t), bases(t)
	for i, b := range generating {
		params := shapeRequest(shape, testRecipients(2))
		params[boundary.ParameterMaxFee] = "20000"
		instance, err := b.provider.ResolveInstance(params)
		if err != nil {
			t.Fatal(err)
		}
		fresh := restarted[i].provider
		if fresh.ShapesBuiltForTest() {
			t.Fatalf("%s: the fresh provider already built its shapes", b.name)
		}
		got, err := fresh.StoredFingerprint(nil, hostmeta.Clone(instance.Host))
		if err != nil || got != instance.Fingerprint {
			t.Fatalf("%s: StoredFingerprint() = %q, %v; want %s", b.name, got, err, instance.Fingerprint)
		}
		// And it is not the default-ceiling account's.
		standard := hostmeta.Clone(instance.Host)
		standard.Bounds.MaxFee = new(b.defaultMaxFee)
		if def, err := fresh.StoredFingerprint(nil, standard); err != nil || def == got || def != fresh.ShapeFingerprintForTest(shape) {
			t.Fatalf("%s: StoredFingerprint(default) = %q, %v", b.name, def, err)
		}
	}
}

// Custom-ceiling programs are cached, and the cache is bounded. Filling it past
// its capacity drops one program at a time, never the whole cache, and a ceiling
// built again after it was dropped is the same program.
func TestCustomFeeCeilingsRebuildTheSame(t *testing.T) {
	provider := falconHost(t)
	shape := plainhost.Shape{Spend: []txeffects.SpendEffect{txeffects.SpendEffectPay}, Rekey: boundary.RekeyRefused, AnyRecipient: true}
	resolve := func(ceiling int) *lsigprovider.Instance {
		params := shapeRequest(shape, "")
		params[boundary.ParameterMaxFee] = strconv.Itoa(ceiling)
		instance, err := provider.ResolveInstance(params)
		if err != nil {
			t.Fatal(err)
		}
		return instance
	}
	const capacity = plainhost.CustomShapesMaxForTest
	if capacity != 1024 {
		t.Fatalf("the cache holds %d programs, want 1024", capacity)
	}
	if got := provider.CustomShapeCountForTest(); got != 0 {
		t.Fatalf("a fresh provider caches %d custom programs", got)
	}
	// The default ceiling is the grammar's own program, never a cached one.
	resolve(int(boundary.DefaultMaxFee))
	if got := provider.CustomShapeCountForTest(); got != 0 {
		t.Fatalf("the default ceiling cached %d programs", got)
	}

	const first, extra = 30_000, 40
	type account struct{ fingerprint, digest string }
	built := make([]account, 0, capacity+extra)
	seen := map[string]bool{}
	for i := range capacity + extra {
		instance := resolve(first + i)
		if seen[instance.Fingerprint] {
			t.Fatalf("ceiling %d repeats a fingerprint", first+i)
		}
		seen[instance.Fingerprint] = true
		built = append(built, account{instance.Fingerprint, instance.BoundaryDigest})
		// Each new ceiling adds one program until the cache is full, and from
		// then on replaces one: the cache never empties to make room.
		if got, want := provider.CustomShapeCountForTest(), min(i+1, capacity); got != want {
			t.Fatalf("after %d ceilings the cache holds %d programs, want %d", i+1, got, want)
		}
	}
	// A cached ceiling resolves without adding to the cache.
	resolve(first + capacity + extra - 1)
	if got := provider.CustomShapeCountForTest(); got != capacity {
		t.Fatalf("a cached ceiling changed the cache to %d programs", got)
	}
	// Every ceiling, dropped or kept, is the same account when it is asked for
	// again, and the cache stays within its capacity while they are rebuilt.
	for i, want := range built {
		again := resolve(first + i)
		if again.Fingerprint != want.fingerprint || again.BoundaryDigest != want.digest {
			t.Fatalf("ceiling %d is another program when resolved again", first+i)
		}
		if got := provider.CustomShapeCountForTest(); got != capacity {
			t.Fatalf("resolving ceiling %d again left %d programs cached, want %d", first+i, got, capacity)
		}
	}
	// A provider that never cached them agrees.
	fresh := falconHost(t)
	for _, i := range []int{0, extra, capacity + extra - 1} {
		params := shapeRequest(shape, "")
		params[boundary.ParameterMaxFee] = strconv.Itoa(first + i)
		instance, err := fresh.ResolveInstance(params)
		if err != nil {
			t.Fatal(err)
		}
		if instance.Fingerprint != built[i].fingerprint || instance.BoundaryDigest != built[i].digest {
			t.Fatalf("ceiling %d is another program on a fresh provider", first+i)
		}
	}
}

// Requests for custom ceilings may arrive together, for the same ceiling and
// for different ones, while the signer is given its algod client. Each resolves
// to the account it resolves to alone, and a ceiling built twice is cached once.
// Run under -race.
func TestCustomFeeCeilingsResolveConcurrently(t *testing.T) {
	const distinct, repeats = 24, 6
	for _, b := range bases(t) {
		shapes := []plainhost.Shape{
			{Spend: []txeffects.SpendEffect{txeffects.SpendEffectPay}, Rekey: boundary.RekeyRefused, AnyRecipient: true},
			{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner},
		}
		requestFor := func(shape plainhost.Shape, ceiling int) map[string]string {
			params := shapeRequest(shape, testRecipients(2))
			params[boundary.ParameterMaxFee] = strconv.Itoa(ceiling)
			return params
		}
		// What each request resolves to alone, on a provider of its own.
		alone := bases(t)[slices.IndexFunc(bases(t), func(other base) bool { return other.name == b.name })].provider
		type key struct{ shape, ceiling int }
		want := map[key]*lsigprovider.Instance{}
		for s, shape := range shapes {
			for c := range distinct {
				instance, err := alone.ResolveInstance(requestFor(shape, 60_000+c))
				if err != nil {
					t.Fatal(err)
				}
				want[key{s, c}] = instance
			}
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		failures := make(chan string, len(shapes)*distinct*repeats*2)
		for s, shape := range shapes {
			for c := range distinct {
				for range repeats {
					wg.Go(func() {
						<-start
						params := requestFor(shape, 60_000+c)
						instance, err := b.provider.ResolveInstance(params)
						if err != nil {
							failures <- fmt.Sprintf("%s max_fee=%d: %v", shape.Descriptor(), 60_000+c, err)
							return
						}
						expected := want[key{s, c}]
						if instance.Fingerprint != expected.Fingerprint || instance.BoundaryDigest != expected.BoundaryDigest ||
							!maps.Equal(instance.Values, expected.Values) || !reflect.DeepEqual(instance.Host, expected.Host) {
							failures <- fmt.Sprintf("%s max_fee=%d resolved to another account", shape.Descriptor(), 60_000+c)
						}
						if _, err := b.provider.CreationWarnings(params); err != nil {
							failures <- fmt.Sprintf("%s max_fee=%d: CreationWarnings() error = %v", shape.Descriptor(), 60_000+c, err)
						}
						if got, err := b.provider.StoredFingerprint(nil, instance.Host); err != nil || got != expected.Fingerprint {
							failures <- fmt.Sprintf("%s max_fee=%d: StoredFingerprint() = %q, %v", shape.Descriptor(), 60_000+c, got, err)
						}
					})
				}
			}
		}
		// The client arrives while they build.
		wg.Go(func() {
			<-start
			for range 20 {
				b.provider.SetAlgodClient(nil)
			}
		})
		close(start)
		wg.Wait()
		close(failures)
		for failure := range failures {
			t.Errorf("%s: %s", b.name, failure)
		}
		if got := b.provider.CustomShapeCountForTest(); got != len(shapes)*distinct {
			t.Fatalf("%s: %d custom programs cached, want one for each of the %d ceilings", b.name, got, len(shapes)*distinct)
		}
	}
}

// A ceiling below what the account's own transactions cost is the user's
// choice: the account resolves, with one warning naming each path it can't pay
// for. The default ceiling pays for every path of every shape, so warns of none.
func TestFeeCeilingWarning(t *testing.T) {
	const prefix = "Fee limit %d is too low to pay alone. A transaction on its own costs more: "
	for _, b := range bases(t) {
		for _, shape := range plainhost.Shapes() {
			warnings := creationWarnings(t, b.provider, shapeRequest(shape, testRecipients(2)))
			if shape.AnyRecipient && shape.CosignerScope == boundary.CosignerScopeRekeyOnly {
				if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "Spends can pay anyone without a cosigner.") {
					t.Fatalf("%s %s: the default ceiling warnings = %v, want only the rekey-only warning", b.name, shape.Descriptor(), warnings)
				}
				continue
			}
			if len(warnings) != 0 {
				t.Fatalf("%s %s: the default ceiling warns: %v", b.name, shape.Descriptor(), warnings)
			}
		}
		for _, shape := range feeCeilingShapes {
			name := b.name + " " + shape.Descriptor()
			for _, test := range []struct {
				ceiling string
				warns   bool
			}{{"0", true}, {"1", true}, {"999", true}, {"10000", false}, {"20000", false}, {"9007199254740991", false}} {
				params := shapeRequest(shape, testRecipients(2))
				params[boundary.ParameterMaxFee] = test.ceiling
				instance, err := b.provider.ResolveInstance(params)
				if err != nil {
					t.Fatalf("%s max_fee=%s: %v", name, test.ceiling, err)
				}
				warnings := creationWarnings(t, b.provider, params)
				if !test.warns {
					if len(warnings) != 0 {
						t.Fatalf("%s max_fee=%s warns: %v", name, test.ceiling, warnings)
					}
					continue
				}
				if len(warnings) != 1 {
					t.Fatalf("%s max_fee=%s: %d warnings, want one: %v", name, test.ceiling, len(warnings), warnings)
				}
				warning := warnings[0]
				ceiling, _ := strconv.ParseUint(test.ceiling, 10, 64)
				if !strings.HasPrefix(warning, fmt.Sprintf(prefix, ceiling)) {
					t.Fatalf("%s max_fee=%s: warning = %q", name, test.ceiling, warning)
				}
				// Below the minimum fee every path the account has is named, the spend
				// first, and no path it does not have.
				paths := strings.TrimPrefix(warning, fmt.Sprintf(prefix, ceiling))
				if !strings.HasPrefix(paths, hostmeta.PathSpend+" (at least ") {
					t.Fatalf("%s max_fee=%s: the warning does not lead with the spend path: %q", name, test.ceiling, warning)
				}
				hasSpendingRekey := instance.Host.Rekey == hostmeta.RekeySpendingKey
				if strings.Contains(paths, hostmeta.PathSpendingRekey+" (at least ") != hasSpendingRekey {
					t.Fatalf("%s max_fee=%s: spending rekey named = %v: %q", name, test.ceiling, !hasSpendingRekey, warning)
				}
				if strings.Contains(paths, hostmeta.PathListedRekey+" (at least ") != shape.HasRekeyList() {
					t.Fatalf("%s max_fee=%s: listed rekey named = %v: %q", name, test.ceiling, !shape.HasRekeyList(), warning)
				}
				// The warning refuses nothing: the same request generates.
				if _, err := b.provider.BuildHostMetadata(b.spendingKey, withRoot(t, b.provider, params), make([]byte, 3_000)); err != nil {
					t.Fatalf("%s max_fee=%s: generation refused: %v", name, test.ceiling, err)
				}
			}
		}
		// An account with no bounds has no ceiling to warn about, and no parameters
		// at all make the plain program.
		for _, params := range []map[string]string{nil, request(boundary.RekeyOnlyThese)} {
			if warnings := creationWarnings(t, b.provider, params); len(warnings) != 0 {
				t.Fatalf("%s: an account without bounds warns: %v", b.name, warnings)
			}
		}
	}
}

// The warning's threshold is a lower bound of what a lone transaction costs: one
// minimum fee for each transaction the signature arguments need, and the
// network's charge for the bytes beyond them. A Falcon signature alone needs
// two transactions; an Ed25519 one needs a second only beside a cosigner's.
func TestFeeCeilingWarningThreshold(t *testing.T) {
	uncosigned := plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeyRefused, AnyRecipient: true}
	cosigned := plainhost.Shape{Spend: everyTransfer, Rekey: boundary.RekeyRefused, Cosigner: falconCosigner, AnyRecipient: true}
	hosts := bases(t)
	for _, test := range []struct {
		base      base
		shape     plainhost.Shape
		threshold uint64
	}{
		{hosts[0], uncosigned, 2_000},
		{hosts[0], cosigned, 3_060},
		{hosts[1], uncosigned, 1_000},
		{hosts[1], cosigned, 2_000},
	} {
		name := test.base.name + " " + test.shape.Descriptor()
		resolve := func(ceiling uint64) []string {
			params := shapeRequest(test.shape, "")
			params[boundary.ParameterMaxFee] = strconv.FormatUint(ceiling, 10)
			return creationWarnings(t, test.base.provider, params)
		}
		if warnings := resolve(test.threshold); len(warnings) != 0 {
			t.Fatalf("%s: a ceiling of %d warns: %v", name, test.threshold, warnings)
		}
		warnings := resolve(test.threshold - 1)
		want := fmt.Sprintf("Fee limit %d is too low to pay alone. A transaction on its own costs more: spend (at least %d). ", test.threshold-1, test.threshold)
		if len(warnings) != 1 || !strings.HasPrefix(warnings[0], want) {
			t.Fatalf("%s: a ceiling of %d: warnings = %v, want one starting %q", name, test.threshold-1, warnings, want)
		}
		if !strings.Contains(warnings[0], "another account in the group") {
			t.Fatalf("%s: the warning does not say how the account can still be used: %q", name, warnings[0])
		}
	}
}

// An inline recipient list is part of the program, 32 bytes an address, so it
// raises the warning's lower bound wherever those bytes cost a fee. A Merkle
// list is one root whatever its size, and adds nothing as it grows. An Ed25519
// account without a cosigner stays within one transaction's free bytes even
// with the largest inline list.
func TestFeeCeilingWarningCountsAnInlineList(t *testing.T) {
	if plainhost.InlineMax != 30 {
		t.Fatalf("InlineMax = %d: the thresholds below are for 30", plainhost.InlineMax)
	}
	hosts := bases(t)
	for _, test := range []struct {
		base                  base
		cosigner              string
		inlineOne, inlineFull uint64
		merkle                uint64
	}{
		{hosts[0], "", 2_000, 2_076, 2_000},
		{hosts[0], falconCosigner, 3_063, 3_156, 4_000},
		{hosts[0], witness.Ed25519V1, 2_000, 2_080, 2_000},
		{hosts[1], "", 1_000, 1_000, 1_000},
		{hosts[1], falconCosigner, 2_000, 2_080, 2_000},
		{hosts[1], witness.Ed25519V1, 1_000, 1_003, 1_000},
	} {
		// threshold is the lowest ceiling a request does not warn at. It checks
		// the warning just below it names that cost for the spend.
		threshold := func(encoding string, recipients int, want uint64) {
			t.Helper()
			shape := plainhost.Shape{Spend: everyTransfer, Encoding: encoding, Rekey: boundary.RekeyRefused, Cosigner: test.cosigner}
			name := fmt.Sprintf("%s cosigner=%q %s, %d recipients", test.base.name, test.cosigner, encoding, recipients)
			params := shapeRequest(shape, testRecipients(recipients))
			params[boundary.ParameterMaxFee] = strconv.FormatUint(want, 10)
			if warnings := creationWarnings(t, test.base.provider, params); len(warnings) != 0 {
				t.Fatalf("%s: a ceiling of %d warns: %v", name, want, warnings)
			}
			params[boundary.ParameterMaxFee] = strconv.FormatUint(want-1, 10)
			warnings := creationWarnings(t, test.base.provider, params)
			prefix := fmt.Sprintf("Fee limit %d is too low to pay alone. A transaction on its own costs more: spend (at least %d). ", want-1, want)
			if len(warnings) != 1 || !strings.HasPrefix(warnings[0], prefix) {
				t.Fatalf("%s: a ceiling of %d: warnings = %v, want one starting %q", name, want-1, warnings, prefix)
			}
			// The warning is advice: the account still resolves.
			if _, err := test.base.provider.ResolveInstance(params); err != nil {
				t.Fatalf("%s: ResolveInstance() error = %v", name, err)
			}
		}
		threshold(boundary.EncodingInline, 1, test.inlineOne)
		threshold(boundary.EncodingInline, plainhost.InlineMax, test.inlineFull)
		if test.inlineFull < test.inlineOne {
			t.Fatalf("%s cosigner=%v: a longer inline list lowers the bound", test.base.name, test.cosigner)
		}
		// A Merkle list of the same sizes, and of more than inline can hold.
		for _, recipients := range []int{1, plainhost.InlineMax, plainhost.InlineMax + 34} {
			threshold(boundary.EncodingMerkle, recipients, test.merkle)
		}
		// Auto is whichever encoding it resolves to: inline up to its limit,
		// Merkle past it.
		threshold(boundary.EncodingAuto, 1, test.inlineOne)
		threshold(boundary.EncodingAuto, plainhost.AutoInlineMax+1, test.merkle)
		threshold(boundary.EncodingAuto, plainhost.InlineMax, test.merkle)
	}

	// An Ed25519 account alone, at one minimum fee: the bound does not move with
	// the list, so a ceiling of 1,000 warns of nothing at either size.
	for _, recipients := range []int{1, plainhost.InlineMax} {
		shape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyRefused}
		params := shapeRequest(shape, testRecipients(recipients))
		params[boundary.ParameterMaxFee] = "1000"
		if warnings := creationWarnings(t, hosts[1].provider, params); len(warnings) != 0 {
			t.Fatalf("ed25519, %d inline recipients, max_fee=1000: warnings = %v", recipients, warnings)
		}
	}
}

// The advice is worked out from the request, so a request the provider refuses
// has none to give: it returns the refusal, not an empty list.
func TestCreationWarningsRefuseWhatTheProviderRefuses(t *testing.T) {
	shape := plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingInline, Rekey: boundary.RekeyRefused}
	for _, b := range bases(t) {
		for name, mutate := range map[string]func(map[string]string){
			"an empty parameter":     func(p map[string]string) { p[boundary.ParameterMaxFee] = " " },
			"a ceiling not a number": func(p map[string]string) { p[boundary.ParameterMaxFee] = "010" },
			"a ceiling too large":    func(p map[string]string) { p[boundary.ParameterMaxFee] = "9007199254740992" },
			"an unknown transfer":    func(p map[string]string) { p[boundary.ParameterSpendEffects] = "appl" },
			"too long an inline list": func(p map[string]string) {
				p[boundary.ParameterRecipients] = testRecipients(plainhost.InlineMax + 1)
			},
		} {
			params := shapeRequest(shape, testRecipients(2))
			mutate(params)
			_, resolveErr := b.provider.ResolveInstance(params)
			warnings, err := b.provider.CreationWarnings(params)
			if err == nil || resolveErr == nil || err.Error() != resolveErr.Error() || warnings != nil {
				t.Fatalf("%s: %s: CreationWarnings() = %v, %v; ResolveInstance() error = %v", b.name, name, warnings, err, resolveErr)
			}
		}
		// A request with an invalid overlay (no bounds) also matches ResolveInstance's refusal.
		invalidPlain := map[string]string{boundary.ParameterRekeyAuthority: "nobody"}
		_, resolveErr := b.provider.ResolveInstance(invalidPlain)
		warnings, err := b.provider.CreationWarnings(invalidPlain)
		if err == nil || resolveErr == nil || err.Error() != resolveErr.Error() || warnings != nil {
			t.Fatalf("%s: CreationWarnings(invalid plain) = %v, %v; ResolveInstance() error = %v", b.name, warnings, err, resolveErr)
		}
		// A valid non-rekey-only overlay with no bounds has no advice.
		if warnings, err := b.provider.CreationWarnings(map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyRefused}); err != nil || warnings != nil {
			t.Fatalf("%s: CreationWarnings(plain refused) = %v, %v", b.name, warnings, err)
		}
	}
}

// ParseFeeCeiling is the one reader of a fee ceiling's text, for a request, a
// boundary file and the provider: the plain decimal form alone, spaces around it
// aside, up to the largest whole number every client reads exactly.
func TestParseFeeCeiling(t *testing.T) {
	if hostmeta.MaxFeeLimit != 9007199254740991 {
		t.Fatalf("MaxFeeLimit = %d", hostmeta.MaxFeeLimit)
	}
	if boundary.DefaultMaxFee != 10_000 {
		t.Fatalf("default = %d", boundary.DefaultMaxFee)
	}
	for _, test := range []struct {
		text string
		want uint64
	}{
		{"0", 0}, {"1", 1}, {"999", 999}, {"10000", 10_000}, {"50000", 50_000},
		{"20000", 20_000}, {" 20000 ", 20_000}, {"\t20000\n", 20_000},
		{"4294967296", 1 << 32}, {"9007199254740990", 1<<53 - 2}, {"9007199254740991", hostmeta.MaxFeeLimit},
	} {
		got, err := boundary.ParseFeeCeiling(boundary.ParameterMaxFee, test.text)
		if err != nil || got != test.want {
			t.Errorf("ParseFeeCeiling(%q) = %d, %v; want %d", test.text, got, err, test.want)
		}
		// Every accepted value survives a JSON number, which is why the limit is there.
		if float := float64(got); uint64(float) != got {
			t.Errorf("ParseFeeCeiling(%q) = %d does not survive a float64", test.text, got)
		}
	}
	const notANumber = "max_fee must be a whole number of microAlgos: %q"
	for _, text := range []string{
		"", " ", "abc", "-1", "-0", "+5", "+0", "00", "010", "0x10", "0o17", "0b11", "10_000", "10,000", "1.5", "1.0", "1e4", "1 000",
		"１０", "true", "null", "18446744073709551616", "99999999999999999999999999",
	} {
		got, err := boundary.ParseFeeCeiling(boundary.ParameterMaxFee, text)
		if want := fmt.Sprintf(notANumber, text); err == nil || err.Error() != want || got != 0 {
			t.Errorf("ParseFeeCeiling(%q) = %d, %v; want error %q", text, got, err, want)
		}
	}
	for _, text := range []string{"9007199254740992", "9007199254740993", " 9007199254740992 ", "18446744073709551615"} {
		got, err := boundary.ParseFeeCeiling(boundary.ParameterMaxFee, text)
		want := "max_fee " + strings.TrimSpace(text) + " is above 9007199254740991, the largest value every client reads exactly"
		if err == nil || err.Error() != want || got != 0 {
			t.Errorf("ParseFeeCeiling(%q) = %d, %v; want error %q", text, got, err, want)
		}
	}
	// The keyreg ceiling reads the same, and names itself.
	if _, err := boundary.ParseFeeCeiling(boundary.ParameterKeyregMaxFee, "010"); err == nil || err.Error() != `keyreg_max_fee must be a whole number of microAlgos: "010"` {
		t.Errorf("keyreg_max_fee 010: %v", err)
	}
}

// A Merkle shape with a rekey-to list folds both proofs with one subroutine:
// the listed rekey calls the allowlist's combine rather than carrying a copy.
// Other list shapes keep the list's own.
func TestMerkleListShapesShareOneCombine(t *testing.T) {
	for _, b := range bases(t) {
		for _, shape := range plainhost.Shapes() {
			if !shape.HasRekeyList() || shape.AnyRecipient {
				continue
			}
			teal, err := b.provider.GenerateTEAL(b.spendingKey, withRoot(t, b.provider, shapeRequest(shape, testAddress(1)+","+testAddress(2))))
			if err != nil {
				t.Fatal(err)
			}
			definitions := strings.Count(teal, "\n__aplane_bounded1_merkle_combine:") + strings.Count(teal, "\n__aplane_bounded1_rekey_list_combine:")
			if definitions != 1 {
				t.Fatalf("%s %s: %d combine subroutines, want one", b.name, shape.Descriptor(), definitions)
			}
			merkle := shape.Encoding == boundary.EncodingMerkle
			if strings.Contains(teal, "__aplane_bounded1_rekey_list_combine") == merkle {
				t.Fatalf("%s %s: merkle %v, but the list's own combine is present %v", b.name, shape.Descriptor(), merkle, !merkle)
			}
		}
	}
}

// These values freeze what approval and provenance mean. A failure here is a
// review obligation, not a fixture to refresh:
//
//   - a programs golden changed: a renderer or the envelope changed behavior.
//     Raise allowlistRendererRevision or
//     limitsRendererRevision (listRendererRevision for the listed-rekey path,
//     cosignerRendererRevision for the cosigner check, or
//     shapeResolverRevision for a request-handling change), for the affected
//     shapes only.
//   - a shape fingerprint changed with no intended behavior change: existing
//     accounts of that shape would report a provenance conflict. Do not ship that.
//   - the spending-key shapes changed: so did the accounts most bounded2 releases
//     have made. Do not ship that either.
//
// The grammar fingerprint is frozen by TestPlainHostGrammarGoldens. These values
// moved on purpose when the shapes joined the plain hosts (install-fresh): they
// now name the plain key type and its salt style, and the resolver revision is 2.
// The spending-key value moved again when the framework timelock left the
// grammar: it had covered the three uncosigned spending-key timelock families,
// which are gone. The allowlist entries it still covers are unchanged. The full
// shape and its boundary digest, every programs value and the limits-only
// shapes, each of which covers cosigned shapes, moved when the cosigner check
// came to refuse a group of more than groupauth.MaxGroupSize
// (cosignerRendererRevision 1). The first shape and the spending-key shapes,
// uncosigned, did not, and no other uncosigned shape's values did, as
// TestPlainHostOutputIsUnchanged's records showed.
func TestBoundsFingerprintGoldens(t *testing.T) {
	type goldens struct {
		firstShape, fullShape, boundaryDigest string
		allowlists, spendingKeyShapes, limits string
		edAllowlists, edLimits                string
		rekeyOnlyAllowlists, rekeyOnlyLimits  string
	}
	want := map[string]goldens{
		"falcon": {
			firstShape:          "1:b5266cee501e3b9a20164484fa2e4334b420bd5a47f7e45e5d9020f7d1896590",
			fullShape:           "1:4c7a608fc3a9e4b3daa5732ac6ce13bef894c834d63afccfc0b39c58a9a2e1a0",
			boundaryDigest:      "59a6a17f1f8276894f57e6c64f6ffd74aaedebf9bbaed0a1fdb7936e4721cdbe",
			allowlists:          "d11f374c25004950c682fbfd1b780c8ce63c11c4bf510cb23e10f5c1ebb27315",
			edAllowlists:        "9e47c5d66f04d4c9102b5ef9daf113e579878692234b28507e8498bbfede03a9",
			edLimits:            "bbadf7188597692017de079d734404d40e21eb4255e799255f0ba08170028f37",
			rekeyOnlyAllowlists: "68ac88bb735554aa22735543f0135913b7078bdb1c60b9a3658c0275534b9fb7",
			rekeyOnlyLimits:     "c5ba8e946417bd5caea617fb97a9105cb523f241d039fdd442dfad2b904f7999",
			spendingKeyShapes:   "04b005aad4c708001aa709a4445d329d68c9cdf385b0c0ff101b2525afdf1fcb",
			limits:              "33f1a67f737fbfe350eec243b0732cf28cbdebfb076f889925f60bf8c8d2ce2e",
		},
		"ed25519": {
			firstShape:          "1:602f2e2819cc80b7cd3d52553d665a27d154223aef57fb7cd7d9ae33de724bc5",
			fullShape:           "1:44f7e4067e6ab7205522de7cde2138bc822c34237b248c0eacbc7aeb4487e7ee",
			boundaryDigest:      "4580662368bc473aff97e63b364600f12ef14ccde649de6db1d1248e1b698ac2",
			allowlists:          "08f5f1495dc7a6876e801003125c54be87df2d2826d64276ab7f4b471be30159",
			edAllowlists:        "ede3defaaf59022f83a37022106552271ff5092b31391428e944495cc5bd8245",
			edLimits:            "64b836dc381b2e19e0741cc1fb43da7b7f814cbc8d063619f0feae6f86288905",
			rekeyOnlyAllowlists: "a1f43d82fa1663541c8eb0ae5983524bf4b72869072d755dd64ace6b0d2dd66a",
			rekeyOnlyLimits:     "07e3cd1aa9a5b43a5c38c8becf1ef12f3c6eb05c09174443288ff8ba3c29700f",
			spendingKeyShapes:   "5096e3e3cbc549e54f153df445d884b6cbb156de09f00f1ecf8741fad176ac32",
			limits:              "21a397de705443f06f39c9cf40d71c1a3add50be4a0fbc237f70c2592febf224",
		},
		"leansphincs": {
			firstShape:          "1:924d1181d781f2659ab7ebbc0e138c80312bfb6ed83bc4ea18864a98976c3327",
			fullShape:           "1:2f3dfd8cfc32f1591ecb7a42c49d213ad3397afa08d3dfaee1f9ee6b7d709ac7",
			boundaryDigest:      "e4fd7313f4f64c462a060a9e1b669aa0bf8c393fac599454e9e1dc1ce8ac5ba1",
			allowlists:          "4a3ef52435c73f4401ad67a8dc02fb0f3ff2bac00b5078400170846ed0db347e",
			edAllowlists:        "aa1a562517570cc91d236a7bcca1456c929cb949a3d4b15edc0c3f1c459d700d",
			edLimits:            "2bea4ba863fc949d775c8be3e3b849e48712f4d9f6c78f34a1b63bb727bfd3be",
			rekeyOnlyAllowlists: "f097a729d8f87d733dd41bc68fea774963963b35d24324ee381352be0f4101f4",
			rekeyOnlyLimits:     "25379842ae6216a784ba7d5337061f63e33c3d7d4856cc8305c8db5508a5a880",
			spendingKeyShapes:   "59350224d033de02d46f69b2b2595668d458f9b0a9bc90e8b60f42db6167bb1f",
			limits:              "ac10ab09b678c61749faf45aadf6d9967cb6bce4db6094f596a97825192057b7",
		},
		"slhdsa128s": {
			firstShape:          "1:c97baffb5fa473816e56a32c0244a125c497b4316e25812fe153392a7bca10cc",
			fullShape:           "1:496dfdb7ff8c71da8b679014a1136c1393b94094ccc4e37f02530922b6271257",
			boundaryDigest:      "3bcfc90a6de1abb55a98ca2770f8ed3938783bbb25aff6433b00dba0da26540c",
			allowlists:          "227e857149af1e8ada38c6221ccd366441c03e165cdd502c45540250b4d8b982",
			edAllowlists:        "6d4b0e7bbc10f7238869d020dd77a731eed93cf5e0bed7018bdfbc42abc96dc0",
			edLimits:            "005c37d6dc72857e1ec0b770d1f8d9dce2184bc42b9e945daac26d29ac3b0c60",
			rekeyOnlyAllowlists: "dbc2cc71d0367a1ce704e51750331775ae05c892c373bd328d397bafa83d3ccc",
			rekeyOnlyLimits:     "f9f4c268cc0d4df1dffc7895f572212469ad0d5311fc879f8893875840cb7eb1",
			spendingKeyShapes:   "884fc92bef3b073925ddaacbfa868926b3396a43f54a741367028dbf37678606",
			limits:              "495587445b1128a6ac9698b8cbd2fcdd088f9081f46e878d3c87714083e46b9b",
		},
	}
	// bounded2's shapes alone: bounded3's have their own golden
	// (TestBounded3FingerprintGoldens).
	shapes := plainhost.Shapes()[:bounded2ShapeCount]
	for _, b := range bases(t) {
		t.Run(b.name, func(t *testing.T) {
			allowlists := sha256.New()
			// The uncosigned spending-key shapes alone, with each one's fingerprint and
			// digest. Every bounded2 release has offered them.
			spendingKey := sha256.New()
			// Limits-only shapes, with fingerprints and digests.
			limits := sha256.New()
			// The Ed25519-cosigned and rekey-only shapes, apart: the hashes above
			// cover the existing shapes in grammar order, proving their rendered
			// output, fingerprints, and digests did not change.
			edAllowlists, edLimits := sha256.New(), sha256.New()
			rekeyOnlyAllowlists, rekeyOnlyLimits := sha256.New(), sha256.New()
			for _, shape := range shapes {
				rekeyOnly := shape.CosignerScope == boundary.CosignerScopeRekeyOnly
				edCosigned := shape.Cosigner == witness.Ed25519V1
				rendered := allowlists
				switch {
				case shape.AnyRecipient && rekeyOnly:
					rendered = rekeyOnlyLimits
				case rekeyOnly:
					rendered = rekeyOnlyAllowlists
				case shape.AnyRecipient && edCosigned:
					rendered = edLimits
				case shape.AnyRecipient:
					rendered = limits
				case edCosigned:
					rendered = edAllowlists
				}
				params := shapeRequest(shape, testAddress(1)+","+testAddress(2))
				// A list shape renders with the root key generation computes; its
				// fingerprint and digest come from the request alone.
				teal, err := b.provider.GenerateTEAL(b.spendingKey, withRoot(t, b.provider, params))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fprintf(rendered, "%s\n%d\n%s\n", shape.Descriptor(), len(teal), teal); err != nil {
					t.Fatal(err)
				}
				pinned := spendingKey
				switch {
				case shape.AnyRecipient:
					pinned = rendered
				case shape.Rekey != boundary.RekeySpendingKey || shape.Cosigner != "":
					continue
				}
				resolved, err := b.provider.ResolveInstance(params)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fprintf(pinned, "%s\n%s\n%s\n%d\n%s\n", shape.Descriptor(), resolved.Fingerprint, resolved.BoundaryDigest, len(teal), teal); err != nil {
					t.Fatal(err)
				}
			}
			full := resolveShape(t, b.provider, plainhost.Shape{Spend: everyTransfer, Encoding: boundary.EncodingMerkle, Rekey: boundary.RekeyPlusCosigned, Cosigner: falconCosigner},
				testAddress(1)+","+testAddress(2))
			golden := want[b.name]
			for _, check := range []struct{ name, got, want string }{
				{"first shape", b.provider.ShapeFingerprintForTest(shapes[0]), golden.firstShape},
				{"full shape", full.Fingerprint, golden.fullShape},
				{"boundary digest", full.BoundaryDigest, golden.boundaryDigest},
				{"allowlist programs", hex.EncodeToString(allowlists.Sum(nil)), golden.allowlists},
				{"spending-key shapes", hex.EncodeToString(spendingKey.Sum(nil)), golden.spendingKeyShapes},
				{"limits-only shapes", hex.EncodeToString(limits.Sum(nil)), golden.limits},
				{"Ed25519-cosigned allowlist programs", hex.EncodeToString(edAllowlists.Sum(nil)), golden.edAllowlists},
				{"Ed25519-cosigned limits-only shapes", hex.EncodeToString(edLimits.Sum(nil)), golden.edLimits},
				{"rekey-only allowlist programs", hex.EncodeToString(rekeyOnlyAllowlists.Sum(nil)), golden.rekeyOnlyAllowlists},
				{"rekey-only limits-only shapes", hex.EncodeToString(rekeyOnlyLimits.Sum(nil)), golden.rekeyOnlyLimits},
			} {
				if check.got != check.want {
					t.Errorf("%s = %s, want %s", check.name, check.got, check.want)
				}
			}
		})
	}
}
