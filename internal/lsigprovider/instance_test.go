// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package lsigprovider_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
)

var (
	instanceFingerprintA = "1:" + strings.Repeat("a", 64)
	instanceFingerprintB = "1:" + strings.Repeat("b", 64)
	instanceFingerprintC = "1:" + strings.Repeat("c", 64)
)

// fixedBoundedProvider has one contract for every set of values.
type fixedBoundedProvider struct {
	fingerprintTestProvider
	definitions []lsigprovider.ParameterDef
	metadata    *hostmeta.Metadata
}

func (p fixedBoundedProvider) CreationParams() []lsigprovider.ParameterDef { return p.definitions }
func (p fixedBoundedProvider) HostMetadata() *hostmeta.Metadata {
	return p.metadata
}

// perKeyProvider selects its contract from a "shape" parameter.
type perKeyProvider struct {
	fingerprintTestProvider
	shapes  map[string]string
	nothing bool
}

func (p perKeyProvider) CosignerComponentKeyTypes(params map[string]string) ([]string, bool) {
	if params["cosigner"] == "" {
		return nil, false
	}
	return []string{"test.component.v1", "test.component.v2"}, true
}

func (p perKeyProvider) ResolveInstance(params map[string]string) (*lsigprovider.Instance, error) {
	if p.nothing {
		return nil, nil
	}
	fingerprint, ok := p.shapes[params["shape"]]
	if !ok {
		return nil, errors.New("unknown shape")
	}
	return &lsigprovider.Instance{Values: params, Fingerprint: fingerprint}, nil
}

func (p perKeyProvider) StoredFingerprint(parameters map[string]string, _ *hostmeta.Metadata) (string, error) {
	fingerprint, ok := p.shapes[parameters["shape"]]
	if !ok {
		return "", errors.New("unknown shape")
	}
	return fingerprint, nil
}

func registerForTest(t *testing.T, provider lsigprovider.LSigProvider) {
	t.Helper()
	lsigprovider.Register(provider)
	t.Cleanup(func() { lsigprovider.Unregister(provider.KeyType()) })
}

func TestFixedProviderInstanceMatchesItsDefinition(t *testing.T) {
	metadata := &hostmeta.Metadata{
		Bounds:   &hostmeta.Bounds{Layer3Policy: hostmeta.Layer3PolicyFixedAllowlist},
		Cosigner: &hostmeta.CosignerAuthorization{ComponentKeyType: "test.component.v1"},
	}
	definitions := []lsigprovider.ParameterDef{{Name: "recipients", Type: "address[]"}}
	provider := fixedBoundedProvider{
		fingerprintTestProvider: fingerprintTestProvider{keyType: "instance-fixed-v1", fingerprint: instanceFingerprintA},
		definitions:             definitions,
		metadata:                metadata,
	}

	components, ok := lsigprovider.CosignerComponentKeyTypes(provider, nil)
	if !ok || !slices.Equal(components, []string{"test.component.v1"}) {
		t.Fatalf("CosignerComponentKeyTypes() = (%v, %v)", components, ok)
	}
	instance, err := lsigprovider.ResolveInstance(provider, map[string]string{"recipients": "B, A"})
	if err != nil {
		t.Fatalf("ResolveInstance() error = %v", err)
	}
	if got := instance.Values["recipients"]; got != "A,B" {
		t.Fatalf("Values[recipients] = %q, want the normalized list", got)
	}
	if instance.Fingerprint != instanceFingerprintA || instance.Host != metadata || len(instance.Parameters) != 1 {
		t.Fatalf("instance = %+v", instance)
	}
}

func TestFixedProviderWithoutBoundedContract(t *testing.T) {
	provider := fingerprintTestProvider{keyType: "instance-plain-v1", fingerprint: instanceFingerprintA}
	if components, ok := lsigprovider.CosignerComponentKeyTypes(provider, nil); ok {
		t.Fatalf("CosignerComponentKeyTypes() = %v, want none", components)
	}
	instance, err := lsigprovider.ResolveInstance(provider, nil)
	if err != nil {
		t.Fatalf("ResolveInstance() error = %v", err)
	}
	if instance.Host != nil {
		t.Fatalf("Host = %+v, want nil", instance.Host)
	}
}

func TestPerKeyProviderSelectsItsInstance(t *testing.T) {
	provider := perKeyProvider{
		fingerprintTestProvider: fingerprintTestProvider{keyType: "instance-per-key-v1", fingerprint: instanceFingerprintC},
		shapes:                  map[string]string{"list": instanceFingerprintA},
	}
	// A per-key provider reports every type its cosigner may have.
	if components, ok := lsigprovider.CosignerComponentKeyTypes(provider, map[string]string{"cosigner": "ops"}); !ok || len(components) != 2 {
		t.Fatalf("CosignerComponentKeyTypes(cosigner) = (%v, %v)", components, ok)
	}
	if components, ok := lsigprovider.CosignerComponentKeyTypes(provider, nil); ok {
		t.Fatalf("CosignerComponentKeyTypes(none) = %v, want none", components)
	}
	if _, err := lsigprovider.ResolveInstance(provider, map[string]string{"shape": "other"}); err == nil {
		t.Fatal("ResolveInstance(unknown shape) succeeded")
	}
	provider.nothing = true
	if _, err := lsigprovider.ResolveInstance(provider, map[string]string{"shape": "list"}); err == nil {
		t.Fatal("ResolveInstance() accepted a nil instance")
	}
}

func TestCreationFingerprint(t *testing.T) {
	registerForTest(t, fingerprintTestProvider{keyType: "instance-created-fixed-v1", fingerprint: instanceFingerprintA})
	registerForTest(t, perKeyProvider{
		fingerprintTestProvider: fingerprintTestProvider{keyType: "instance-created-per-key-v1", fingerprint: instanceFingerprintC},
		shapes:                  map[string]string{"list": instanceFingerprintB},
	})

	if got, err := lsigprovider.CreationFingerprint("instance-created-fixed-v1", nil); err != nil || got != instanceFingerprintA {
		t.Fatalf("CreationFingerprint(fixed) = (%q, %v), want the type fingerprint", got, err)
	}
	// A per-key account records its shape, never the type-wide fingerprint.
	got, err := lsigprovider.CreationFingerprint("instance-created-per-key-v1", map[string]string{"shape": "list"})
	if err != nil || got != instanceFingerprintB {
		t.Fatalf("CreationFingerprint(per-key) = (%q, %v), want the shape fingerprint", got, err)
	}
	if _, err := lsigprovider.CreationFingerprint("instance-created-per-key-v1", map[string]string{"shape": "other"}); err == nil {
		t.Fatal("CreationFingerprint(unknown shape) succeeded")
	}
	if got, err := lsigprovider.CreationFingerprint("instance-created-unregistered-v1", nil); err != nil || got != "" {
		t.Fatalf("CreationFingerprint(unregistered) = (%q, %v), want none", got, err)
	}
}

func TestCompareAccountProvenance(t *testing.T) {
	const keyType = "instance-provenance-v1"
	list := map[string]string{"shape": "list"}
	// The type-wide fingerprint differs from every stored one, as it would once
	// a shape is added. Only the account's own shape may decide the result.
	registerForTest(t, perKeyProvider{
		fingerprintTestProvider: fingerprintTestProvider{keyType: keyType, fingerprint: instanceFingerprintC},
		shapes:                  map[string]string{"list": instanceFingerprintA, "changed": instanceFingerprintB},
	})

	for _, test := range []struct {
		name       string
		stored     string
		parameters map[string]string
		want       string
	}{
		{name: "unrelated shape added", stored: instanceFingerprintA, parameters: list},
		{name: "own shape changed", stored: instanceFingerprintA, parameters: map[string]string{"shape": "changed"}, want: lsigprovider.TemplateProvenanceStatusConflict},
		{name: "shape no longer available", stored: instanceFingerprintA, parameters: map[string]string{"shape": "gone"}, want: lsigprovider.TemplateProvenanceStatusUnavailable},
		{name: "another fingerprint version", stored: "2:" + strings.Repeat("a", 64), parameters: list, want: lsigprovider.TemplateProvenanceStatusConflict},
		{name: "nothing recorded", parameters: list},
	} {
		t.Run(test.name, func(t *testing.T) {
			status, note := lsigprovider.CompareAccountProvenance(keyType, test.stored, test.parameters, nil)
			if status != test.want {
				t.Fatalf("status = %q (%s), want %q", status, note, test.want)
			}
			if (status == "") != (note == "") {
				t.Fatalf("status %q has note %q", status, note)
			}
		})
	}
}

func TestCompareAccountProvenanceKeepsFixedBehavior(t *testing.T) {
	const keyType = "instance-provenance-fixed-v1"
	registerForTest(t, fingerprintTestProvider{keyType: keyType, fingerprint: instanceFingerprintA})
	for _, stored := range []string{instanceFingerprintA, instanceFingerprintB, ""} {
		status, note := lsigprovider.CompareAccountProvenance(keyType, stored, nil, nil)
		wantStatus, wantNote := lsigprovider.CompareTemplateFingerprint(keyType, stored)
		if status != wantStatus || note != wantNote {
			t.Fatalf("stored %q: (%q, %q), want (%q, %q)", stored, status, note, wantStatus, wantNote)
		}
	}
	if status, _ := lsigprovider.CompareAccountProvenance("instance-provenance-missing-v1", instanceFingerprintA, nil, nil); status != lsigprovider.TemplateProvenanceStatusUnavailable {
		t.Fatalf("unregistered provider status = %q", status)
	}
}

// listProvider is a template whose framework policy checks the list in the
// parameter it names.
type listProvider struct {
	fixedBoundedProvider
	recipients string
}

func (p listProvider) RecipientsParameter() string { return p.recipients }

// perKeyListProvider is a compiled-in type that checks a list for the
// accounts that ask for one.
type perKeyListProvider struct{ perKeyProvider }

func (perKeyListProvider) RecipientsParameter() string { return "recipients" }

// The parameter holding an account's enforced list is named by the account's
// own record when that has it, and otherwise by the registered definition: a
// template's while that is the one the account recorded, a compiled-in type's
// always. No other answer is given.
func TestRecipientListParameter(t *testing.T) {
	const keyType = "instance-list-v1"
	registerForTest(t, listProvider{recipients: "payees",
		fixedBoundedProvider: fixedBoundedProvider{fingerprintTestProvider: fingerprintTestProvider{keyType: keyType, fingerprint: instanceFingerprintA}}})
	registerForTest(t, perKeyListProvider{perKeyProvider{fingerprintTestProvider: fingerprintTestProvider{keyType: "instance-per-key-v1", fingerprint: instanceFingerprintA}}})
	registerForTest(t, fingerprintTestProvider{keyType: "instance-no-list-v1", fingerprint: instanceFingerprintA})
	host := func(policy string, derived ...hostmeta.DerivedArg) *hostmeta.Metadata {
		return &hostmeta.Metadata{Bounds: &hostmeta.Bounds{Layer3Policy: policy}, DerivedArgs: derived}
	}
	proofs := []hostmeta.DerivedArg{
		{Kind: hostmeta.DerivedArgRekeyListProof, Parameter: hostmeta.RekeyListEntriesParameter},
		{Kind: hostmeta.DerivedArgMerkleProof, Parameter: "stored"},
	}
	for _, tc := range []struct {
		name, keyType, fingerprint string
		metadata                   *hostmeta.Metadata
		want                       string
	}{
		{"an inline list", keyType, instanceFingerprintA, host(hostmeta.Layer3PolicyFixedAllowlist), "payees"},
		{"an inline list beside a custom rule", keyType, instanceFingerprintA, host(hostmeta.Layer3PolicyFixedAllowlistCustom), "payees"},
		{"another definition's inline list", keyType, instanceFingerprintB, host(hostmeta.Layer3PolicyFixedAllowlist), ""},
		{"an inline list whose definition was not recorded", keyType, "", host(hostmeta.Layer3PolicyFixedAllowlist), ""},
		{"an inline list whose definition is not registered", "instance-gone-v1", instanceFingerprintA, host(hostmeta.Layer3PolicyFixedAllowlist), ""},
		{"an inline list whose definition names none", "instance-no-list-v1", instanceFingerprintA, host(hostmeta.Layer3PolicyFixedAllowlist), ""},
		{"a compiled-in type's inline list, under another fingerprint", "instance-per-key-v1", instanceFingerprintB, host(hostmeta.Layer3PolicyFixedAllowlist), "recipients"},
		{"a compiled-in type's account without a list", "instance-per-key-v1", instanceFingerprintA, host(hostmeta.Layer3PolicyNone), ""},
		{"a Merkle list", keyType, instanceFingerprintB, host(hostmeta.Layer3PolicyMerkleAllowlist, proofs...), "stored"},
		{"a Merkle list whose definition is not registered", "instance-gone-v1", "", host(hostmeta.Layer3PolicyMerkleAllowlistCustom, proofs...), "stored"},
		{"a Merkle list the record does not name", keyType, instanceFingerprintA, host(hostmeta.Layer3PolicyMerkleAllowlist, proofs[:1]...), ""},
		{"the author's own rule", keyType, instanceFingerprintA, host(hostmeta.Layer3PolicyCustom, proofs...), ""},
		{"no rule", keyType, instanceFingerprintA, host(hostmeta.Layer3PolicyNone), ""},
		{"no bounds", keyType, instanceFingerprintA, &hostmeta.Metadata{}, ""},
		{"no host contract", keyType, instanceFingerprintA, nil, ""},
	} {
		if got := lsigprovider.RecipientListParameter(tc.keyType, tc.fingerprint, tc.metadata); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
