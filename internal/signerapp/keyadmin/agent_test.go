// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"bytes"
	"context"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/witness"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
)

const agentTestFingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// agentContext is a request from an enrolled agent key's live connection.
func agentContext() context.Context {
	return auth.ContextWithIdentity(context.Background(),
		auth.NewEnrolledKeyIdentity(auth.RoleAgent, agentTestFingerprint, "", &auth.Revocation{}))
}

func agentProvenance(label string) keys.Provenance {
	return keys.Provenance{GeneratedBy: auth.RoleAgent.PrincipalID(agentTestFingerprint), Label: label}
}

// cosignedSelectorRequest is a bounded plain-host account whose cosigner is
// named by selector, a reference name or a Witness Key ID.
func cosignedSelectorRequest(selector string) map[string]string {
	return map[string]string{
		boundary.ParameterSpendEffects:   "pay",
		boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
		boundary.ParameterRekeyAuthority: boundary.RekeySpendingKey,
		cosignerrefs.ParamCosignerName:   selector,
	}
}

// An agent's generation gives a label and names its cosigner only by the
// Witness Key ID of an imported reference; preparation judges it the same
// way. Refusals write nothing, and a caller of another role keeps every
// other way of naming a cosigner.
func TestAgentGenerationRules(t *testing.T) {
	ir, service, publicKey := setupPlainHost(t)
	keyID, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx := agentContext()
	rawKey := map[string]string{}
	maps.Copy(rawKey, cosignedSelectorRequest(keyID))
	delete(rawKey, cosignerrefs.ParamCosignerName)
	rawKey[hostmeta.CosignerPublicKeyParameter] = hex.EncodeToString(publicKey)
	contradicted := cosignedSelectorRequest(keyID)
	contradicted[hostmeta.CosignerKeyTypeParameter] = witness.Ed25519V1

	for _, tc := range []struct {
		name    string
		keyType string
		label   string
		params  map[string]string
		want    string
	}{
		{"no label", plainHostKeyType, "", cosignedSelectorRequest(keyID), "needs a label"},
		{"a raw cosigner key", plainHostKeyType, "raw", rawKey, "not by " + hostmeta.CosignerPublicKeyParameter},
		{"a reference name", plainHostKeyType, "named", cosignedSelectorRequest(prepareTestReference), "not by a reference name"},
		{"a type contradicting the reference", plainHostKeyType, "typed", contradicted, "contradicts"},
		{"an ID no reference holds", plainHostKeyType, "unknown", cosignedSelectorRequest(strings.Repeat("A", witness.IDLength)), "not found"},
		// Ignoring the cosigner would answer as if the account had it.
		{"a key type that takes no cosigner", "native.ed25519", "native", map[string]string{cosignerrefs.ParamCosignerName: keyID}, "takes no cosigner"},
	} {
		if _, err := service.PrepareGenerateKey(ctx, tc.keyType, tc.params, tc.label); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, tc.want) {
			t.Errorf("%s: PrepareGenerateKey() = %#v, want %q", tc.name, err, tc.want)
		}
		if _, err := service.GenerateKey(ctx, tc.keyType, tc.params, agentProvenance(tc.label)); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, tc.want) {
			t.Errorf("%s: GenerateKey() = %#v, want %q", tc.name, err, tc.want)
		}
	}
	assertNoKeys(t, service)

	prepared, prepareErr := service.PrepareGenerateKey(ctx, plainHostKeyType, cosignedSelectorRequest(keyID), "builder")
	if prepareErr != nil || prepared.CosignerKeyID != keyID {
		t.Fatalf("PrepareGenerateKey(Witness Key ID) = %+v, %#v", prepared, prepareErr)
	}
	generated, genErr := service.GenerateKey(ctx, plainHostKeyType, cosignedSelectorRequest(keyID), agentProvenance("builder"))
	if genErr != nil {
		t.Fatalf("GenerateKey(Witness Key ID) error = %#v", genErr)
	}
	metadata := ir.KeyStore().GetSigningSummary()[generated.Address].Host
	if metadata == nil || metadata.Cosigner == nil || metadata.Cosigner.ComponentKeyID != keyID {
		t.Fatalf("stored contract = %+v, want cosigner %s", metadata, keyID)
	}

	// Without an agent identity the same raw key and reference name pass.
	admin := keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}
	for _, params := range []map[string]string{rawKey, cosignedSelectorRequest(prepareTestReference)} {
		if _, err := service.GenerateKey(context.Background(), plainHostKeyType, params, admin); err != nil {
			t.Errorf("GenerateKey(%v) for the admin = %#v", params, err)
		}
	}
}

// The account resolution chose must embed exactly the reference the agent's
// Witness Key ID resolved to: no cosigner beside an unused reference, none
// without one, and neither another key nor another type.
func TestAgentCosignerMustBeTheChosenInstances(t *testing.T) {
	publicKey := bytes.Repeat([]byte{0x5a}, falcon1024family.PublicKeySize)
	keyID, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	ref := &cosignerrefs.Record{Name: "lab", KeyType: witness.Falcon1024V1, ComponentKey: keyID, PublicKeyHex: hex.EncodeToString(publicKey)}
	instance := func(componentKeyType string, publicKey []byte) *lsigprovider.Instance {
		return &lsigprovider.Instance{
			Values: map[string]string{hostmeta.CosignerPublicKeyParameter: hex.EncodeToString(publicKey)},
			Host:   &hostmeta.Metadata{Cosigner: &hostmeta.CosignerAuthorization{ComponentKeyType: componentKeyType}},
		}
	}
	uncosigned := &lsigprovider.Instance{Host: &hostmeta.Metadata{}}
	other := bytes.Repeat([]byte{0x5b}, falcon1024family.PublicKeySize)

	for _, tc := range []struct {
		name     string
		instance *lsigprovider.Instance
		ref      *cosignerrefs.Record
		refused  bool
	}{
		{"no cosigner and no reference", uncosigned, nil, false},
		{"no host and no reference", &lsigprovider.Instance{}, nil, false},
		{"the reference's key and type", instance(witness.Falcon1024V1, publicKey), ref, false},
		{"a reference the account doesn't use", uncosigned, ref, true},
		{"a cosigner without a reference", instance(witness.Falcon1024V1, publicKey), nil, true},
		{"another key", instance(witness.Falcon1024V1, other), ref, true},
		{"another type", instance(witness.Ed25519V1, publicKey), ref, true},
	} {
		if err := checkAgentCosigner(tc.instance, tc.ref); (err != nil) != tc.refused {
			t.Errorf("%s: checkAgentCosigner() = %#v, want refused %v", tc.name, err, tc.refused)
		}
	}
}

// swappingProvider is the plain host under another key type, whose instance
// embeds another cosigner than the one its parameters name.
type swappingProvider struct {
	lsigprovider.LSigProvider
	resolver lsigprovider.InstanceResolver
	keyType  string
	swapTo   string
}

func (p swappingProvider) KeyType() string { return p.keyType }

func (p swappingProvider) CosignerComponentKeyTypes(params map[string]string) ([]string, bool) {
	return p.resolver.CosignerComponentKeyTypes(params)
}

func (p swappingProvider) ResolveInstance(params map[string]string) (*lsigprovider.Instance, error) {
	instance, err := p.resolver.ResolveInstance(params)
	if err != nil {
		return nil, err
	}
	instance.Values[hostmeta.CosignerPublicKeyParameter] = p.swapTo
	return instance, nil
}

func (p swappingProvider) StoredFingerprint(parameters map[string]string, metadata *hostmeta.Metadata) (string, error) {
	return p.resolver.StoredFingerprint(parameters, metadata)
}

// Resolution checks the agent's cosigner against the instance it chose,
// whatever the provider did with the parameters.
func TestAgentCosignerIsCheckedAgainstTheResolvedInstance(t *testing.T) {
	_, service, publicKey := setupPlainHost(t)
	keyID, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	const keyType = "test.agent-swap.v1"
	base := lsigprovider.Get(plainHostKeyType)
	swapped := swappingProvider{
		LSigProvider: base, resolver: base.(lsigprovider.InstanceResolver), keyType: keyType,
		swapTo: hex.EncodeToString(bytes.Repeat([]byte{0x77}, falcon1024family.PublicKeySize)),
	}
	lsigprovider.RegisterIfAbsent(swapped)
	t.Cleanup(func() { lsigprovider.Unregister(keyType) })

	want := "would not embed cosigner " + keyID
	if _, err := service.PrepareGenerateKey(agentContext(), keyType, cosignedSelectorRequest(keyID), "swapped"); err == nil || !strings.Contains(err.Message, want) {
		t.Errorf("PrepareGenerateKey() for an agent = %#v, want the swapped cosigner refused", err)
	}
	if _, err := service.GenerateKey(agentContext(), keyType, cosignedSelectorRequest(keyID), agentProvenance("swapped")); err == nil || !strings.Contains(err.Message, want) {
		t.Errorf("GenerateKey() for an agent = %#v, want the swapped cosigner refused", err)
	}
	assertNoKeys(t, service)
	if _, err := service.resolveCreation(keyType, cosignedSelectorRequest(keyID), false); err != nil {
		t.Fatalf("resolveCreation() for another caller = %#v, want no agent check", err)
	}
}

// An agent is told that some reference files are not valid, not which ones
// or why: /cosigners leaves them out. The operator still sees both.
func TestAgentIsNotToldAboutInvalidReferences(t *testing.T) {
	ir, service, _ := setupPlainHost(t)
	if err := os.WriteFile(filepath.Join(ir.KeyPaths().CosignerRefsDir(), "secret-partner.json"),
		[]byte(`{"schema":"internal-note: partner onboarding"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unknown := cosignedSelectorRequest(strings.Repeat("A", witness.IDLength))

	_, err := service.PrepareGenerateKey(agentContext(), plainHostKeyType, unknown, "probe")
	if err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, "not valid") ||
		strings.Contains(err.Message, "secret-partner") || strings.Contains(err.Message, "onboarding") {
		t.Errorf("PrepareGenerateKey() for an agent = %#v, want the invalid files not described", err)
	}
	_, err = service.PrepareGenerateKey(context.Background(), plainHostKeyType, unknown, "")
	if err == nil || !strings.Contains(err.Message, "secret-partner") {
		t.Errorf("PrepareGenerateKey() for the admin = %#v, want the invalid file named", err)
	}
}
