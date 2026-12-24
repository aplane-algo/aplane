// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/templatespec"
	"github.com/aplane-algo/aplane/internal/templatestore"
	"github.com/aplane-algo/aplane/internal/witness"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/generictemplate"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// otherAgentContext is a request from a second enrolled agent.
func otherAgentContext() context.Context {
	return auth.ContextWithIdentity(context.Background(),
		auth.NewEnrolledKeyIdentity(auth.RoleAgent, "SHA256:"+strings.Repeat("B", 42)+"A", "", &auth.Revocation{}))
}

// clientContext is a request from an enrolled client key.
func clientContext() context.Context {
	return auth.ContextWithIdentity(context.Background(),
		auth.NewEnrolledKeyIdentity(auth.RoleClient, "SHA256:"+strings.Repeat("C", 42)+"A", "", &auth.Revocation{}))
}

// generateAs generates a key for ctx's caller, recording its principal.
func generateAs(t *testing.T, service Service, ctx context.Context, keyType string, params map[string]string, label string) string {
	t.Helper()
	provenance := keys.Provenance{GeneratedBy: auth.IdentityFromContext(ctx).ID, Label: label}
	result, err := service.GenerateKey(ctx, keyType, params, provenance)
	if err != nil {
		t.Fatalf("GenerateKey(%s, %q) error = %#v", keyType, label, err)
	}
	return result.Address
}

// cosignerKeyID is the Witness Key ID of a Falcon cosigner public key.
func cosignerKeyID(t *testing.T, publicKey []byte) string {
	t.Helper()
	keyID, err := witness.ID(witness.Falcon1024V1, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return keyID
}

// compareAddress is a canonical Algorand address no test key holds.
func compareAddress(b byte) string {
	var address types.Address
	address[0], address[31] = b, b
	return address.String()
}

// plantKeyWithoutProvenance writes a key that records no generator, as one
// written before keys recorded it does, and publishes it.
func plantKeyWithoutProvenance(t *testing.T, ir *productruntime.Runtime) string {
	t.Helper()
	address, payload := keystest.Ed25519KeyJSON(t)
	defer crypto.ZeroBytes(payload)
	active, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		sealed, err := kr.Seal(payload, crypto.AccountKeyContext(address))
		if err != nil {
			return err
		}
		return os.WriteFile(keystest.AccountKeyFilePath(active, address), sealed, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ir.Reload(); err != nil {
		t.Fatal(err)
	}
	if generatedBy := ir.KeyIndexSnapshot().KeyMetadata[address].GeneratedBy; generatedBy != "" {
		t.Fatalf("the planted key records generated_by %q", generatedBy)
	}
	return address
}

func requireComparison(t *testing.T, what string, got *Comparison, err *Error, want Comparison) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: CompareGenerateKey() error = %#v", what, err)
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("%s: comparison = %+v, want %+v", what, *got, want)
	}
}

// The request that made a key compares as a match with it: a cosigned
// bounded account named by Witness Key ID, one with a rekey-to list, whose
// generated root the request never carries, and a native key. A comparison
// writes nothing: no key, no generation, no reload.
// cosignedKeyregRequest is a cosigned bounded3 account with a keyreg ceiling,
// its cosigner named by selector.
func cosignedKeyregRequest(selector string) map[string]string {
	params := cosignedSelectorRequest(selector)
	params[boundary.ParameterSpendEffects] = "pay,keyreg"
	params[boundary.ParameterKeyregMaxFee] = "2010000"
	return params
}

func TestCompareGenerateKeyMatchesTheRequestThatMadeTheKey(t *testing.T) {
	ir, service, publicKey := setupPlainHost(t)
	ctx := agentContext()
	// Addresses sort one way as text and the other as bytes: a base32 digit
	// stands for more than a letter, and comes before it.
	twoTargets := generalParams(boundary.RekeyOnlyThese)
	twoTargets[boundary.ParameterRekeyTo] = compareAddress(1) + "," + compareAddress(0xff)
	for _, tc := range []struct {
		name    string
		keyType string
		params  map[string]string
	}{
		{"cosigned bounded", plainHostKeyType, cosignedSelectorRequest(cosignerKeyID(t, publicKey))},
		{"cosigned bounded3", plainHostKeyType, cosignedKeyregRequest(cosignerKeyID(t, publicKey))},
		{"rekey-to list", plainHostKeyType, generalParams(boundary.RekeyOnlyThese)},
		{"rekey-to list of two", plainHostKeyType, twoTargets},
		{"native", "native.ed25519", nil},
	} {
		label := strings.ReplaceAll(tc.name, " ", "-")
		address := generateAs(t, service, ctx, tc.keyType, tc.params, label)
		if tc.name == "rekey-to list" {
			if _, rooted := ir.KeyIndexSnapshot().KeyMetadata[address].Parameters[hostmeta.RekeyListRootParameter]; !rooted {
				t.Fatalf("%s: the key records no rekey-to list root", tc.name)
			}
		}
		active, activeErr := ir.ActivePaths()
		if activeErr != nil {
			t.Fatal(activeErr)
		}
		before := ir.KeyIndexSnapshot()

		got, err := service.CompareGenerateKey(ctx, tc.keyType, tc.params, label, address)
		requireComparison(t, tc.name, got, err, Comparison{Result: ComparisonMatch})

		after := ir.KeyIndexSnapshot()
		activeAfter, activeErr := ir.ActivePaths()
		if activeErr != nil {
			t.Fatal(activeErr)
		}
		if after.Revision != before.Revision || len(after.KeyMetadata) != len(before.KeyMetadata) ||
			activeAfter.GenerationID() != active.GenerationID() {
			t.Fatalf("%s: the comparison changed the store: revision %d -> %d, keys %d -> %d, generation %s -> %s", tc.name,
				before.Revision, after.Revision, len(before.KeyMetadata), len(after.KeyMetadata), active.GenerationID(), activeAfter.GenerationID())
		}
	}
}

// Each fact differs on its own: another key type alone, which decides the
// answer without comparing anything else; a parameter alone, another
// cosigner of the same type under the same program; and the definition with
// the parameter that chose it.
func TestCompareGenerateKeyNamesEachDifference(t *testing.T) {
	ir, service, publicKey := setupPlainHost(t)
	ctx := agentContext()
	held := cosignedSelectorRequest(cosignerKeyID(t, publicKey))
	address := generateAs(t, service, ctx, plainHostKeyType, held, "treasury")

	got, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, "treasury", address)
	requireComparison(t, "another key type", got, err, Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactKeyType}}})

	otherKey, _ := importPrepareReference(t, ir, "other-cosigner", 0x64)
	got, err = service.CompareGenerateKey(ctx, plainHostKeyType, cosignedSelectorRequest(cosignerKeyID(t, otherKey)), "treasury", address)
	requireComparison(t, "another cosigner", got, err, Comparison{Result: ComparisonDiffers, Differences: []Difference{
		{Fact: FactParameter, Name: hostmeta.CosignerPublicKeyParameter},
	}})

	refused := cosignedSelectorRequest(cosignerKeyID(t, publicKey))
	refused[boundary.ParameterRekeyAuthority] = boundary.RekeyRefused
	got, err = service.CompareGenerateKey(ctx, plainHostKeyType, refused, "treasury", address)
	requireComparison(t, "another rekey authority", got, err, Comparison{Result: ComparisonDiffers, Differences: []Difference{
		{Fact: FactDefinition},
		{Fact: FactParameter, Name: boundary.ParameterRekeyAuthority},
	}})

	// A cosigned bounded3 account's keyreg ceiling is part of its program.
	keyreg := cosignedKeyregRequest(cosignerKeyID(t, publicKey))
	validator := generateAs(t, service, ctx, plainHostKeyType, keyreg, "validator")
	unlimited := maps.Clone(keyreg)
	delete(unlimited, boundary.ParameterKeyregMaxFee)
	got, err = service.CompareGenerateKey(ctx, plainHostKeyType, unlimited, "validator", validator)
	requireComparison(t, "no keyreg ceiling", got, err, Comparison{Result: ComparisonDiffers, Differences: []Difference{
		{Fact: FactDefinition},
		{Fact: FactParameter, Name: boundary.ParameterKeyregMaxFee},
	}})
}

// compareHeld decides from the held key's record: a definition it recorded
// none of can't be established, a rotating key records no parameters, and a
// fact that differs outranks one that can't be established.
func TestCompareHeldDecidesFromTheRecord(t *testing.T) {
	const keyType = "test.compare.v1"
	prepared := &PreparedGeneration{KeyType: keyType, Fingerprint: "def-1", Parameters: map[string]string{"a": "1"}}
	lsig := func(fingerprint string, params map[string]string) keys.KeyScanInfo {
		return keys.KeyScanInfo{KeyType: keyType, Category: keys.CategoryDSALsig, TemplateFingerprint: fingerprint, Parameters: params}
	}
	listed := func(params map[string]string) keys.KeyScanInfo {
		held := lsig("def-1", params)
		held.Host = &hostmeta.Metadata{RekeyList: &hostmeta.RekeyList{Contract: hostmeta.RekeyListContractV1, RootHex: params[hostmeta.RekeyListRootParameter]}}
		return held
	}
	// The list, not the host, decides: a host without one generated no root.
	unlisted := func(params map[string]string) keys.KeyScanInfo {
		held := lsig("def-1", params)
		held.Host = &hostmeta.Metadata{}
		return held
	}
	root := hostmeta.RekeyListRootParameter
	rooted := &PreparedGeneration{KeyType: keyType, Fingerprint: "def-1", Parameters: map[string]string{root: "01"}}
	for _, tc := range []struct {
		name     string
		prepared *PreparedGeneration
		held     keys.KeyScanInfo
		want     Comparison
	}{
		{"the same definition and parameters", prepared, lsig("def-1", map[string]string{"a": "1"}), Comparison{Result: ComparisonMatch}},
		{"the root a host's rekey-to list generated beside them", prepared, listed(map[string]string{"a": "1", root: "00"}), Comparison{Result: ComparisonMatch}},
		{"a parameter named as the root, on a key with no host list", rooted, lsig("def-1", map[string]string{root: "02"}),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: root}}}},
		{"a parameter named as the root, equal", rooted, lsig("def-1", map[string]string{root: "01"}), Comparison{Result: ComparisonMatch}},
		{"a parameter named as the root, on a host with no list", &PreparedGeneration{KeyType: keyType, Fingerprint: "def-1"}, unlisted(map[string]string{root: "02"}),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: root}}}},
		{"a parameter requested empty and not recorded", &PreparedGeneration{KeyType: keyType, Parameters: map[string]string{"a": ""}}, lsig("", nil),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: "a"}}}},
		{"a parameter recorded empty and not requested", &PreparedGeneration{KeyType: keyType}, lsig("", map[string]string{"a": ""}),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: "a"}}}},
		{"no definition on either side", &PreparedGeneration{KeyType: keyType}, keys.KeyScanInfo{KeyType: keyType, Category: keys.CategoryEd25519},
			Comparison{Result: ComparisonMatch}},
		{"no definition recorded", prepared, lsig("", map[string]string{"a": "1"}),
			Comparison{Result: ComparisonUnverifiable, Differences: []Difference{{Fact: FactDefinition}}}},
		{"a parameter recorded and not requested", prepared, lsig("def-1", map[string]string{"a": "1", "b": "2"}),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: "b"}}}},
		{"a parameter requested and not recorded", prepared, lsig("def-1", nil),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: "a"}}}},
		{"a difference outranks what can't be established", prepared, lsig("", map[string]string{"a": "2"}),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: "a"}}}},
		{"a definition recorded where the request has none", &PreparedGeneration{KeyType: keyType}, lsig("def-1", nil),
			Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactDefinition}}}},
		{"a rotating key's network", &PreparedGeneration{KeyType: keyType, Parameters: map[string]string{"network": "abc"}},
			keys.KeyScanInfo{KeyType: keyType, Category: keys.CategoryRotatingLsig},
			Comparison{Result: ComparisonUnverifiable, Differences: []Difference{{Fact: FactParameter, Name: "network"}}}},
	} {
		if got := compareHeld(tc.prepared, tc.held); !reflect.DeepEqual(*got, tc.want) {
			t.Errorf("%s: compareHeld() = %+v, want %+v", tc.name, *got, tc.want)
		}
	}
}

// An agent compares only the keys it generated: an unknown address is not
// found, and a client's or another agent's key, or one that records no
// generator, is forbidden. Any other caller compares any key.
func TestCompareGenerateKeyComparesOnlyTheCallersOwnKeys(t *testing.T) {
	ir, service, _ := setupPlainHost(t)
	ctx := agentContext()
	mine := generateAs(t, service, ctx, "native.ed25519", nil, "mine")
	clients := generateAs(t, service, clientContext(), "native.ed25519", nil, "clients")
	theirs := generateAs(t, service, otherAgentContext(), "native.ed25519", nil, "theirs")
	operators := plantKeyWithoutProvenance(t, ir)

	for _, tc := range []struct {
		name    string
		address string
		want    ErrorKind
	}{
		{"an unknown address", compareAddress(9), ErrorNotFound},
		{"a client's key", clients, ErrorForbidden},
		{"another agent's key", theirs, ErrorForbidden},
		{"a key that records no generator", operators, ErrorForbidden},
	} {
		if _, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, "probe", tc.address); err == nil || err.Kind != tc.want {
			t.Errorf("%s: CompareGenerateKey() = %#v, want %s", tc.name, err, tc.want)
		}
	}
	admin := auth.ContextWithIdentity(context.Background(), auth.NewProductIdentity("ipc-passphrase"))
	got, err := service.CompareGenerateKey(admin, "native.ed25519", nil, "mine", mine)
	requireComparison(t, "the product admin", got, err, Comparison{Result: ComparisonMatch})
}

// The compared key's own label passes the label check, and only that key's:
// a label another key holds is still label_in_use, and preparation, which
// compares nothing, still refuses the held label.
func TestCompareGenerateKeyPassesOnlyTheComparedKeysLabel(t *testing.T) {
	_, service, _ := setupPlainHost(t)
	ctx := agentContext()
	address := generateAs(t, service, ctx, "native.ed25519", nil, "treasury")
	generateAs(t, service, ctx, "native.ed25519", nil, "hot")

	for _, label := range []string{"treasury", "fresh"} {
		got, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, label, address)
		requireComparison(t, "label "+label, got, err, Comparison{Result: ComparisonMatch})
	}
	if _, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, "hot", address); err == nil || err.Kind != ErrorLabelInUse {
		t.Fatalf("CompareGenerateKey(another key's label) = %#v, want label_in_use", err)
	}
	if _, err := service.PrepareGenerateKey(ctx, "native.ed25519", nil, "treasury"); err == nil || err.Kind != ErrorLabelInUse {
		t.Fatalf("PrepareGenerateKey(a held label) = %#v, want label_in_use", err)
	}
}

// A comparison runs every check preparation runs, so a request generation
// would refuse is refused rather than compared: the agent rules, and a
// restriction the operator set after the key was made.
func TestCompareGenerateKeyRunsPreparationsChecks(t *testing.T) {
	ir, service, publicKey := setupPlainHost(t)
	ctx := agentContext()
	params := cosignedSelectorRequest(cosignerKeyID(t, publicKey))
	address := generateAs(t, service, ctx, plainHostKeyType, params, "treasury")

	if _, err := service.CompareGenerateKey(ctx, plainHostKeyType, params, "", address); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, "needs a label") {
		t.Fatalf("CompareGenerateKey(no label) = %#v, want the agent rules' refusal", err)
	}
	ir.Config().SetGenerationRequirements(true, false)
	t.Cleanup(func() { ir.Config().SetGenerationRequirements(false, false) })
	if _, err := service.CompareGenerateKey(ctx, plainHostKeyType, params, "treasury", address); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, "require_contained") {
		t.Fatalf("CompareGenerateKey(under require_contained) = %#v, want preparation's refusal", err)
	}
}

const rootedGenericKeyType = "test.compare-rooted.v1"

// rootedGenericYAML is a generic template with a creation parameter that
// has the rekey-to list root's name: no host reserves it here.
func rootedGenericYAML() []byte {
	return []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: compare-rooted
version: 1
display_name: Compare Rooted
valid_rekey_target: false
description: A generic template whose parameter has the rekey-to list root's name
max_opcode_cost: 20000
parameters:
  - name: owner
    type: address
    required: true
  - name: rekey_to_root
    type: address
    required: true
teal: |
  #pragma version 8
  txn RekeyTo
  addr @rekey_to_root
  ==
  txn CloseRemainderTo
  addr @owner
  ==
  &&
  return
`)
}

// A generic LogicSig key records its creation parameters, so each is
// compared, one named as the rekey-to list's root included: only a host
// with a rekey-to list generates that parameter, and a generic template may
// declare one its program reads.
func TestCompareGenerateKeyComparesAGenericKeysParameters(t *testing.T) {
	spec, err := generictemplate.ParseTemplateSpec(rootedGenericYAML())
	if err != nil {
		t.Fatal(err)
	}
	if err := generictemplate.ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec() = %v, want the template admitted", err)
	}
	if err := generictemplate.ValidateSpecAdmission(spec); err != nil {
		t.Fatalf("ValidateSpecAdmission() = %v, want the template admitted", err)
	}
	lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec))
	t.Cleanup(func() { lsigprovider.Unregister(rootedGenericKeyType) })
	ir := setupProductRuntime(t)
	if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		_, saveErr := templatestore.SaveTemplateActive(genstoretest.Active(t, ir.KeyPaths()), rootedGenericYAML(), rootedGenericKeyType, templatespec.TemplateTypeGeneric, mk)
		return saveErr
	}); err != nil {
		t.Fatal(err)
	}
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{KeyType: rootedGenericKeyType, Source: keytypestate.SourceYAMLGeneric, State: keytypestate.StateEnabled}); err != nil {
		t.Fatal(err)
	}
	service := Service{Runtime: ir}
	wireGenericGenerator(t, &service)
	ctx := agentContext()
	root := hostmeta.RekeyListRootParameter
	held := map[string]string{"owner": compareAddress(1), root: compareAddress(2)}
	address := generateAs(t, service, ctx, rootedGenericKeyType, held, "escrow")

	got, cmpErr := service.CompareGenerateKey(ctx, rootedGenericKeyType, held, "escrow", address)
	requireComparison(t, "the request that made the key", got, cmpErr, Comparison{Result: ComparisonMatch})
	for _, tc := range []struct {
		name   string
		change string
	}{
		{"another owner", "owner"},
		{"another value named as the root", root},
	} {
		request := maps.Clone(held)
		request[tc.change] = compareAddress(3)
		got, cmpErr := service.CompareGenerateKey(ctx, rootedGenericKeyType, request, "escrow", address)
		requireComparison(t, tc.name, got, cmpErr, Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactParameter, Name: tc.change}}})
	}
}

// A rotating key records no creation parameters, so the request that made
// it compares as unverifiable. A rotating request generation refuses is
// refused by preparation and by the comparison alike, never compared:
// preparation runs the generator's own check of the network.
func TestCompareGenerateKeyRefusesARotatingRequestGenerationRefuses(t *testing.T) {
	_, service := setupRotatingHolder(t)
	ctx := agentContext()
	network := map[string]string{rotatingkey.RotatingNetworkParameter: "testnet"}
	address := generateAs(t, service, ctx, rotatingTestKeyType, network, "rot")

	got, err := service.CompareGenerateKey(ctx, rotatingTestKeyType, network, "rot", address)
	requireComparison(t, "the request that made the key", got, err, Comparison{Result: ComparisonUnverifiable, Differences: []Difference{
		{Fact: FactParameter, Name: rotatingkey.RotatingNetworkParameter},
	}})
	for _, tc := range []struct {
		name   string
		params map[string]string
	}{
		{"no network", nil},
		{"an unknown network", map[string]string{rotatingkey.RotatingNetworkParameter: "nowhere"}},
		{"another parameter", map[string]string{rotatingkey.RotatingNetworkParameter: "testnet", "extra": "1"}},
	} {
		if _, err := service.GenerateKey(ctx, rotatingTestKeyType, tc.params, agentProvenance("refused")); err == nil || err.Kind != ErrorInvalidInput {
			t.Fatalf("%s: GenerateKey() = %#v, want generation's refusal", tc.name, err)
		}
		if _, err := service.PrepareGenerateKey(ctx, rotatingTestKeyType, tc.params, "refused"); err == nil || err.Kind != ErrorInvalidInput {
			t.Errorf("%s: PrepareGenerateKey() = %#v, want generation's refusal", tc.name, err)
		}
		if _, err := service.CompareGenerateKey(ctx, rotatingTestKeyType, tc.params, "rot", address); err == nil || err.Kind != ErrorInvalidInput {
			t.Errorf("%s: CompareGenerateKey() = %#v, want generation's refusal", tc.name, err)
		}
	}
}

// A rotating request may name a network the signer configures beyond the
// built-in ones: preparation resolves it to its genesis hash as generation
// does, checks the resolved request, and prepares what generation makes.
func TestPrepareGenerateKeyResolvesAConfiguredRotatingNetwork(t *testing.T) {
	_, service := setupRotatingHolder(t)
	const localGenesis = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	service.Networks = func() apconfig.GenesisHashNetworkResolver {
		return mustNetworks(map[string]string{rotatingTestGenesis: "testnet", localGenesis: "localnet"})
	}
	ctx := agentContext()
	request := map[string]string{rotatingkey.RotatingNetworkParameter: "localnet"}
	prepared, err := service.PrepareGenerateKey(ctx, rotatingTestKeyType, request, "local")
	if err != nil {
		t.Fatalf("PrepareGenerateKey(localnet) = %#v, want it prepared", err)
	}
	generated, genErr := service.GenerateKey(ctx, rotatingTestKeyType, request, agentProvenance("local"))
	if genErr != nil {
		t.Fatalf("GenerateKey(localnet) = %#v", genErr)
	}
	want := map[string]string{rotatingkey.RotatingNetworkParameter: localGenesis}
	if !maps.Equal(prepared.Parameters, want) || !maps.Equal(generated.Parameters, want) {
		t.Fatalf("prepared %v, generated %v, want both %v", prepared.Parameters, generated.Parameters, want)
	}
}

// A key type the store enables and this binary has neither a LogicSig
// provider nor a generator for is refused by preparation, as generation
// refuses it.
func TestPrepareGenerateKeyRefusesAKeyTypeWithNoGenerator(t *testing.T) {
	ir, service, _ := setupPlainHost(t)
	const keyType = "test.no-generator.v1"
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{KeyType: keyType, Source: keytypestate.SourceCompiled, State: keytypestate.StateEnabled}); err != nil {
		t.Fatal(err)
	}
	ctx := agentContext()
	if _, err := service.GenerateKey(ctx, keyType, nil, agentProvenance("refused")); err == nil {
		t.Fatal("GenerateKey() succeeded, want generation's refusal")
	}
	if _, err := service.PrepareGenerateKey(ctx, keyType, nil, "refused"); err == nil || err.Kind != ErrorInvalidInput {
		t.Fatalf("PrepareGenerateKey() = %#v, want bad_request", err)
	}
}

// installGenericTemplate installs and enables a generic template whose
// program reads only its owner, so two families render the same program.
func installGenericTemplate(t *testing.T, ir *productruntime.Runtime, family string) string {
	t.Helper()
	keyType := "test." + family + ".v1"
	yaml := []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: ` + family + `
version: 1
display_name: Compare Generic
valid_rekey_target: false
description: A generic template whose program reads only its owner
max_opcode_cost: 20000
parameters:
  - name: owner
    type: address
    required: true
teal: |
  #pragma version 8
  txn CloseRemainderTo
  addr @owner
  ==
  return
`)
	spec, err := generictemplate.ParseTemplateSpec(yaml)
	if err != nil {
		t.Fatal(err)
	}
	lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec))
	t.Cleanup(func() { lsigprovider.Unregister(keyType) })
	if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		_, saveErr := templatestore.SaveTemplateActive(genstoretest.Active(t, ir.KeyPaths()), yaml, keyType, templatespec.TemplateTypeGeneric, mk)
		return saveErr
	}); err != nil {
		t.Fatal(err)
	}
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{KeyType: keyType, Source: keytypestate.SourceYAMLGeneric, State: keytypestate.StateEnabled}); err != nil {
		t.Fatal(err)
	}
	return keyType
}

// reloadsFail makes every reload of ir fail after it reads the store, or
// none, so a key write leaves the published index behind the store.
func reloadsFail(ir *productruntime.Runtime, fail bool) {
	ir.SetBuildFunc(func(kr *crypto.Keyring) (*productruntime.Loaded, error) {
		loaded, err := scanBuildForTest(ir, kr)
		if err == nil && fail {
			err = errors.New("injected read failure")
		}
		return loaded, err
	}, productruntime.ReloadEffects{})
}

// A comparison answers from the store, never from the published index, which
// a reload that fails after a key write leaves behind the store: a key the
// index still lists and the store no longer holds is not found, one the
// store holds and the index does not list is compared, and a key deleted
// and made again under the same selector (a generic LogicSig's address is
// its program's hash) is compared as the store records it, its generator and
// its key type included.
func TestCompareGenerateKeyAnswersFromTheStore(t *testing.T) {
	ir := setupProductRuntime(t)
	first := installGenericTemplate(t, ir, "compare-first")
	second := installGenericTemplate(t, ir, "compare-second")
	service := Service{Runtime: ir}
	wireGenericGenerator(t, &service)
	admin := auth.ContextWithIdentity(context.Background(), auth.NewProductIdentity("ipc-passphrase"))
	mine, theirs := agentContext(), otherAgentContext()
	params := map[string]string{"owner": compareAddress(1)}
	address := generateAs(t, service, mine, first, params, "escrow")
	native := generateAs(t, service, mine, "native.ed25519", nil, "hot")
	deleteKey := func(address string) {
		t.Helper()
		if _, err := service.DeleteKey(admin, address); err == nil || err.Kind != ErrorCacheRefresh {
			t.Fatalf("DeleteKey(%s) = %#v, want the key deleted and its reload failed", address, err)
		}
	}
	generateUnpublished := func(ctx context.Context, keyType string, params map[string]string, label string) string {
		t.Helper()
		result, err := service.GenerateKey(ctx, keyType, params, keys.Provenance{GeneratedBy: auth.IdentityFromContext(ctx).ID, Label: label})
		if err == nil || err.Kind != ErrorCacheRefresh || result == nil {
			t.Fatalf("GenerateKey(%s) = %+v, %#v, want the key written and its reload failed", keyType, result, err)
		}
		return result.Address
	}

	reloadsFail(ir, true)
	deleteKey(native)
	if _, listed := ir.KeyIndexSnapshot().KeyMetadata[native]; !listed {
		t.Fatal("the index no longer lists the deleted key; the reload did not fail")
	}
	if _, err := service.CompareGenerateKey(mine, "native.ed25519", nil, "hot", native); err == nil || err.Kind != ErrorNotFound {
		t.Errorf("CompareGenerateKey(a key the index lists and the store no longer holds) = %#v, want not_found", err)
	}
	fresh := generateUnpublished(mine, "native.ed25519", nil, "fresh")
	got, err := service.CompareGenerateKey(mine, "native.ed25519", nil, "fresh", fresh)
	requireComparison(t, "a key the store holds and the index does not list", got, err, Comparison{Result: ComparisonMatch})

	deleteKey(address)
	if again := generateUnpublished(theirs, first, params, "theirs"); again != address {
		t.Fatalf("the request made %s again, not %s", again, address)
	}
	if served := ir.KeyIndexSnapshot().KeyMetadata[address]; served.GeneratedBy != auth.IdentityFromContext(mine).ID {
		t.Fatalf("the index serves the key as generated by %q; the reload did not fail", served.GeneratedBy)
	}
	if _, err := service.CompareGenerateKey(mine, first, params, "escrow", address); err == nil || err.Kind != ErrorForbidden {
		t.Errorf("CompareGenerateKey(a key the store records as another agent's) = %#v, want forbidden", err)
	}
	got, err = service.CompareGenerateKey(theirs, first, params, "theirs", address)
	requireComparison(t, "the agent the store records", got, err, Comparison{Result: ComparisonMatch})

	deleteKey(address)
	if again := generateUnpublished(mine, second, params, "escrow"); again != address {
		t.Fatalf("the second key type made %s, not %s", again, address)
	}
	got, err = service.CompareGenerateKey(mine, first, params, "escrow", address)
	requireComparison(t, "a key the store records under another key type", got, err, Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactKeyType}}})
}

// An entry in the keys directory that does not read leaves the store
// defective, and what it records unknown, so a comparison refuses as an
// agent's enrollment approval does, whichever key it names: a damaged key
// file, and an entry that is no aplane key at all.
func TestCompareGenerateKeyRefusesAStoreThatDoesNotRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, ir *productruntime.Runtime, other string)
	}{
		{"another key's file damaged", func(t *testing.T, ir *productruntime.Runtime, other string) {
			if err := os.WriteFile(keyFileOf(t, ir, other), []byte("garbage"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a stray file", func(t *testing.T, ir *productruntime.Runtime, _ string) {
			active, err := ir.ActivePaths()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(active.KeysDir()+"/stray.txt", []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ir, service, _ := setupPlainHost(t)
			ctx := agentContext()
			mine := generateAs(t, service, ctx, "native.ed25519", nil, "mine")
			other := generateAs(t, service, ctx, "native.ed25519", nil, "other")
			tc.damage(t, ir, other)
			for _, address := range []string{mine, other, compareAddress(9)} {
				if _, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, "mine", address); err == nil || err.Kind != ErrorInternal || !strings.Contains(err.Message, "do not read") {
					t.Errorf("CompareGenerateKey(%s) = %#v, want the store's damage refused", address, err)
				}
			}
		})
	}
}

// Reading the store needs the keyring: a locked signer is answered as
// locked, not as a store that failed to read.
func TestStoredKeysAnswersALockedSignerAsLocked(t *testing.T) {
	ir, _, _ := setupPlainHost(t)
	ir.Lock()
	if _, err := storedKeys(ir); err == nil || err.Kind != ErrorLocked {
		t.Fatalf("storedKeys(locked) = %#v, want locked", err)
	}
}

// A comparison needs the signer unlocked, and checks it under the mutation
// lock every key write takes: one queued behind a write that leaves the
// signer in recovery is refused, not run on what the write left.
func TestCompareGenerateKeyRunsUnderTheMutationLock(t *testing.T) {
	ir, service, _ := setupPlainHost(t)
	ctx := agentContext()
	address := generateAs(t, service, ctx, "native.ed25519", nil, "treasury")
	var mu sync.Mutex
	service.MutationLock = &mu

	done := make(chan *Error, 1)
	mu.Lock() // a key write holds the lock
	go func() {
		_, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, "treasury", address)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond) // let the comparison queue on the lock
	ir.EnterRecovery(nil)             // the write's reload failed
	mu.Unlock()
	if err := <-done; err == nil || err.Kind != ErrorLocked || !strings.Contains(err.Message, "signer is not unlocked") {
		t.Fatalf("queued CompareGenerateKey() = %#v, want the locked refusal", err)
	}

	ir.Lock()
	if _, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, "treasury", address); err == nil || err.Kind != ErrorLocked || !strings.Contains(err.Message, "signer is not unlocked") {
		t.Fatalf("CompareGenerateKey() on a locked signer = %#v, want the locked refusal", err)
	}
}

// The agent rules on the resolved request hold for a comparison as for
// generation: an agent names no cosigner for a key type that takes none,
// and the account must embed the cosigner the agent named.
func TestCompareGenerateKeyAppliesTheAgentRulesToTheResolvedRequest(t *testing.T) {
	_, service, publicKey := setupPlainHost(t)
	keyID := cosignerKeyID(t, publicKey)
	ctx := agentContext()
	native := generateAs(t, service, ctx, "native.ed25519", nil, "hot")
	cosigned := generateAs(t, service, ctx, plainHostKeyType, cosignedSelectorRequest(keyID), "treasury")

	if _, err := service.CompareGenerateKey(ctx, "native.ed25519", cosignedSelectorRequest(keyID), "hot", native); err == nil || !strings.Contains(err.Message, "takes no cosigner") {
		t.Errorf("CompareGenerateKey(a cosigner for a key type that takes none) = %#v, want the agent rule's refusal", err)
	}
	const keyType = "test.compare-swap.v1"
	base := lsigprovider.Get(plainHostKeyType)
	lsigprovider.RegisterIfAbsent(swappingProvider{
		LSigProvider: base, resolver: base.(lsigprovider.InstanceResolver), keyType: keyType,
		swapTo: hex.EncodeToString(bytes.Repeat([]byte{0x77}, falcon1024family.PublicKeySize)),
	})
	t.Cleanup(func() { lsigprovider.Unregister(keyType) })
	if _, err := service.CompareGenerateKey(ctx, keyType, cosignedSelectorRequest(keyID), "treasury", cosigned); err == nil || !strings.Contains(err.Message, "would not embed cosigner "+keyID) {
		t.Errorf("CompareGenerateKey(a swapped cosigner) = %#v, want the agent rule's refusal", err)
	}
}

// The address names a key in the canonical form the node names its keys
// by: an Algorand address on a signer, a Witness Key ID on a cosigner, where
// an agent compares the witness keys it generated. Any other form is
// refused before anything is read.
func TestCompareGenerateKeyTakesTheNodesKeySelector(t *testing.T) {
	_, service, _ := setupPlainHost(t)
	ctx := agentContext()
	address := generateAs(t, service, ctx, "native.ed25519", nil, "hot")
	cosigner := setupProductRuntimeWithRole(t, noderole.RoleCosigner)
	witnessService := Service{Runtime: cosigner}
	id := generateAs(t, witnessService, ctx, witness.Falcon1024V1, nil, "witness")
	tampered := []byte(address)
	tampered[10] = map[bool]byte{true: 'B', false: 'A'}[tampered[10] == 'A']
	// The last character's two low bits are padding: flipping one leaves the
	// same bytes in a non-canonical form.
	const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	padded := []byte(address)
	padded[len(padded)-1] = base32Alphabet[strings.IndexByte(base32Alphabet, padded[len(padded)-1])^1]

	for _, bad := range []string{"", "not-an-address", strings.ToLower(address), " " + address + " ", string(tampered), string(padded), id} {
		if _, err := service.CompareGenerateKey(ctx, "native.ed25519", nil, "hot", bad); err == nil || err.Kind != ErrorInvalidInput {
			t.Errorf("CompareGenerateKey(address %q) on a signer = %#v, want bad_request", bad, err)
		}
	}
	for _, bad := range []string{"", address, strings.ToLower(id), " " + id} {
		if _, err := witnessService.CompareGenerateKey(ctx, witness.Falcon1024V1, nil, "witness", bad); err == nil || err.Kind != ErrorInvalidInput {
			t.Errorf("CompareGenerateKey(address %q) on a cosigner = %#v, want bad_request", bad, err)
		}
	}
	got, err := witnessService.CompareGenerateKey(ctx, witness.Falcon1024V1, nil, "witness", id)
	requireComparison(t, "a witness key on a cosigner", got, err, Comparison{Result: ComparisonMatch})
}
