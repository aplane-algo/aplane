// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	sdkcrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/keystore/keystoretest"
	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/lsigsalt/lsigsalttest"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	ed25519signerreg "github.com/aplane-algo/aplane/internal/signing/ed25519/signerreg"
	nativefalcon1024signerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/templatespec"
	"github.com/aplane-algo/aplane/internal/templatestore"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/generictemplate"
	lsigsignerreg "github.com/aplane-algo/aplane/lsig/signerreg"
)

var testPassphrase = []byte("test-passphrase-for-unit-tests!")

func init() {
	lsigsignerreg.RegisterSigner()
	ed25519signerreg.RegisterSigner()
}

type auditRecorder struct {
	exported  []struct{ address, keyType, outcome string }
	generated []struct {
		address string
		keyType string
	}
	deleted []struct {
		address     string
		deletedPath string
	}
	imported []struct {
		address string
		keyType string
	}
}

type recordingLock struct {
	locks   int
	unlocks int
	held    bool
}

func (l *recordingLock) Lock() {
	l.locks++
	l.held = true
}

func (l *recordingLock) Unlock() {
	l.unlocks++
	l.held = false
}

func (a *auditRecorder) LogKeyGenerated(_ context.Context, address, keyType string) {
	a.generated = append(a.generated, struct {
		address string
		keyType string
	}{address: address, keyType: keyType})
}

func (a *auditRecorder) LogKeyDeleted(_ context.Context, address, deletedPath string) {
	a.deleted = append(a.deleted, struct {
		address     string
		deletedPath string
	}{address: address, deletedPath: deletedPath})
}

func (a *auditRecorder) LogKeyImported(_ context.Context, address, keyType string) {
	a.imported = append(a.imported, struct {
		address string
		keyType string
	}{address: address, keyType: keyType})
}

func setupProductRuntime(t *testing.T) *productruntime.Runtime {
	return setupProductRuntimeWithRole(t, noderole.RoleSigner)
}

func setupProductRuntimeWithRole(t *testing.T, role noderole.Role) *productruntime.Runtime {
	t.Helper()

	tmpDir := t.TempDir()
	keyPaths := storepaths.NewPaths(tmpDir)
	keyring, active := genstoretest.MintFirstAtomic(t, keyPaths, testPassphrase)
	keyring.Zero()
	keyPaths = genstoretest.BindActive(t, keyPaths, active)

	ks := keystore.NewFileKeyStore()
	if err := keystoretest.Unlock(ks, keyPaths, testPassphrase); err != nil {
		t.Fatalf("Unlock(): %v", err)
	}

	ir := productruntime.New(productruntime.Config{
		KeyStore: ks,
		KeyPaths: keyPaths,
		NodeRole: role,
	})
	ir.SetBuildFunc(func(kr *crypto.Keyring) (*productruntime.Loaded, error) {
		return scanBuildForTest(ir, kr)
	}, productruntime.ReloadEffects{})
	ir.SetUnlocked()
	return ir
}

// scanBuildForTest is the reload's build reduced to its key scan: the
// generation the store selects, scanned, with the policy in service carried
// over as verified, so a reload leaves the policy as it found it.
func scanBuildForTest(ir *productruntime.Runtime, kr *crypto.Keyring) (*productruntime.Loaded, error) {
	selection, err := genstore.AuthenticateStoreRootSelection(ir.KeyPaths(), kr)
	if err != nil {
		return nil, err
	}
	contents, err := keystore.ScanGeneration(selection, kr)
	policy, set := ir.PolicyState()
	return &productruntime.Loaded{
		Selection: contents.Selection, PolicyVerified: true, Policy: policy, ASASet: set, Alerts: ir.PolicyAlerts(),
		Contents: contents,
	}, err
}

// reloadKeysForTest reloads as the watcher does, with the fixture's build.
func reloadKeysForTest(ir *productruntime.Runtime, _ storepaths.Paths) error {
	_, err := ir.Reload()
	return err
}

// keyFileOf is the key file the signer serves for address.
func keyFileOf(t *testing.T, ir *productruntime.Runtime, address string) string {
	t.Helper()
	keyFile, err := ir.FindKeyFile(address)
	if err != nil {
		t.Fatal(err)
	}
	return keyFile
}

func TestServiceGenerateKeyEd25519(t *testing.T) {
	ir := setupProductRuntime(t)
	audit := &auditRecorder{}
	svc := Service{AuditLog: audit, Runtime: ir}

	result, err := svc.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey() error = %#v", err)
	}
	if result.Address == "" {
		t.Fatal("GenerateKey() returned empty address")
	}
	if result.KeyType != "native.ed25519" {
		t.Fatalf("GenerateKey() keyType = %q, want native.ed25519", result.KeyType)
	}
	if _, err := ir.FindKeyFile(result.Address); err != nil {
		t.Fatalf("FindKeyFile(%q) error = %v", result.Address, err)
	}
	details, svcErr := svc.GetKeyDetails(result.Address)
	if svcErr != nil {
		t.Fatalf("GetKeyDetails(ed25519) error = %#v", svcErr)
	}
	if details.PublicKeyHex != "" {
		t.Fatalf("GetKeyDetails(ed25519) PublicKeyHex = %q, want hidden", details.PublicKeyHex)
	}
	if len(audit.generated) != 1 {
		t.Fatalf("generated audit count = %d, want 1", len(audit.generated))
	}
}

func TestServiceGenerateKeyCosignerComponent(t *testing.T) {
	for _, keyType := range []string{
		witness.Falcon1024V1,
		witness.Falcon1024V1,
	} {
		t.Run(keyType, func(t *testing.T) {
			ir := setupProductRuntimeWithRole(t, noderole.RoleCosigner)
			audit := &auditRecorder{}
			svc := Service{AuditLog: audit, Runtime: ir}

			result, err := svc.GenerateKey(context.Background(), keyType, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
			if err != nil {
				t.Fatalf("GenerateKey(component) error = %#v", err)
			}
			if result.PublicKeyHex == "" {
				t.Fatal("GenerateKey(component) public key is empty")
			}
			if !witness.IsID(result.Address) {
				t.Fatalf("GenerateKey(component) address = %q, want Witness Key ID", result.Address)
			}
			if result.Address == result.PublicKeyHex {
				t.Fatal("GenerateKey(component) address unexpectedly equals public key hex")
			}
			details, svcErr := svc.GetKeyDetails(result.Address)
			if svcErr != nil {
				t.Fatalf("GetKeyDetails(component) error = %#v", svcErr)
			}
			if details.PublicKeyHex != result.PublicKeyHex {
				t.Fatalf("GetKeyDetails(component) PublicKeyHex = %q, want %q", details.PublicKeyHex, result.PublicKeyHex)
			}
			if !result.IsWitnessKey {
				t.Fatal("GenerateKey(component) IsWitnessKey = false, want true")
			}
			if _, err := ir.FindKeyFile(result.Address); err != nil {
				t.Fatalf("FindKeyFile(%q) error = %v", result.Address, err)
			}
			if len(audit.generated) != 1 || audit.generated[0].address != result.Address {
				t.Fatalf("generated audit = %#v, want component address", audit.generated)
			}
		})
	}
}

func TestServiceGenerateBoundedCosignerFromReference(t *testing.T) {
	configureFalconCompileMock(t)
	ir := setupProductRuntime(t)
	const keyType = "test.falcon1024-bounded-cosigner-keyadmin.v1"
	prepared, err := composeddsa.PrepareKeystoreTemplateRegistration(keyType, []byte(`
schema_version: 2
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: strict
publisher: test
family: falcon1024-bounded-cosigner-keyadmin
version: 1
display_name: Bounded Cosigner Keyadmin Test
valid_rekey_target: true
max_opcode_cost: 20000
bounded:
  contract: bounded2
  spend_effects: [pay]
  max_fee: 10000
  rekey: refused
  cosigner:
    contract: cosigner2
    required_on: [spend]
teal: |
  pushint 1
  assert
`))
	if err != nil {
		t.Fatal(err)
	}
	// Registered as an installed template is, with its valid_rekey_target
	// declaration, which creation needs.
	lsigprovider.RegisterIfAbsent(prepared.Provider)
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: keyType, Source: keytypestate.SourceYAMLComposed, State: keytypestate.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}

	cosignerPublicKey := bytes.Repeat([]byte{0x61}, falcon1024family.PublicKeySize)
	componentKey, err := witness.ID(witness.Falcon1024V1, cosignerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := cosignerrefs.NewExportEnvelope(componentKey, witness.Falcon1024V1, hex.EncodeToString(cosignerPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	referenceJSON, err := json.Marshal(reference)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cosignerrefs.Import(ir.KeyPaths(), "bounded-cosigner", referenceJSON); err != nil {
		t.Fatal(err)
	}

	result, svcErr := (Service{Runtime: ir}).GenerateKey(context.Background(), keyType, map[string]string{
		cosignerrefs.ParamCosignerName: "bounded-cosigner",
	}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if svcErr != nil {
		t.Fatalf("GenerateKey() error = %#v", svcErr)
	}
	summary := ir.KeyStore().GetSigningSummary()[result.Address]
	if summary.Parameters[hostmeta.CosignerPublicKeyParameter] != hex.EncodeToString(cosignerPublicKey) {
		t.Fatalf("stored parameters = %#v", summary.Parameters)
	}
	if summary.Host == nil || summary.Host.Cosigner == nil ||
		summary.Host.Cosigner.ComponentKeyID != componentKey {
		t.Fatalf("stored bounded cosigner metadata = %#v", summary.Host)
	}

	// A Witness Key ID no valid reference holds, beside a reference file that
	// is not valid, is the client's bad input, and the error names the file
	// by its name, not by its path on the signer.
	if err := os.WriteFile(ir.KeyPaths().CosignerRefPath("stray"), []byte(`{"schema":"wrong"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unknown, err := witness.ID(witness.Falcon1024V1, bytes.Repeat([]byte{0x62}, falcon1024family.PublicKeySize))
	if err != nil {
		t.Fatal(err)
	}
	_, svcErr = (Service{Runtime: ir}).GenerateKey(context.Background(), keyType, map[string]string{cosignerrefs.ParamCosignerName: unknown}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if svcErr == nil || svcErr.Kind != ErrorInvalidInput || !strings.Contains(svcErr.Message, `"stray.json": unsupported schema "wrong"`) ||
		strings.Contains(svcErr.Message, ir.KeyPaths().CosignerRefsDir()) {
		t.Fatalf("GenerateKey(unknown Witness Key ID) error = %#v, want the stray file named by its file name", svcErr)
	}
}

func TestServiceGenerateKeyRejectsKeyTypeDisallowedByNodeRole(t *testing.T) {
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}

	result, err := svc.GenerateKey(context.Background(), witness.Falcon1024V1, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("GenerateKey(component in signer node) result = %#v, want nil", result)
	}
	if err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, `node role "signer"`) {
		t.Fatalf("GenerateKey(component in signer node) error = %#v, want node role invalid input", err)
	}

	ir = setupProductRuntimeWithRole(t, noderole.RoleCosigner)
	svc.Runtime = ir
	result, err = svc.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("GenerateKey(ed25519 in cosigner node) result = %#v, want nil", result)
	}
	if err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, `node role "cosigner"`) {
		t.Fatalf("GenerateKey(ed25519 in cosigner node) error = %#v, want node role invalid input", err)
	}
}

func TestServiceGenerateKeyUsesMutationLock(t *testing.T) {
	ir := setupProductRuntime(t)
	lock := &recordingLock{}
	svc := Service{
		Runtime:      ir,
		MutationLock: lock,
	}

	if _, err := svc.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err != nil {
		t.Fatalf("GenerateKey() error = %#v", err)
	}
	if lock.locks != 1 || lock.unlocks != 1 || lock.held {
		t.Fatalf("mutation lock state = locks:%d unlocks:%d held:%v, want balanced single lock", lock.locks, lock.unlocks, lock.held)
	}
}

func TestServiceGenerateKeyRequiresKeyType(t *testing.T) {
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}

	result, err := svc.GenerateKey(context.Background(), "", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("GenerateKey() result = %#v, want nil", result)
	}
	if err == nil || err.Kind != ErrorInvalidInput || err.Message != "key_type is required" {
		t.Fatalf("GenerateKey() error = %#v, want invalid key_type is required", err)
	}
}

func TestServiceGenerateKeyRejectsLibraryProviderBeforeActivation(t *testing.T) {
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}

	result, err := svc.GenerateKey(context.Background(), "aplane.ed25519.v1", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("GenerateKey() result = %#v, want nil", result)
	}
	if err == nil || err.Kind != ErrorInvalidInput {
		t.Fatalf("GenerateKey() error = %#v, want invalid input", err)
	}
}

func TestServiceGenerateKeyRereadsActivationAfterDeactivation(t *testing.T) {
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}
	keyType := "test.activation-reread.v1"
	keytypecatalog.Register(keytypecatalog.Entry{KeyType: keyType, Family: "test.activation-reread", Availability: keytypecatalog.AvailabilityLibrary})

	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: keyType,
		Source:  keytypestate.SourceCompiled,
		State:   keytypestate.StateEnabled,
	}); err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	if err := keytypestate.Delete(ir.KeyPaths(), keyType); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	result, genErr := svc.GenerateKey(context.Background(), keyType, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("GenerateKey() result = %#v, want nil", result)
	}
	if genErr == nil || genErr.Kind != ErrorInvalidInput {
		t.Fatalf("GenerateKey() error = %#v, want invalid input after deactivation", genErr)
	}
}

func TestServiceGenerateKeyRejectsGenericTemplateNotEnabledForRuntime(t *testing.T) {
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}
	keyType := "test.generic-keyadmin-other-productruntime.v1"
	yamlData := []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: generic-keyadmin-other-identity
version: 1
display_name: Generic Keyadmin Other Identity
valid_rekey_target: false
description: Test product-store generation
max_opcode_cost: 20000
parameters: []
runtime_args: []
teal: |
  #pragma version 8
  int 1
  return
`)
	spec, err := generictemplate.ParseTemplateSpec(yamlData)
	if err != nil {
		t.Fatalf("ParseTemplateSpec() error = %v", err)
	}
	if err := generictemplate.ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec() error = %v", err)
	}
	lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec))

	called := false
	svc.GenerateGenericLSig = func(context.Context, string, map[string]string, keys.Provenance) (string, error) {
		called = true
		return "ADDR", nil
	}
	result, genErr := svc.GenerateKey(context.Background(), keyType, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("GenerateKey() result = %#v, want nil", result)
	}
	if genErr == nil || genErr.Kind != ErrorInvalidInput {
		t.Fatalf("GenerateKey() error = %#v, want invalid input", genErr)
	}
	if called {
		t.Fatal("generic generator was called for key type not enabled for identity")
	}
}

func TestServiceDeleteKeyRemovesKeyAndAudits(t *testing.T) {
	ir := setupProductRuntime(t)
	audit := &auditRecorder{}
	svc := Service{AuditLog: audit, Runtime: ir}

	genResult, genErr := svc.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if genErr != nil {
		t.Fatalf("GenerateKey() error = %#v", genErr)
	}
	keyFile, findErr := ir.FindKeyFile(genResult.Address)
	if findErr != nil {
		t.Fatalf("FindKeyFile(%q) before delete error = %v", genResult.Address, findErr)
	}

	delResult, delErr := svc.DeleteKey(context.Background(), genResult.Address)
	if delErr != nil {
		t.Fatalf("DeleteKey() error = %#v", delErr)
	}
	if delResult.DeletedPath == "" {
		t.Fatal("DeleteKey() returned empty deleted path")
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("original key file still present after delete: stat err = %v", err)
	}
	if _, err := os.Stat(delResult.DeletedPath); err != nil {
		t.Fatalf("deleted path %q stat error = %v", delResult.DeletedPath, err)
	}
	if _, err := ir.FindKeyFile(genResult.Address); err == nil {
		t.Fatalf("FindKeyFile(%q) after delete succeeded, want stale snapshot cleared", genResult.Address)
	}
	if len(audit.deleted) != 1 {
		t.Fatalf("deleted audit count = %d, want 1", len(audit.deleted))
	}
}

func TestServiceDeleteKeyRemovesCosignerComponentKey(t *testing.T) {
	ir := setupProductRuntimeWithRole(t, noderole.RoleCosigner)
	svc := Service{Runtime: ir}

	genResult, genErr := svc.GenerateKey(context.Background(), witness.Falcon1024V1, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if genErr != nil {
		t.Fatalf("GenerateKey(component) error = %#v", genErr)
	}
	keyFile, findErr := ir.FindKeyFile(genResult.Address)
	if findErr != nil {
		t.Fatalf("FindKeyFile(%q) before delete error = %v", genResult.Address, findErr)
	}

	delResult, delErr := svc.DeleteKey(context.Background(), genResult.Address)
	if delErr != nil {
		t.Fatalf("DeleteKey(component) error = %#v", delErr)
	}
	if delResult.DeletedPath == "" {
		t.Fatal("DeleteKey(component) returned empty deleted path")
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("cosigner key file still present after delete: stat err = %v", err)
	}
	if _, err := os.Stat(delResult.DeletedPath); err != nil {
		t.Fatalf("deleted cosigner key path %q stat error = %v", delResult.DeletedPath, err)
	}
	if _, err := ir.FindKeyFile(genResult.Address); err == nil {
		t.Fatalf("FindKeyFile(%q) after delete succeeded, want stale snapshot cleared", genResult.Address)
	}
}

func TestServiceDeleteKeyValidatesAddressAndNotFound(t *testing.T) {
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}

	if result, err := svc.DeleteKey(context.Background(), "not-an-address"); result != nil || err == nil || err.Kind != ErrorInvalidInput {
		t.Fatalf("DeleteKey(invalid) = (%#v, %#v), want invalid input error", result, err)
	}

	missing := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	if result, err := svc.DeleteKey(context.Background(), missing); result != nil || err == nil || err.Kind != ErrorNotFound {
		t.Fatalf("DeleteKey(missing) = (%#v, %#v), want not found error", result, err)
	}
}

func TestServiceKeyInventoryReportsTemplateProvenanceWarningsOnly(t *testing.T) {
	keyType := "test.keyadmin-provenance-warning.v1"
	lsigprovider.RegisterIfAbsent(keyadminFingerprintProvider{
		keyType:     keyType,
		fingerprint: "1:" + strings.Repeat("a", 64),
	})

	ir := setupProductRuntime(t)
	bytecode := []byte{0x26, 0x01, 0x01, 0x05, 0x81, 0x01}
	address := logicSigAddressString(t, bytecode)
	payload := keys.NewGenericLSigPayload(keyType, nil, bytecode, "", nil, "1:"+strings.Repeat("b", 64))
	if err := payload.SetLogicSigOpcodeProfile(lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling), false); err != nil {
		t.Fatal(err)
	}
	if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		result, saveErr := keys.SaveNewPayload(ir.KeyPaths(), payload, false, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, mk)
		if saveErr == nil && result.Address != address {
			return fmt.Errorf("saved address %s does not match expected %s", result.Address, address)
		}
		return saveErr
	}); err != nil {
		t.Fatalf("write key file error = %v", err)
	}
	if _, err := ir.Reload(); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}

	list, svcErr := (Service{Runtime: ir}).ListKeys()
	if svcErr != nil {
		t.Fatalf("ListKeys() error = %v", svcErr)
	}
	if len(list) != 1 {
		t.Fatalf("ListKeys() len = %d, want 1", len(list))
	}
	if list[0].Address != address || list[0].KeyType != keyType {
		t.Fatalf("ListKeys()[0] = %+v, want address %s key type %s", list[0], address, keyType)
	}
	if list[0].TemplateProvenanceStatus != lsigprovider.TemplateProvenanceStatusConflict || list[0].TemplateProvenanceNote == "" {
		t.Fatalf("ListKeys() template provenance = (%q, %q), want conflict note", list[0].TemplateProvenanceStatus, list[0].TemplateProvenanceNote)
	}

	details, svcErr := (Service{Runtime: ir}).GetKeyDetails(address)
	if svcErr != nil {
		t.Fatalf("GetKeyDetails() error = %v", svcErr)
	}
	if details.TemplateProvenanceStatus != lsigprovider.TemplateProvenanceStatusConflict || details.TemplateProvenanceNote == "" {
		t.Fatalf("GetKeyDetails() template provenance = (%q, %q), want conflict note", details.TemplateProvenanceStatus, details.TemplateProvenanceNote)
	}

	// A listed key that no longer reads is reported, never shown as an
	// unknown key type.
	keyFile, err := ir.FindKeyFile(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte("not an encrypted key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if list, svcErr := (Service{Runtime: ir}).ListKeys(); svcErr == nil || !strings.Contains(svcErr.Message, address) {
		t.Fatalf("ListKeys() with an unreadable key = (%+v, %v), want an error naming the key", list, svcErr)
	}
	if details, svcErr := (Service{Runtime: ir}).GetKeyDetails(address); svcErr == nil || !strings.Contains(svcErr.Message, address) {
		t.Fatalf("GetKeyDetails() with an unreadable key = (%+v, %v), want an error naming the key", details, svcErr)
	}
}

func TestServiceGenerateKeyGenericPassesThroughSuccessAndErrors(t *testing.T) {
	registerServiceGenericTemplate(t)

	ir := setupProductRuntime(t)
	installServiceGenericTemplate(t, ir)
	svc := Service{Runtime: ir}

	svc.GenerateGenericLSig = func(_ context.Context, keyType string, params map[string]string, _ keys.Provenance) (string, error) {
		if keyType != serviceGenericKeyType {
			t.Fatalf("keyType = %q, want %s", keyType, serviceGenericKeyType)
		}
		if params["owner"] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ" {
			t.Fatalf("params = %#v, want owner", params)
		}
		return "ADDR", nil
	}

	result, err := svc.GenerateKey(context.Background(), serviceGenericKeyType, map[string]string{"owner": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey(generic) error = %#v", err)
	}
	if result.Address != "ADDR" || result.KeyType != serviceGenericKeyType {
		t.Fatalf("GenerateKey(generic) = %#v, want address ADDR keyType %s", result, serviceGenericKeyType)
	}

	svc.GenerateGenericLSig = func(context.Context, string, map[string]string, keys.Provenance) (string, error) {
		return "", errors.New("boom")
	}
	if result, err := svc.GenerateKey(context.Background(), serviceGenericKeyType, map[string]string{"owner": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); result != nil || err == nil || err.Kind != ErrorInternal {
		t.Fatalf("GenerateKey(generic error) = (%#v, %#v), want internal error", result, err)
	}
}

// An enabled plain host creates the plain program; a disabled one refuses the
// key type. Neither takes a mnemonic.
// The Ed25519 plain host is opt-in; the Falcon one is enabled by default, and
// neither takes a mnemonic.
func TestServicePlainHostsCreateOnlyOnceEnabledAndTakeNoMnemonic(t *testing.T) {
	configureFalconCompileMock(t)
	t.Run("aplane.falcon1024.v1 by default", func(t *testing.T) {
		ir := setupProductRuntime(t)
		svc := Service{Runtime: ir, AuditLog: &auditRecorder{}}
		if result, err := svc.GenerateKey(context.Background(), "aplane.falcon1024.v1", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err != nil || result == nil {
			t.Fatalf("GenerateKey(aplane.falcon1024.v1) = %v, %v", result, err)
		}
		if result, err := svc.ImportKey(context.Background(), "aplane.falcon1024.v1", []byte("invalid phrase"), nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); result != nil || err == nil || !strings.Contains(err.Message, "mnemonic import not supported") {
			t.Fatalf("ImportKey(aplane.falcon1024.v1) = %v, %v", result, err)
		}
	})
	for _, keyType := range []string{"aplane.ed25519.v1"} {
		t.Run(keyType, func(t *testing.T) {
			ir := setupProductRuntime(t)
			audit := &auditRecorder{}
			svc := Service{Runtime: ir, AuditLog: audit}
			for state, importRefusal := range map[keytypestate.State]string{
				keytypestate.StateEnabled:  "mnemonic import not supported",
				keytypestate.StateDisabled: "not enabled on this node",
			} {
				if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{KeyType: keyType, Source: keytypestate.SourceCompiled, State: state}); err != nil {
					t.Fatal(err)
				}
				result, err := svc.GenerateKey(context.Background(), keyType, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
				switch state {
				case keytypestate.StateEnabled:
					if err != nil || result == nil {
						t.Fatalf("GenerateKey(%s, enabled) = %v, %v", keyType, result, err)
					}
				default:
					if result != nil || err == nil || !strings.Contains(err.Message, "not enabled on this node") {
						t.Fatalf("GenerateKey(%s, disabled) = %v, %v", keyType, result, err)
					}
				}
				if result, err := svc.ImportKey(context.Background(), keyType, []byte("invalid phrase"), nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); result != nil || err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, importRefusal) {
					t.Fatalf("ImportKey(%s, %s) = %v, %v", keyType, state, result, err)
				}
			}
			if len(audit.generated) != 1 || len(audit.imported) != 0 {
				t.Fatalf("audited %d generated and %d imported keys, want one generated", len(audit.generated), len(audit.imported))
			}
		})
	}
}

func TestServiceImportKeyRejectsKeyTypeDisallowedByNodeRole(t *testing.T) {
	configureFalconCompileMock(t)

	ir := setupProductRuntimeWithRole(t, noderole.RoleCosigner)
	svc := Service{Runtime: ir}
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

	result, err := svc.ImportKey(context.Background(), "aplane.falcon1024.v1", []byte(mnemonic), nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("ImportKey(disallowed node role) result = %#v, want nil", result)
	}
	if err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, `node role "cosigner"`) {
		t.Fatalf("ImportKey(disallowed node role) error = %#v, want node role invalid input", err)
	}
}

func TestServiceImportKeyLockedReturnsLockedError(t *testing.T) {
	ir := setupProductRuntime(t)
	ir.Lock()
	svc := Service{Runtime: ir}
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

	result, err := svc.ImportKey(context.Background(), "aplane.falcon1024.v1", []byte(mnemonic), nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if result != nil {
		t.Fatalf("ImportKey(locked) result = %#v, want nil", result)
	}
	if err == nil || err.Kind != ErrorLocked {
		t.Fatalf("ImportKey(locked) error = %#v, want locked error", err)
	}
}

const serviceGenericKeyType = "test.generic-service-test.v1"

// registerServiceGenericTemplate registers the provider the installed
// template (serviceGenericTemplateYAML) loads as, valid_rekey_target
// declaration included, which key creation needs.
func registerServiceGenericTemplate(t *testing.T) {
	t.Helper()
	spec, err := generictemplate.ParseTemplateSpec(serviceGenericTemplateYAML())
	if err != nil {
		t.Fatalf("ParseTemplateSpec(service generic template) error = %v", err)
	}
	if err := generictemplate.ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec(service generic template) error = %v", err)
	}
	lsigprovider.RegisterIfAbsent(generictemplate.NewYAMLTemplate(spec))
}

func installServiceGenericTemplate(t *testing.T, ir *productruntime.Runtime) {
	t.Helper()
	if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
		_, saveErr := templatestore.SaveTemplateActive(genstoretest.Active(t, ir.KeyPaths()), serviceGenericTemplateYAML(), serviceGenericKeyType, templatespec.TemplateTypeGeneric, mk)
		return saveErr
	}); err != nil {
		t.Fatalf("SaveTemplateActive(service generic template) error = %v", err)
	}
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: serviceGenericKeyType,
		Source:  keytypestate.SourceYAMLGeneric,
		State:   keytypestate.StateEnabled,
	}); err != nil {
		t.Fatalf("keytypestate.Put(service generic template) error = %v", err)
	}
}

func serviceGenericTemplateYAML() []byte {
	return []byte(`schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: generic-service-test
version: 1
display_name: Generic Service Test
valid_rekey_target: false
description: Test generic service template
max_opcode_cost: 20000
parameters:
  - name: owner
    type: address
    required: true
teal: |
  #pragma version 8
  int 1
  return
`)
}

func configureFalconCompileMock(t *testing.T) {
	t.Helper()
	program := lsigsalttest.OffCurve(t, []byte{13, 0x81, 0}, 2)
	client, err := algod.MakeClientWithTransport("http://mock-algod", "", nil, newCompileMock(t, program))
	if err != nil {
		t.Fatalf("MakeClientWithTransport() error = %v", err)
	}
	lsigprovider.ConfigureAlgodClient(client)
}

// falconCompileMockTransport answers algod's compile as algod does in the
// one way generation relies on: each distinct TEAL source compiles to a
// program of its own, so two keys get two addresses. The first source gets
// first, the program a test that compiles once expects; each later one a
// variant of it, off the curve as a compiled program must be.
type falconCompileMockTransport struct {
	t     testing.TB
	first lsigsalt.FindResult
	mu    *sync.Mutex
	// programs is each source compiled so far, by source.
	programs map[string]lsigsalt.FindResult
}

func newCompileMock(t testing.TB, first lsigsalt.FindResult) falconCompileMockTransport {
	return falconCompileMockTransport{t: t, first: first, mu: &sync.Mutex{}, programs: make(map[string]lsigsalt.FindResult)}
}

// compiled is the program source compiles to: the nth source's is first with
// n in its pushint's varint and the last byte chosen off the curve.
func (m falconCompileMockTransport) compiled(source []byte) lsigsalt.FindResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	if program, ok := m.programs[string(source)]; ok {
		return program
	}
	program := m.first
	if n := len(m.programs); n > 0 {
		base := m.first.Bytecode[:len(m.first.Bytecode)-1]
		variant := append(slices.Clone(base), 0x80|byte(n&0x7f), 0x80|byte(n>>7&0x7f), 0)
		program = lsigsalttest.OffCurve(m.t, variant, len(variant)-1)
	}
	m.programs[string(source)] = program
	return program
}

func (m falconCompileMockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost || req.URL.Path != "/v2/teal/compile" {
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader([]byte(`{"message":"unexpected request"}`))),
			Request:    req,
		}, nil
	}
	source, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	program := m.compiled(source)
	body := []byte(`{"result":"` + base64.StdEncoding.EncodeToString(program.Bytecode) + `","hash":"` + program.Address.String() + `"}`)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    req,
	}, nil
}

func logicSigAddressString(t *testing.T, bytecode []byte) string {
	t.Helper()
	lsig := sdkcrypto.LogicSigAccount{Lsig: types.LogicSig{Logic: bytecode}}
	address, err := lsig.Address()
	if err != nil {
		t.Fatalf("LogicSig address error = %v", err)
	}
	return address.String()
}

// A provider whose contract varies by key is compared against the account's own
// definition, on both the list and details paths.
func TestServiceKeyInventoryComparesAccountDefinition(t *testing.T) {
	for _, test := range []struct {
		name       string
		stored     string
		wantStatus string
	}{
		{name: "shape unchanged", stored: "1:" + strings.Repeat("a", 64)},
		{name: "shape changed", stored: "1:" + strings.Repeat("b", 64), wantStatus: lsigprovider.TemplateProvenanceStatusConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			keyType := "test.keyadmin-instance-" + strings.ReplaceAll(test.name, " ", "-") + ".v1"
			lsigprovider.RegisterIfAbsent(keyadminInstanceProvider{keyadminFingerprintProvider{
				keyType:     keyType,
				fingerprint: "1:" + strings.Repeat("c", 64),
			}})
			t.Cleanup(func() { lsigprovider.Unregister(keyType) })

			ir := setupProductRuntime(t)
			bytecode := []byte{0x26, 0x01, 0x01, 0x05, 0x81, 0x01}
			address := logicSigAddressString(t, bytecode)
			payload := keys.NewGenericLSigPayload(keyType, map[string]string{"shape": "list"}, bytecode, "", nil, test.stored)
			if err := payload.SetLogicSigOpcodeProfile(lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling), false); err != nil {
				t.Fatal(err)
			}
			if err := ir.WithKeyring(func(mk *crypto.Keyring) error {
				_, saveErr := keys.SaveNewPayload(ir.KeyPaths(), payload, false, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}, mk)
				return saveErr
			}); err != nil {
				t.Fatalf("write key file error = %v", err)
			}
			if _, err := ir.Reload(); err != nil {
				t.Fatalf("Reload() error = %v", err)
			}

			list, svcErr := (Service{Runtime: ir}).ListKeys()
			if svcErr != nil || len(list) != 1 {
				t.Fatalf("ListKeys() = (%+v, %v)", list, svcErr)
			}
			if list[0].TemplateProvenanceStatus != test.wantStatus {
				t.Fatalf("ListKeys() status = %q, want %q", list[0].TemplateProvenanceStatus, test.wantStatus)
			}
			details, svcErr := (Service{Runtime: ir}).GetKeyDetails(address)
			if svcErr != nil {
				t.Fatalf("GetKeyDetails() error = %v", svcErr)
			}
			if details.TemplateProvenanceStatus != test.wantStatus {
				t.Fatalf("GetKeyDetails() status = %q, want %q", details.TemplateProvenanceStatus, test.wantStatus)
			}
		})
	}
}

func TestServiceGenerateKeyResolvesThroughInstance(t *testing.T) {
	ir := setupProductRuntime(t)
	const keyType = "test.keyadmin-instance-generate.v1"
	lsigprovider.RegisterIfAbsent(keyadminInstanceProvider{keyadminFingerprintProvider{keyType: keyType}})
	t.Cleanup(func() { lsigprovider.Unregister(keyType) })
	svc := Service{AuditLog: &auditRecorder{}, Runtime: ir}

	_, err := svc.GenerateKey(context.Background(), keyType, map[string]string{"shape": "other"}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, "unknown shape") {
		t.Fatalf("GenerateKey(unknown shape) error = %#v", err)
	}
	// A cosigner the parameters ask for is resolved before the instance, and an
	// unknown reference never falls back to an account without one.
	_, err = svc.GenerateKey(context.Background(), keyType, map[string]string{"shape": "list", "cosigner": "missing"}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, "not found") {
		t.Fatalf("GenerateKey(unknown cosigner) error = %#v", err)
	}
}

// A provider with advice about a creation request is asked once for each
// request, after the request resolved, on the preparation and the generation
// path alike. An error from it refuses the request as invalid input. That the
// warnings reach the review and the result is tested with the plain hosts.
func TestServiceAsksTheCreationAdvisorOnce(t *testing.T) {
	ir := setupProductRuntime(t)
	const keyType = "test.keyadmin-advisor.v1"
	advisor := &keyadminAdvisorProvider{keyadminInstanceProvider: keyadminInstanceProvider{keyadminFingerprintProvider{keyType: keyType}}}
	lsigprovider.RegisterIfAbsent(advisor)
	t.Cleanup(func() { lsigprovider.Unregister(keyType) })
	svc := Service{AuditLog: &auditRecorder{}, Runtime: ir}
	params := map[string]string{"shape": "list"}
	requests := map[string]func(map[string]string) *Error{
		"PrepareGenerateKey": func(params map[string]string) *Error {
			_, err := svc.PrepareGenerateKey(context.Background(), keyType, params, "")
			return err
		},
		"GenerateKey": func(params map[string]string) *Error {
			_, err := svc.GenerateKey(context.Background(), keyType, params, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
			return err
		},
	}
	for name, request := range requests {
		// The test type can't be generated, which is decided after the advice: a
		// warning never stands in for a later refusal.
		advisor.warnings, advisor.err, advisor.calls, advisor.asked = []string{"some advice"}, nil, 0, nil
		if err := request(params); err == nil || !strings.Contains(err.Message, "invalid key type") {
			t.Fatalf("%s() error = %#v", name, err)
		}
		if advisor.calls != 1 || !maps.Equal(advisor.asked, params) {
			t.Fatalf("%s(): the advisor was asked %d times, about %v", name, advisor.calls, advisor.asked)
		}

		advisor.err, advisor.calls = errors.New("advice could not be worked out"), 0
		if err := request(params); err == nil || err.Kind != ErrorInvalidInput || err.Message != "advice could not be worked out" {
			t.Fatalf("%s(advisor error) error = %#v", name, err)
		}
		if advisor.calls != 1 {
			t.Fatalf("%s(advisor error): the advisor was asked %d times", name, advisor.calls)
		}

		// A request the provider refuses is refused for that reason, with no advice asked.
		advisor.calls = 0
		if err := request(map[string]string{"shape": "other"}); err == nil || !strings.Contains(err.Message, "unknown shape") || advisor.calls != 0 {
			t.Fatalf("%s(unknown shape) error = %#v after %d calls", name, err, advisor.calls)
		}
	}
}

// keyadminAdvisorProvider has advice about every request it resolves.
type keyadminAdvisorProvider struct {
	keyadminInstanceProvider
	warnings []string
	err      error
	calls    int
	asked    map[string]string
}

func (p *keyadminAdvisorProvider) CreationWarnings(params map[string]string) ([]string, error) {
	p.calls++
	p.asked = maps.Clone(params)
	return p.warnings, p.err
}

// keyadminInstanceProvider selects its contract from a "shape" parameter.
type keyadminInstanceProvider struct {
	keyadminFingerprintProvider
}

func (p keyadminInstanceProvider) CosignerComponentKeyTypes(params map[string]string) ([]string, bool) {
	if params["cosigner"] == "" {
		return nil, false
	}
	return []string{"aplane.witness-falcon1024.v1"}, true
}

func (p keyadminInstanceProvider) ResolveInstance(params map[string]string) (*lsigprovider.Instance, error) {
	if params["shape"] != "list" {
		return nil, errors.New("unknown shape")
	}
	return &lsigprovider.Instance{Values: params}, nil
}

func (p keyadminInstanceProvider) StoredFingerprint(parameters map[string]string, _ *hostmeta.Metadata) (string, error) {
	if parameters["shape"] != "list" {
		return "", errors.New("unknown shape")
	}
	return "1:" + strings.Repeat("a", 64), nil
}

type keyadminFingerprintProvider struct {
	keyType     string
	fingerprint string
}

func (p keyadminFingerprintProvider) KeyType() string       { return p.keyType }
func (p keyadminFingerprintProvider) RoutingFamily() string { return p.keyType }
func (p keyadminFingerprintProvider) Version() int          { return 1 }
func (p keyadminFingerprintProvider) Category() string      { return lsigprovider.CategoryGenericLsig }
func (p keyadminFingerprintProvider) DisplayName() string   { return p.keyType }
func (p keyadminFingerprintProvider) Description() string   { return "provenance test provider" }
func (p keyadminFingerprintProvider) DisplayColor() string  { return "" }
func (p keyadminFingerprintProvider) CreationParams() []lsigprovider.ParameterDef {
	return nil
}
func (p keyadminFingerprintProvider) ValidateCreationParams(map[string]string) error {
	return nil
}
func (p keyadminFingerprintProvider) RuntimeArgs() []lsigprovider.RuntimeArgDef { return nil }
func (p keyadminFingerprintProvider) BuildArgs([]byte, map[string][]byte) ([][]byte, error) {
	return nil, nil
}
func (p keyadminFingerprintProvider) CompatibilityFingerprint() string { return p.fingerprint }

func TestServiceDeleteKeyRemovesStageTable(t *testing.T) {
	ir := setupProductRuntime(t)
	svc := Service{AuditLog: &auditRecorder{}, Runtime: ir}

	genResult, genErr := svc.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if genErr != nil {
		t.Fatalf("GenerateKey() error = %#v", genErr)
	}
	account, err := types.DecodeAddress(genResult.Address)
	if err != nil {
		t.Fatal(err)
	}
	genesis := make([]byte, 32)
	table, err := ir.StageTables().Table(account, genesis, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := table.RecordDerived(0, []types.Address{account}); err != nil {
		t.Fatal(err)
	}
	if err := table.Flush(); err != nil {
		t.Fatal(err)
	}
	tablePath := ir.KeyPaths().StageTablePath(account.String())
	if _, err := os.Stat(tablePath); err != nil {
		t.Fatalf("stage table not written: %v", err)
	}

	if _, delErr := svc.DeleteKey(context.Background(), genResult.Address); delErr != nil {
		t.Fatalf("DeleteKey() error = %#v", delErr)
	}
	if _, err := os.Stat(tablePath); !os.IsNotExist(err) {
		t.Fatalf("stage table still present after key delete: stat err = %v", err)
	}
	fresh, err := ir.StageTables().Table(account, genesis, nil, "")
	if err != nil || fresh.Len() != 0 {
		t.Fatalf("table after delete: len %d, err %v", fresh.Len(), err)
	}
}

func (a *auditRecorder) LogKeyExported(_ context.Context, address, keyType, outcome string) {
	a.exported = append(a.exported, struct{ address, keyType, outcome string }{address, keyType, outcome})
}

// Only the protocol-native key types are enabled by default. A new runtime
// refuses to generate or import the internal LogicSig Falcon type; native
// creation stays available and an unknown key type is still just invalid.
func TestServiceRefusesTheDisabledPlainHostAndKeepsNativeDefaults(t *testing.T) {
	configureFalconCompileMock(t)
	nativefalcon1024signerreg.RegisterSigner()

	ir := setupProductRuntime(t)
	svc := Service{AuditLog: &auditRecorder{}, Runtime: ir}
	const want = "key type aplane.ed25519.v1 is not enabled on this node"
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

	cosigned := map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyRefused, hostmeta.CosignerPublicKeyParameter: strings.Repeat("41", hostmeta.DefaultCosignerPublicKeySize)}
	if _, err := svc.GenerateKey(context.Background(), "aplane.ed25519.v1", cosigned, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, want) {
		t.Fatalf("GenerateKey(aplane.ed25519.v1) before enabling = %#v, want %q", err, want)
	}
	if _, err := svc.ImportKey(context.Background(), "aplane.ed25519.v1", []byte(mnemonic), nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, want) {
		t.Fatalf("ImportKey(aplane.ed25519.v1) before enabling = %#v, want %q", err, want)
	}
	if result, err := svc.GenerateKey(context.Background(), "aplane.falcon1024.v1", cosigned, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err != nil || result.Address == "" {
		t.Fatalf("GenerateKey(aplane.falcon1024.v1) on a new runtime = %+v, %#v; want the Falcon plain host enabled by default", result, err)
	}
	if _, err := svc.GenerateKey(context.Background(), "example.unknown.v1", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err == nil || err.Message != "invalid key type: example.unknown.v1" {
		t.Fatalf("GenerateKey(unknown) = %#v, want the invalid key type refusal", err)
	}
	for _, native := range []string{"native.ed25519", "native.falcon1024"} {
		if result, err := svc.GenerateKey(context.Background(), native, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err != nil || result.Address == "" {
			t.Fatalf("GenerateKey(%s) on a new runtime = %+v, %#v; want the native key type enabled by default", native, result, err)
		}
	}
}

// revokingLock is a mutation lock that a revocation takes first: the
// request waiting on it finds its connection flagged once it holds it.
type revokingLock struct {
	recordingLock
	flag *auth.Revocation
}

func (l *revokingLock) Lock() {
	l.flag.Revoke()
	l.recordingLock.Lock()
}

// A request whose connection a revocation flagged is refused at a
// mutation's admission, under the mutation lock, so one that was waiting
// for the lock while the revocation took it is refused too, and nothing is
// generated or deleted.
func TestRevokedConnectionIsRefusedAtMutationAdmission(t *testing.T) {
	ir := setupProductRuntime(t)
	flag := &auth.Revocation{}
	lock := &revokingLock{flag: flag}
	svc := Service{Runtime: ir, MutationLock: &lock.recordingLock}
	ctx := auth.ContextWithIdentity(context.Background(),
		auth.NewEnrolledKeyIdentity(auth.RoleAgent, "SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ", "", flag))
	provenance := func(label string) keys.Provenance {
		return keys.Provenance{GeneratedBy: auth.RoleAgent.PrincipalID("SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"), Label: label}
	}

	kept, err := svc.GenerateKey(ctx, "native.ed25519", nil, provenance("kept"))
	if err != nil {
		t.Fatalf("GenerateKey() on an unflagged connection = %#v", err)
	}
	svc.MutationLock = lock
	if _, err := svc.GenerateKey(ctx, "native.ed25519", nil, provenance("refused")); err == nil || err.Kind != ErrorUnauthorized {
		t.Fatalf("GenerateKey() once the revocation took the lock = %#v, want unauthorized", err)
	}
	if _, err := svc.DeleteSessionKey(ctx, kept.Address); err == nil || err.Kind != ErrorUnauthorized {
		t.Fatalf("DeleteSessionKey() on a flagged connection = %#v, want unauthorized", err)
	}
	if lock.held || lock.locks != lock.unlocks {
		t.Fatalf("mutation lock left held: locks %d unlocks %d", lock.locks, lock.unlocks)
	}
	if got := len(ir.KeyIndexSnapshot().KeyMetadata); got != 1 {
		t.Fatalf("%d keys after the refusals, want only the one generated before", got)
	}
	if _, err := ir.FindKeyFile(kept.Address); err != nil {
		t.Fatalf("the refused deletion removed the key: %v", err)
	}
}
