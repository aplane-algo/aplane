// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	algomnemonic "github.com/algorand/go-algorand-sdk/v2/mnemonic"
)

var testClientPrincipal = auth.RoleClient.PrincipalID("SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ")

func adminProvenance(label string) keys.Provenance {
	return keys.Provenance{Label: label, GeneratedBy: auth.SystemProductAdminPrincipalID}
}

// freshMnemonic is the recovery phrase of a new Ed25519 account.
func freshMnemonic(t *testing.T) []byte {
	t.Helper()
	account := algocrypto.GenerateAccount()
	words, err := algomnemonic.FromPrivateKey(account.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(words)
}

func provenanceOf(ir *productruntime.Runtime, address string) (label, generatedBy string) {
	metadata := ir.KeyIndexSnapshot().KeyMetadata[address]
	return metadata.Label, metadata.GeneratedBy
}

// Generation and import record who wrote the key and its label, and refuse a
// label another key holds, or one the grammar does not admit, before writing
// anything.
func TestGenerationAndImportKeepLabelsUnique(t *testing.T) {
	ctx := context.Background()
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}

	first, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance("treasury"))
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	if label, by := provenanceOf(ir, first.Address); label != "treasury" || by != auth.SystemProductAdminPrincipalID {
		t.Fatalf("recorded provenance = %q, %q", label, by)
	}
	listed, listErr := svc.ListKeys()
	if listErr != nil || len(listed) != 1 || listed[0].Label != "treasury" || listed[0].GeneratedBy != auth.SystemProductAdminPrincipalID {
		t.Fatalf("ListKeys() = %+v, %v", listed, listErr)
	}

	if _, err := svc.GenerateKey(ctx, "native.ed25519", nil, keys.Provenance{Label: "treasury", GeneratedBy: testClientPrincipal}); err == nil ||
		err.Kind != ErrorLabelInUse || !strings.Contains(err.Message, first.Address) {
		t.Fatalf("GenerateKey(held label) error = %v, want label_in_use naming %s", err, first.Address)
	}
	if _, err := svc.ImportKey(ctx, "native.ed25519", freshMnemonic(t), nil, adminProvenance("treasury")); err == nil || err.Kind != ErrorLabelInUse {
		t.Fatalf("ImportKey(held label) error = %v, want label_in_use", err)
	}
	if _, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance("Treasury")); err == nil || err.Kind != ErrorInvalidInput {
		t.Fatalf("GenerateKey(malformed label) error = %v, want invalid input", err)
	}
	if _, err := svc.ImportKey(ctx, "native.ed25519", freshMnemonic(t), nil, adminProvenance("treasury hot")); err == nil || err.Kind != ErrorInvalidInput {
		t.Fatalf("ImportKey(malformed label) error = %v, want invalid input", err)
	}
	if n := ir.KeyCount(); n != 1 {
		t.Fatalf("refused writes left %d keys, want 1", n)
	}

	imported, err := svc.ImportKey(ctx, "native.ed25519", freshMnemonic(t), nil, keys.Provenance{Label: "cold", GeneratedBy: testClientPrincipal})
	if err != nil {
		t.Fatalf("ImportKey() error = %v", err)
	}
	if label, by := provenanceOf(ir, imported.Address); label != "cold" || by != testClientPrincipal {
		t.Fatalf("imported provenance = %q, %q", label, by)
	}
	unlabeled, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance(""))
	if err != nil {
		t.Fatalf("GenerateKey(no label) error = %v", err)
	}
	if label, by := provenanceOf(ir, unlabeled.Address); label != "" || by != auth.SystemProductAdminPrincipalID {
		t.Fatalf("unlabeled provenance = %q, %q", label, by)
	}
}

// A label held twice, which only a direct write into the store makes, never
// stops the store: it loads, both keys are listed, and writes go on. Each
// writer still refuses the label.
func TestADuplicateLabelWrittenIntoTheStoreLoadsAndStaysRefused(t *testing.T) {
	ctx := context.Background()
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}

	active, err := ir.ActiveKeyPaths()
	if err != nil {
		t.Fatal(err)
	}
	var written []string
	for range 2 {
		public, private, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			t.Fatal(genErr)
		}
		payload := keys.NewEd25519Payload(public, private)
		if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
			result, saveErr := keys.SaveNewPayload(active, payload, true, adminProvenance("twice"), kr)
			if saveErr == nil {
				written = append(written, result.Address)
			}
			return saveErr
		}); err != nil {
			t.Fatal(err)
		}
		payload.ZeroSecrets()
	}
	if _, err := ir.Reload(); err != nil {
		t.Fatalf("a store holding a duplicate label did not load: %v", err)
	}
	slices.Sort(written)
	if holders := labelHoldersOnDisk(t, ir)["twice"]; !slices.Equal(holders, written) {
		t.Fatalf("holders of twice = %v, want both %v", holders, written)
	}

	if _, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance("twice")); err == nil || err.Kind != ErrorLabelInUse {
		t.Fatalf("GenerateKey(duplicated label) error = %v, want label_in_use", err)
	}
	if _, err := svc.ImportKey(ctx, "native.ed25519", freshMnemonic(t), nil, adminProvenance("twice")); err == nil || err.Kind != ErrorLabelInUse {
		t.Fatalf("ImportKey(duplicated label) error = %v, want label_in_use", err)
	}
	if _, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance("once")); err != nil {
		t.Fatalf("a write beside the duplicate failed: %v", err)
	}
	if n := ir.KeyCount(); n != 3 {
		t.Fatalf("%d keys, want the two duplicates and one new key", n)
	}
}

// labelHoldersOnDisk is keys.LabelHolders of the runtime's active generation.
func labelHoldersOnDisk(t *testing.T, ir *productruntime.Runtime) map[string][]string {
	t.Helper()
	active, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	var holders map[string][]string
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		var scanErr error
		holders, scanErr = keys.LabelHolders(active, kr, nil)
		return scanErr
	}); err != nil {
		t.Fatal(err)
	}
	return holders
}

// A reload that fails after a write, without entering recovery, keeps the
// view it had, which lacks the new key. The writers read the generation
// itself, so a retry with the same label is refused all the same.
func TestALabelIsHeldOnceWrittenThoughTheReloadFailed(t *testing.T) {
	ctx := context.Background()
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}
	fail := true
	ir.SetBuildFunc(func(kr *crypto.Keyring) (*productruntime.Loaded, error) {
		loaded, err := scanBuildForTest(ir, kr)
		if err == nil && fail {
			err = errors.New("injected transient read failure")
		}
		return loaded, err
	}, productruntime.ReloadEffects{})

	first, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance("treasury"))
	if first == nil || err == nil || err.Kind != ErrorCacheRefresh || !ir.IsUnlocked() || ir.KeyCount() != 0 {
		t.Fatalf("GenerateKey() = %+v, %v with %d keys served; want the key written beside a failed refresh, the view kept", first, err, ir.KeyCount())
	}
	if _, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance("treasury")); err == nil || err.Kind != ErrorLabelInUse || !strings.Contains(err.Message, first.Address) {
		t.Fatalf("GenerateKey(the label just written) error = %v, want label_in_use naming %s", err, first.Address)
	}
	if _, err := svc.ImportKey(ctx, "native.ed25519", freshMnemonic(t), nil, adminProvenance("treasury")); err == nil || err.Kind != ErrorLabelInUse {
		t.Fatalf("ImportKey(the label just written) error = %v, want label_in_use", err)
	}
	fail = false
	if _, err := ir.Reload(); err != nil {
		t.Fatal(err)
	}
	if holders := labelHoldersOnDisk(t, ir)["treasury"]; !slices.Equal(holders, []string{first.Address}) {
		t.Fatalf("holders of treasury = %v, want only %s", holders, first.Address)
	}
}

// A key is written once: importing a key the node holds is refused and leaves
// its record, label and generated_by, as they were.
func TestImportingAHeldKeyLeavesItsRecord(t *testing.T) {
	ctx := context.Background()
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}
	words := freshMnemonic(t)
	imported, err := svc.ImportKey(ctx, "native.ed25519", append([]byte(nil), words...), nil, adminProvenance("cold"))
	if err != nil {
		t.Fatal(err)
	}
	for _, provenance := range []keys.Provenance{
		{GeneratedBy: testClientPrincipal},
		{Label: "cold", GeneratedBy: auth.SystemProductAdminPrincipalID},
		{Label: "other", GeneratedBy: testClientPrincipal},
	} {
		if _, err := svc.ImportKey(ctx, "native.ed25519", append([]byte(nil), words...), nil, provenance); err == nil {
			t.Fatalf("ImportKey(a held key, %+v) succeeded", provenance)
		}
		if label, by := recordOnDisk(t, ir, imported.Address); label != "cold" || by != auth.SystemProductAdminPrincipalID {
			t.Fatalf("after a refused re-import the record holds %q, %q", label, by)
		}
	}
	if _, err := svc.ImportKey(ctx, "native.ed25519", append([]byte(nil), words...), nil, keys.Provenance{GeneratedBy: testClientPrincipal}); err == nil ||
		err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, imported.Address) {
		t.Fatalf("ImportKey(a held key) error = %v, want invalid input naming %s", err, imported.Address)
	}
}

// A generic LogicSig records the label and principal its request gave, and
// generating the same instance again, whose address is the same, is refused
// rather than rewriting who generated it.
func TestAGenericLogicSigRecordsItsRequestsProvenance(t *testing.T) {
	ctx := context.Background()
	registerServiceGenericTemplate(t)
	ir := setupProductRuntime(t)
	installServiceGenericTemplate(t, ir)
	svc := Service{Runtime: ir}
	wireGenericGenerator(t, &svc)
	owner := map[string]string{"owner": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"}

	generated, err := svc.GenerateKey(ctx, serviceGenericKeyType, owner, keys.Provenance{Label: "escrow", GeneratedBy: testClientPrincipal})
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	if label, by := provenanceOf(ir, generated.Address); label != "escrow" || by != testClientPrincipal {
		t.Fatalf("generic LogicSig provenance = %q, %q; want escrow, %s", label, by, testClientPrincipal)
	}
	if _, err := svc.GenerateKey(ctx, serviceGenericKeyType, owner, adminProvenance("")); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, generated.Address) {
		t.Fatalf("GenerateKey(the same instance) error = %v, want invalid input naming %s", err, generated.Address)
	}
	if label, by := recordOnDisk(t, ir, generated.Address); label != "escrow" || by != testClientPrincipal {
		t.Fatalf("after a refused regeneration the record holds %q, %q", label, by)
	}
}

// recordOnDisk is the label and generated_by address's key file holds, read
// from the active generation, so a test sees an overwrite the published index
// would not show until a reload.
func recordOnDisk(t *testing.T, ir *productruntime.Runtime, address string) (label, generatedBy string) {
	t.Helper()
	active, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}
	var info keys.KeyScanInfo
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		report, scanErr := keys.ScanKeysDirectory(active, kr, nil)
		if scanErr == nil {
			info = report.Keys[address]
		}
		return scanErr
	}); err != nil {
		t.Fatal(err)
	}
	return info.Label, info.GeneratedBy
}

// Preparation runs generation's label checks, so a held or malformed label
// is refused before the operator reviews the account rather than after.
func TestPreparationRefusesTheLabelGenerationWould(t *testing.T) {
	ctx := context.Background()
	ir := setupProductRuntime(t)
	svc := Service{Runtime: ir}

	held, err := svc.GenerateKey(ctx, "native.ed25519", nil, adminProvenance("treasury"))
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	if _, err := svc.PrepareGenerateKey(context.Background(), "native.ed25519", nil, "treasury"); err == nil ||
		err.Kind != ErrorLabelInUse || !strings.Contains(err.Message, held.Address) {
		t.Fatalf("PrepareGenerateKey(held label) error = %v, want label_in_use naming %s", err, held.Address)
	}
	if _, err := svc.PrepareGenerateKey(context.Background(), "native.ed25519", nil, "Treasury"); err == nil || err.Kind != ErrorInvalidInput {
		t.Fatalf("PrepareGenerateKey(malformed label) error = %v, want invalid input", err)
	}
	if _, err := svc.PrepareGenerateKey(context.Background(), "native.ed25519", nil, "spare"); err != nil {
		t.Fatalf("PrepareGenerateKey(free label) error = %v", err)
	}
	if n := ir.KeyCount(); n != 1 {
		t.Fatalf("preparation left %d keys, want 1", n)
	}
}
