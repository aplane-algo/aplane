// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backupadmin

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/asasetstore"
	"github.com/aplane-algo/aplane/internal/backup"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keys/keystest"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/keystore/keystoretest"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/policypresetstore"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	"github.com/aplane-algo/aplane/internal/signerapp/storevalidate"
	"github.com/aplane-algo/aplane/internal/storeinit"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/lsig/clientreg"
)

func cosignerPolicyForRestoreTest(key, description string) []byte {
	return []byte(policytest.MustDocument(noderole.RoleCosigner, key, `{"description":"`+description+`"}`))
}

// unlockedCosignerRuntime initializes a cosigner store and returns its
// unlocked runtime.
func unlockedCosignerRuntime(t *testing.T, paths storepaths.Paths) *productruntime.Runtime {
	t.Helper()
	clientreg.RegisterClient()
	if _, err := storeinit.Initialize(backupAdminTestPassphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration, DataDir: paths.Root(), Paths: paths, Role: noderole.RoleCosigner}); err != nil {
		t.Fatal(err)
	}
	keyStore := keystore.NewFileKeyStore()
	if err := keystoretest.Unlock(keyStore, paths, backupAdminTestPassphrase); err != nil {
		t.Fatal(err)
	}
	ir := productruntime.New(productruntime.Config{
		KeyStore: keyStore, KeyPaths: paths,
		NodeRole: noderole.RoleCosigner,
	})
	wireBuild(ir, paths, nil)
	ir.SetUnlocked()
	return ir
}

// writeCosignerArchiveWithPolicy writes a cosigner archive holding one witness
// credential and its encrypted policy.
func writeCosignerArchiveWithPolicy(t *testing.T, paths storepaths.Paths, name string, document func(key string) []byte) (string, string, []byte) {
	t.Helper()
	root := t.TempDir()
	key, payload := keystest.CosignerComponentFalcon1024KeyJSON(t, 0x5a)
	defer crypto.ZeroBytes(payload)
	doc := document(key)
	for dir, data := range map[string][]byte{"apb": payload, "policies": doc} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
		sealed, err := crypto.EncryptStandalone(data, []byte("export-passphrase"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, key+".apb"), sealed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := backup.WriteSealedManifest(root, noderole.RoleCosigner, time.Unix(1_700_000_000, 0), []byte("export-passphrase"), nil); err != nil {
		t.Fatal(err)
	}
	archivePath := backup.BuildManagedArchivePath(paths, name)
	if err := backup.CreateTarGzArchive(root, archivePath); err != nil {
		t.Fatal(err)
	}
	return archivePath, key, doc
}

func activePolicyForRestoreTest(t *testing.T, paths storepaths.Paths, key string) ([]byte, bool) {
	t.Helper()
	active, kr, err := genstore.ResolveStoreRoot(paths, backupAdminTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Zero()
	doc, ok, err := policy.LoadVerifiedKeyPolicy(active, noderole.RoleCosigner, key, kr)
	if err != nil {
		t.Fatal(err)
	}
	return doc.Bytes, ok
}

func TestRestoreInstallsCosignerPolicyAndRollbackRemovesIt(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	ir := unlockedCosignerRuntime(t, paths)
	service := directRestoreTestService(paths, ir)
	archivePath, key, doc := writeCosignerArchiveWithPolicy(t, paths, "policy-restore", func(key string) []byte {
		return cosignerPolicyForRestoreTest(key, "archived")
	})
	restore := func(id string, replace bool) adminproto.RestoreBackupResult {
		return service.RestoreBackup(adminproto.RestoreBackupRequest{
			OperationID: id, ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"), ReplaceExisting: replace,
		})
	}

	first := restore("restore-first", false)
	if !first.Success || len(first.Restored) != 1 || len(first.PoliciesRestored) != 1 || first.PoliciesRestored[0] != key {
		t.Fatalf("RestoreBackup(first) = %+v", first)
	}
	if got, ok := activePolicyForRestoreTest(t, paths, key); !ok || !bytes.Equal(got, doc) {
		t.Fatalf("restored policy = %q, %v", got, ok)
	}

	again := restore("restore-again", false)
	if !again.Success || len(again.PoliciesRestored) != 0 || again.GenerationID != first.GenerationID {
		t.Fatalf("RestoreBackup(identical) = %+v, want a no-op", again)
	}

	rolledBack := service.RollbackRestore(adminproto.RollbackRestoreRequest{OperationID: "rollback"})
	if !rolledBack.Success {
		t.Fatalf("RollbackRestore() = %+v", rolledBack)
	}
	if _, ok := activePolicyForRestoreTest(t, paths, key); ok {
		t.Fatal("rollback kept the policy the restore installed")
	}
}

func TestRestorePolicyConflictNeedsReplaceExisting(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	ir := unlockedCosignerRuntime(t, paths)
	service := directRestoreTestService(paths, ir)
	archivePath, key, archived := writeCosignerArchiveWithPolicy(t, paths, "policy-conflict", func(key string) []byte {
		return cosignerPolicyForRestoreTest(key, "archived")
	})
	if result := service.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore-initial", ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"),
	}); !result.Success {
		t.Fatalf("RestoreBackup(initial) = %+v", result)
	}
	local := cosignerPolicyForRestoreTest(key, "local")
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		active, err := genstore.ResolveStoreRootWithKeyring(paths, kr)
		if err != nil {
			return err
		}
		return policy.WriteKeyPolicy(active, noderole.RoleCosigner, key, local, kr, time.Now())
	}); err != nil {
		t.Fatal(err)
	}

	refused := service.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore-conflict", ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"),
	})
	if refused.Success || len(refused.Conflicts) != 1 {
		t.Fatalf("RestoreBackup(conflict) = %+v, want a refused conflict", refused)
	}
	if got, _ := activePolicyForRestoreTest(t, paths, key); !bytes.Equal(got, local) {
		t.Fatal("a refused restore changed the destination policy")
	}

	replaced := service.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore-replace", ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"), ReplaceExisting: true,
	})
	if !replaced.Success || len(replaced.PoliciesRestored) != 1 {
		t.Fatalf("RestoreBackup(replace) = %+v", replaced)
	}
	if got, _ := activePolicyForRestoreTest(t, paths, key); !bytes.Equal(got, archived) {
		t.Fatal("replace_existing did not install the archived policy")
	}

	// Rolling back the replacing restore brings the replaced policy back.
	if result := service.RollbackRestore(adminproto.RollbackRestoreRequest{OperationID: "rollback-replace"}); !result.Success {
		t.Fatalf("RollbackRestore() = %+v", result)
	}
	if got, ok := activePolicyForRestoreTest(t, paths, key); !ok || !bytes.Equal(got, local) {
		t.Fatalf("rollback policy = %q, want the replaced local policy", got)
	}
}

// asaSetForRestoreTest is a one-entry ASA set confirming asset id.
func asaSetForRestoreTest(t *testing.T, id uint64, unit string) *asaset.Set {
	t.Helper()
	set, err := asaset.New([]asaset.Entry{{
		Identity:              asaset.Identity{Genesis: asaset.GenesisHash{1}, AssetID: id},
		UnitName:              unit,
		Decimals:              2,
		Creator:               "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM",
		ConfirmedAt:           time.Unix(1_700_000_000, 0),
		NetworkAtConfirmation: "private-dev",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func activeASASetForRestoreTest(t *testing.T, paths storepaths.Paths) []asaset.Entry {
	t.Helper()
	active, kr, err := genstore.ResolveStoreRoot(paths, backupAdminTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Zero()
	set, err := asasetstore.Load(active, kr)
	if err != nil {
		t.Fatal(err)
	}
	return set.Entries()
}

// presetsForRestoreTest is a one-preset set whose preset is named name.
func presetsForRestoreTest(t *testing.T, name string) *policypresets.Set {
	t.Helper()
	set, err := policypresets.New([]policypresets.Preset{{Name: name, Document: []byte(`{}`)}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// presetNames lists the names of the presets gen holds.
func presetNames(t *testing.T, gen storepaths.GenPaths, kr *crypto.Keyring) []string {
	t.Helper()
	set, err := policypresetstore.Load(gen, kr)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range set.Presets() {
		names = append(names, p.Name)
	}
	return names
}

func activePresetsForRestoreTest(t *testing.T, paths storepaths.Paths) []string {
	t.Helper()
	active, kr, err := genstore.ResolveStoreRoot(paths, backupAdminTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Zero()
	return presetNames(t, active, kr)
}

// Backups carry neither the ASA set nor the presets: restore and rollback
// keep the destination's own.
func TestRestoreAndRollbackKeepTheDestinationASASetAndPresets(t *testing.T) {
	paths := storepaths.NewPaths(t.TempDir())
	ir := unlockedCosignerRuntime(t, paths)
	active, kr, err := genstore.ResolveStoreRoot(paths, backupAdminTestPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if err := asasetstore.Write(active, asaSetForRestoreTest(t, 7, "DEST"), kr, time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	if err := policypresetstore.Write(active, presetsForRestoreTest(t, "dest"), kr, time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	kr.Zero()
	service := directRestoreTestService(paths, ir)
	archivePath, _, _ := writeCosignerArchiveWithPolicy(t, paths, "asa-restore", func(key string) []byte {
		return cosignerPolicyForRestoreTest(key, "archived")
	})
	restored := service.RestoreBackup(adminproto.RestoreBackupRequest{
		OperationID: "restore", ArchivePath: archivePath, ExportPassphrase: []byte("export-passphrase"),
	})
	if !restored.Success {
		t.Fatalf("RestoreBackup() = %+v", restored)
	}
	if got := activeASASetForRestoreTest(t, paths); len(got) != 1 || got[0].UnitName != "DEST" {
		t.Fatalf("set after restore = %+v, want the destination's", got)
	}
	if got := activePresetsForRestoreTest(t, paths); !slices.Equal(got, []string{"dest"}) {
		t.Fatalf("presets after restore = %v, want the destination's", got)
	}
	if rolled := service.RollbackRestore(adminproto.RollbackRestoreRequest{OperationID: "rollback"}); !rolled.Success {
		t.Fatalf("RollbackRestore() = %+v", rolled)
	}
	if got := activeASASetForRestoreTest(t, paths); len(got) != 1 || got[0].UnitName != "DEST" {
		t.Fatalf("set after rollback = %+v, want the destination's", got)
	}
	if got := activePresetsForRestoreTest(t, paths); !slices.Equal(got, []string{"dest"}) {
		t.Fatalf("presets after rollback = %v, want the destination's", got)
	}
}
