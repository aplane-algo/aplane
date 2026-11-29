// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package storepass

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/asasetstore"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/policypresetstore"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

const rotateFirstGeneration = "gen-1785200000-00000001"

type rotateFixture struct {
	paths          storepaths.Paths
	oldPassphrase  []byte
	accountPath    string
	deletedPath    string
	templatePath   string
	deletedTplPath string
	stateBytes     []byte
}

func newRotateFixture(t *testing.T) rotateFixture {
	t.Helper()
	paths := storepaths.NewPaths(t.TempDir())
	oldPassphrase := []byte("old-store-passphrase")
	kr, err := crypto.NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Zero()
	roleBytes, err := noderole.SaveInitial(paths, noderole.RoleSigner, time.Unix(1_785_200_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	stateBytes := []byte("{\"state\":\"enabled\"}\n")
	fixture := rotateFixture{paths: paths, oldPassphrase: oldPassphrase, stateBytes: stateBytes}
	_, err = genstore.Mint(paths, genstore.MintRequest{
		SkipCandidateValidation: true,
		GenerationID:            rotateFirstGeneration,
		FirstGeneration:         true,
		InitialPassphrase:       oldPassphrase,
		Integrity:               kr,
		Operation:               "store-initialize",
		OperationID:             "init-" + rotateFirstGeneration,
		CreatedAt:               time.Unix(1_785_200_000, 0),
		Apply: func(staged storepaths.GenPaths) error {
			if err := noderole.SaveGenerationSidecarWithKeyring(staged, roleBytes, kr, time.Unix(1_785_200_000, 0)); err != nil {
				return err
			}
			if err := policy.WriteEmbeddedDefault(staged, noderole.RoleSigner, kr, time.Unix(1_785_200_000, 0)); err != nil {
				return err
			}
			// An archived key policy: rotation must re-sign archived
			// sidecars too.
			if err := policy.WriteKeyPolicy(staged, noderole.RoleSigner, rotateArchivedPolicyKey, rotateArchivedPolicy, kr, time.Unix(1_785_200_000, 0)); err != nil {
				return err
			}
			if err := policy.ArchiveKeyPolicy(staged, rotateArchivedPolicyKey); err != nil {
				return err
			}
			// An ASA set: rotation must re-sign its sidecar.
			if err := asasetstore.Write(staged, rotateASASet(t), kr, time.Unix(1_785_200_000, 0)); err != nil {
				return err
			}
			// Policy presets: rotation must re-sign their sidecar too.
			if err := policypresetstore.Write(staged, rotatePolicyPresets(t), kr, time.Unix(1_785_200_000, 0)); err != nil {
				return err
			}
			fixture.accountPath = filepath.Join(staged.KeysDir(), "ACCOUNT.key")
			fixture.deletedPath = filepath.Join(staged.DeletedKeysDir(), "DELETED.key")
			fixture.templatePath = staged.KeyTypeTemplate("example.v1")
			fixture.deletedTplPath = staged.DeletedKeyTypeTemplate("removed.v1")
			for _, item := range []struct {
				path string
				ctx  crypto.ObjectContext
				text string
			}{
				{fixture.accountPath, crypto.AccountKeyContext("ACCOUNT"), "account-secret"},
				{fixture.deletedPath, crypto.AccountKeyContext("DELETED"), "deleted-secret"},
				{fixture.templatePath, crypto.KeyTypeTemplateContext("example.v1"), "template-secret"},
				{fixture.deletedTplPath, crypto.KeyTypeTemplateContext("removed.v1"), "deleted-template-secret"},
			} {
				sealed, err := kr.Seal([]byte(item.text), item.ctx)
				if err != nil {
					return err
				}
				if err := os.WriteFile(item.path, sealed, 0o600); err != nil {
					return err
				}
			}
			return os.WriteFile(staged.KeyTypeRecord("example.v1"), stateBytes, 0o600)
		},
	})
	if err != nil {
		t.Fatalf("Mint(first atomic generation) error = %v", err)
	}
	active := paths.GenerationPaths(rotateFirstGeneration)
	fixture.accountPath = filepath.Join(active.KeysDir(), "ACCOUNT.key")
	fixture.deletedPath = filepath.Join(active.DeletedKeysDir(), "DELETED.key")
	fixture.templatePath = active.KeyTypeTemplate("example.v1")
	fixture.deletedTplPath = active.DeletedKeyTypeTemplate("removed.v1")
	return fixture
}

func rotatePolicyPresets(t *testing.T) *policypresets.Set {
	t.Helper()
	set, err := policypresets.New([]policypresets.Preset{{Name: "ops", Document: []byte(`{"key":"default"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func rotateASASet(t *testing.T) *asaset.Set {
	t.Helper()
	set, err := asaset.New([]asaset.Entry{{
		Identity:              asaset.Identity{Genesis: asaset.GenesisHash{1}, AssetID: 7},
		UnitName:              "XYZ",
		Decimals:              2,
		Creator:               rotateArchivedPolicyKey,
		ConfirmedAt:           time.Unix(1_785_200_000, 0),
		NetworkAtConfirmation: "private-dev",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

const rotateArchivedPolicyKey = "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM"

var rotateArchivedPolicy = []byte(policytest.MustDocument(noderole.RoleSigner, rotateArchivedPolicyKey, ""))

// acceptCandidate is a candidate validation that accepts every successor,
// for the tests about the rotation itself.
func acceptCandidate(storepaths.GenPaths, *crypto.Keyring) error { return nil }

// A passphrase change without candidate validation is refused before it
// writes anything, the outgoing seal included. Rotate once handed Mint a
// validation that accepted every successor when the caller gave none, so
// Mint's guard could not fire and the change published an unvalidated
// generation.
func TestRotateRefusesWithoutCandidateValidation(t *testing.T) {
	fixture := newRotateFixture(t)
	newPassphrase := []byte("new-store-passphrase")
	before, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir())
	if err != nil {
		t.Fatal(err)
	}

	result, err := Rotate(fixture.paths, fixture.oldPassphrase, newPassphrase, RotateOptions{})
	if err == nil || result.RootCommitted || !strings.Contains(err.Error(), "requires candidate validation") {
		t.Fatalf("Rotate(no candidate validation) = %+v, %v; want the candidate validation refusal", result, err)
	}
	if sealed, err := genstore.HasSeal(fixture.paths.GenerationPaths(rotateFirstGeneration)); err != nil || sealed {
		t.Fatalf("selected generation sealed after the refusal = %v, %v; want no seal written", sealed, err)
	}
	after, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("the refused passphrase change replaced the store root")
	}
	if _, kr, err := genstore.ResolveStoreRoot(fixture.paths, newPassphrase); err == nil {
		kr.Zero()
		t.Fatal("the new passphrase opens the store after the refusal")
	}
	entries, err := os.ReadDir(fixture.paths.GenerationsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != rotateFirstGeneration {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("generations after the refusal = %v, want only %s", names, rotateFirstGeneration)
	}
}

func TestRotatePublishesCompleteFreshTermSuccessor(t *testing.T) {
	fixture := newRotateFixture(t)
	newPassphrase := []byte("new-store-passphrase")
	result, err := Rotate(fixture.paths, fixture.oldPassphrase, newPassphrase, RotateOptions{ValidateCandidate: acceptCandidate})
	if err != nil {
		t.Fatalf("Rotate() error = %v", err)
	}
	if !result.RootCommitted || result.KeysMigrated != 2 || result.TemplatesMigrated != 2 ||
		result.PolicySidecarsMigrated != 2 {
		t.Fatalf("Rotate() result = %+v", result)
	}
	if _, _, err := genstore.ResolveStoreRoot(fixture.paths, fixture.oldPassphrase); err == nil {
		t.Fatal("old passphrase still opens committed root")
	}
	active, kr, err := genstore.ResolveStoreRoot(fixture.paths, newPassphrase)
	if err != nil {
		t.Fatalf("ResolveStoreRoot(new passphrase) error = %v", err)
	}
	defer kr.Zero()
	if active.GenerationID() == rotateFirstGeneration || kr.CurrentTerm() != 2 {
		t.Fatalf("selected=%s term=%d, want fresh successor term 2", active.GenerationID(), kr.CurrentTerm())
	}
	manifest, err := genstore.ReadManifest(active)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.ParentID != rotateFirstGeneration || manifest.Operation != "store-passphrase-change" {
		t.Fatalf("successor manifest = %+v", manifest)
	}

	for _, item := range []struct {
		path string
		ctx  crypto.ObjectContext
		want string
	}{
		{filepath.Join(active.KeysDir(), "ACCOUNT.key"), crypto.AccountKeyContext("ACCOUNT"), "account-secret"},
		{filepath.Join(active.DeletedKeysDir(), "DELETED.key"), crypto.AccountKeyContext("DELETED"), "deleted-secret"},
		{active.KeyTypeTemplate("example.v1"), crypto.KeyTypeTemplateContext("example.v1"), "template-secret"},
		{active.DeletedKeyTypeTemplate("removed.v1"), crypto.KeyTypeTemplateContext("removed.v1"), "deleted-template-secret"},
	} {
		encoded, err := os.ReadFile(item.path)
		if err != nil {
			t.Fatal(err)
		}
		term, present, err := crypto.InspectTermEnvelope(encoded)
		if err != nil || !present || term != kr.CurrentTerm() {
			t.Fatalf("%s term = %d, %v, %v", item.path, term, present, err)
		}
		plaintext, err := kr.Open(encoded, item.ctx)
		if err != nil || string(plaintext) != item.want {
			t.Fatalf("open %s = %q, %v", item.path, plaintext, err)
		}
		crypto.ZeroBytes(plaintext)
	}
	state, err := os.ReadFile(active.KeyTypeRecord("example.v1"))
	if err != nil || !bytes.Equal(state, fixture.stateBytes) {
		t.Fatalf("plaintext state = %q, %v", state, err)
	}
	if _, _, err := policy.LoadVerifiedDefault(active, noderole.RoleSigner, kr); err != nil {
		t.Fatalf("successor policy verification: %v", err)
	}
	archivedPath := filepath.Join(active.DeletedPoliciesDir(), rotateArchivedPolicyKey+".json")
	archived, err := os.ReadFile(archivedPath)
	if err != nil || !bytes.Equal(archived, rotateArchivedPolicy) {
		t.Fatalf("archived policy = %q, %v", archived, err)
	}
	archivedSidecar, err := policy.LoadPolicyIntegritySidecar(archivedPath + ".hmac")
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.VerifyPolicyIntegrity(archived, archivedSidecar, kr); err != nil {
		t.Fatalf("archived policy sidecar not re-signed for the successor term: %v", err)
	}
	if _, err := noderole.LoadAndVerifyGenerationWithKeyring(fixture.paths, active, kr); err != nil {
		t.Fatalf("successor node role verification: %v", err)
	}
	set, err := asasetstore.Load(active, kr)
	if err != nil || len(set.Entries()) != 1 {
		t.Fatalf("successor asa set = %+v, %v; want it re-signed for the successor term", set, err)
	}
	presets, err := policypresetstore.Load(active, kr)
	if err != nil || len(presets.Presets()) != 1 {
		t.Fatalf("successor policy presets = %+v, %v; want them re-signed for the successor term", presets, err)
	}
	anchor, ok := kr.HistoricalGenerationAnchor(rotateFirstGeneration)
	if !ok {
		t.Fatal("outgoing generation has no historical anchor")
	}
	prior := fixture.paths.GenerationPaths(rotateFirstGeneration)
	if err := genstore.ValidateAnchoredSealed(prior, anchor, kr); err != nil {
		t.Fatalf("anchored prior verification: %v", err)
	}
	priorEnvelope, err := os.ReadFile(filepath.Join(prior.KeysDir(), "ACCOUNT.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Open(priorEnvelope, crypto.AccountKeyContext("ACCOUNT")); err == nil {
		t.Fatal("retired term retained ordinary current-state authority")
	}
	priorSeal, err := os.ReadFile(prior.SealPath())
	if err != nil {
		t.Fatal(err)
	}
	priorManifest, err := os.ReadFile(prior.ManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := genstore.OpenAnchoredEnvelopeBytes(prior, anchor, priorSeal, priorManifest, "keys/ACCOUNT.key", priorEnvelope, crypto.AccountKeyContext("ACCOUNT"), kr)
	if err != nil || string(plaintext) != "account-secret" {
		t.Fatalf("OpenAnchoredEnvelopeBytes() = %q, %v", plaintext, err)
	}
	crypto.ZeroBytes(plaintext)
	for _, retired := range []string{
		filepath.Join(fixture.paths.ProductDir(), "CURRENT"),
		filepath.Join(fixture.paths.ProductDir(), "keyring.enc"),
		filepath.Join(fixture.paths.ProductDir(), "rotation.snapshot.enc"),
		filepath.Join(fixture.paths.ProductDir(), "rotation.baseline.enc"),
	} {
		if _, err := os.Lstat(retired); !os.IsNotExist(err) {
			t.Fatalf("retired artifact exists at %s: %v", retired, err)
		}
	}
}

// Source token files, active and archived, are re-encrypted under the new
// term with the same object context: each opens as its own selector's under
// the successor keyring, and not as another selector's.
func TestRotateReencryptsSourceTokenFiles(t *testing.T) {
	const keyID = "MYJZE3UF7G4JXR5STMQK5TSL5FNE7PE224BSKLZ2H4AJWJIPBEBQ"
	const deletedKeyID = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPQ"
	fixture := newRotateFixture(t)
	active, oldKeyring, err := genstore.ResolveStoreRoot(fixture.paths, fixture.oldPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	files := []struct {
		path     string
		relative string
		selector string
		text     string
	}{
		{active.SourceTokenPath(keyID), "source_tokens/" + keyID + ".enc", keyID, "key-tokens"},
		{active.SourceTokenPath("default"), "source_tokens/default.enc", "default", "default-tokens"},
		{active.DeletedSourceTokenPath(deletedKeyID), "deleted/source_tokens/" + deletedKeyID + ".enc", deletedKeyID, "deleted-key-tokens"},
	}
	for _, f := range files {
		sealed, err := oldKeyring.Seal([]byte(f.text), crypto.SourceTokensContext(f.selector))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, sealed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldKeyring.Zero()

	newPassphrase := []byte("new-store-passphrase")
	result, err := Rotate(fixture.paths, fixture.oldPassphrase, newPassphrase, RotateOptions{ValidateCandidate: acceptCandidate})
	if err != nil {
		t.Fatalf("Rotate() error = %v", err)
	}
	if result.SourceTokenFilesMigrated != len(files) {
		t.Fatalf("SourceTokenFilesMigrated = %d, want %d", result.SourceTokenFilesMigrated, len(files))
	}
	successor, kr, err := genstore.ResolveStoreRoot(fixture.paths, newPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Zero()
	for _, f := range files {
		encoded, err := os.ReadFile(filepath.Join(successor.Dir(), filepath.FromSlash(f.relative)))
		if err != nil {
			t.Fatal(err)
		}
		if term, present, err := crypto.InspectTermEnvelope(encoded); err != nil || !present || term != kr.CurrentTerm() {
			t.Fatalf("%s term = %d, %v, %v; want the successor term %d", f.relative, term, present, err, kr.CurrentTerm())
		}
		plaintext, err := kr.Open(encoded, crypto.SourceTokensContext(f.selector))
		if err != nil || string(plaintext) != f.text {
			t.Fatalf("open %s = %q, %v", f.relative, plaintext, err)
		}
		crypto.ZeroBytes(plaintext)
		if _, err := kr.Open(encoded, crypto.SourceTokensContext("default")); err == nil && f.selector != "default" {
			t.Fatalf("%s opened as the default's tokens after rotation", f.relative)
		}
	}
}

func TestRotatePreRootFailureLeavesOldAuthorityAndQuarantinableSuccessor(t *testing.T) {
	fixture := newRotateFixture(t)
	newPassphrase := []byte("new-store-passphrase")
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op == fsutil.OpRename && path == fixture.paths.StoreRootPath() {
			return errors.New("injected pre-root-rename failure")
		}
		return nil
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	result, err := Rotate(fixture.paths, fixture.oldPassphrase, newPassphrase, RotateOptions{ValidateCandidate: acceptCandidate})
	fsutil.TestHook = nil
	if err == nil || result.RootCommitted {
		t.Fatalf("Rotate() = %+v, %v; want definite precommit failure", result, err)
	}
	active, kr, err := genstore.ResolveStoreRoot(fixture.paths, fixture.oldPassphrase)
	if err != nil || active.GenerationID() != rotateFirstGeneration {
		t.Fatalf("old authority = %s, %v", active.GenerationID(), err)
	}
	defer kr.Zero()
	if _, _, err := genstore.ResolveStoreRoot(fixture.paths, newPassphrase); err == nil {
		t.Fatal("new passphrase opened after precommit failure")
	}
	report, err := genstore.ReconcileStoreRoot(fixture.paths, kr)
	if err != nil {
		t.Fatalf("ReconcileStoreRoot() error = %v", err)
	}
	if len(report.Quarantined) != 1 {
		t.Fatalf("quarantined = %+v, want one complete successor", report.Quarantined)
	}
}

func TestRotateWrongPassphraseAndDamagedAuthorityDoNotReplaceRoot(t *testing.T) {
	fixture := newRotateFixture(t)
	before, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Rotate(fixture.paths, []byte("wrong"), []byte("new"), RotateOptions{ValidateCandidate: acceptCandidate}); err == nil || !strings.Contains(err.Error(), "current passphrase") {
		t.Fatalf("Rotate(wrong passphrase) error = %v", err)
	}
	after, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("wrong passphrase changed store root")
	}
	if err := os.Remove(fixture.paths.GenerationPaths(rotateFirstGeneration).DefaultPolicyIntegritySidecar()); err != nil {
		t.Fatal(err)
	}
	if _, err := Rotate(fixture.paths, fixture.oldPassphrase, []byte("new"), RotateOptions{ValidateCandidate: acceptCandidate}); err == nil {
		t.Fatal("Rotate accepted damaged policy authority")
	}
	after, err = crypto.ReadStoreRootExact(fixture.paths.ProductDir())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("damaged authority changed store root")
	}
}

func TestRotateHelperFailureIsPostCommitWarning(t *testing.T) {
	fixture := newRotateFixture(t)
	result, err := Rotate(fixture.paths, fixture.oldPassphrase, []byte("new-passphrase"), RotateOptions{
		ValidateCandidate: acceptCandidate,
		AfterRootCommit:   func() error { return errors.New("helper unavailable") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.RootCommitted || !strings.Contains(result.HelperWarning, "helper unavailable") {
		t.Fatalf("Rotate() result = %+v", result)
	}
}

// A passphrase change whose new root lands but cannot be read back says the
// new passphrase may be in effect, rather than reporting a plain failure the
// operator would answer with the old passphrase.
func TestRotateWithAnUnreadableRootSaysTheNewPassphraseMayBeInEffect(t *testing.T) {
	fixture := newRotateFixture(t)
	newPassphrase := []byte("new-store-passphrase")
	root, aside := fixture.paths.StoreRootPath(), fixture.paths.StoreRootPath()+".aside"
	fsutil.TestHook = func(op fsutil.HookOp, path string) error {
		if op != fsutil.OpDirSync || path != fixture.paths.ProductDir() {
			return nil
		}
		fsutil.TestHook = nil
		if err := os.Rename(root, aside); err != nil {
			t.Error(err)
		}
		return errors.New("simulated identity-directory sync failure")
	}
	t.Cleanup(func() { fsutil.TestHook = nil })
	result, err := Rotate(fixture.paths, fixture.oldPassphrase, newPassphrase, RotateOptions{ValidateCandidate: acceptCandidate})
	fsutil.TestHook = nil
	if err := os.Rename(aside, root); err != nil {
		t.Fatal(err)
	}
	if err == nil || result.RootCommitted || !errors.Is(err, genstore.ErrStoreRootCommitStateUnknown) ||
		!strings.Contains(err.Error(), "the new passphrase may be in effect") {
		t.Fatalf("Rotate() = %+v, %v; want the may-be-in-effect error", result, err)
	}
	if _, kr, err := genstore.ResolveStoreRoot(fixture.paths, newPassphrase); err != nil {
		t.Fatalf("the new passphrase does not open the root that landed: %v", err)
	} else {
		kr.Zero()
	}
}

// A store whose selected generation grew past the quarantine candidate limits
// in place is refused before the outgoing seal reads and hashes all of it.
func TestRotateRefusesAnOverLimitGenerationBeforeSealing(t *testing.T) {
	fixture := newRotateFixture(t)
	active := fixture.paths.GenerationPaths(rotateFirstGeneration)
	// A sparse member one byte over the 64 MiB per-file limit.
	big := filepath.Join(active.KeysDir(), "OVERSIZED.key")
	if err := os.WriteFile(big, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, 64<<20+1); err != nil {
		t.Fatal(err)
	}
	before, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir())
	if err != nil {
		t.Fatal(err)
	}

	_, err = Rotate(fixture.paths, fixture.oldPassphrase, []byte("new-store-passphrase"), RotateOptions{ValidateCandidate: acceptCandidate})
	if err == nil || !strings.Contains(err.Error(), "holds more than one generation may") {
		t.Fatalf("Rotate error = %v, want the size refusal", err)
	}
	if _, err := os.Lstat(active.SealPath()); !os.IsNotExist(err) {
		t.Fatalf("outgoing seal after the refusal: %v, want none written", err)
	}
	after, err := crypto.ReadStoreRootExact(fixture.paths.ProductDir())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("the refused passphrase change replaced the store root")
	}
}

// Pruning cannot drop a pruned generation's anchor, since prune holds no
// passphrase; the next passphrase change leaves it out of the successor
// keyring. That change once refused every later passphrase change, because
// the successor keyring had to keep every anchor the current one carried.
func TestRotateAfterPruningAnAnchoredGenerationDropsItsAnchor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		changes   int
		allPriors bool
	}{
		{name: "all priors after one change", changes: 1, allPriors: true},
		{name: "rollback parent kept after two changes", changes: 2, allPriors: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRotateFixture(t)
			passphrase := fixture.oldPassphrase
			for i := range tc.changes {
				next := []byte(fmt.Sprintf("store-passphrase-%d", i+1))
				if _, err := Rotate(fixture.paths, passphrase, next, RotateOptions{ValidateCandidate: acceptCandidate}); err != nil {
					t.Fatalf("Rotate(%d) error = %v", i+1, err)
				}
				passphrase = next
			}
			_, kr, err := genstore.ResolveStoreRoot(fixture.paths, passphrase)
			if err != nil {
				t.Fatal(err)
			}
			removed, err := genstore.CollectGarbageStoreRoot(fixture.paths, !tc.allPriors, kr)
			kr.Zero()
			if err != nil || !slices.Contains(removed, rotateFirstGeneration) {
				t.Fatalf("CollectGarbageStoreRoot() = %v, %v; want %s removed", removed, err, rotateFirstGeneration)
			}

			final := []byte("store-passphrase-final")
			if _, err := Rotate(fixture.paths, passphrase, final, RotateOptions{ValidateCandidate: acceptCandidate}); err != nil {
				t.Fatalf("Rotate() after prune error = %v", err)
			}
			active, kr, err := genstore.ResolveStoreRoot(fixture.paths, final)
			if err != nil {
				t.Fatal(err)
			}
			defer kr.Zero()
			if _, ok := kr.HistoricalGenerationAnchor(rotateFirstGeneration); ok {
				t.Fatal("successor keyring kept the pruned generation's anchor")
			}
			entries, err := os.ReadDir(fixture.paths.GenerationsDir())
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if entry.Name() == active.GenerationID() {
					continue
				}
				anchor, ok := kr.HistoricalGenerationAnchor(entry.Name())
				if !ok {
					t.Fatalf("retained generation %s has no anchor", entry.Name())
				}
				if err := genstore.ValidateAnchoredSealed(fixture.paths.GenerationPaths(entry.Name()), anchor, kr); err != nil {
					t.Fatalf("retained generation %s: %v", entry.Name(), err)
				}
			}
		})
	}
}
