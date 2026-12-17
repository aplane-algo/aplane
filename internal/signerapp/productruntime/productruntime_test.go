// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package productruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/productmode"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyruntime"
	utilkeys "github.com/aplane-algo/aplane/internal/storepaths"
)

func TestValidateProductStoreLayout(t *testing.T) {
	t.Run("missing identities", func(t *testing.T) {
		if err := ValidateProductStoreLayout(t.TempDir()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("missing default", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "identities"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := ValidateProductStoreLayout(root); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("real default", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "identities", productmode.IdentityID), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := ValidateProductStoreLayout(root); err != nil {
			t.Fatal(err)
		}
	})

	for _, entryType := range []string{"directory", "file", "hidden", "symlink"} {
		entryType := entryType
		t.Run("reject extra "+entryType, func(t *testing.T) {
			root := t.TempDir()
			identitiesDir := filepath.Join(root, "identities")
			if err := os.MkdirAll(filepath.Join(identitiesDir, productmode.IdentityID), 0o700); err != nil {
				t.Fatal(err)
			}
			name := "alice"
			switch entryType {
			case "directory":
				if err := os.Mkdir(filepath.Join(identitiesDir, name), 0o700); err != nil {
					t.Fatal(err)
				}
			case "file":
				if err := os.WriteFile(filepath.Join(identitiesDir, name), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "hidden":
				name = ".stale"
				if err := os.Mkdir(filepath.Join(identitiesDir, name), 0o700); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(t.TempDir(), filepath.Join(identitiesDir, name)); err != nil {
					t.Fatal(err)
				}
			}
			err := ValidateProductStoreLayout(root)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("ValidateProductStoreLayout() error = %v, want unexpected entry %q", err, name)
			}
		})
	}

	t.Run("reject symlinked default", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "identities"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), filepath.Join(root, "identities", productmode.IdentityID)); err != nil {
			t.Fatal(err)
		}
		err := ValidateProductStoreLayout(root)
		if err == nil || !strings.Contains(err.Error(), "real directory") {
			t.Fatalf("ValidateProductStoreLayout() error = %v, want real-directory rejection", err)
		}
	})
}

func TestRuntimeNodePolicyResolvesPerKey(t *testing.T) {
	ir := New(Config{})
	def := policy.DefaultConfig()
	def.MaxFeeMicroAlgos = 7000
	ir.SetVerifiedPolicyState(&policyruntime.NodePolicy{Default: def}, nil, nil)
	if got := ir.NodePolicy().PolicyFor("ANY"); got == nil || got.MaxFeeMicroAlgos != 7000 {
		t.Fatalf("PolicyFor() = %#v, want the default with max fee 7000", got)
	}

	own := policy.DefaultConfig()
	own.MaxFeeMicroAlgos = 5000
	ir.SetVerifiedPolicyState(&policyruntime.NodePolicy{Role: noderole.RoleCosigner, Default: def, Keys: map[string]*policy.Config{"K": own}}, nil, nil)
	np := ir.NodePolicy()
	if np.PolicyFor("K") != own || np.PolicyFor("OTHER") != def || !np.HasOwn("K") || np.HasOwn("OTHER") {
		t.Fatal("PolicyFor did not select the key's own document and the default")
	}

	ir.SetVerifiedPolicyState(nil, nil, nil)
	if ir.NodePolicy() != nil || ir.NodePolicy().PolicyFor("K") != nil {
		t.Fatal("cleared policy is still visible")
	}
}

func TestKeysetRevisionIncrementsOnSnapshotPublish(t *testing.T) {
	ir := New(Config{})
	start := ir.KeysetRevision()

	ir.PublishSnapshot(
		map[string]string{"ADDR1": "keys/ADDR1.key"},
		map[string]string{"ADDR1": "native.ed25519"},
	)
	if got := ir.KeysetRevision(); got != start+1 {
		t.Fatalf("KeysetRevision() after first publish = %d, want %d", got, start+1)
	}

	ir.PublishSnapshot(
		map[string]string{"ADDR1": "keys/ADDR1.key"},
		map[string]string{"ADDR1": "native.ed25519"},
	)
	if got := ir.KeysetRevision(); got != start+2 {
		t.Fatalf("KeysetRevision() after second publish = %d, want %d", got, start+2)
	}

	ir.SetUnlocked()
	ir.Lock()
	if got := ir.KeysetRevision(); got != start+3 {
		t.Fatalf("KeysetRevision() after lock clears snapshot = %d, want %d", got, start+3)
	}
}

// A new process, like a restarted signer, starts its keyset revision at a
// random point below 2^52, so it does not repeat the revisions an earlier
// process reported, and the value stays exact as a JavaScript number.
func TestKeysetRevisionStartsAtARandomPointBelow2To52(t *testing.T) {
	seen := make(map[uint64]bool)
	for i := 0; i < 8; i++ {
		start := New(Config{}).KeysetRevision()
		if start >= 1<<52 {
			t.Fatalf("starting revision %d is not below 2^52", start)
		}
		seen[start] = true
	}
	if len(seen) < 7 {
		t.Fatalf("eight runtimes started at %d distinct revisions, want different starts", len(seen))
	}
}

func TestKeyIndexSnapshotMaterializesConsistentCopy(t *testing.T) {
	ir := New(Config{})
	ir.PublishSnapshot(
		map[string]string{"ADDR1": "keys/ADDR1.key"},
		map[string]string{"ADDR1": "native.ed25519"},
	)
	ir.keysLock.Lock()
	ir.keyMetadata["ADDR1"] = KeyPublicMetadata{
		Category:     "governance",
		PublicKeyHex: "abcd",
		Parameters:   map[string]string{"purpose": "rekey"},
		LogicSigResources: &lsigresource.Profile{
			ProgramBytes: 10,
			Default:      &lsigresource.PathProfile{ArgumentBytes: 20, MaxOpcodeCost: 30},
		},
	}
	ir.keysLock.Unlock()

	snapshot := ir.KeyIndexSnapshot()
	if snapshot.Revision != ir.KeysetRevision() {
		t.Fatalf("snapshot revision = %d, want the published %d", snapshot.Revision, ir.KeysetRevision())
	}
	if got := snapshot.KeyFiles["ADDR1"]; got != "keys/ADDR1.key" {
		t.Fatalf("snapshot key file = %q, want keys/ADDR1.key", got)
	}
	if got := snapshot.KeyTypes["ADDR1"]; got != "native.ed25519" {
		t.Fatalf("snapshot key type = %q, want native.ed25519", got)
	}
	if got := snapshot.KeyMetadata["ADDR1"].Parameters["purpose"]; got != "rekey" {
		t.Fatalf("snapshot key metadata purpose = %q, want rekey", got)
	}

	snapshot.KeyFiles["ADDR1"] = "mutated.key"
	snapshot.KeyTypes["ADDR1"] = "mutated"
	metadata := snapshot.KeyMetadata["ADDR1"]
	metadata.Category = "mutated"
	metadata.Parameters["purpose"] = "mutated"
	metadata.LogicSigResources.Default.ArgumentBytes = 999
	snapshot.KeyMetadata["ADDR1"] = metadata
	if got := ir.keyMetadata["ADDR1"].Category; got != "governance" {
		t.Fatalf("runtime metadata category = %q after caller mutation, want governance", got)
	}
	if got := ir.keyMetadata["ADDR1"].Parameters["purpose"]; got != "rekey" {
		t.Fatalf("runtime metadata purpose = %q after caller mutation, want rekey", got)
	}
	if got := ir.keyMetadata["ADDR1"].LogicSigResources.Default.ArgumentBytes; got != 20 {
		t.Fatalf("runtime LogicSig argument bytes = %d after caller mutation, want 20", got)
	}
	ir.PublishSnapshot(
		map[string]string{"ADDR2": "keys/ADDR2.key"},
		map[string]string{"ADDR2": "aplane.falcon1024.v1"},
	)

	if got := snapshot.KeyFiles["ADDR1"]; got != "mutated.key" {
		t.Fatalf("snapshot key file after later publish = %q, want retained caller mutation", got)
	}
	current := ir.KeyIndexSnapshot()
	if current.Revision != snapshot.Revision+1 {
		t.Fatalf("current revision = %d, want %d", current.Revision, snapshot.Revision+1)
	}
	if _, ok := current.KeyFiles["ADDR1"]; ok {
		t.Fatal("current snapshot retained ADDR1 after replacement publish")
	}
	if got := current.KeyFiles["ADDR2"]; got != "keys/ADDR2.key" {
		t.Fatalf("current key file = %q, want keys/ADDR2.key", got)
	}
}

// The key index carries the valid_rekey_target each aplane key recorded to the
// planner, which builds a request's invalid rekey targets from it;
// KnownAddresses still holds every aplane key, valid rekey target or not.
func TestKeyIndexSnapshotCarriesValidRekeyTarget(t *testing.T) {
	ir := New(Config{})
	ir.PublishSnapshot(
		map[string]string{"KEY": "keys/KEY.key", "HTLC": "keys/HTLC.key"},
		map[string]string{"KEY": "native.ed25519", "HTLC": "aplane.htlc.v1"},
	)
	ir.keysLock.Lock()
	ir.keyMetadata["KEY"] = KeyPublicMetadata{Category: "ed25519", ValidRekeyTarget: true}
	ir.keyMetadata["HTLC"] = KeyPublicMetadata{Category: "generic_lsig"}
	ir.keysLock.Unlock()

	snapshot := ir.KeyIndexSnapshot()
	if !snapshot.KeyMetadata["KEY"].ValidRekeyTarget || snapshot.KeyMetadata["HTLC"].ValidRekeyTarget {
		t.Fatalf("snapshot metadata = %+v, want KEY a valid rekey target and HTLC not", snapshot.KeyMetadata)
	}
	if known := ir.KnownAddresses(); !known["KEY"] || !known["HTLC"] || len(known) != 2 {
		t.Fatalf("KnownAddresses() = %v, want every aplane key held", known)
	}
}

func TestWatcherReloadUsesMutationLock(t *testing.T) {
	ir, _, _, _ := unlockedRuntimeForTest(t)
	bound, err := ir.ActivePaths()
	if err != nil {
		t.Fatal(err)
	}

	reloaded := make(chan struct{}, 1)
	ir.SetBuildFunc(func(*crypto.Keyring) (*Loaded, error) {
		reloaded <- struct{}{}
		return &Loaded{Selection: &bound, Contents: keystore.Contents{Selection: &bound}}, nil
	}, ReloadEffects{})

	var mutationMu sync.Mutex
	ir.SetReloadMutationLock(func() sync.Locker {
		return &mutationMu
	})

	var reloadFn func() error
	started := make(chan struct{})
	ir.EnsureKeyWatcher(func(dirs []string, ctx context.Context, fn func() error) error {
		reloadFn = fn
		close(started)
		return nil
	})

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("watcher did not start")
	}
	if reloadFn == nil {
		t.Fatal("watcher reload callback not captured")
	}

	mutationMu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- reloadFn()
	}()

	select {
	case err := <-done:
		t.Fatalf("watcher reload completed while mutation lock held: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	select {
	case <-reloaded:
		t.Fatal("reload ran while mutation lock held")
	default:
	}

	mutationMu.Unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watcher reload error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher reload did not finish after mutation lock release")
	}
	select {
	case <-reloaded:
	case <-time.After(time.Second):
		t.Fatal("reload function was not called after mutation lock release")
	}
}

func TestStoredConfigApply(t *testing.T) {
	userAutoApprove := true
	lockOnDisconnect := false
	cfg := &StoredConfig{
		UserAutoApprove:   &userAutoApprove,
		LockOnDisconnect:  &lockOnDisconnect,
		PassphraseTimeout: "45m",
		ApprovalWait:      "10m",
		Theme:             "light",
	}

	effective, err := cfg.Apply(EffectiveConfig{
		UserAutoApprove:  false,
		LockOnDisconnect: true,
		SessionTimeout:   15 * time.Minute,
		ApprovalWait:     5 * time.Minute,
		Theme:            DefaultTheme,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !effective.UserAutoApprove {
		t.Fatal("user_auto_approve override not applied")
	}
	if effective.LockOnDisconnect {
		t.Fatal("lock_on_disconnect override not applied")
	}
	if effective.SessionTimeout != 45*time.Minute {
		t.Fatalf("session timeout = %s, want %s", effective.SessionTimeout, 45*time.Minute)
	}
	if effective.ApprovalWait != 10*time.Minute {
		t.Fatalf("approval wait = %s, want %s", effective.ApprovalWait, 10*time.Minute)
	}
	if effective.Theme != "light" {
		t.Fatalf("theme = %q, want light", effective.Theme)
	}

	unset, err := (&StoredConfig{}).Apply(EffectiveConfig{Theme: DefaultTheme})
	if err != nil {
		t.Fatal(err)
	}
	if unset.Theme != DefaultTheme {
		t.Fatalf("theme with none saved = %q, want %q", unset.Theme, DefaultTheme)
	}
}

func TestStoredConfigApplyDefault(t *testing.T) {
	effective, err := (&StoredConfig{}).Apply(EffectiveConfig{})
	if err != nil {
		t.Fatalf("Apply(default) error = %v", err)
	}
	if effective.UserAutoApprove || effective.LockOnDisconnect || effective.SessionTimeout != 0 || effective.ApprovalWait != 0 {
		t.Fatalf("default effective config = %#v, want zero-valued overlays", effective)
	}
}

func TestNodeFailStateIsFirstErrorSticky(t *testing.T) {
	state := &NodeFailState{}
	first := errors.New("first role conflict")
	second := errors.New("second role conflict")

	state.Fail(first)
	state.Fail(second)

	err := state.Err()
	if !errors.Is(err, ErrNodeFailClosed) {
		t.Fatalf("Err() = %v, want ErrNodeFailClosed", err)
	}
	if !errors.Is(err, first) {
		t.Fatalf("Err() = %v, want first cause", err)
	}
	if errors.Is(err, second) {
		t.Fatalf("Err() = %v, should keep first cause", err)
	}
}

func TestNodeFailStateConcurrentPublicationAndReads(t *testing.T) {
	state := &NodeFailState{}
	first := errors.New("first role conflict")
	start := make(chan struct{})
	done := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		state.Fail(first)
		close(done)
	}()
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for {
				err := state.Err()
				if err != nil && !errors.Is(err, ErrNodeFailClosed) {
					t.Errorf("Err() exposed non-fail-closed state: %v", err)
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			state.Fail(errors.New("later role conflict"))
			if err := state.Err(); !errors.Is(err, first) {
				t.Errorf("Err() = %v, want sticky first cause", err)
			}
		}()
	}
	wg.Wait()
}

func TestStoredConfigApplyUserAutoApprove(t *testing.T) {
	userAutoApprove := false
	cfg := &StoredConfig{
		UserAutoApprove: &userAutoApprove,
	}

	effective, err := cfg.Apply(EffectiveConfig{
		UserAutoApprove:  true,
		LockOnDisconnect: true,
		SessionTimeout:   15 * time.Minute,
		ApprovalWait:     5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if effective.UserAutoApprove {
		t.Fatal("user_auto_approve override not applied")
	}
}

func TestSaveAndLoadStoredConfig(t *testing.T) {
	root := t.TempDir()
	if err := SaveStoredSetting(root, "user_auto_approve", true); err != nil {
		t.Fatalf("SaveStoredSetting() error = %v", err)
	}
	if err := SaveStoredSetting(root, "lock_on_disconnect", false); err != nil {
		t.Fatalf("SaveStoredSetting() error = %v", err)
	}
	if err := SaveStoredSetting(root, "approval_wait", "10m"); err != nil {
		t.Fatalf("SaveStoredSetting() error = %v", err)
	}
	if err := SaveStoredSetting(root, "passphrase_timeout", "30m"); err != nil {
		t.Fatalf("SaveStoredSetting() error = %v", err)
	}
	if err := SaveStoredSetting(root, "theme", "dark"); err != nil {
		t.Fatalf("SaveStoredSetting() error = %v", err)
	}

	cfg, err := LoadStoredConfig(root)
	if err != nil {
		t.Fatalf("LoadStoredConfig() error = %v", err)
	}
	if cfg.UserAutoApprove == nil || !*cfg.UserAutoApprove {
		t.Fatal("user_auto_approve not persisted")
	}
	if cfg.LockOnDisconnect == nil || *cfg.LockOnDisconnect {
		t.Fatal("lock_on_disconnect not persisted")
	}
	if cfg.ApprovalWait != "10m" {
		t.Fatalf("approval_wait = %q, want %q", cfg.ApprovalWait, "10m")
	}
	if cfg.PassphraseTimeout != "30m" {
		t.Fatalf("passphrase_timeout = %q, want %q", cfg.PassphraseTimeout, "30m")
	}
	if cfg.Theme != "dark" {
		t.Fatalf("theme = %q, want %q", cfg.Theme, "dark")
	}
}

// An overlay that holds no YAML document is refused by both the load and a
// setting's save, as an empty config.yaml is: an overlay truncated to nothing
// would otherwise drop the restrictive settings it saved, at the next start
// or, through a save that wrote back only its own key, for good. An absent
// overlay still means no overrides.
func TestStoredConfigRefusesAnOverlayWithNoDocument(t *testing.T) {
	for _, tt := range []struct {
		name string
		data string
	}{
		{name: "empty", data: ""},
		{name: "blank", data: "  \n\n"},
		{name: "comments only", data: "# user_auto_approve: false\n# require_cosigner: true\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			path := ConfigPath(root)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tt.data), 0o600); err != nil {
				t.Fatal(err)
			}
			want := "config file " + path + " is empty"

			if cfg, err := LoadStoredConfig(root); err == nil || err.Error() != want {
				t.Fatalf("LoadStoredConfig() = %#v, %v; want %q", cfg, err, want)
			}
			if err := SaveStoredSetting(root, "require_cosigner", false); err == nil || err.Error() != want {
				t.Fatalf("SaveStoredSetting() error = %v, want %q", err, want)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != tt.data {
				t.Fatalf("overlay after the refused save = %q, %v; want it unchanged", after, err)
			}
		})
	}

	root := t.TempDir()
	cfg, err := LoadStoredConfig(root)
	if err != nil || *cfg != (StoredConfig{}) {
		t.Fatalf("LoadStoredConfig(absent) = %#v, %v; want no overrides", cfg, err)
	}
}

// An overlay whose only document is null (`---`, `~`, `null`, or `---` and
// then comments) holds a document, so it is not refused as empty: it reads
// as an empty mapping, no overrides, as a null config.yaml does. A setting
// saved over it once panicked, writing into the nil map the decode left,
// and took the signer down with it.
func TestStoredConfigReadsANullDocumentAsNoOverridesAndSavesOverIt(t *testing.T) {
	for _, data := range []string{"---\n", "~\n", "null\n", "---\n# require_cosigner: true\n"} {
		t.Run(data, func(t *testing.T) {
			root := t.TempDir()
			path := ConfigPath(root)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			if cfg, err := LoadStoredConfig(root); err != nil || *cfg != (StoredConfig{}) {
				t.Fatalf("LoadStoredConfig() = %#v, %v; want no overrides", cfg, err)
			}
			if err := SaveStoredSetting(root, "require_cosigner", true); err != nil {
				t.Fatalf("SaveStoredSetting() error = %v", err)
			}
			cfg, err := LoadStoredConfig(root)
			if err != nil || cfg.RequireCosigner == nil || !*cfg.RequireCosigner {
				t.Fatalf("LoadStoredConfig() after the save = %#v, %v; want require_cosigner true", cfg, err)
			}
		})
	}
}

func TestLoadStoredConfigRejectsDecommissionedField(t *testing.T) {
	root := t.TempDir()
	path := ConfigPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("decommissioned: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadStoredConfig(root); err == nil || !strings.Contains(err.Error(), "decommissioned") {
		t.Fatalf("LoadStoredConfig() error = %v, want unknown decommissioned field", err)
	}
}

// The generation settings' earlier names are refused, not ignored, so a config
// that still sets one doesn't silently lose its restriction.
func TestLoadStoredConfigRejectsRetiredGenerationSettingNames(t *testing.T) {
	for _, name := range []string{"boundary_require_admin_key", "boundary_require_contained", "boundary_require_cosigner"} {
		root := t.TempDir()
		path := ConfigPath(root)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name+": true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadStoredConfig(root); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("%s: LoadStoredConfig() error = %v, want an unknown field", name, err)
		}
	}
	root := t.TempDir()
	if err := SaveStoredSetting(root, "require_contained", true); err != nil {
		t.Fatal(err)
	}
	if err := SaveStoredSetting(root, "require_cosigner", true); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadStoredConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RequireContained == nil || !*cfg.RequireContained || cfg.RequireCosigner == nil || !*cfg.RequireCosigner {
		t.Fatalf("LoadStoredConfig() = %#v, want both settings", cfg)
	}
}

// A malformed registry of any role fails the load, naming its file.
func TestLoadRegistriesRejectsAMalformedFile(t *testing.T) {
	for _, role := range auth.Roles() {
		ir := New(Config{
			KeyPaths: utilkeys.NewPaths(t.TempDir()),
		})
		path := ir.RegistryPath(role)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("not-a-valid-authorized-key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ir.LoadRegistries(); err == nil || !strings.Contains(err.Error(), filepath.Base(path)) {
			t.Fatalf("%s: LoadRegistries() = %v, want an error naming %s", role, err, filepath.Base(path))
		}
	}
}
