// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/serverconfig"
	"github.com/aplane-algo/aplane/internal/signerapp/storevalidate"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/asasetstore"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policy/policytest"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	signerstartup "github.com/aplane-algo/aplane/internal/signerapp/startup"
	signertemplates "github.com/aplane-algo/aplane/internal/signerapp/templates"
	"github.com/aplane-algo/aplane/internal/signerapp/unlockconfig"
	"github.com/aplane-algo/aplane/internal/storeinit"
	utilkeys "github.com/aplane-algo/aplane/internal/storepaths"
)

func writeTestNodeRole(t *testing.T, root string, role noderole.Role) {
	t.Helper()
	if _, err := noderole.SaveInitial(utilkeys.NewPaths(root), role, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestBuildProductRuntimeRejectsExtraIdentityBeforeLoadingSecrets(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "identities", "alice"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := serverconfig.DefaultServerConfig()
	_, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              utilkeys.NewPaths(root),
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err == nil {
		t.Fatal("BuildProductRuntime() error = nil")
	}
	if !strings.Contains(err.Error(), "alice") || strings.Contains(err.Error(), "node role") || strings.Contains(err.Error(), "token") {
		t.Fatalf("BuildProductRuntime() error = %q, want layout rejection before secret loading", err)
	}
}

func TestValidateProductStoreLayoutBlankStore(t *testing.T) {
	root := t.TempDir()
	if err := productruntime.ValidateProductStoreLayout(root); err != nil {
		t.Fatal(err)
	}
}

func TestBuildProductRuntimeAppliesStoredConfig(t *testing.T) {
	root := t.TempDir()
	server := &Signer{
		keyPaths: utilkeys.NewPaths(root),
	}
	cfg := serverconfig.DefaultServerConfig()
	writeTestNodeRole(t, root, noderole.RoleSigner)

	if err := productruntime.SaveStoredSetting(root, "user_auto_approve", true); err != nil {
		t.Fatal(err)
	}
	if err := productruntime.SaveStoredSetting(root, "lock_on_disconnect", false); err != nil {
		t.Fatal(err)
	}
	if err := productruntime.SaveStoredSetting(root, "passphrase_timeout", "30m"); err != nil {
		t.Fatal(err)
	}
	if err := productruntime.SaveStoredSetting(root, "approval_wait", "10m"); err != nil {
		t.Fatal(err)
	}

	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              server.keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}

	if !ir.Config().UserAutoApprove() {
		t.Fatal("user_auto_approve override not applied")
	}
	if ir.Config().LockOnDisconnect() {
		t.Fatal("lock_on_disconnect override not applied")
	}
	if ir.Config().SessionTimeout() != 30*time.Minute {
		t.Fatalf("session timeout = %s, want %s", ir.Config().SessionTimeout(), 30*time.Minute)
	}
	if ir.Config().ApprovalWait() != 10*time.Minute {
		t.Fatalf("approval wait = %s, want %s", ir.Config().ApprovalWait(), 10*time.Minute)
	}
	if got := ir.NodePolicy(); got != nil {
		t.Fatalf("policy = %+v, want nil before unlock verification", got)
	}
}

func TestBuildProductRuntimeRejectsStaleDecommissionedConfig(t *testing.T) {
	root := t.TempDir()
	cfg := serverconfig.DefaultServerConfig()
	writeTestNodeRole(t, root, noderole.RoleSigner)
	configPath := productruntime.ConfigPath(root)
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("decommissioned: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              utilkeys.NewPaths(root),
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err == nil || !strings.Contains(err.Error(), "decommissioned") {
		t.Fatalf("BuildProductRuntime() error = %v, want stale decommissioned-field rejection", err)
	}
}

func TestBuildProductRuntimeForcesHeadlessOverrides_ProductStorePassfile(t *testing.T) {
	root := t.TempDir()
	server := &Signer{
		keyPaths: utilkeys.NewPaths(root),
		dataDir:  root,
	}
	cfg := serverconfig.DefaultServerConfig()
	writeTestNodeRole(t, root, noderole.RoleSigner)
	// cfg.ShouldLockOnDisconnect() returns true (the default).

	// Write product-store unlock.yaml (simulates selecting Passfile in appass)
	unlockCfg := &unlockconfig.UnlockConfig{
		PassphraseCommandArgv: []string{"appass-file", "/tmp/secret"},
	}
	if err := unlockconfig.SaveUnlockConfig(root, unlockCfg); err != nil {
		t.Fatal(err)
	}

	// Also save an explicit lock_on_disconnect=true in the product runtime config.
	// to prove the headless override wins over both the default AND stored overrides.
	if err := productruntime.SaveStoredSetting(root, "lock_on_disconnect", true); err != nil {
		t.Fatal(err)
	}
	if err := productruntime.SaveStoredSetting(root, "passphrase_timeout", "30m"); err != nil {
		t.Fatal(err)
	}

	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              server.keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
		UnlockMethod:          unlockCfg.Method(),
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}

	if ir.Config().LockOnDisconnect() {
		t.Fatal("lock_on_disconnect must be false when identity has passfile configured")
	}
	if ir.Config().SessionTimeout() != 0 {
		t.Fatalf("admin idle timeout = %s, want 0 (headless mode disables timeout)", ir.Config().SessionTimeout())
	}
}

func TestBuildProductRuntimeRoutesLockedNotificationByIdentity(t *testing.T) {
	root := t.TempDir()
	server := &Signer{
		keyPaths: utilkeys.NewPaths(root),
		dataDir:  root,
	}
	cfg := serverconfig.DefaultServerConfig()
	hub := &recordingAdminHub{}
	writeTestNodeRole(t, root, noderole.RoleSigner)

	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              server.keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{
		NotifyLocked: func() {
			hub.NotifyLocked(adminproto.SignerLockedNotification{Reason: "locked"})
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ir.SetUnlocked()
	ir.Lock()

	if !hub.lockedCalled {
		t.Fatal("NotifyLocked was not called")
	}
}

func TestBuildProductRuntimeLoadsStoredPolicy(t *testing.T) {
	RegisterProviders()

	root := t.TempDir()
	server := &Signer{
		keyPaths: utilkeys.NewPaths(root),
	}
	cfg := serverconfig.DefaultServerConfig()
	passphrase := []byte("policy-passphrase")
	defer crypto.ZeroBytes(passphrase)
	if _, err := storeinit.Initialize(passphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
		DataDir: root,
		Paths:   server.keyPaths,
	}); err != nil {
		t.Fatal(err)
	}
	maxFee := uint64(1234)
	document := []byte(policytest.Signer(t, policy.DefaultKey, `{"rekeys": "allow_rekeys","max_fee_microalgos":"1234",`+
		`"limits":{"testnet":{"asa:31566704":{"reject_above":"77"}}}}`))
	masterKey := testKeyringForStore(t, server.keyPaths, passphrase)
	active, err := genstore.ResolveStoreRootWithKeyring(server.keyPaths, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.WriteDefault(active, noderole.RoleSigner, document, masterKey, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}

	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              server.keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}
	if np := ir.NodePolicy(); np != nil {
		t.Fatalf("NodePolicy() before unlock = %+v, want nil", np)
	}
	if _, err := ir.ReloadWithPassphrase(passphrase); err != nil {
		t.Fatalf("ReloadWithPassphrase() error = %v", err)
	}
	pol := ir.NodePolicy().PolicyFor("")
	if pol == nil {
		t.Fatal("PolicyFor() = nil")
		return
	}
	if pol.Rekeys != policy.RekeysAllow {
		t.Fatalf("Rekeys = %q, want allow_rekeys from stored policy", pol.Rekeys)
	}
	if got := pol.MaxFeeMicroAlgos; got != maxFee {
		t.Fatalf("MaxFeeMicroAlgos = %d, want %d", got, maxFee)
	}
	if got := pol.MaxASAAmounts["testnet"][31566704]; got != 77 {
		t.Fatalf("MaxASAAmounts[testnet][31566704] = %d, want 77", got)
	}
}

func TestBuildProductRuntimeRejectsUnsignedPolicyOnUnlock(t *testing.T) {
	RegisterProviders()

	root := t.TempDir()
	server := &Signer{
		keyPaths: utilkeys.NewPaths(root),
	}
	cfg := serverconfig.DefaultServerConfig()
	passphrase := []byte("policy-passphrase")
	defer crypto.ZeroBytes(passphrase)
	if _, err := storeinit.Initialize(passphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
		DataDir: root,
		Paths:   server.keyPaths,
	}); err != nil {
		t.Fatal(err)
	}
	masterKey := testKeyringForStore(t, server.keyPaths, passphrase)
	active, err := genstore.ResolveStoreRootWithKeyring(server.keyPaths, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(active.DefaultPolicyIntegritySidecar()); err != nil {
		t.Fatal(err)
	}

	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              server.keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ir.ReloadWithPassphrase(passphrase)
	if err == nil {
		t.Fatal("ReloadWithPassphrase() error = nil, want policy integrity failure")
	}
	if !strings.Contains(err.Error(), "default.json.hmac") {
		t.Fatalf("ReloadWithPassphrase() error = %v, want missing policy integrity sidecar", err)
	}
	if np := ir.NodePolicy(); np != nil {
		t.Fatalf("NodePolicy() after failed unlock = %+v, want nil", np)
	}
}

func TestBuildProductRuntimeRejectsTamperedNodeRoleOnUnlock(t *testing.T) {
	RegisterProviders()

	root := t.TempDir()
	server := &Signer{
		keyPaths: utilkeys.NewPaths(root),
	}
	cfg := serverconfig.DefaultServerConfig()
	passphrase := []byte("role-passphrase")
	defer crypto.ZeroBytes(passphrase)
	if _, err := storeinit.Initialize(passphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
		DataDir: root,
		Paths:   server.keyPaths,
	}); err != nil {
		t.Fatal(err)
	}

	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              server.keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(server.keyPaths.NodeRolePath(), []byte("schema_version: 1\nrole: cosigner\n"), 0o660); err != nil {
		t.Fatal(err)
	}
	_, err = ir.ReloadWithPassphrase(passphrase)
	if err == nil {
		t.Fatal("ReloadWithPassphrase() error = nil, want node role integrity failure")
	}
	if !strings.Contains(err.Error(), "node role verification failed") {
		t.Fatalf("ReloadWithPassphrase() error = %v, want node role verification failure", err)
	}
}

func TestReloadRejectsTamperedPolicyAndKeepsLastKnownGood(t *testing.T) {
	RegisterProviders()

	root := t.TempDir()
	server := &Signer{
		keyPaths: utilkeys.NewPaths(root),
	}
	cfg := serverconfig.DefaultServerConfig()
	passphrase := []byte("policy-passphrase")
	defer crypto.ZeroBytes(passphrase)
	if _, err := storeinit.Initialize(passphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
		DataDir: root,
		Paths:   server.keyPaths,
	}); err != nil {
		t.Fatal(err)
	}
	maxFee := uint64(1234)
	masterKey := testKeyringForStore(t, server.keyPaths, passphrase)
	active, err := genstore.ResolveStoreRootWithKeyring(server.keyPaths, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.WriteDefault(active, noderole.RoleSigner, []byte(policytest.Signer(t, policy.DefaultKey, `{"max_fee_microalgos":"1234"}`)), masterKey, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}

	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              server.keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ir.ReloadWithPassphrase(passphrase); err != nil {
		t.Fatalf("ReloadWithPassphrase() error = %v", err)
	}
	if got := ir.NodePolicy().PolicyFor("").MaxFeeMicroAlgos; got != maxFee {
		t.Fatalf("MaxFeeMicroAlgos after verified load = %d, want %d", got, maxFee)
	}
	if err := os.WriteFile(active.DefaultPolicyPath(), []byte(policytest.Signer(t, policy.DefaultKey, `{"max_fee_microalgos":"999999"}`)), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := ir.Reload(); err == nil {
		t.Fatal("Reload() error = nil, want policy integrity failure")
	} else if !strings.Contains(err.Error(), "policy verification failed") {
		t.Fatalf("Reload() error = %v, want policy verification failure", err)
	}
	if got := ir.NodePolicy().PolicyFor("").MaxFeeMicroAlgos; got != maxFee {
		t.Fatalf("MaxFeeMicroAlgos after rejected reload = %d, want last-known-good %d", got, maxFee)
	}
}

func testKeyringForStore(t *testing.T, paths utilkeys.Paths, passphrase []byte) *crypto.Keyring {
	t.Helper()
	_, kr, err := genstore.OpenStoreRootSelection(paths, passphrase)
	if err != nil {
		t.Fatalf("OpenStoreRootSelection() error = %v", err)
	}
	t.Cleanup(kr.Zero)
	return kr
}

// unlockWithASASet initializes a store, writes set into its current
// generation, damages it if asked, and unlocks a product runtime over it.
func unlockWithASASet(t *testing.T, set *asaset.Set, damage bool) (*productruntime.Runtime, error) {
	t.Helper()
	RegisterProviders()
	root := t.TempDir()
	keyPaths := utilkeys.NewPaths(root)
	cfg := serverconfig.DefaultServerConfig()
	passphrase := []byte("asa-set-passphrase")
	if _, err := storeinit.Initialize(passphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
		DataDir: root,
		Paths:   keyPaths,
	}); err != nil {
		t.Fatal(err)
	}
	kr := testKeyringForStore(t, keyPaths, passphrase)
	active, err := genstore.ResolveStoreRootWithKeyring(keyPaths, kr)
	if err != nil {
		t.Fatal(err)
	}
	if err := asasetstore.Write(active, set, kr, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	if damage {
		if err := os.WriteFile(active.ASASetIntegritySidecar(), []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir:               root,
		KeyPaths:              keyPaths,
		Config:                &cfg,
		DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}
	if np, set := ir.PolicyState(); np != nil || set != nil {
		t.Fatal("PolicyState() before unlock is not empty")
	}
	_, err = ir.ReloadWithPassphrase(passphrase)
	return ir, err
}

func testASASet(t *testing.T) *asaset.Set {
	t.Helper()
	set, err := asaset.New([]asaset.Entry{{
		Identity:              asaset.Identity{Genesis: asaset.GenesisHash{1}, AssetID: 7},
		UnitName:              "XYZ",
		Decimals:              2,
		Creator:               "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM",
		ConfirmedAt:           time.Unix(1700000000, 0),
		NetworkAtConfirmation: "private-dev",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestUnlockLoadsTheASASetWithPolicy(t *testing.T) {
	ir, err := unlockWithASASet(t, testASASet(t), false)
	if err != nil {
		t.Fatalf("ReloadWithPassphrase() error = %v", err)
	}
	np, set := ir.PolicyState()
	if np == nil || np != ir.NodePolicy() {
		t.Fatal("PolicyState() policy is not the node's policy after unlock")
	}
	if set == nil || len(set.Entries()) != 1 || set.Entries()[0].UnitName != "XYZ" {
		t.Fatalf("PolicyState() set = %+v, want the stored set", set)
	}
}

func TestUnlockRejectsADamagedASASet(t *testing.T) {
	ir, err := unlockWithASASet(t, testASASet(t), true)
	if err == nil || !strings.Contains(err.Error(), "asa set") {
		t.Fatalf("ReloadWithPassphrase() error = %v, want an asa set integrity failure", err)
	}
	if np, set := ir.PolicyState(); np != nil || set != nil {
		t.Fatalf("after a failed unlock: policy %v, set %v; want neither installed", np != nil, set != nil)
	}
}

// A stored document naming an asset outside the ASA set still loads and
// governs signing; the problem is an alert, not a refusal.
func TestUnlockAlertsAboutStoredAdmissionProblems(t *testing.T) {
	RegisterProviders()
	root := t.TempDir()
	keyPaths := utilkeys.NewPaths(root)
	cfg := serverconfig.DefaultServerConfig()
	passphrase := []byte("admission-alert-passphrase")
	if _, err := storeinit.Initialize(passphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
		DataDir: root, Paths: keyPaths,
	}); err != nil {
		t.Fatal(err)
	}
	kr := testKeyringForStore(t, keyPaths, passphrase)
	active, err := genstore.ResolveStoreRootWithKeyring(keyPaths, kr)
	if err != nil {
		t.Fatal(err)
	}
	document := []byte(policytest.Signer(t, policy.DefaultKey, `{"limits":{"mainnet":{"asa:12345":{"reject_above":"7"}}}}`))
	if err := policy.WriteDefault(active, noderole.RoleSigner, document, kr, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
		DataDir: root, KeyPaths: keyPaths, Config: &cfg, DefaultSessionTimeout: 15 * time.Minute,
	}, signerstartup.ProductBuildHooks{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ir.ReloadWithPassphrase(passphrase); err != nil {
		t.Fatalf("ReloadWithPassphrase() error = %v; a stored admission problem must not block unlock", err)
	}
	if got := ir.NodePolicy().PolicyFor("").MaxASAAmounts["mainnet"][12345]; got != 7 {
		t.Fatalf("stored limit = %d, want it enforced", got)
	}
	alerts := strings.Join(ir.StatusAlerts(), "\n")
	if !strings.Contains(alerts, "policy default: asset 12345 on mainnet is not in this node's ASA set") ||
		!strings.Contains(alerts, "/limits/mainnet/asa:12345") {
		t.Fatalf("status alerts = %q", alerts)
	}
}

// A damaged token file is damage in the selected generation, as a damaged
// key file is: the first unlock's reload fails into recovery with the
// verified policy published either way, so recovery shows and exports it,
// and no token is left in memory.
func TestGenerationDamagePublishesTheVerifiedPolicy(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, active utilkeys.GenPaths) string{
		"a damaged key file": func(t *testing.T, active utilkeys.GenPaths) string {
			return filepath.Join(active.KeysDir(), "DAMAGED.key")
		},
		"a damaged token file": func(t *testing.T, active utilkeys.GenPaths) string {
			return active.SourceTokenPath(policy.DefaultKey)
		},
	} {
		t.Run(name, func(t *testing.T) {
			RegisterProviders()
			root := t.TempDir()
			keyPaths := utilkeys.NewPaths(root)
			cfg := serverconfig.DefaultServerConfig()
			passphrase := []byte("damage-passphrase")
			if _, err := storeinit.Initialize(passphrase, storeinit.Options{ValidateCandidate: storevalidate.FirstGeneration,
				DataDir: root, Paths: keyPaths, Role: noderole.RoleCosigner,
			}); err != nil {
				t.Fatal(err)
			}
			active, err := genstore.ResolveStoreRootWithKeyring(keyPaths, testKeyringForStore(t, keyPaths, passphrase))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(damage(t, active), []byte("damaged"), 0o600); err != nil {
				t.Fatal(err)
			}
			ir, err := signerstartup.BuildProductRuntime(signerstartup.ProductBuildOptions{
				DataDir: root, KeyPaths: keyPaths, Config: &cfg, DefaultSessionTimeout: 15 * time.Minute,
			}, signerstartup.ProductBuildHooks{})
			if err != nil {
				t.Fatal(err)
			}
			outcome, err := ir.Unlock(passphrase, func(*crypto.Keyring) error { return nil }, nil)
			if err != nil || !outcome.Recovery || !signertemplates.IsGenerationValidationErr(outcome.Cause) {
				t.Fatalf("Unlock() = %+v, %v; want recovery for a generation validation failure", outcome, err)
			}
			if np, set := ir.PolicyState(); np == nil || set == nil || np.Default == nil {
				t.Fatalf("PolicyState() = %v, %v; want the verified policy published", np, set)
			}
			if bindings, known := ir.SourceTokenBindingsFor(policy.DefaultKey); known {
				t.Fatalf("SourceTokenBindingsFor() = %v, known; want no token index", bindings)
			}
		})
	}
}
