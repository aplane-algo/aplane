// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/boundary"
	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/keystore/keystoretest"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keystore"
	"github.com/aplane-algo/aplane/internal/keytypestate"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
	nativefalcon1024 "github.com/aplane-algo/aplane/internal/signing/falcon1024"
	nativefalcon1024signerreg "github.com/aplane-algo/aplane/internal/signing/falcon1024/signerreg"
)

// cosignerHeldText is the warning for a cosigner key this signer holds as the
// key of selector, word for word.
func cosignerHeldText(selector string) string {
	return "The cosigner is a key this signer holds. It is the key of " + selector +
		", so the cosigner isn't independent of this signer: whoever controls this signer's keys can give both signatures."
}

// cosignedRequest is a bounded plain-host account gated by the given cosigner
// key, with a fee limit when one is named.
func cosignedRequest(cosignerPublicKeyHex, maxFee string) map[string]string {
	params := map[string]string{
		boundary.ParameterSpendEffects:      "pay",
		boundary.ParameterRecipientScope:    boundary.RecipientScopeAny,
		boundary.ParameterRekeyAuthority:    boundary.RekeySpendingKey,
		hostmeta.CosignerPublicKeyParameter: cosignerPublicKeyHex,
	}
	if maxFee != "" {
		params[boundary.ParameterMaxFee] = maxFee
	}
	return params
}

// prepareThenGenerate prepares a request, generates what was reviewed, and
// generates the same request unreviewed, returning each one's warnings.
func prepareThenGenerate(t *testing.T, service Service, params map[string]string) (prepared, reviewed, unreviewed []string) {
	t.Helper()
	review, prepareErr := service.PrepareGenerateKey(context.Background(), plainHostKeyType, params, "")
	if prepareErr != nil {
		t.Fatalf("PrepareGenerateKey() error = %#v", prepareErr)
	}
	if projected := ProjectPrepareGenerateIPC(review, nil); !projected.Success || !slices.Equal(projected.Warnings, review.Warnings) {
		t.Fatalf("the IPC projection carries %q, the preparation %q", projected.Warnings, review.Warnings)
	}
	generated, err := service.GenerateReviewedKey(context.Background(), plainHostKeyType, review.Parameters,
		ReviewedValues{Fingerprint: review.ReviewFingerprint, BoundaryDigest: review.BoundaryDigest}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateReviewedKey() error = %#v", err)
	}
	direct, err := service.GenerateKey(context.Background(), plainHostKeyType, params, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey() error = %#v", err)
	}
	return review.Warnings, generated.Warnings, direct.Warnings
}

// A rekey-to list that names the cosigner's own address is the user's choice
// too: the account is generated, and each result says what a rekey there would
// do. Only an Ed25519 cosigner has an address; a list without it says nothing.
func TestARekeyToListNamingTheCosignerWarns(t *testing.T) {
	_, service, _ := setupPlainHost(t)
	cosignerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x47}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	var cosignerAddress types.Address
	copy(cosignerAddress[:], cosignerKey)
	want := "The rekey-to list names the cosigner's own address. " +
		"A rekey there would make the cosigner's key the account's authority, and a cosigner signs only cosigner messages, so the account could not spend again."
	for name, tc := range map[string]struct {
		rekeyTo string
		warns   bool
	}{
		"the cosigner's address listed": {listedTarget.String() + "," + cosignerAddress.String(), true},
		"another address listed":        {listedTarget.String(), false},
	} {
		params := map[string]string{
			boundary.ParameterRekeyAuthority:    boundary.RekeyPlusCosigned,
			boundary.ParameterRekeyTo:           tc.rekeyTo,
			hostmeta.CosignerPublicKeyParameter: hex.EncodeToString(cosignerKey),
			hostmeta.CosignerKeyTypeParameter:   witness.Ed25519V1,
		}
		prepared, reviewed, unreviewed := prepareThenGenerate(t, service, params)
		for step, got := range map[string][]string{"prepare": prepared, "reviewed generation": reviewed, "unreviewed generation": unreviewed} {
			if slices.Contains(got, want) != tc.warns {
				t.Errorf("%s: %s Warnings = %q, want the cosigner-address warning %t", name, step, got, tc.warns)
			}
		}
	}
}

// A cosigner key that is also a key this signer holds is the user's choice. The
// account is prepared and generated, and each result says the cosigner is not
// independent of this signer, naming the key it is. An unrelated cosigner key
// says nothing.
func TestACosignerKeyThisSignerHoldsIsAllowedWithAWarning(t *testing.T) {
	ir, service, unrelated := setupPlainHost(t)
	held, heldHex := generateHeldFalconKey(t, ir, service)
	want := []string{cosignerHeldText(held)}

	for _, test := range []struct {
		name, cosigner string
	}{
		{"as stored", heldHex},
		{"upper case", strings.ToUpper(heldHex)},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepared, reviewed, unreviewed := prepareThenGenerate(t, service, cosignedRequest(test.cosigner, ""))
			for step, got := range map[string][]string{"prepare": prepared, "reviewed generation": reviewed, "unreviewed generation": unreviewed} {
				if !slices.Equal(got, want) {
					t.Errorf("%s Warnings = %q, want %q", step, got, want)
				}
			}
		})
	}

	// An account with a rekey-to list and no bounds takes a cosigner too, and is
	// told the same.
	t.Run("no bounds", func(t *testing.T) {
		params := map[string]string{
			boundary.ParameterRekeyAuthority:    boundary.RekeyPlusCosigned,
			boundary.ParameterRekeyTo:           listedTarget.String(),
			hostmeta.CosignerPublicKeyParameter: heldHex,
		}
		prepared, reviewed, unreviewed := prepareThenGenerate(t, service, params)
		for step, got := range map[string][]string{"prepare": prepared, "reviewed generation": reviewed, "unreviewed generation": unreviewed} {
			if !slices.Equal(got, want) {
				t.Errorf("%s Warnings = %q, want %q", step, got, want)
			}
		}
	})

	t.Run("unrelated cosigner", func(t *testing.T) {
		prepared, reviewed, unreviewed := prepareThenGenerate(t, service, cosignedRequest(hex.EncodeToString(unrelated), ""))
		for step, got := range map[string][]string{"prepare": prepared, "reviewed generation": reviewed, "unreviewed generation": unreviewed} {
			if len(got) != 0 {
				t.Errorf("%s Warnings = %q, want none", step, got)
			}
		}
	})

	t.Run("by reference name", func(t *testing.T) {
		params := cosignedRequest("", "")
		delete(params, hostmeta.CosignerPublicKeyParameter)
		params[boundary.ParameterCosigner] = prepareTestReference
		prepared, prepareErr := service.PrepareGenerateKey(context.Background(), plainHostKeyType, params, "")
		if prepareErr != nil || len(prepared.Warnings) != 0 {
			t.Fatalf("PrepareGenerateKey(reference) = %q, %#v; want no warning", warningsOfPrepared(prepared), prepareErr)
		}
	})

	// An account with no cosigner has nothing to warn of, whatever the signer holds.
	t.Run("no cosigner", func(t *testing.T) {
		params := cosignedRequest("", "")
		delete(params, hostmeta.CosignerPublicKeyParameter)
		prepared, prepareErr := service.PrepareGenerateKey(context.Background(), plainHostKeyType, params, "")
		if prepareErr != nil || len(prepared.Warnings) != 0 {
			t.Fatalf("PrepareGenerateKey(no cosigner) = %q, %#v; want no warning", warningsOfPrepared(prepared), prepareErr)
		}
	})
}

// With a fee limit too low to pay alone as well, the account carries both
// warnings: the provider's first, then the signer's, every time.
func TestAHeldCosignerKeyAndALowFeeLimitBothWarn(t *testing.T) {
	ir, service, _ := setupPlainHost(t)
	held, heldHex := generateHeldFalconKey(t, ir, service)
	prepared, reviewed, unreviewed := prepareThenGenerate(t, service, cosignedRequest(heldHex, "0"))
	if len(prepared) != 2 || !strings.HasPrefix(prepared[0], "Fee limit 0 is too low to pay alone. ") || prepared[1] != cosignerHeldText(held) {
		t.Fatalf("prepare Warnings = %q, want the fee limit's and then the cosigner's", prepared)
	}
	for step, got := range map[string][]string{"reviewed generation": reviewed, "unreviewed generation": unreviewed} {
		if !slices.Equal(got, prepared) {
			t.Errorf("%s Warnings = %q, want %q", step, got, prepared)
		}
	}
	for range 5 {
		again, prepareErr := service.PrepareGenerateKey(context.Background(), plainHostKeyType, cosignedRequest(heldHex, "0"), "")
		if prepareErr != nil || !slices.Equal(again.Warnings, prepared) {
			t.Fatalf("a later preparation = %q, %#v; want %q", warningsOfPrepared(again), prepareErr, prepared)
		}
	}
}

// generateHeldFalconKey gives the signer a native Falcon account and returns
// its selector and public key. The compile mock gives every Falcon LogicSig
// account one address, so a native account is the held key that later
// generations in a test leave in place.
func generateHeldFalconKey(t *testing.T, ir *productruntime.Runtime, service Service) (selector, publicKeyHex string) {
	t.Helper()
	nativefalcon1024signerreg.RegisterSigner()
	held, err := service.GenerateKey(context.Background(), "native.falcon1024", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey(falcon1024) error = %#v", err)
	}
	publicKeyHex = ir.KeyStore().GetPublicKeyHexMap()[held.Address]
	if len(publicKeyHex) != 2*hostmeta.DefaultCosignerPublicKeySize {
		t.Fatalf("the held key's public key is %d hex characters", len(publicKeyHex))
	}
	return held.Address, publicKeyHex
}

func warningsOfPrepared(prepared *PreparedGeneration) []string {
	if prepared == nil {
		return nil
	}
	return prepared.Warnings
}

// rotatingTestKeyType is the rotating key type the tests hold: the WOTS+C
// triple, the quickest of the three to generate.
const rotatingTestKeyType = rotatingkey.RotatingTripleWotscV1

const rotatingTestGenesis = "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="

// mustNetworks is a genesis-hash mapping of exactly hashToNetwork.
func mustNetworks(hashToNetwork map[string]string) apconfig.GenesisHashNetworkResolver {
	resolver, err := apconfig.GenesisHashNetworkResolverOf(hashToNetwork)
	if err != nil {
		panic(err)
	}
	return resolver
}

// setupRotatingHolder is a signer that can generate plain hosts and a rotating
// account.
func setupRotatingHolder(t *testing.T) (*productruntime.Runtime, Service) {
	t.Helper()
	ir, service := setupGeneralProvider(t)
	service.Networks = func() apconfig.GenesisHashNetworkResolver {
		return mustNetworks(map[string]string{rotatingTestGenesis: "testnet"})
	}
	if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
		KeyType: rotatingTestKeyType, Source: keytypestate.SourceCompiled, State: keytypestate.StateEnabled,
	}); err != nil {
		t.Fatal(err)
	}
	return ir, service
}

func generateRotating(t *testing.T, service Service) *GenerateResult {
	t.Helper()
	rotating, err := service.GenerateKey(context.Background(), rotatingTestKeyType, map[string]string{rotatingkey.RotatingNetworkParameter: "testnet"}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey(%s) error = %#v", rotatingTestKeyType, err)
	}
	return rotating
}

// storedKeyFiles lists the files beside the given account's key file.
func storedKeyFiles(t *testing.T, ir *productruntime.Runtime, address string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(keyFileOf(t, ir, address)))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// A rekey-to list that names a rotating account this signer holds is refused
// when the account is prepared and when it is generated, with the reason the
// signing gate gives for the rekey itself, and nothing is stored. A held account
// of another type, an address the signer doesn't hold, and both together are
// the user's choice.
func TestRekeyListRefusesARotatingAccountThisSignerHolds(t *testing.T) {
	ir, service := setupRotatingHolder(t)
	rotating := generateRotating(t, service)
	if got := ir.KeyStore().GetKeyTypes()[rotating.Address]; got != rotatingTestKeyType {
		t.Fatalf("the rotating account is stored as %q", got)
	}
	// A native account: the compile mock gives every Falcon LogicSig account one
	// address, and this one must stay held while those come and go.
	plain, err := service.GenerateKey(context.Background(), "native.ed25519", nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey(ed25519) error = %#v", err)
	}
	unknown := listedTarget.String()
	request := func(rekey, targets string) map[string]string {
		params := generalParams(rekey)
		params[boundary.ParameterRekeyTo] = targets
		return params
	}
	before := storedKeyFiles(t, ir, rotating.Address)
	keysBefore, listErr := service.ListKeys()
	if listErr != nil {
		t.Fatal(listErr)
	}

	// An address has one spelling, so no other form of it reaches the lookup.
	if _, prepareErr := service.PrepareGenerateKey(context.Background(), boundedHostKeyType, request(boundary.RekeyOnlyThese, strings.ToLower(rotating.Address)), ""); prepareErr == nil {
		t.Fatal("a lower-case address was taken as a rekey-to entry")
	}

	want := "rekey_to: " + rotatingkey.RekeyTargetRefusal(rotating.Address)
	if !strings.Contains(want, "cannot rekey to "+rotating.Address+": it is a rotating account") {
		t.Fatalf("refusal text = %q", want)
	}
	for _, test := range []struct {
		name    string
		params  map[string]string
		refused bool
	}{
		{"the rotating account alone", request(boundary.RekeyOnlyThese, rotating.Address), true},
		{"the rotating account last", request(boundary.RekeyOnlyThese, unknown+","+plain.Address+","+rotating.Address), true},
		{"the rotating account first", request(boundary.RekeyOnlyThese, rotating.Address+","+unknown), true},
		{"with spaces around it", request(boundary.RekeyOnlyThese, unknown+" , "+rotating.Address+" "), true},
		{"no bounds", map[string]string{boundary.ParameterRekeyAuthority: boundary.RekeyOnlyThese, boundary.ParameterRekeyTo: rotating.Address}, true},
		{"a held account of another type", request(boundary.RekeyOnlyThese, plain.Address), false},
		{"an address the signer doesn't hold", request(boundary.RekeyOnlyThese, unknown), false},
		{"held and not held together", request(boundary.RekeyOnlyThese, unknown+","+plain.Address), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepared, prepareErr := service.PrepareGenerateKey(context.Background(), boundedHostKeyType, test.params, "")
			if !test.refused {
				if prepareErr != nil {
					t.Fatalf("PrepareGenerateKey() error = %#v", prepareErr)
				}
				generated, generateErr := service.GenerateReviewedKey(context.Background(), boundedHostKeyType, prepared.Parameters,
					ReviewedValues{Fingerprint: prepared.ReviewFingerprint, BoundaryDigest: prepared.BoundaryDigest}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
				if generateErr != nil {
					t.Fatalf("GenerateReviewedKey() error = %#v", generateErr)
				}
				if _, deleteErr := service.DeleteKey(context.Background(), generated.Address); deleteErr != nil {
					t.Fatalf("DeleteKey() error = %#v", deleteErr)
				}
				return
			}
			if prepareErr == nil || prepareErr.Kind != ErrorInvalidInput || prepareErr.Message != want {
				t.Fatalf("PrepareGenerateKey() error = %#v, want %q", prepareErr, want)
			}
			if _, generateErr := service.GenerateKey(context.Background(), boundedHostKeyType, test.params, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); generateErr == nil ||
				generateErr.Kind != ErrorInvalidInput || generateErr.Message != want {
				t.Fatalf("GenerateKey() error = %#v, want %q", generateErr, want)
			}
			// A review made before the signer held the account doesn't carry it past
			// generation: the reviewed call is checked like any other.
			if _, generateErr := service.GenerateReviewedKey(context.Background(), boundedHostKeyType, test.params,
				ReviewedValues{Fingerprint: "1:" + strings.Repeat("0", 64), BoundaryDigest: strings.Repeat("0", 64)}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); generateErr == nil ||
				generateErr.Kind != ErrorInvalidInput || generateErr.Message != want {
				t.Fatalf("GenerateReviewedKey() error = %#v, want %q", generateErr, want)
			}
			keysAfter, listErr := service.ListKeys()
			if listErr != nil {
				t.Fatal(listErr)
			}
			if after := storedKeyFiles(t, ir, rotating.Address); !slices.Equal(after, before) || len(keysAfter) != len(keysBefore) {
				t.Fatalf("a refused request changed the store: %v, was %v", after, before)
			}
		})
	}
}

// The refusal sees only what this signer holds, and only at generation. An
// account whose list named the address while the signer did not hold the
// rotating account there was admitted, and it still loads once the signer holds
// both: nothing rechecks a stored account. The same request made now is refused.
//
// A rotating account can't be imported from its mnemonic, so the test takes its
// key file out of the store and puts it back, as a restore would.
func TestAStoredRekeyListNamingAHeldRotatingAccountStillLoads(t *testing.T) {
	ir, service := setupRotatingHolder(t)
	rotating := generateRotating(t, service)
	keyFile := keyFileOf(t, ir, rotating.Address)
	saved, readErr := os.ReadFile(keyFile)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if err := reloadKeysForTest(ir, ir.KeyPaths()); err != nil {
		t.Fatal(err)
	}
	if _, held := ir.KeyStore().GetKeyTypes()[rotating.Address]; held {
		t.Fatal("the rotating account is still held")
	}

	params := generalParams(boundary.RekeyOnlyThese)
	params[boundary.ParameterRekeyTo] = rotating.Address
	// Not held: the address says nothing about its type, so it is taken.
	listed, err := service.GenerateKey(context.Background(), boundedHostKeyType, params, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err != nil {
		t.Fatalf("GenerateKey(list naming a rotating account held elsewhere) error = %#v", err)
	}
	if err := os.WriteFile(keyFile, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloadKeysForTest(ir, ir.KeyPaths()); err != nil {
		t.Fatalf("reload with both accounts: %v", err)
	}

	// The running signer reloaded, and a signer started on the same store reads
	// both accounts with no complaint.
	fresh := keystore.NewFileKeyStore()
	if err := keystoretest.Unlock(fresh, ir.KeyPaths(), testPassphrase); err != nil {
		t.Fatalf("Unlock(): %v", err)
	}
	scanned, scanErr := keystoretest.Rescan(fresh, ir.KeyPaths())
	if scanErr != nil {
		t.Fatalf("Rescan(): %v", scanErr)
	}
	if len(scanned.Warnings) != 0 {
		t.Fatalf("the restarted store warns: %+v", scanned.Warnings)
	}
	for name, store := range map[string]*keystore.FileKeyStore{"reloaded": ir.KeyStore(), "restarted": fresh} {
		keyTypes := store.GetKeyTypes()
		if keyTypes[listed.Address] != boundedHostKeyType || keyTypes[rotating.Address] != rotatingTestKeyType {
			t.Fatalf("%s store holds %v", name, keyTypes)
		}
		if got := store.GetSigningSummary()[listed.Address].Parameters[boundary.ParameterRekeyTo]; got != rotating.Address {
			t.Fatalf("%s store: the account's list is %q", name, got)
		}
	}
	if details, detailsErr := service.GetKeyDetails(listed.Address); detailsErr != nil || details == nil {
		t.Fatalf("GetKeyDetails() = %+v, %#v", details, detailsErr)
	}

	want := "rekey_to: " + rotatingkey.RekeyTargetRefusal(rotating.Address)
	if _, prepareErr := service.PrepareGenerateKey(context.Background(), boundedHostKeyType, params, ""); prepareErr == nil || prepareErr.Message != want {
		t.Fatalf("PrepareGenerateKey() error = %#v, want %q", prepareErr, want)
	}
}

// takeOutOfStore removes a held key's file and reloads, so the signer no longer
// holds the key, and returns a function that puts it back and reloads, as a
// restore would.
func takeOutOfStore(t *testing.T, ir *productruntime.Runtime, selector string) (putBack func()) {
	t.Helper()
	keyFile := keyFileOf(t, ir, selector)
	saved, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if err := reloadKeysForTest(ir, ir.KeyPaths()); err != nil {
		t.Fatal(err)
	}
	if _, held := ir.KeyStore().GetKeyTypes()[selector]; held {
		t.Fatalf("%s is still held", selector)
	}
	return func() {
		t.Helper()
		if err := os.WriteFile(keyFile, saved, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := reloadKeysForTest(ir, ir.KeyPaths()); err != nil {
			t.Fatal(err)
		}
		if _, held := ir.KeyStore().GetKeyTypes()[selector]; !held {
			t.Fatalf("%s is not held again", selector)
		}
	}
}

// The cosigner warning is about the keys the signer holds when it generates,
// not when it prepared the review. The reviewed values don't cover warnings, so
// a generation whose warnings differ from its review's still succeeds, and its
// result and the IPC projection of it carry the warnings of the account made.
// The provider's fee-limit warning depends on the request alone and is in both.
func TestGenerationWarningsAreThoseOfTheKeysHeldAtGeneration(t *testing.T) {
	for _, test := range []struct {
		name, maxFee string
		feeWarning   bool
	}{
		{"cosigner warning alone", "", false},
		{"after a fee-limit warning", "0", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ir, service, _ := setupPlainHost(t)
			held, heldHex := generateHeldFalconKey(t, ir, service)
			params := cosignedRequest(heldHex, test.maxFee)
			var fee []string
			if test.feeWarning {
				quiet, prepareErr := service.PrepareGenerateKey(context.Background(), plainHostKeyType, cosignedRequest(heldHex, test.maxFee), "")
				if prepareErr != nil || len(quiet.Warnings) != 2 || !strings.HasPrefix(quiet.Warnings[0], "Fee limit 0 is too low to pay alone. ") {
					t.Fatalf("PrepareGenerateKey() = %q, %#v", warningsOfPrepared(quiet), prepareErr)
				}
				fee = quiet.Warnings[:1]
			}
			withCosigner := append(slices.Clone(fee), cosignerHeldText(held))
			generate := func(review *PreparedGeneration) []string {
				t.Helper()
				generated, err := service.GenerateReviewedKey(context.Background(), plainHostKeyType, review.Parameters,
					ReviewedValues{Fingerprint: review.ReviewFingerprint, BoundaryDigest: review.BoundaryDigest}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
				if err != nil {
					t.Fatalf("GenerateReviewedKey() error = %#v", err)
				}
				projected := ProjectGenerateIPC(generated, nil)
				if !projected.Success || projected.Address != generated.Address || !slices.Equal(projected.Warnings, generated.Warnings) {
					t.Fatalf("the IPC projection carries %q, the generation %q", projected.Warnings, generated.Warnings)
				}
				if _, deleteErr := service.DeleteKey(context.Background(), generated.Address); deleteErr != nil {
					t.Fatalf("DeleteKey() error = %#v", deleteErr)
				}
				return generated.Warnings
			}

			// Reviewed while the signer did not hold the key, generated once it does:
			// the warning is new since the review.
			putBack := takeOutOfStore(t, ir, held)
			review, prepareErr := service.PrepareGenerateKey(context.Background(), plainHostKeyType, params, "")
			if prepareErr != nil || !slices.Equal(review.Warnings, fee) {
				t.Fatalf("PrepareGenerateKey(key not held) = %q, %#v; want %q", warningsOfPrepared(review), prepareErr, fee)
			}
			putBack()
			if got := generate(review); !slices.Equal(got, withCosigner) {
				t.Fatalf("generation once the key is held: Warnings = %q, want %q", got, withCosigner)
			}

			// Reviewed while the signer held the key, generated once it doesn't: the
			// review's warning no longer applies.
			review, prepareErr = service.PrepareGenerateKey(context.Background(), plainHostKeyType, params, "")
			if prepareErr != nil || !slices.Equal(review.Warnings, withCosigner) {
				t.Fatalf("PrepareGenerateKey(key held) = %q, %#v; want %q", warningsOfPrepared(review), prepareErr, withCosigner)
			}
			takeOutOfStore(t, ir, held)
			if got := generate(review); !slices.Equal(got, fee) {
				t.Fatalf("generation once the key is gone: Warnings = %q, want %q", got, fee)
			}
		})
	}
}

// A review made while the signer did not hold the rotating account does not
// carry the request past generation once it does: the refusal reads the keys
// held when the account would be written.
func TestAReviewMadeBeforeTheRotatingAccountWasHeldIsRefusedAtGeneration(t *testing.T) {
	ir, service := setupRotatingHolder(t)
	rotating := generateRotating(t, service)
	params := generalParams(boundary.RekeyOnlyThese)
	params[boundary.ParameterRekeyTo] = rotating.Address

	putBack := takeOutOfStore(t, ir, rotating.Address)
	review, prepareErr := service.PrepareGenerateKey(context.Background(), boundedHostKeyType, params, "")
	if prepareErr != nil {
		t.Fatalf("PrepareGenerateKey(rotating account not held) error = %#v", prepareErr)
	}
	putBack()
	want := "rekey_to: " + rotatingkey.RekeyTargetRefusal(rotating.Address)
	generated, err := service.GenerateReviewedKey(context.Background(), boundedHostKeyType, review.Parameters,
		ReviewedValues{Fingerprint: review.ReviewFingerprint, BoundaryDigest: review.BoundaryDigest}, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
	if err == nil || err.Kind != ErrorInvalidInput || err.Message != want {
		t.Fatalf("GenerateReviewedKey() = %+v, %#v; want %q", generated, err, want)
	}
}

// The checks against the held keys run under the mutation lock, after the
// checks that need no key list. So a request that fails one of those is told
// that, not that its rekey-to list names a rotating account: a locked signer
// and a generation requirement each come first. The same request with neither
// in the way gets the rotating refusal.
func TestHeldKeyChecksComeAfterTheLockAndTheGenerationChecks(t *testing.T) {
	ir, service := setupRotatingHolder(t)
	rotating := generateRotating(t, service)
	params := func() map[string]string {
		request := generalParams(boundary.RekeyOnlyThese)
		request[boundary.ParameterRekeyTo] = rotating.Address
		return request
	}
	rotatingRefusal := "rekey_to: " + rotatingkey.RekeyTargetRefusal(rotating.Address)
	bogus := ReviewedValues{Fingerprint: "1:" + strings.Repeat("0", 64), BoundaryDigest: strings.Repeat("0", 64)}
	attempt := func() map[string]*Error {
		_, prepareErr := service.PrepareGenerateKey(context.Background(), boundedHostKeyType, params(), "")
		_, generateErr := service.GenerateKey(context.Background(), boundedHostKeyType, params(), keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
		_, reviewedErr := service.GenerateReviewedKey(context.Background(), boundedHostKeyType, params(), bogus, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
		return map[string]*Error{"PrepareGenerateKey": prepareErr, "GenerateKey": generateErr, "GenerateReviewedKey": reviewedErr}
	}
	expect := func(t *testing.T, kind ErrorKind, contains string) {
		t.Helper()
		for call, err := range attempt() {
			if err == nil || err.Kind != kind || !strings.Contains(err.Message, contains) {
				t.Errorf("%s() error = %#v, want kind %v containing %q", call, err, kind, contains)
			}
			if err != nil && contains != rotatingRefusal && strings.Contains(err.Message, "rotating account") {
				t.Errorf("%s() reports the rotating target first: %q", call, err.Message)
			}
		}
	}

	t.Run("nothing in the way", func(t *testing.T) { expect(t, ErrorInvalidInput, rotatingRefusal) })

	t.Run("a generation requirement", func(t *testing.T) {
		ir.Config().SetGenerationRequirements(false, true)
		t.Cleanup(func() { ir.Config().SetGenerationRequirements(false, false) })
		expect(t, ErrorInvalidInput, "require_cosigner")
	})

	// Recovery's view holds no keys, as a lock's does: the state check
	// answers.
	t.Run("a signer in recovery", func(t *testing.T) {
		ir.EnterRecovery(nil)
		if got := ir.KeyStore().GetKeyTypes(); len(got) != 0 {
			t.Fatalf("a signer in recovery's key list is %v, want recovery's view to hold none", got)
		}
		expect(t, ErrorLocked, "signer is not unlocked")
	})

	// Last: nothing unlocks the signer again. A lock empties the store's key
	// cache with its keyring, so a held-key check after it has nothing to
	// refuse: the lock check answers.
	t.Run("a locked signer", func(t *testing.T) {
		ir.Lock()
		if got := ir.KeyStore().GetKeyTypes(); len(got) != 0 {
			t.Fatalf("a locked signer's key list is %v, want it emptied with the keyring", got)
		}
		expect(t, ErrorLocked, "signer is not unlocked")
	})
}

// The rotating-target check refuses what it can't check. A list it can't read,
// or a signer whose keys it can't see, would otherwise pass on the strength of
// a check that ran somewhere else, or didn't.
func TestTheRotatingTargetCheckRefusesWhatItCannotRead(t *testing.T) {
	ir, _ := setupRotatingHolder(t)
	target := listedTarget.String()
	if err := refuseRekeyToHeldRotatingAccount(ir, target); err != nil {
		t.Fatalf("an address this signer doesn't hold was refused: %v", err)
	}
	if err := refuseRekeyToHeldRotatingAccount(ir, ""); err != nil {
		t.Fatalf("an empty list was refused: %v", err)
	}
	if err := refuseRekeyToHeldRotatingAccount(nil, ""); err != nil {
		t.Fatalf("an empty list was refused without a signer: %v", err)
	}
	for name, entries := range map[string]string{
		"not an address":    "not-an-address",
		"a lower-case form": strings.ToLower(target),
		"a cut-off address": target[:len(target)-1],
	} {
		err := refuseRekeyToHeldRotatingAccount(ir, entries)
		if err == nil || !strings.HasPrefix(err.Error(), hostmeta.RekeyListEntriesParameter+": ") {
			t.Errorf("%s: error = %v, want a refusal naming the parameter", name, err)
		}
	}
	if err := refuseRekeyToHeldRotatingAccount(nil, target); err == nil || !strings.Contains(err.Error(), "can't be checked") {
		t.Errorf("without a signer: error = %v, want a refusal", err)
	}
}

// The held-key checks return their warnings and leave the creation alone, so a
// second run gives the same warnings, not twice as many.
func TestHeldKeyChecksDoNotChangeTheCreation(t *testing.T) {
	ir, service := setupRotatingHolder(t)
	_, held := generateHeldFalconKey(t, ir, service)
	creation, err := service.resolveCreation(boundedHostKeyType, cosignedRequest(held, "0"), false)
	if err != nil {
		t.Fatalf("resolveCreation() error = %#v", err)
	}
	before := slices.Clone(creation.warnings)
	first, firstErr := service.checkAgainstHeldKeys(creation)
	second, secondErr := service.checkAgainstHeldKeys(creation)
	if firstErr != nil || secondErr != nil {
		t.Fatalf("errors = %#v, %#v", firstErr, secondErr)
	}
	if len(first) != len(before)+1 || !slices.Equal(first, second) {
		t.Fatalf("first = %q, second = %q, the provider gave %q", first, second, before)
	}
	if !slices.Equal(creation.warnings, before) {
		t.Fatalf("the creation's warnings changed: %q, was %q", creation.warnings, before)
	}
	// The returned list is its own: writing to it doesn't reach the creation's.
	if len(before) > 0 {
		first[0] = "changed"
		if creation.warnings[0] != before[0] {
			t.Fatal("the returned warnings share the creation's storage")
		}
	}
}

// strayParameter is a creation parameter no native or witness key type takes.
var strayParameter = map[string]string{"network": "testnet"}

// A key type no LogicSig provider describes takes only what its generator
// reads, and native and witness keys take nothing. A parameter given to one
// is refused by preparation, generation and comparison alike, with the
// generator's own refusal, rather than dropped and echoed back, and nothing
// is written. The request without it generates.
func TestCreationRefusesAParameterTheKeyTypeDoesNotTake(t *testing.T) {
	nativefalcon1024signerreg.RegisterSigner()
	for _, test := range []struct {
		keyType string
		role    noderole.Role
	}{
		{"native.ed25519", noderole.RoleSigner},
		{"native.falcon1024", noderole.RoleSigner},
		{witness.Falcon1024V1, noderole.RoleCosigner},
		{witness.Ed25519V1, noderole.RoleCosigner},
	} {
		t.Run(test.keyType, func(t *testing.T) {
			service := Service{Runtime: setupProductRuntimeWithRole(t, test.role)}
			want := test.keyType + ` takes no creation parameters, got ["network"]`
			_, prepareErr := service.PrepareGenerateKey(context.Background(), test.keyType, strayParameter, "")
			if prepareErr == nil || prepareErr.Kind != ErrorInvalidInput || !strings.Contains(prepareErr.Message, want) {
				t.Fatalf("PrepareGenerateKey() error = %#v, want %q", prepareErr, want)
			}
			result, generateErr := service.GenerateKey(context.Background(), test.keyType, strayParameter, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
			if result != nil || generateErr == nil || generateErr.Kind != ErrorInvalidInput || !strings.Contains(generateErr.Message, want) {
				t.Fatalf("GenerateKey() = %+v, %#v, want %q", result, generateErr, want)
			}
			assertNoKeys(t, service)
			if _, err := service.GenerateKey(context.Background(), test.keyType, nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err != nil {
				t.Fatalf("GenerateKey(no parameters) error = %#v", err)
			}
		})
	}

	// A comparison prepares the request, so it is refused too, not answered as
	// a parameter the held key can't show.
	_, service, _ := setupPlainHost(t)
	ctx := agentContext()
	address := generateAs(t, service, ctx, "native.ed25519", nil, "hot")
	if got, err := service.CompareGenerateKey(ctx, "native.ed25519", strayParameter, "hot", address); got != nil || err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, "takes no creation parameters") {
		t.Fatalf("CompareGenerateKey() = %+v, %#v, want the parameter refused", got, err)
	}
}

// Mnemonic import runs the generator's check as generation does: a native key
// type takes no creation parameters, so a valid phrase with one is refused and
// nothing is written. A phrase that does not decode is refused for the
// parameter too: keyadmin checks first, so it makes no string of the phrase
// for a request it will refuse, and its answer is the check's own, without
// the import's wrapping. The admin IPC service answers the same. The phrase
// alone imports.
func TestImportKeyRefusesAParameterTheKeyTypeDoesNotTake(t *testing.T) {
	nativefalcon1024signerreg.RegisterSigner()
	account := algocrypto.GenerateAccount()
	ed25519Phrase, err := mnemonic.FromPrivateKey(account.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	falconPhrase, err := mnemonic.FromKey(bytes.Repeat([]byte{0x5a}, nativefalcon1024.RecoveryEntropySize))
	if err != nil {
		t.Fatal(err)
	}
	for keyType, phrase := range map[string]string{"native.ed25519": ed25519Phrase, "native.falcon1024": falconPhrase} {
		t.Run(keyType, func(t *testing.T) {
			service := Service{Runtime: setupProductRuntime(t)}
			want := keyType + ` takes no creation parameters, got ["network"]`
			want = keygen.ErrInvalidParams.Error() + ": " + want
			for _, words := range []string{phrase, "not a phrase at all"} {
				result, importErr := service.ImportKey(context.Background(), keyType, []byte(words), strayParameter, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID})
				if result != nil || importErr == nil || importErr.Kind != ErrorInvalidInput || importErr.Message != want {
					t.Fatalf("ImportKey() = %+v, %#v, want %q", result, importErr, want)
				}
				reply := IPCService{Service: service}.ImportKey(context.Background(), adminproto.ImportKeyRequest{
					KeyType: keyType, Mnemonic: []byte(words), Parameters: strayParameter, Principal: auth.SystemProductAdminPrincipalID,
				})
				if reply.Success || !strings.Contains(reply.Error, want) {
					t.Fatalf("IPC ImportKey() = %+v, want %q", reply, want)
				}
			}
			assertNoKeys(t, service)
			if _, err := service.ImportKey(context.Background(), keyType, []byte(phrase), nil, keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}); err != nil {
				t.Fatalf("ImportKey(no parameters) error = %#v", err)
			}
		})
	}
}

// The parameters a key type takes still pass preparation and generation, and
// one it does not take beside them is refused: a rotating account takes its
// network, and a composed or generic template the parameters it declares.
func TestCreationTakesTheParametersTheKeyTypeDeclares(t *testing.T) {
	provenance := keys.Provenance{GeneratedBy: auth.SystemProductAdminPrincipalID}
	check := func(t *testing.T, service Service, keyType string, params map[string]string, want string) {
		t.Helper()
		if _, err := service.PrepareGenerateKey(context.Background(), keyType, params, ""); err != nil {
			t.Fatalf("PrepareGenerateKey() error = %#v", err)
		}
		generated, err := service.GenerateKey(context.Background(), keyType, params, provenance)
		if err != nil {
			t.Fatalf("GenerateKey() error = %#v", err)
		}
		for name := range params {
			if _, kept := generated.Parameters[name]; !kept {
				t.Fatalf("GenerateKey() parameters = %v, want %s kept", generated.Parameters, name)
			}
		}
		extra := maps.Clone(params)
		extra["label"] = "x"
		if _, err := service.PrepareGenerateKey(context.Background(), keyType, extra, ""); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, want) {
			t.Fatalf("PrepareGenerateKey(extra) error = %#v, want %q", err, want)
		}
		if _, err := service.GenerateKey(context.Background(), keyType, extra, provenance); err == nil || err.Kind != ErrorInvalidInput || !strings.Contains(err.Message, want) {
			t.Fatalf("GenerateKey(extra) error = %#v, want %q", err, want)
		}
	}

	t.Run("rotating", func(t *testing.T) {
		_, service := setupRotatingHolder(t)
		check(t, service, rotatingTestKeyType, map[string]string{rotatingkey.RotatingNetworkParameter: "testnet"}, `unknown parameter "label"`)
	})
	t.Run("composed template", func(t *testing.T) {
		configureFalconCompileMock(t)
		ir := setupProductRuntime(t)
		const keyType = "test.creation-declared.v1"
		prepared, err := composeddsa.PrepareKeystoreTemplateRegistration(keyType, []byte(`
schema_version: 1
derivation_version: 3
template_type: composed
base_key_type: aplane.falcon1024.v1
template_mode: generated
publisher: test
family: creation-declared
version: 1
display_name: Creation Declared
valid_rekey_target: true
max_opcode_cost: 20000
parameters:
  - name: owner
    type: address
    required: true
teal: |
  txn Receiver
  addr @owner
  ==
  assert
`))
		if err != nil {
			t.Fatal(err)
		}
		lsigprovider.RegisterIfAbsent(prepared.Provider)
		t.Cleanup(func() { lsigprovider.Unregister(keyType) })
		if err := keytypestate.Put(ir.KeyPaths(), keytypestate.Record{
			KeyType: keyType, Source: keytypestate.SourceYAMLComposed, State: keytypestate.StateEnabled,
		}); err != nil {
			t.Fatal(err)
		}
		check(t, Service{Runtime: ir}, keyType, map[string]string{"owner": types.Address{7}.String()}, `unknown parameter: "label"`)
	})
	t.Run("generic template", func(t *testing.T) {
		registerServiceGenericTemplate(t)
		ir := setupProductRuntime(t)
		installServiceGenericTemplate(t, ir)
		service := Service{Runtime: ir, AuditLog: &auditRecorder{}}
		wireGenericGenerator(t, &service)
		check(t, service, serviceGenericKeyType, map[string]string{"owner": types.Address{7}.String()}, `unknown parameter: "label"`)
	})
}
