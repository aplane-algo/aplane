// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package cache

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

func TestValidateLsigArgs_UnknownArgsRejected(t *testing.T) {
	cache := &SignerCache{
		Keys:        make(map[string]string),
		SigningArgs: make(map[string][]SigningArgInfo),
	}

	// Set up schema with known args
	addr := "TESTADDR123"
	cache.SetSigningArgs(addr, []SigningArgInfo{
		{Name: "preimage", Type: "bytes", Required: true},
		{Name: "timeout", Type: "uint64", Required: false},
	})

	tests := []struct {
		name        string
		args        map[string][]byte
		wantErr     bool
		errContains string
	}{
		{
			name: "valid args accepted",
			args: map[string][]byte{
				"preimage": []byte("secret"),
				"timeout":  []byte("12345"),
			},
			wantErr: false,
		},
		{
			name: "unknown arg rejected",
			args: map[string][]byte{
				"preimage": []byte("secret"),
				"unknown":  []byte("bad"),
			},
			wantErr:     true,
			errContains: "unknown argument 'unknown'",
		},
		{
			name: "typo in arg name rejected",
			args: map[string][]byte{
				"preiamge": []byte("secret"), // typo
			},
			wantErr:     true,
			errContains: "unknown argument 'preiamge'",
		},
		{
			name: "multiple unknown args - first one reported",
			args: map[string][]byte{
				"preimage": []byte("secret"),
				"bad1":     []byte("x"),
				"bad2":     []byte("y"),
			},
			wantErr:     true,
			errContains: "unknown argument",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cache.ValidateLsigArgs(addr, tt.args)
			if tt.wantErr {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errContains)
				} else if tt.errContains != "" && !contains(err.Error(), tt.errContains) {
					t.Errorf("expected error containing %q, got %q", tt.errContains, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("expected no error, got %v", err)
				}
			}
		})
	}
}

func TestValidateLsigArgs_RequiredArgsEnforced(t *testing.T) {
	cache := &SignerCache{
		Keys:        make(map[string]string),
		SigningArgs: make(map[string][]SigningArgInfo),
	}

	addr := "TESTADDR456"
	cache.SetSigningArgs(addr, []SigningArgInfo{
		{Name: "preimage", Type: "bytes", Required: true},
		{Name: "signature", Type: "bytes", Required: true},
		{Name: "optional_hint", Type: "string", Required: false},
	})

	tests := []struct {
		name        string
		args        map[string][]byte
		wantErr     bool
		errContains string
	}{
		{
			name: "all required args provided",
			args: map[string][]byte{
				"preimage":  []byte("secret"),
				"signature": []byte("sig"),
			},
			wantErr: false,
		},
		{
			name: "all args including optional provided",
			args: map[string][]byte{
				"preimage":      []byte("secret"),
				"signature":     []byte("sig"),
				"optional_hint": []byte("hint"),
			},
			wantErr: false,
		},
		{
			name: "missing one required arg",
			args: map[string][]byte{
				"preimage": []byte("secret"),
				// signature missing
			},
			wantErr:     true,
			errContains: "missing required argument: signature",
		},
		{
			name: "missing multiple required args",
			args: map[string][]byte{
				"optional_hint": []byte("hint"),
				// both required args missing
			},
			wantErr:     true,
			errContains: "missing required arguments:",
		},
		{
			name:        "no args provided when required",
			args:        map[string][]byte{},
			wantErr:     true,
			errContains: "missing required arguments:",
		},
		{
			name:        "nil args when required",
			args:        nil,
			wantErr:     true,
			errContains: "missing required arguments:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cache.ValidateLsigArgs(addr, tt.args)
			if tt.wantErr {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errContains)
				} else if tt.errContains != "" && !contains(err.Error(), tt.errContains) {
					t.Errorf("expected error containing %q, got %q", tt.errContains, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("expected no error, got %v", err)
				}
			}
		})
	}
}

func TestValidateLsigArgs_NoSchemaAllowsNoArgs(t *testing.T) {
	cache := &SignerCache{
		Keys:        make(map[string]string),
		SigningArgs: make(map[string][]SigningArgInfo),
	}

	addr := "TESTADDR789"
	// No schema set for this address

	tests := []struct {
		name    string
		args    map[string][]byte
		wantErr bool
	}{
		{
			name:    "no args when no schema",
			args:    nil,
			wantErr: false,
		},
		{
			name:    "empty args when no schema",
			args:    map[string][]byte{},
			wantErr: false,
		},
		{
			name: "args provided when no schema - allowed (server handles)",
			args: map[string][]byte{
				"something": []byte("value"),
			},
			wantErr: false, // Let server validate - might be DSA lsig
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cache.ValidateLsigArgs(addr, tt.args)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("expected no error, got %v", err)
			}
		})
	}
}

func TestValidateLsigArgs_OnlyOptionalArgs(t *testing.T) {
	cache := &SignerCache{
		Keys:        make(map[string]string),
		SigningArgs: make(map[string][]SigningArgInfo),
	}

	addr := "TESTADDR_OPT"
	cache.SetSigningArgs(addr, []SigningArgInfo{
		{Name: "hint1", Type: "string", Required: false},
		{Name: "hint2", Type: "string", Required: false},
	})

	tests := []struct {
		name    string
		args    map[string][]byte
		wantErr bool
	}{
		{
			name:    "no args when all optional",
			args:    nil,
			wantErr: false,
		},
		{
			name: "some optional args provided",
			args: map[string][]byte{
				"hint1": []byte("value"),
			},
			wantErr: false,
		},
		{
			name: "all optional args provided",
			args: map[string][]byte{
				"hint1": []byte("value1"),
				"hint2": []byte("value2"),
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cache.ValidateLsigArgs(addr, tt.args)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("expected no error, got %v", err)
			}
		})
	}
}

func TestSignerCache_BasicCRUD(t *testing.T) {
	cache := NewSignerCache()

	if cache.Count() != 0 {
		t.Errorf("Count() = %d, want 0 for new cache", cache.Count())
	}

	// Add
	cache.AddAddress("ADDR1", "native.ed25519", "ed25519")
	cache.AddAddress("ADDR2", "aplane.falcon1024.v1", "logic_sig")

	if cache.Count() != 2 {
		t.Errorf("Count() = %d, want 2", cache.Count())
	}
	if !cache.HasAddress("ADDR1") {
		t.Error("HasAddress(ADDR1) = false, want true")
	}
	if cache.HasAddress("ADDR3") {
		t.Error("HasAddress(ADDR3) = true, want false")
	}
	if got := cache.GetKeyType("ADDR1"); got != "native.ed25519" {
		t.Errorf("GetKeyType(ADDR1) = %q, want %q", got, "native.ed25519")
	}
	if got := cache.GetKeyType("ADDR2"); got != "aplane.falcon1024.v1" {
		t.Errorf("GetKeyType(ADDR2) = %q, want %q", got, "aplane.falcon1024.v1")
	}
	if got := cache.GetKeyType("ADDR3"); got != "" {
		t.Errorf("GetKeyType(ADDR3) = %q, want empty", got)
	}
}

func TestSignerCache_GenericLsig(t *testing.T) {
	cache := NewSignerCache()

	// Unset address
	if cache.IsGenericLsig("ADDR1") {
		t.Error("should not be generic lsig before setting")
	}

	// Set
	cache.SetGenericLsig("ADDR1", true)
	if !cache.IsGenericLsig("ADDR1") {
		t.Error("should be generic lsig after setting true")
	}

	// Unset
	cache.SetGenericLsig("ADDR1", false)
	if cache.IsGenericLsig("ADDR1") {
		t.Error("should not be generic lsig after setting false")
	}
}

func TestSignerCache_SigningArgs_RoundTrip(t *testing.T) {
	cache := NewSignerCache()

	// No args initially
	if args := cache.GetSigningArgs("ADDR1"); args != nil {
		t.Error("GetSigningArgs should return nil for unknown address")
	}

	// Set and get
	schema := []SigningArgInfo{
		{Name: "preimage", Type: "bytes", Required: true},
		{Name: "hint", Type: "string", Required: false},
	}
	cache.SetSigningArgs("ADDR1", schema)

	got := cache.GetSigningArgs("ADDR1")
	if len(got) != 2 {
		t.Fatalf("GetSigningArgs() returned %d args, want 2", len(got))
	}
	if got[0].Name != "preimage" || got[0].Required != true {
		t.Errorf("arg 0 = %+v, want preimage/required", got[0])
	}

	// Clear with empty slice
	cache.SetSigningArgs("ADDR1", nil)
	if args := cache.GetSigningArgs("ADDR1"); args != nil {
		t.Error("GetSigningArgs should return nil after clearing")
	}
}

func TestSignerCache_SaveAndLoadRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Create and populate cache
	original := NewSignerCache()
	original.BindStore(store)
	original.AddAddress("ADDR1", "native.ed25519", "ed25519")
	original.AddAddress("ADDR2", "aplane.falcon1024.v1", "logic_sig")
	original.SetGenericLsig("ADDR3", true)
	original.SetLogicSigResourceProfile("ADDR2", lsigresource.Profile{
		ProgramBytes: 3_577,
		Default:      &lsigresource.PathProfile{ArgumentBytes: 1_423, MaxOpcodeCost: 20_000},
	})
	original.SetSigningArgs("ADDR3", []SigningArgInfo{
		{Name: "preimage", Type: "bytes", Required: true},
	})
	original.SetCosignerPublicKeyForAddress("ADDR2", "d6fb74e10151ac3b0eaa7431b9b92c772c2a4a600c10b88cfd30169ea1ab4d0a")
	original.SetHostMaxFeeForAddress("ADDR2", 10_000)
	original.SetHostKeyregMaxFeeForAddress("ADDR2", 0)
	original.Locked = true

	// Save
	if err := original.SaveCacheLocked(); err != nil {
		t.Fatalf("SaveCacheLocked() error = %v", err)
	}

	// Load into a new cache
	loaded := LoadSignerCacheFromStore(store)

	// Verify all data survived round-trip
	if loaded.Count() != 2 {
		t.Errorf("Count() = %d, want 2", loaded.Count())
	}
	if loaded.GetKeyType("ADDR1") != "native.ed25519" {
		t.Errorf("ADDR1 key type = %q, want %q", loaded.GetKeyType("ADDR1"), "native.ed25519")
	}
	if loaded.GetKeyType("ADDR2") != "aplane.falcon1024.v1" {
		t.Errorf("ADDR2 key type = %q, want %q", loaded.GetKeyType("ADDR2"), "aplane.falcon1024.v1")
	}
	if !loaded.IsGenericLsig("ADDR3") {
		t.Error("ADDR3 should be generic lsig after load")
	}
	if profile, ok := loaded.LogicSigResourceProfile("ADDR2"); !ok || profile.ProgramBytes != 3_577 || profile.Default == nil || profile.Default.ArgumentBytes != 1_423 {
		t.Errorf("ADDR2 LogicSig resources = %+v/%v, want persisted profile", profile, ok)
	}
	args := loaded.GetSigningArgs("ADDR3")
	if len(args) != 1 || args[0].Name != "preimage" {
		t.Errorf("ADDR3 signing args = %+v, want [{preimage bytes true}]", args)
	}
	if got, ok := loaded.CosignerPublicKeyForAddress("ADDR2"); !ok || got != "d6fb74e10151ac3b0eaa7431b9b92c772c2a4a600c10b88cfd30169ea1ab4d0a" {
		t.Errorf("ADDR2 cosigner public key = %q/%v, want persisted value", got, ok)
	}
	if got, ok := loaded.HostMaxFeeForAddress("ADDR2"); !ok || got != 10_000 {
		t.Errorf("ADDR2 bounded max fee = %d/%v, want 10000/true", got, ok)
	}
	if got, ok := loaded.HostKeyregMaxFeeForAddress("ADDR2"); !ok || got != 0 {
		t.Errorf("ADDR2 keyreg max fee = %d/%v, want 0/true", got, ok)
	}
	if _, ok := loaded.HostKeyregMaxFeeForAddress("ADDR1"); ok {
		t.Error("ADDR1 has a keyreg max fee after load")
	}
	if loaded.Locked {
		t.Error("Locked should not persist across save/load")
	}
}

func TestSignerCache_CosignerPublicKeyHelpers(t *testing.T) {
	cache := NewSignerCache()
	if got, ok := cache.CosignerPublicKeyForAddress("ADDR1"); ok || got != "" {
		t.Fatalf("CosignerPublicKeyForAddress(empty) = %q/%v, want empty false", got, ok)
	}

	cache.SetCosignerPublicKeyForAddress("ADDR1", "abcd")
	if got, ok := cache.CosignerPublicKeyForAddress("ADDR1"); !ok || got != "abcd" {
		t.Fatalf("CosignerPublicKeyForAddress() = %q/%v, want abcd true", got, ok)
	}

	cache.SetCosignerPublicKeyForAddress("ADDR1", "")
	if got, ok := cache.CosignerPublicKeyForAddress("ADDR1"); ok || got != "" {
		t.Fatalf("CosignerPublicKeyForAddress(cleared) = %q/%v, want empty false", got, ok)
	}
}

func TestSignerCache_HostMaxFeePreservesZero(t *testing.T) {
	cache := NewSignerCache()
	if _, ok := cache.HostMaxFeeForAddress("ADDR1"); ok {
		t.Fatal("HostMaxFeeForAddress(empty) found value")
	}
	cache.SetHostMaxFeeForAddress("ADDR1", 0)
	if got, ok := cache.HostMaxFeeForAddress("ADDR1"); !ok || got != 0 {
		t.Fatalf("HostMaxFeeForAddress() = %d/%v, want 0/true", got, ok)
	}
}

func TestSignerCache_LoadFromEmptyStore(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	// Loading from a store with no saved cache should return empty cache
	loaded := LoadSignerCacheFromStore(store)
	if loaded.Count() != 0 {
		t.Errorf("Count() = %d, want 0 for empty store", loaded.Count())
	}
}

// A signer cache written under an older schema is discarded whole, so its
// entries are refilled from the signer and never read under the old names.
func TestSignerCache_LoadOlderSchemaReturnsEmpty(t *testing.T) {
	for name, payload := range map[string]string{
		"schema 1": `{"schema_version":1,"keys":{"ADDR":"aplane.falcon1024.v1"},"generic_lsigs":{},"lsig_sizes":{"ADDR":4000},"signing_args":{}}`,
		"schema 4": `{"schema_version":4,"keys":{"ADDR":"aplane.falcon1024.v1"},"signing_args":{},"bounded_max_fees":{"ADDR":5000},"bounded_contracts":{"ADDR":"bounded2"}}`,
		"schema 7": `{"schema_version":7,"keys":{"ADDR":"aplane.falcon1024.v1"},"signing_args":{},"host_max_fees":{"ADDR":5000},"host_contracts":{"ADDR":"bounded3"}}`,
	} {
		t.Run(name, func(t *testing.T) { loadOlderSignerCache(t, payload) })
	}
}

func loadOlderSignerCache(t *testing.T, payload string) {
	t.Helper()
	store := NewStore(t.TempDir())
	key, err := getOrCreateCacheKey(store)
	if err != nil {
		t.Fatalf("getOrCreateCacheKey() error = %v", err)
	}
	payloadBytes := []byte(payload)
	signed := SignedCache{
		Version: signedCacheEnvelopeVersion,
		Data:    base64.StdEncoding.EncodeToString(payloadBytes),
		HMAC:    signCacheData(payloadBytes, key),
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if err := os.WriteFile(store.path("signer_cache.json"), raw, 0o600); err != nil {
		t.Fatalf("write legacy signer cache: %v", err)
	}

	loaded := LoadSignerCacheFromStore(store)
	if loaded.Count() != 0 || len(loaded.HostMaxFees) != 0 || len(loaded.HostContracts) != 0 {
		t.Fatalf("loaded = %d keys, max fees %v, contracts %v; want an empty cache requiring inventory refresh",
			loaded.Count(), loaded.HostMaxFees, loaded.HostContracts)
	}
	if loaded.SchemaVersion != signerCachePayloadSchemaVersion {
		t.Fatalf("loaded schema version = %d, want %d", loaded.SchemaVersion, signerCachePayloadSchemaVersion)
	}
}

func TestSignerCache_LoadTamperedCacheReturnsEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	store := NewStore(tmpDir)

	original := NewSignerCache()
	original.BindStore(store)
	original.AddAddress("ADDR1", "native.ed25519", "ed25519")
	if err := original.SaveCacheLocked(); err != nil {
		t.Fatalf("SaveCacheLocked() error = %v", err)
	}

	filename := store.path("signer_cache.json")
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", filename, err)
	}

	var signed SignedCache
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatalf("json.Unmarshal(signed cache) error = %v", err)
	}

	dataBytes, err := base64.StdEncoding.DecodeString(signed.Data)
	if err != nil {
		t.Fatalf("DecodeString() error = %v", err)
	}

	var payload map[string]any
	if err := json.Unmarshal(dataBytes, &payload); err != nil {
		t.Fatalf("json.Unmarshal(payload) error = %v", err)
	}

	keys, ok := payload["keys"].(map[string]any)
	if !ok {
		t.Fatalf("payload keys = %T, want map[string]any", payload["keys"])
	}
	keys["ADDR1"] = "tampered"

	tamperedData, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal(payload) error = %v", err)
	}
	signed.Data = base64.StdEncoding.EncodeToString(tamperedData)

	rewritten, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("json.Marshal(signed) error = %v", err)
	}
	if err := os.WriteFile(filename, rewritten, 0600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", filename, err)
	}

	loaded := LoadSignerCacheFromStore(store)
	if loaded.Count() != 0 {
		t.Errorf("Count() = %d, want 0 after tamper detection", loaded.Count())
	}
	if loaded.GetKeyType("ADDR1") != "" {
		t.Errorf("ADDR1 key type = %q, want empty after tamper detection", loaded.GetKeyType("ADDR1"))
	}
	if loaded.Locked {
		t.Error("tampered cache load should return an unlocked empty cache")
	}
}

// contains checks if s contains substr
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > 0 && len(substr) > 0 && searchString(s, substr)))
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// An account rekeyed to a rotating account the signer holds is not
// signable: the signer signs with a rotating key for its own account alone.
// The rotating account itself is, and so is one rekeyed to an ordinary key.
func TestIsAccountSignableRefusesARotatingAuthorizer(t *testing.T) {
	signers := &SignerCache{
		Keys:               map[string]string{"ROTATING": "aplane.rotating.v1", "PLAIN": "native.ed25519"},
		AuthorizationKinds: map[string]string{"ROTATING": string(algorithm.AuthorizationLogicSig), "PLAIN": string(algorithm.AuthorizationEd25519)},
	}
	signers.SetSigningFlowForAddress("ROTATING", signerapi.SigningFlowRotating1)
	auth := NewAuthAddressCacheForStore(nil)
	auth.AuthAddresses["TO_ROTATING"] = "ROTATING"
	auth.AuthAddresses["TO_PLAIN"] = "PLAIN"
	for address, want := range map[string]bool{"ROTATING": true, "PLAIN": true, "TO_PLAIN": true, "TO_ROTATING": false} {
		if got := IsAccountSignable(address, signers, &auth); got != want {
			t.Errorf("IsAccountSignable(%s) = %t, want %t", address, got, want)
		}
	}
}

func TestSignerCacheCosignerRequiredOnClonesSlices(t *testing.T) {
	sc := NewSignerCache()
	in := []string{signerapi.ComponentPathSpend, signerapi.ComponentPathSpendingRekey}
	sc.SetCosignerRequiredOnForAddress("ADDR", in)
	in[0] = "mutated"

	got, ok := sc.CosignerRequiredOnForAddress("ADDR")
	if !ok || !slices.Equal(got, []string{signerapi.ComponentPathSpend, signerapi.ComponentPathSpendingRekey}) {
		t.Fatalf("CosignerRequiredOnForAddress() = %v/%v, want defensive copy", got, ok)
	}
	got[0] = "mutated-again"
	again, ok := sc.CosignerRequiredOnForAddress("ADDR")
	if !ok || !slices.Equal(again, []string{signerapi.ComponentPathSpend, signerapi.ComponentPathSpendingRekey}) {
		t.Fatalf("CosignerRequiredOnForAddress() after caller edit = %v/%v", again, ok)
	}
	sc.SetCosignerRequiredOnForAddress("ADDR", nil)
	if _, ok := sc.CosignerRequiredOnForAddress("ADDR"); ok {
		t.Fatal("CosignerRequiredOnForAddress() = true after clearing")
	}
}
