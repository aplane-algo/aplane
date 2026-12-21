// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keymgmt"
	"github.com/aplane-algo/aplane/internal/protocol"
)

func TestProjectGenerateIPC(t *testing.T) {
	result := ProjectGenerateIPC(&GenerateResult{
		Address:    "ADDR",
		KeyType:    "native.ed25519",
		Parameters: map[string]string{"owner": "alice"},
	}, nil)
	if !result.Success {
		t.Fatal("Success = false, want true")
	}
	if result.Address != "ADDR" || result.KeyType != "native.ed25519" {
		t.Fatalf("result = %#v", result)
	}
	if got, want := result.Parameters["owner"], "alice"; got != want {
		t.Fatalf("Parameters[owner] = %q, want %q", got, want)
	}
	wire, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("Marshal(result) error = %v", err)
	}
	if strings.Contains(strings.ToLower(string(wire)), "mnemonic") {
		t.Fatalf("Generate IPC projection leaked mnemonic material: %s", wire)
	}

	if len(result.Warnings) != 0 {
		t.Fatalf("a generation without warnings projects %q", result.Warnings)
	}

	errCases := []struct {
		name string
		err  *Error
		want string
	}{
		{name: "invalid input", err: &Error{Kind: ErrorInvalidInput, Message: "bad request"}, want: protocol.ErrCodeInvalidRequest},
		{name: "invalid passphrase", err: &Error{Kind: ErrorInvalidPassphrase, Message: "bad passphrase"}, want: protocol.ErrCodeInvalidPassphrase},
		{name: "locked", err: &Error{Kind: ErrorLocked, Message: "signer is locked"}, want: protocol.ErrCodeSignerLocked},
		{name: "internal", err: &Error{Kind: ErrorInternal, Message: "boom"}, want: protocol.ErrCodeInternal},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			result := ProjectGenerateIPC(nil, tc.err)
			if result.Success {
				t.Fatal("Success = true, want false")
			}
			if result.Code != tc.want {
				t.Fatalf("Code = %q, want %q", result.Code, tc.want)
			}
			if result.Error != tc.err.Message {
				t.Fatalf("Error = %q, want %q", result.Error, tc.err.Message)
			}
		})
	}
}

func TestProjectDeleteIPC(t *testing.T) {
	ok := ProjectDeleteIPC(nil)
	if !ok.Success {
		t.Fatal("Success = false, want true")
	}

	notFound := ProjectDeleteIPC(&Error{Kind: ErrorNotFound, Message: "key not found: ADDR"})
	if notFound.Success {
		t.Fatal("Success = true, want false")
	}
	if notFound.Code != protocol.ErrCodeKeyNotFound {
		t.Fatalf("Code = %q, want %q", notFound.Code, protocol.ErrCodeKeyNotFound)
	}
	if notFound.Error != "Key not found: ADDR" {
		t.Fatalf("Error = %q, want %q", notFound.Error, "Key not found: ADDR")
	}
}

func TestProjectListKeys(t *testing.T) {
	keys, err := ProjectListKeys([]adminproto.KeyInfo{
		{Address: "A", KeyType: "native.ed25519"},
		{Address: "B", KeyType: "test.timed-policy.v1", TemplateProvenanceStatus: "conflict", TemplateProvenanceNote: "changed"},
	}, nil)
	if err != nil {
		t.Fatalf("ProjectListKeys() error = %v", err)
	}
	if len(keys) != 2 || keys[0].Address != "A" || keys[1].KeyType != "test.timed-policy.v1" {
		t.Fatalf("keys = %#v", keys)
	}
	if keys[1].TemplateProvenanceStatus != "conflict" || keys[1].TemplateProvenanceNote != "changed" {
		t.Fatalf("template provenance = (%q, %q), want conflict/changed", keys[1].TemplateProvenanceStatus, keys[1].TemplateProvenanceNote)
	}

	wantErr := &Error{Kind: ErrorInternal, Message: "boom"}
	keys, err = ProjectListKeys(nil, wantErr)
	if keys != nil || !errors.Is(err, wantErr) {
		t.Fatalf("ProjectListKeys(err) = (%#v, %v), want propagated error", keys, err)
	}
}

func TestProjectKeyDetailsIPC(t *testing.T) {
	ok := ProjectKeyDetailsIPC(&adminproto.GetKeyDetailsResult{
		Address:      "ADDR",
		KeyType:      "test.timed-policy.v1",
		PublicKeyHex: "aabbccdd",
		Parameters:   map[string]string{"owner": "alice"},
		DisplayTEAL:  "#pragma version 8",
	}, nil)
	if !ok.Success {
		t.Fatal("Success = false, want true")
	}
	if ok.Address != "ADDR" || ok.DisplayTEAL == "" {
		t.Fatalf("result = %#v", ok)
	}
	if ok.PublicKeyHex != "aabbccdd" {
		t.Fatalf("PublicKeyHex = %q, want aabbccdd", ok.PublicKeyHex)
	}

	notFound := ProjectKeyDetailsIPC(nil, &Error{Kind: ErrorNotFound, Message: "key not found"})
	if notFound.Code != protocol.ErrCodeKeyNotFound {
		t.Fatalf("Code = %q, want %q", notFound.Code, protocol.ErrCodeKeyNotFound)
	}
	internal := ProjectKeyDetailsIPC(nil, &Error{Kind: ErrorInternal, Message: "signer is locked"})
	if internal.Code != protocol.ErrCodeInternal {
		t.Fatalf("Code = %q, want %q", internal.Code, protocol.ErrCodeInternal)
	}
}

func TestProjectImportIPC(t *testing.T) {
	ok := ProjectImportIPC(&keymgmt.ImportResult{Address: "ADDR", KeyType: "native.ed25519"}, nil)
	if !ok.Success || ok.Address != "ADDR" || ok.KeyType != "native.ed25519" {
		t.Fatalf("result = %#v", ok)
	}

	bad := ProjectImportIPC(nil, &Error{Kind: ErrorInvalidInput, Message: "bad import request"})
	if bad.Success {
		t.Fatal("Success = true, want false")
	}
	if bad.Code != protocol.ErrCodeInvalidRequest {
		t.Fatalf("Code = %q, want %q", bad.Code, protocol.ErrCodeInvalidRequest)
	}
}

func TestProjectDeleteIPCNamesTheMissingKey(t *testing.T) {
	for _, message := range []string{"key not found: ADDR", "ADDR"} {
		got := ProjectDeleteIPC(&Error{Kind: ErrorNotFound, Message: message})
		if got.Success || got.Code != protocol.ErrCodeKeyNotFound || got.Error != "Key not found: ADDR" {
			t.Fatalf("ProjectDeleteIPC(%q) = %+v", message, got)
		}
	}
}

// The signer's warnings about the account it created reach the admin client in
// order: one of them can be new since the review. A failure carries none.
func TestProjectGenerateIPCCarriesWarnings(t *testing.T) {
	warnings := []string{"first warning", "second warning"}
	result := ProjectGenerateIPC(&GenerateResult{Address: "ADDR", KeyType: "aplane.falcon1024.v1", Warnings: warnings}, nil)
	if !result.Success || len(result.Warnings) != 2 || result.Warnings[0] != warnings[0] || result.Warnings[1] != warnings[1] {
		t.Fatalf("result = %+v", result)
	}
	failed := ProjectGenerateIPC(nil, &Error{Kind: ErrorInvalidInput, Message: "bad request"})
	if failed.Success || failed.Error != "bad request" || len(failed.Warnings) != 0 {
		t.Fatalf("failed = %+v", failed)
	}
}

// The admin IPC projection carries each fee ceiling an account has, and leaves
// out one it has not, rather than reading it as 0.
func TestHostProfileCarriesEachFeeCeiling(t *testing.T) {
	for name, bounds := range map[string]hostmeta.Bounds{
		"keyreg only":   {SpendEffects: []string{"pay", "keyreg"}, KeyregMaxFee: new(uint64(2_010_000))},
		"both":          {SpendEffects: []string{"pay", "keyreg"}, MaxFee: new(uint64(10_000)), KeyregMaxFee: new(uint64(2_010_000))},
		"neither":       {SpendEffects: []string{"pay", "keyreg"}},
		"bounded2 at 0": {SpendEffects: []string{"pay"}, MaxFee: new(uint64(0))},
	} {
		profile := HostProfile("aplane.falcon1024.v1", "", &hostmeta.Metadata{Contract: hostmeta.Bounded3Contract, Bounds: &bounds})
		if profile == nil || profile.Bounds == nil || !hostmeta.EqualMaxFee(profile.Bounds.MaxFee, bounds.MaxFee) || !hostmeta.EqualMaxFee(profile.Bounds.KeyregMaxFee, bounds.KeyregMaxFee) {
			t.Fatalf("%s: profile bounds %+v, want max_fee %v and keyreg_max_fee %v", name, profile.Bounds, bounds.MaxFee, bounds.KeyregMaxFee)
		}
	}
}
