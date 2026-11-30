// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policypresetstore

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	apcrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

var masterKey = []byte("01234567890123456789012345678901")

func generation(t *testing.T) storepaths.GenPaths {
	t.Helper()
	gen := storepaths.NewPaths(t.TempDir()).GenerationPaths("gen-1-0123abcd")
	if err := os.MkdirAll(gen.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	return gen
}

func samplePresets(t *testing.T) *policypresets.Set {
	t.Helper()
	s, err := policypresets.New([]policypresets.Preset{{Name: "ops", Document: []byte(`{"key": "default", "max_fee_microalgos": "2000"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWriteThenLoad(t *testing.T) {
	gen := generation(t)
	kr := cryptotest.Keyring(t, masterKey)
	if err := Write(gen, samplePresets(t), kr, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{gen.PolicyPresetsPath(), gen.PolicyPresetsIntegritySidecar()} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, mode %v; want 0600", path, err, info.Mode().Perm())
		}
	}
	got, err := Load(gen, cryptotest.Keyring(t, masterKey))
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := got.Lookup("ops"); !ok || string(p.Document) != `{"key":"default","max_fee_microalgos":"2000"}` {
		t.Fatalf("loaded %q", got.Presets())
	}

	// No presets are written as such, and read back as none.
	if err := Write(gen, policypresets.Empty(), kr, time.Unix(200, 0)); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(gen, kr); err != nil || len(got.Presets()) != 0 {
		t.Fatalf("after writing none: %v, %v", got, err)
	}
}

func TestAbsentIsEmpty(t *testing.T) {
	got, err := Load(generation(t), cryptotest.Keyring(t, masterKey))
	if err != nil || len(got.Presets()) != 0 {
		t.Fatalf("Load() = %+v, %v; want no presets", got, err)
	}
}

// Every way short of a valid, authenticated file fails, and none of them
// reads as no presets.
func TestIntegrityFailuresAreNotEmpty(t *testing.T) {
	kr := cryptotest.Keyring(t, masterKey)
	tests := map[string]struct {
		damage func(t *testing.T, gen storepaths.GenPaths)
		want   error
	}{
		"file without sidecar": {func(t *testing.T, gen storepaths.GenPaths) { remove(t, gen.PolicyPresetsIntegritySidecar()) }, ErrMissingSidecar},
		"sidecar without file": {func(t *testing.T, gen storepaths.GenPaths) { remove(t, gen.PolicyPresetsPath()) }, ErrMissingFile},
		"tampered file": {func(t *testing.T, gen storepaths.GenPaths) {
			data := read(t, gen.PolicyPresetsPath())
			write(t, gen.PolicyPresetsPath(), bytes.Replace(data, []byte(`"2000"`), []byte(`"9000"`), 1))
		}, ErrMismatch},
		"garbled sidecar": {func(t *testing.T, gen storepaths.GenPaths) {
			write(t, gen.PolicyPresetsIntegritySidecar(), []byte("{"))
		}, ErrBadSidecar},
		"authenticated but invalid": {func(t *testing.T, gen storepaths.GenPaths) {
			bad := []byte(`{"format": "aplane.policy-presets.v1", "presets": [{"name": "Bad", "document": {}}]}` + "\n")
			sc, err := signSidecar(bad, kr, time.Unix(1, 0))
			if err != nil {
				t.Fatal(err)
			}
			write(t, gen.PolicyPresetsPath(), bad)
			write(t, gen.PolicyPresetsIntegritySidecar(), sc)
		}, ErrInvalid},
		"over the size limit": {func(t *testing.T, gen storepaths.GenPaths) {
			write(t, gen.PolicyPresetsPath(), bytes.Repeat([]byte(" "), policypresets.MaxFileBytes+1))
		}, ErrInvalid},
		// The MAC is bound to this file's integrity domain: a sidecar that
		// names this file's key ID but is signed under another domain, over
		// the very same bytes, does not verify.
		"another domain's MAC": {func(t *testing.T, gen storepaths.GenPaths) {
			spec := sidecarSpec
			spec.Domain = apcrypto.IntegrityDomainASASet
			header, err := spec.Sign(read(t, gen.PolicyPresetsPath()), kr)
			if err != nil {
				t.Fatal(err)
			}
			forged, err := spec.Marshal(&sidecar{Header: header})
			if err != nil {
				t.Fatal(err)
			}
			write(t, gen.PolicyPresetsIntegritySidecar(), forged)
		}, ErrMismatch},
		// A policy document's sidecar over the very same bytes does not
		// authenticate it either, so presets can never pass for a policy, or
		// one for them.
		"a policy sidecar": {func(t *testing.T, gen storepaths.GenPaths) {
			psc, err := policy.SignPolicyIntegrity(read(t, gen.PolicyPresetsPath()), kr, time.Unix(1, 0))
			if err != nil {
				t.Fatal(err)
			}
			pbytes, err := policy.MarshalPolicyIntegritySidecar(psc)
			if err != nil {
				t.Fatal(err)
			}
			write(t, gen.PolicyPresetsIntegritySidecar(), pbytes)
		}, ErrIntegrity},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			gen := generation(t)
			if err := Write(gen, samplePresets(t), kr, time.Unix(100, 0)); err != nil {
				t.Fatal(err)
			}
			tc.damage(t, gen)
			got, err := Load(gen, kr)
			if err == nil || got != nil {
				t.Fatalf("Load() = %+v, %v; want an integrity failure", got, err)
			}
			if !errors.Is(err, ErrIntegrity) || !errors.Is(err, tc.want) {
				t.Fatalf("Load() error = %v; want %v", err, tc.want)
			}
		})
	}
}

func TestAnotherKeyringCannotAuthenticate(t *testing.T) {
	gen := generation(t)
	if err := Write(gen, samplePresets(t), cryptotest.Keyring(t, masterKey), time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(gen, cryptotest.Keyring(t, bytes.Repeat([]byte{0x42}, 32))); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Load() with another keyring error = %v; want a mismatch", err)
	}
}

func TestResignMovesToTheNewKeyring(t *testing.T) {
	gen := generation(t)
	oldKR := cryptotest.Keyring(t, masterKey)
	newKR := cryptotest.Keyring(t, bytes.Repeat([]byte{0x42}, 32))
	if err := Write(gen, samplePresets(t), oldKR, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	data := read(t, gen.PolicyPresetsPath())
	resigned, err := Resign(data, read(t, gen.PolicyPresetsIntegritySidecar()), oldKR, newKR, time.Unix(200, 0))
	if err != nil {
		t.Fatal(err)
	}
	write(t, gen.PolicyPresetsIntegritySidecar(), resigned)
	if _, err := Load(gen, newKR); err != nil {
		t.Fatalf("Load() under the new keyring: %v", err)
	}
	if _, err := Load(gen, oldKR); err == nil {
		t.Fatal("the old keyring still authenticates the re-signed presets")
	}
	if _, err := Resign(append(data, ' '), read(t, gen.PolicyPresetsIntegritySidecar()), newKR, oldKR, time.Unix(300, 0)); err == nil {
		t.Fatal("Resign accepted bytes its sidecar does not authenticate")
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
