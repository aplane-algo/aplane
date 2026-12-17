// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto/cryptotest"
	"github.com/aplane-algo/aplane/internal/genstore/genstoretest"
	"github.com/aplane-algo/aplane/internal/storepaths"
	"github.com/aplane-algo/aplane/internal/witness"
)

// testClientPrincipal is a well-formed enrolled client's principal ID.
const testClientPrincipal = auth.ClientPrincipalPrefix + "SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

func TestValidLabel(t *testing.T) {
	for label, want := range map[string]bool{
		"a":                                  true,
		"treasury-hot_1":                     true,
		strings.Repeat("a", 64):              true,
		strings.Repeat("a", 65):              false,
		"":                                   false,
		"1treasury":                          false,
		"-treasury":                          false,
		"Treasury":                           false,
		"treasury hot":                       false,
		"treasury.hot":                       false,
		"tr\u0435asury":                      false, // a Cyrillic letter
		"treasury\n":                         false,
		"treasury/" + "hot":                  false,
		strings.Repeat("z9_-", 16):           true,
		strings.Repeat("z9_-", 16)[1:] + "?": false,
	} {
		if got := ValidLabel(label); got != want {
			t.Errorf("ValidLabel(%q) = %v, want %v", label, got, want)
		}
	}
}

// Every category and shape keeps its label and generated_by through the
// canonical encoding, and a payload without them encodes as before (the
// golden digests).
func TestEveryCategoryKeepsItsProvenance(t *testing.T) {
	for _, tt := range goldenPayloads(t) {
		t.Run(tt.name, func(t *testing.T) {
			tt.payload.CreatedAt = canonicalTestTime
			tt.payload.Label, tt.payload.GeneratedBy = "treasury-hot", testClientPrincipal
			defer tt.payload.ZeroSecrets()
			encoded, err := MarshalPayload(tt.payload)
			if err != nil {
				t.Fatalf("MarshalPayload() error = %v", err)
			}
			defer zeroTestBytes(encoded)
			for _, field := range []string{`"label": "treasury-hot"`, `"generated_by": "` + testClientPrincipal + `"`} {
				if !bytes.Contains(encoded, []byte(field)) {
					t.Fatalf("encoding lacks %s:\n%s", field, encoded)
				}
			}
			parsed, err := ParseStoredPayload(encoded)
			if err != nil {
				t.Fatalf("ParseStoredPayload() error = %v", err)
			}
			defer parsed.ZeroSecrets()
			if parsed.Label != "treasury-hot" || parsed.GeneratedBy != testClientPrincipal {
				t.Fatalf("parsed provenance = %q, %q", parsed.Label, parsed.GeneratedBy)
			}
		})
	}
}

func TestPayloadRefusesMalformedProvenance(t *testing.T) {
	publicKey, privateKey := canonicalEd25519Pair(t, 0x23)
	for _, tt := range []struct {
		name         string
		field, value string
	}{
		{"an uppercase label", "label", "Treasury"},
		{"a label over 64 bytes", "label", strings.Repeat("a", 65)},
		{"a store directory as principal", "generated_by", "default"},
		{"a client without a fingerprint", "generated_by", auth.ClientPrincipalPrefix + "SHA256:short"},
		{"an unknown principal kind", "generated_by", "operator:SHA256:QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := NewEd25519Payload(publicKey, privateKey)
			p.CreatedAt = canonicalTestTime
			p.Label, p.GeneratedBy = "treasury", auth.SystemProductAdminPrincipalID
			defer p.ZeroSecrets()
			encoded, err := MarshalPayload(p)
			if err != nil {
				t.Fatalf("control: MarshalPayload() error = %v", err)
			}
			defer zeroTestBytes(encoded)
			valid := map[string]string{"label": p.Label, "generated_by": p.GeneratedBy}[tt.field]
			if tt.field == "label" {
				p.Label = tt.value
			} else {
				p.GeneratedBy = tt.value
			}
			if _, err := MarshalPayload(p); !errors.Is(err, ErrIncompatibleKeyFormat) {
				t.Fatalf("MarshalPayload() error = %v, want ErrIncompatibleKeyFormat", err)
			}
			// A stored record carrying it, otherwise canonical, is refused
			// on read as well.
			tampered := bytes.Replace(encoded, []byte(`"`+tt.field+`": "`+valid+`"`), []byte(`"`+tt.field+`": "`+tt.value+`"`), 1)
			if bytes.Equal(tampered, encoded) {
				t.Fatal("the encoding did not carry the field")
			}
			if _, err := ParseStoredPayload(tampered); !errors.Is(err, ErrIncompatibleKeyFormat) || !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("ParseStoredPayload() error = %v, want ErrIncompatibleKeyFormat naming %s", err, tt.field)
			}
		})
	}
}

// A new key always records who wrote it: a save without a principal writes
// nothing, and one with provenance stores it.
func TestSaveNewPayloadRecordsProvenance(t *testing.T) {
	paths := genstoretest.MintFirst(t, storepaths.NewPaths(t.TempDir()))
	kr := cryptotest.Keyring(t, testMasterKey(t))
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	payload := NewEd25519Payload(publicKey, privateKey)
	if _, err := SaveNewPayload(paths, payload, false, Provenance{Label: "treasury"}, kr); !errors.Is(err, errNoProvenance) {
		t.Fatalf("SaveNewPayload() without a principal error = %v, want errNoProvenance", err)
	}
	if _, err := SaveNewPayload(paths, payload, false, Provenance{Label: "Treasury", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); !errors.Is(err, ErrIncompatibleKeyFormat) {
		t.Fatalf("SaveNewPayload() with a malformed label error = %v, want ErrIncompatibleKeyFormat", err)
	}
	selector, _ := payload.Selector()
	if _, err := os.Stat(accountKeyFileForTest(t, paths, selector)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused save left a key file: %v", err)
	}

	if _, err := SaveNewPayload(paths, payload, false, Provenance{Label: "treasury", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err != nil {
		t.Fatalf("SaveNewPayload() error = %v", err)
	}
	report, err := ScanKeysDirectory(genstoretest.Active(t, paths), kr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info := report.Keys[selector]; info.Label != "treasury" || info.GeneratedBy != auth.SystemProductAdminPrincipalID {
		t.Fatalf("scanned provenance = %q, %q", info.Label, info.GeneratedBy)
	}
}

// A key is written once: a save of a selector the generation holds, an
// account's .key or a cosigner's .cos, is refused, and the record it holds
// keeps its provenance.
func TestSaveNewPayloadRefusesAHeldKey(t *testing.T) {
	paths := genstoretest.MintFirst(t, storepaths.NewPaths(t.TempDir()))
	kr := cryptotest.Keyring(t, testMasterKey(t))
	edPublic, edPrivate := canonicalEd25519Pair(t, 0x31)
	componentPublic, componentPrivate := canonicalFalconComponentPair(t, 0x32)
	for _, tt := range []struct {
		name    string
		payload func() *Payload
	}{
		{"account", func() *Payload { return NewEd25519Payload(edPublic, edPrivate) }},
		{"cosigner witness", func() *Payload { return NewWitnessPayload(witness.Falcon1024V1, componentPublic, componentPrivate) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := SaveNewPayload(paths, tt.payload(), false, Provenance{Label: "first", GeneratedBy: auth.SystemProductAdminPrincipalID}, kr); err != nil {
				t.Fatalf("first SaveNewPayload() error = %v", err)
			}
			again := tt.payload()
			selector, _ := again.Selector()
			if _, err := SaveNewPayload(paths, again, false, Provenance{GeneratedBy: testClientPrincipal}, kr); !errors.Is(err, ErrManagedCredentialExists) || !strings.Contains(err.Error(), selector) {
				t.Fatalf("second SaveNewPayload() error = %v, want ErrManagedCredentialExists naming %s", err, selector)
			}
			report, err := ScanKeysDirectory(genstoretest.Active(t, paths), kr, nil)
			if err != nil {
				t.Fatal(err)
			}
			if info := report.Keys[selector]; info.Label != "first" || info.GeneratedBy != auth.SystemProductAdminPrincipalID {
				t.Fatalf("after a refused save the record holds %q, %q", info.Label, info.GeneratedBy)
			}
		})
	}
}
