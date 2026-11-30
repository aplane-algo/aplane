// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/txeffects"
)

func plainTestProfile(rekey hostmeta.RekeySetting) *HostProfile {
	return &HostProfile{
		Contract: hostmeta.PlainContract,
		Rekey:    rekey,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV1, ComponentKeyType: hostmeta.DefaultCosignerComponentKeyType,
			SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: hostmeta.CosignerRequiredOn(rekey),
		},
	}
}

func newPlainTestProvider(profile *HostProfile, suffix string, layer3 *Layer3Policy) *ComposedDSA {
	return NewComposedDSA(Config{
		KeyType:      "aplane.falcon1024.v1",
		BaseKeyType:  "aplane.falcon1024.v1",
		FamilyName:   "aplane.falcon1024",
		Version:      1,
		Ops:          boundedTestOps{},
		SaltStyle:    lsigsalt.StyleNone,
		TemplateMode: "generated",
		TEALSuffix:   suffix,
		Host:         profile,
		Layer3:       layer3,
	})
}

// A plain host's program is the spending-key check, the rekey dispatch, and the
// cosigner: no fee gate, no zero-address envelope and no transaction-type list.
func TestPlainHostRendersNoEnvelope(t *testing.T) {
	provider := newPlainTestProvider(plainTestProfile(hostmeta.RekeySpendingKey), "", &Layer3Policy{Policy: hostmeta.Layer3PolicyNone})
	cosignerKey := strings.Repeat("42", hostmeta.DefaultCosignerPublicKeySize)
	teal, err := provider.GenerateTEAL([]byte{0x01}, map[string]string{hostmeta.CosignerPublicKeyParameter: cosignerKey})
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}
	assertOrderedMarkers(t, teal,
		"// === plain host: rekey dispatch ===",
		"txn RekeyTo\nglobal ZeroAddress\n!=\nbnz "+hostRekeyLabel+"\nb "+hostSpendLabel+"\n",
		hostRekeyLabel+":",
		"txn TypeEnum\npushint 1\n==\nassert",
		"callsub "+hostCosignerLabel+"\nb "+hostAcceptLabel,
		hostCosignerLabel+":",
		"arg 1\npushbytes 0x"+cosignerKey+"\nfalcon_verify\nassert",
		"retsub",
		hostSpendLabel+":",
		"callsub "+hostCosignerLabel,
		"// === plain host: no host rules; the cosigner signed this spend ===",
		hostAcceptLabel+":\npushint 1\nreturn",
	)
	for _, absent := range []string{"txn Fee", boundedPayLabel, boundedAxferLabel, "txn TypeEnum\npushint 4"} {
		if strings.Contains(teal, absent) {
			t.Fatalf("plain host program contains %q:\n%s", absent, teal)
		}
	}
	// The only zero-address checks are the pure rekey's, inside the rekey body.
	if strings.Index(teal, "txn CloseRemainderTo") < strings.Index(teal, hostRekeyLabel+":") {
		t.Fatalf("a close check precedes the rekey body:\n%s", teal)
	}

	metadata := provider.HostMetadata()
	if metadata == nil || metadata.Contract != hostmeta.PlainContract || metadata.Bounds != nil ||
		metadata.Layer3Policy() != hostmeta.Layer3PolicyNone {
		t.Fatalf("metadata = %+v", metadata)
	}
	if err := metadata.ValidateProfile(); err != nil {
		t.Fatalf("ValidateProfile() error = %v", err)
	}
}

func TestPlainHostRefusesHostRules(t *testing.T) {
	none := &Layer3Policy{Policy: hostmeta.Layer3PolicyNone}
	for _, tc := range []struct {
		name   string
		mutate func(*HostProfile)
		suffix string
		layer3 *Layer3Policy
		want   string
	}{
		{name: "bounds", mutate: func(p *HostProfile) {
			p.Bounds = &ProfileBounds{SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay}, MaxFee: new(uint64(1_000))}
		}, layer3: none, want: "plain1 has no host rules: bounds must be absent"},
		{name: "empty bounds", mutate: func(p *HostProfile) { p.Bounds = &ProfileBounds{} }, layer3: none, want: "plain1 has no host rules: bounds must be absent"},
		{name: "author TEAL", suffix: "int 1\nassert", layer3: none, want: "no author TEAL"},
		{name: "a recipient list", layer3: &Layer3Policy{Policy: hostmeta.Layer3PolicyFixedAllowlist, RecipientsParameter: "recipients"}, want: "layer3 policy none"},
		{name: "no Layer 3", want: "layer3 policy none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := plainTestProfile(hostmeta.RekeyRefused)
			if tc.mutate != nil {
				tc.mutate(profile)
			}
			provider := newPlainTestProvider(profile, tc.suffix, tc.layer3)
			params := map[string]string{}
			if profile.Cosigner != nil {
				params[hostmeta.CosignerPublicKeyParameter] = strings.Repeat("42", hostmeta.DefaultCosignerPublicKeySize)
			}
			_, err := provider.GenerateTEAL([]byte{0x01}, params)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("GenerateTEAL() error = %v, want %q", err, tc.want)
			}
		})
	}
}

// The plain contract's encoding has no fee field, and leads with its own name.
func TestCanonicalPlainProfileGolden(t *testing.T) {
	provider := newPlainTestProvider(plainTestProfile(hostmeta.RekeySpendingKey), "", &Layer3Policy{Policy: hostmeta.Layer3PolicyNone})
	metadata := provider.HostMetadata()
	if metadata == nil {
		t.Fatal("no metadata")
	}
	encoded, err := CanonicalBoundedProfile(provider.HostProfile(), metadata)
	if err != nil {
		t.Fatalf("CanonicalBoundedProfile() error = %v", err)
	}
	const want = "0000001941504c414e455f424f554e4445445f50524f46494c455f563200000006706c61696e31000000000000000c7370656e64696e675f6b6579000000000000000100000009636f7369676e6572310000001c61706c616e652e7769746e6573732d66616c636f6e313032342e76310000058f00000002000000057370656e640000000e7370656e64696e675f72656b6579000000046e6f6e6500000001000000040000000000000000000000020000000000000010626173655f7369676e61747572655f300000000e626173655f7369676e6174757265000000040000000872657175697265640000000872657175697265640000000872657175697265640000000100000012636f7369676e65725f7369676e617475726500000008636f7369676e65720000058f00000008726571756972656400000008726571756972656400000009666f7262696464656e"
	if got := hex.EncodeToString(encoded); got != want {
		t.Fatalf("canonical plain profile = %s, want %s", got, want)
	}
}

// A plain host's cosigner is optional: without one its spends need the spending
// key alone, and nothing calls the cosigner subroutine.
func TestPlainHostWithoutACosigner(t *testing.T) {
	profile := plainTestProfile(hostmeta.RekeySpendingKey)
	profile.Cosigner = nil
	teal, err := newPlainTestProvider(profile, "", &Layer3Policy{Policy: hostmeta.Layer3PolicyNone}).GenerateTEAL([]byte{0x01}, map[string]string{})
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}
	if strings.Contains(teal, hostCosignerLabel) || strings.Contains(teal, "the cosigner signed") ||
		!strings.Contains(teal, "the spending key alone signed this spend") {
		t.Fatalf("a plain host without a cosigner calls or claims the cosigner:\n%s", teal)
	}
	assertOrderedMarkers(t, teal, "bnz "+hostRekeyLabel, hostRekeyLabel+":", hostSpendLabel+":", hostAcceptLabel+":")
}

// A rekey-only cosigned plain host checks the cosigner only on rekeys; spends
// bypass the cosigner subroutine and say the spending key alone signed them.
func TestPlainHostRekeyOnlyCosigner(t *testing.T) {
	profile := plainTestProfile(hostmeta.RekeySpendingKey)
	profile.Cosigner.RequiredOn = []string{hostmeta.PathSpendingRekey}
	provider := newPlainTestProvider(profile, "", &Layer3Policy{Policy: hostmeta.Layer3PolicyNone})
	cosignerKey := strings.Repeat("42", hostmeta.DefaultCosignerPublicKeySize)
	teal, err := provider.GenerateTEAL([]byte{0x01}, map[string]string{hostmeta.CosignerPublicKeyParameter: cosignerKey})
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}
	rekey := strings.Index(teal, hostRekeyLabel+":")
	check := strings.Index(teal, hostCosignerLabel+":")
	spend := strings.Index(teal, hostSpendLabel+":")
	if rekey < 0 || check < rekey || spend < check {
		t.Fatalf("rekey at %d, cosigner check at %d, spend at %d:\n%s", rekey, check, spend, teal)
	}
	if !strings.Contains(teal[rekey:check], "callsub "+hostCosignerLabel+"\nb "+hostAcceptLabel) {
		t.Fatalf("rekey branch missing cosigner call:\n%s", teal[rekey:check])
	}
	if strings.Contains(teal[spend:], hostCosignerLabel) || strings.Contains(teal[spend:], "the cosigner signed") {
		t.Fatalf("rekey-only spend path calls or claims cosigner:\n%s", teal[spend:])
	}
	if !strings.Contains(teal[spend:], "the spending key alone signed this spend") {
		t.Fatalf("rekey-only spend path missing spending-key comment:\n%s", teal[spend:])
	}
	allMeta := newPlainTestProvider(plainTestProfile(hostmeta.RekeySpendingKey), "", &Layer3Policy{Policy: hostmeta.Layer3PolicyNone}).HostMetadata()
	rekeyOnlyMeta := provider.HostMetadata()
	if got, want := allMeta.ArgumentBytesForPath(hostmeta.PathSpend)-rekeyOnlyMeta.ArgumentBytesForPath(hostmeta.PathSpend), hostmeta.DefaultCosignerSignatureMaxSize; got != want {
		t.Fatalf("plain1 spend argument byte savings = %d, want %d", got, want)
	}
}
