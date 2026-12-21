// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	sigverify "github.com/aplane-algo/aplane/internal/sigconstruction/verify"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

var canonicalTestTime = time.Date(2026, 7, 10, 12, 34, 56, 0, time.UTC)

func TestCanonicalPayloadFieldGoldens(t *testing.T) {
	publicKey, privateKey := canonicalEd25519Pair(t, 0x11)
	componentPublicKey, componentPrivateKey := canonicalFalconComponentPair(t, 0x12)
	bytecode := canonicalOffCurveBytecode(t)

	tests := []struct {
		name    string
		payload *Payload
		fields  []string
	}{
		{
			name:    "native.ed25519",
			payload: NewEd25519Payload(publicKey, privateKey),
			fields:  []string{"category", "created_at", "format_version", "key_type", "private_key", "public_key"},
		},
		{
			name:    "witness",
			payload: NewWitnessPayload(witness.Falcon1024V1, componentPublicKey, componentPrivateKey),
			fields:  []string{"category", "created_at", "format_version", "key_type", "private_key", "public_key"},
		},
		{
			name: "dsa_lsig",
			payload: payloadWithOpcodeProfile(t, NewDSALSigPayload(
				"test.dsa.v1",
				"test.base.v1",
				[]byte{0x01, 0x02},
				[]byte{0x03, 0x04},
				map[string]string{"network": "testnet"},
				bytecode,
				"#pragma version 8\nint 1",
				[]StoredSigningArg{{Name: "proof", Type: "bytes", Required: true}},
				"1:test",
			), false),
			fields: []string{
				"base_key_type", "category", "created_at", "format_version", "key_type",
				"lsig_bytecode", "lsig_opcode_profile", "parameters", "private_key", "public_key",
				"signing_args", "signing_metadata_version", "teal_source", "template_fingerprint",
			},
		},
		{
			name: "generic_lsig",
			payload: payloadWithOpcodeProfile(t, NewGenericLSigPayload(
				"test.generic.v1",
				map[string]string{"recipient": "ALICE"},
				bytecode,
				"#pragma version 8\nint 1",
				nil,
				"1:test",
			), false),
			fields: []string{
				"category", "created_at", "format_version", "key_type", "lsig_bytecode",
				"lsig_opcode_profile", "parameters", "signing_metadata_version", "teal_source",
				"template_fingerprint",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.payload.CreatedAt = canonicalTestTime
			defer tt.payload.ZeroSecrets()

			encoded, err := MarshalPayload(tt.payload)
			if err != nil {
				t.Fatalf("MarshalPayload() error = %v", err)
			}
			defer zeroTestBytes(encoded)

			var object map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &object); err != nil {
				t.Fatalf("json.Unmarshal() error = %v", err)
			}
			gotFields := make([]string, 0, len(object))
			for name := range object {
				gotFields = append(gotFields, name)
			}
			slices.Sort(gotFields)
			if !slices.Equal(gotFields, tt.fields) {
				t.Fatalf("fields = %v, want %v\npayload: %s", gotFields, tt.fields, encoded)
			}
			for _, removed := range []string{"params", "bytecode_hex", "address", "template", "entropy", "derivation", "runtime_args"} {
				if _, ok := object[removed]; ok {
					t.Fatalf("canonical payload emitted removed field %q", removed)
				}
			}

			parsed, err := ParsePayload(encoded)
			if err != nil {
				t.Fatalf("ParsePayload() error = %v", err)
			}
			defer parsed.ZeroSecrets()
			if parsed.Category != tt.payload.Category || parsed.KeyType != tt.payload.KeyType {
				t.Fatalf("round trip = (%q, %q), want (%q, %q)", parsed.Category, parsed.KeyType, tt.payload.Category, tt.payload.KeyType)
			}
			if !bytes.Equal(parsed.PrivateKey, tt.payload.PrivateKey) || !bytes.Equal(parsed.LogicSigBytecode, tt.payload.LogicSigBytecode) {
				t.Fatal("round trip key material or bytecode mismatch")
			}
			if !maps.Equal(parsed.Parameters, tt.payload.Parameters) {
				t.Fatalf("round trip parameters = %#v, want %#v", parsed.Parameters, tt.payload.Parameters)
			}
		})
	}
}

func payloadWithOpcodeProfile(t *testing.T, payload *Payload, bounded bool) *Payload {
	t.Helper()
	profile := lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling)
	if bounded {
		profile = lsigresource.HostOpcodeProfile(
			lsigresource.SingleTransactionOpcodeCeiling,
			lsigresource.SingleTransactionOpcodeCeiling,
			lsigresource.SingleTransactionOpcodeCeiling,
		)
	}
	if err := payload.SetLogicSigOpcodeProfile(profile, bounded); err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestCanonicalPayloadRejectsStandaloneWitnessBundle(t *testing.T) {
	data := []byte(`{"schema":"aplane.witness-key-bundle.v1","key_type":"aplane.witness-falcon1024.v1","witness_key_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","public_key_hex":"00","encryption":{}}`)
	if _, err := ParsePayload(data); err == nil || !errors.Is(err, ErrIncompatibleKeyFormat) {
		t.Fatalf("ParsePayload(standalone witness bundle) error = %v, want incompatible format", err)
	}
}

func TestBoundedPayloadMetadataRoundTrip(t *testing.T) {
	bytecode := canonicalOffCurveBytecode(t)
	payload := NewDSALSigPayload(
		"test.bounded.v1", "test.base.v1", []byte{0x01}, []byte{0x02}, nil,
		bytecode, "", []StoredSigningArg{{Name: "legacy_runtime_arg", Type: "bytes", MaxSize: 32}}, "1:bounded",
	)
	defer payload.ZeroSecrets()
	payload.CreatedAt = canonicalTestTime
	payloadWithOpcodeProfile(t, payload, true)
	metadata := &hostmeta.Metadata{
		Contract: hostmeta.Bounded2Contract,
		BaseSignatureArgLayout: hostmeta.SignatureArgLayout{
			Count: 1, MaxSizes: []int{4},
		},
		ArgumentLayout: hostmeta.BaseArgumentLayout(hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{4}}),
		Bounds:         &hostmeta.Bounds{SpendEffects: []string{"pay", "axfer"}, MaxFee: new(uint64(1_000)), Layer3Policy: hostmeta.Layer3PolicyCustom},
		Rekey:          hostmeta.RekeySpendingKey,
	}
	if err := payload.SetHost(metadata); err != nil {
		t.Fatalf("SetHost() error = %v", err)
	}
	if payload.SigningArgs != nil {
		t.Fatalf("SetHost() retained legacy signing args: %#v", payload.SigningArgs)
	}

	encoded, err := MarshalPayload(payload)
	if err != nil {
		t.Fatalf("MarshalPayload() error = %v", err)
	}
	defer zeroTestBytes(encoded)
	parsed, err := ParsePayload(encoded)
	if err != nil {
		t.Fatalf("ParsePayload() error = %v", err)
	}
	defer parsed.ZeroSecrets()
	if parsed.SigningMetadataVersion != CurrentSigningMetadataVersion {
		t.Fatalf("SigningMetadataVersion = %d, want %d", parsed.SigningMetadataVersion, CurrentSigningMetadataVersion)
	}
	if got := parsed.Host; got == nil || got.Contract != hostmeta.Bounded2Contract || got.Rekey != hostmeta.RekeySpendingKey || got.ArgumentBytesForPath(hostmeta.PathSpend) != 4 {
		t.Fatalf("Host = %#v", got)
	}

	metadata.Bounds.SpendEffects[0] = "tampered"
	if parsed.Host.Bounds.SpendEffects[0] != "pay" {
		t.Fatal("bounded authorization metadata was not deep-copied")
	}
}

// A key file written with any policy added after the original three must load
// back unchanged. Scan, backup, and restore all read it through this path.
func TestBoundedCombinedLayer3PolicyPayloadRoundTrip(t *testing.T) {
	layout := hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{4}}
	proof := hostmeta.DerivedArg{
		Name: "merkle_proof", Kind: hostmeta.DerivedArgMerkleProof,
		Parameter: "recipients", MaxSize: hostmeta.MerkleProofSize,
	}
	for _, test := range []struct {
		policy  string
		derived []hostmeta.DerivedArg
	}{
		{policy: hostmeta.Layer3PolicyFixedAllowlistCustom},
		{policy: hostmeta.Layer3PolicyMerkleAllowlistCustom, derived: []hostmeta.DerivedArg{proof}},
	} {
		t.Run(test.policy, func(t *testing.T) {
			bytecode := canonicalOffCurveBytecode(t)
			payload := NewDSALSigPayload(
				"example.bounded.v1", "aplane.falcon1024.v1", []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8},
				map[string]string{"recipients": "ADDR"}, bytecode, "", nil, "1:bounded",
			)
			defer payload.ZeroSecrets()
			payload.CreatedAt = canonicalTestTime
			payloadWithOpcodeProfile(t, payload, true)
			slots := hostmeta.BaseArgumentLayout(layout)
			for _, arg := range test.derived {
				slots = append(slots, hostmeta.ArgumentSlot{
					Index: len(slots), Name: arg.Name, Source: hostmeta.ArgSourceDerived, MaxSize: arg.MaxSize,
					Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgOptional, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgForbidden},
				})
			}
			if err := payload.SetHost(&hostmeta.Metadata{
				Contract: hostmeta.Bounded2Contract, BaseSignatureArgLayout: layout, ArgumentLayout: slots,
				Bounds: &hostmeta.Bounds{SpendEffects: []string{"pay"}, MaxFee: new(uint64(1_000)), Layer3Policy: test.policy}, Rekey: hostmeta.RekeyRefused, DerivedArgs: test.derived,
			}); err != nil {
				t.Fatalf("SetHost() error = %v", err)
			}
			encoded, err := MarshalPayload(payload)
			if err != nil {
				t.Fatalf("MarshalPayload() error = %v", err)
			}
			defer zeroTestBytes(encoded)
			parsed, err := ParsePayload(encoded)
			if err != nil {
				t.Fatalf("ParsePayload() error = %v", err)
			}
			defer parsed.ZeroSecrets()
			if got := parsed.Host; got == nil || got.Layer3Policy() != test.policy {
				t.Fatalf("Host = %#v, want layer3_policy %q", got, test.policy)
			}
		})
	}
}

func TestBoundedCosignerPayloadMetadataRoundTrip(t *testing.T) {
	bytecode := canonicalOffCurveBytecode(t)
	cosignerPublicKey := bytes.Repeat([]byte{0x6d}, hostmeta.DefaultCosignerPublicKeySize)
	componentKeyID, err := witness.ID(hostmeta.DefaultCosignerComponentKeyType, cosignerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := NewDSALSigPayload(
		"test.bounded-cosigner.v1", "test.base.v1", []byte{0x01}, []byte{0x02},
		map[string]string{hostmeta.CosignerPublicKeyParameter: hex.EncodeToString(cosignerPublicKey)},
		bytecode, "", nil, "1:bounded-cosigner",
	)
	defer payload.ZeroSecrets()
	payload.CreatedAt = canonicalTestTime
	payloadWithOpcodeProfile(t, payload, true)
	metadata := &hostmeta.Metadata{
		Contract: hostmeta.Bounded2Contract, BaseSignatureArgLayout: hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{4}},
		Bounds: &hostmeta.Bounds{SpendEffects: []string{hostmeta.SpendEffectPay}, MaxFee: new(uint64(1_000)), Layer3Policy: hostmeta.Layer3PolicyCustom}, Rekey: hostmeta.RekeyRefused,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV2, ComponentKeyType: hostmeta.DefaultCosignerComponentKeyType,
			PublicKeyHex: hex.EncodeToString(cosignerPublicKey), ComponentKeyID: componentKeyID,
			SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
		},
		ArgumentLayout: []hostmeta.ArgumentSlot{
			{Index: 0, Name: "base_signature_0", Source: hostmeta.ArgSourceBaseSignature, MaxSize: 4, Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgRequired, ListedRekey: hostmeta.ArgRequired}},
			{Index: 1, Name: hostmeta.CosignerSignatureSlot, Source: hostmeta.ArgSourceCosigner, MaxSize: hostmeta.DefaultCosignerSignatureMaxSize, Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgForbidden}},
		},
	}
	if err := payload.SetHost(metadata); err != nil {
		t.Fatal(err)
	}
	encoded, err := MarshalPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroTestBytes(encoded)
	parsed, err := ParsePayload(encoded)
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.ZeroSecrets()
	if parsed.Host.Cosigner == nil || parsed.Host.Cosigner.ComponentKeyID != componentKeyID {
		t.Fatalf("cosigner metadata = %#v", parsed.Host.Cosigner)
	}

	payload.Parameters[hostmeta.CosignerPublicKeyParameter] = strings.Repeat("00", hostmeta.DefaultCosignerPublicKeySize)
	if _, err := MarshalPayload(payload); err == nil || !strings.Contains(err.Error(), "does not match parameters.cosigner_public_key") {
		t.Fatalf("MarshalPayload() mismatch error = %v", err)
	}
}

// cosignedTestPayload is a bounded payload whose cosigner has componentKeyType,
// with parameters recording recordedType (none when empty).
func cosignedTestPayload(t *testing.T, componentKeyType, recordedType string) *Payload {
	t.Helper()
	publicKeySize, signatureMaxSize, ok := hostmeta.CosignerSizes(componentKeyType)
	if !ok {
		t.Fatalf("no sizes for %s", componentKeyType)
	}
	cosignerPublicKey := bytes.Repeat([]byte{0x6d}, publicKeySize)
	componentKeyID, err := witness.ID(componentKeyType, cosignerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]string{hostmeta.CosignerPublicKeyParameter: hex.EncodeToString(cosignerPublicKey)}
	if recordedType != "" {
		params[hostmeta.CosignerKeyTypeParameter] = recordedType
	}
	payload := NewDSALSigPayload("test.bounded-cosigner.v1", "test.base.v1", []byte{0x01}, []byte{0x02},
		params, canonicalOffCurveBytecode(t), "", nil, "1:bounded-cosigner")
	payload.CreatedAt = canonicalTestTime
	payloadWithOpcodeProfile(t, payload, true)
	metadata := &hostmeta.Metadata{
		Contract: hostmeta.Bounded2Contract, BaseSignatureArgLayout: hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{4}},
		Bounds: &hostmeta.Bounds{SpendEffects: []string{hostmeta.SpendEffectPay}, MaxFee: new(uint64(1_000)), Layer3Policy: hostmeta.Layer3PolicyCustom}, Rekey: hostmeta.RekeyRefused,
		Cosigner: &hostmeta.CosignerAuthorization{
			Contract: hostmeta.CosignerContractV2, ComponentKeyType: componentKeyType,
			PublicKeyHex: hex.EncodeToString(cosignerPublicKey), ComponentKeyID: componentKeyID,
			SignatureMaxSize: signatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
		},
		ArgumentLayout: []hostmeta.ArgumentSlot{
			{Index: 0, Name: "base_signature_0", Source: hostmeta.ArgSourceBaseSignature, MaxSize: 4, Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgRequired, ListedRekey: hostmeta.ArgRequired}},
			{Index: 1, Name: hostmeta.CosignerSignatureSlot, Source: hostmeta.ArgSourceCosigner, MaxSize: signatureMaxSize, Paths: hostmeta.ArgumentPathMask{Spend: hostmeta.ArgRequired, SpendingRekey: hostmeta.ArgForbidden, ListedRekey: hostmeta.ArgForbidden}},
		},
	}
	if err := payload.SetHost(metadata); err != nil {
		t.Fatal(err)
	}
	return payload
}

// A stored account's parameters name its cosigner's type only when it isn't
// the default, and must agree with the type its metadata records.
func TestCosignedPayloadParametersAgreeOnTheCosignerType(t *testing.T) {
	for _, tc := range []struct {
		name               string
		metadata, recorded string
		want               string
	}{
		{"default, unrecorded", witness.Falcon1024V1, "", ""},
		{"default, recorded", witness.Falcon1024V1, witness.Falcon1024V1, ""},
		{"Ed25519, recorded", witness.Ed25519V1, witness.Ed25519V1, ""},
		{"Ed25519, unrecorded", witness.Ed25519V1, "", "does not match parameters.cosigner_key_type"},
		{"default, recorded as Ed25519", witness.Falcon1024V1, witness.Ed25519V1, "does not match parameters.cosigner_key_type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := cosignedTestPayload(t, tc.metadata, tc.recorded)
			defer payload.ZeroSecrets()
			encoded, err := MarshalPayload(payload)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("MarshalPayload() error = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer zeroTestBytes(encoded)
			parsed, err := ParsePayload(encoded)
			if err != nil {
				t.Fatal(err)
			}
			defer parsed.ZeroSecrets()
			if parsed.Host.Cosigner.ComponentKeyType != tc.metadata {
				t.Fatalf("cosigner type = %s", parsed.Host.Cosigner.ComponentKeyType)
			}
		})
	}
	// A recorded type without a cosigner names nothing.
	payload := cosignedTestPayload(t, witness.Falcon1024V1, "")
	defer payload.ZeroSecrets()
	payload.Parameters[hostmeta.CosignerKeyTypeParameter] = witness.Ed25519V1
	delete(payload.Parameters, hostmeta.CosignerPublicKeyParameter)
	metadata := *payload.Host
	metadata.Cosigner = nil
	metadata.ArgumentLayout = metadata.ArgumentLayout[:1]
	payload.Host = &metadata
	if _, err := MarshalPayload(payload); err == nil || !strings.Contains(err.Error(), "without a cosigner") {
		t.Fatalf("MarshalPayload() error = %v, want a type without a cosigner refused", err)
	}
}

// A host account's key file stores its contract under host, at the one
// signing-metadata version, and carries bounds exactly when the host is
// bounded. A plain host writes no bounds object at all, with or without a
// cosigner, and reads back without one.
func TestHostPayloadStoredShape(t *testing.T) {
	boundedCosigned := cosignedTestPayload(t, hostmeta.DefaultCosignerComponentKeyType, "")
	defer boundedCosigned.ZeroSecrets()

	plainCosigned := cosignedTestPayload(t, hostmeta.DefaultCosignerComponentKeyType, "")
	defer plainCosigned.ZeroSecrets()
	plainCosigned.Host.Contract, plainCosigned.Host.Bounds = hostmeta.PlainContract, nil

	layout := hostmeta.SignatureArgLayout{Count: 1, MaxSizes: []int{4}}
	plain := NewDSALSigPayload("test.plain.v1", "test.base.v1", []byte{0x01}, []byte{0x02}, nil, canonicalOffCurveBytecode(t), "", nil, "1:plain")
	defer plain.ZeroSecrets()
	plain.CreatedAt = canonicalTestTime
	payloadWithOpcodeProfile(t, plain, true)
	if err := plain.SetHost(&hostmeta.Metadata{
		Contract: hostmeta.PlainContract, BaseSignatureArgLayout: layout,
		ArgumentLayout: hostmeta.BaseArgumentLayout(layout), Rekey: hostmeta.RekeyRefused,
	}); err != nil {
		t.Fatalf("SetHost(plain) error = %v", err)
	}

	for name, tc := range map[string]struct {
		payload    *Payload
		wantBounds bool
	}{
		"bounded and cosigned": {boundedCosigned, true},
		"plain and cosigned":   {plainCosigned, false},
		"plain":                {plain, false},
	} {
		t.Run(name, func(t *testing.T) {
			encoded, err := MarshalPayload(tc.payload)
			if err != nil {
				t.Fatalf("MarshalPayload() error = %v", err)
			}
			defer zeroTestBytes(encoded)
			var stored struct {
				Version int                        `json:"signing_metadata_version"`
				Host    map[string]json.RawMessage `json:"host"`
				Old     json.RawMessage            `json:"bounded_authorization"`
			}
			if err := json.Unmarshal(encoded, &stored); err != nil {
				t.Fatal(err)
			}
			if stored.Version != 1 || stored.Host == nil || stored.Old != nil {
				t.Fatalf("stored version = %d, host present = %v, old object present = %v", stored.Version, stored.Host != nil, stored.Old != nil)
			}
			for _, flat := range []string{"spend_effects", "max_fee", "layer3_policy"} {
				if _, present := stored.Host[flat]; present {
					t.Fatalf("host carries %s beside its overlays, outside bounds", flat)
				}
			}
			bounds, hasBounds := stored.Host["bounds"]
			if hasBounds != tc.wantBounds {
				t.Fatalf("host has bounds = %v, want %v", hasBounds, tc.wantBounds)
			}
			if tc.wantBounds {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(bounds, &fields); err != nil || len(fields) != 3 ||
					fields["spend_effects"] == nil || fields["max_fee"] == nil || fields["layer3_policy"] == nil {
					t.Fatalf("bounds = %s, want exactly spend_effects, max_fee and layer3_policy", bounds)
				}
			}
			parsed, err := ParsePayload(encoded)
			if err != nil {
				t.Fatalf("ParsePayload() error = %v", err)
			}
			defer parsed.ZeroSecrets()
			if !parsed.Host.Equal(tc.payload.Host) || (parsed.Host.Bounds != nil) != tc.wantBounds {
				t.Fatalf("parsed host metadata = %+v", parsed.Host)
			}
		})
	}
}

// preReshapePayload is a bounded key as it was stored before host metadata
// was nested: under bounded_authorization, with version 2 and flat bounds.
func preReshapePayload(bytecodeHex string) string {
	return `{"format_version":1,"category":"dsa_lsig","key_type":"test.bounded.v1","public_key":"01","private_key":"02","lsig_bytecode":"` + bytecodeHex +
		`","signing_metadata_version":2,"base_key_type":"test.base.v1","bounded_authorization":{"contract":"bounded2","base_signature_arg_layout":{"count":1,"max_sizes":[4]},"spend_effects":["pay"],"max_fee":1000,"rekey":"refused","runtime_args":[],"derived_args":[],"argument_layout":[{"index":0,"name":"base_signature_0","source":"base_signature","max_size":4,"paths":{"spend":"required","spending_rekey":"required","listed_rekey":"required"}}],"layer3_policy":"custom"},"created_at":"2026-07-10T12:34:56Z"}`
}

func TestParsePayloadRejectsInvalidBoundedMetadata(t *testing.T) {
	bytecodeHex := hex.EncodeToString(canonicalOffCurveBytecode(t))
	base := `{"format_version":1}`
	base = strings.TrimSuffix(base, `}`) + `,"category":"dsa_lsig","key_type":"test.bounded.v1","public_key":"01","private_key":"02","lsig_bytecode":"` + bytecodeHex + `","signing_metadata_version":1,"base_key_type":"test.base.v1","host":{"contract":"bounded2","base_signature_arg_layout":{"count":1,"max_sizes":[4]},"rekey":"refused","runtime_args":[],"derived_args":[],"argument_layout":[{"index":0,"name":"base_signature_0","source":"base_signature","max_size":4,"paths":{"spend":"required","spending_rekey":"required","listed_rekey":"required"}}],"bounds":{"spend_effects":["pay"],"max_fee":1000,"layer3_policy":"custom"}},"created_at":"2026-07-10T12:34:56Z"}`
	if payload, err := ParsePayload([]byte(base)); err != nil {
		t.Fatalf("ParsePayload(base) error = %v", err)
	} else {
		payload.ZeroSecrets()
	}
	tests := []struct {
		name string
		data string
		want string
	}{
		{name: "obsolete combined size", data: strings.Replace(base, `"contract":"bounded2"`, `"contract":"bounded2","post_signing_lsig_size":9999`, 1), want: "unknown field"},
		{name: "unknown nested field", data: strings.Replace(base, `"contract":"bounded2"`, `"contract":"bounded2","future":true`, 1), want: "unknown field"},
		{name: "duplicate nested field", data: strings.Replace(base, `"contract":"bounded2"`, `"contract":"bounded2","contract":"bounded2"`, 1), want: `duplicate object member "contract"`},
		{name: "bounded1 contract", data: strings.Replace(base, `"contract":"bounded2"`, `"contract":"bounded1"`, 1), want: `unsupported host contract "bounded1"`},
		{name: "bounded1 admin operations", data: strings.Replace(base, `"rekey":"refused"`, `"admin_operations":[]`, 1), want: "unknown field"},
		{name: "bounded1 admin_rekey path", data: strings.Replace(base, `"listed_rekey":"required"}`, `"listed_rekey":"required","admin_rekey":"required"}`, 1), want: "unknown field"},
		{name: "unknown rekey setting", data: strings.Replace(base, `"rekey":"refused"`, `"rekey":"admin_key"`, 1), want: `unsupported rekey setting "admin_key"`},
		// The version that once marked a key with this object is refused: every
		// LogicSig key records 1.
		{name: "retired metadata version", data: strings.Replace(base, `"signing_metadata_version":1`, `"signing_metadata_version":2`, 1), want: "dsa_lsig requires signing_metadata_version 1"},
		{name: "unknown field in bounds", data: strings.Replace(base, `"max_fee":1000`, `"max_fee":1000,"future":true`, 1), want: "unknown field"},
		{name: "no bounds on the bounded contract", data: strings.Replace(base, `,"bounds":{"spend_effects":["pay"],"max_fee":1000,"layer3_policy":"custom"}`, ``, 1), want: "bounded2 requires bounds"},
		// A bounds object without a fee ceiling is refused, never read as zero.
		{name: "bounds without a fee ceiling", data: strings.Replace(base, `"max_fee":1000,`, ``, 1), want: "bounded2 requires max_fee"},
		{name: "null fee ceiling", data: strings.Replace(base, `"max_fee":1000`, `"max_fee":null`, 1), want: "null values are not canonical"},
		{name: "bounds on the plain contract", data: strings.Replace(base, `"contract":"bounded2"`, `"contract":"plain1"`, 1), want: "plain1 has no host rules: bounds must be absent"},
		// The stored shape before the host object: its field name, its version,
		// and the bounds beside the overlays. It must never load, least of all
		// as a key without host metadata.
		{name: "pre-reshape payload", data: preReshapePayload(bytecodeHex), want: `unknown field "bounded_authorization"`},
		{name: "pre-reshape field under the current version", data: strings.Replace(preReshapePayload(bytecodeHex), `"signing_metadata_version":2`, `"signing_metadata_version":1`, 1), want: `unknown field "bounded_authorization"`},
		{name: "flat bounds inside host", data: strings.Replace(base, `"rekey":"refused"`, `"rekey":"refused","max_fee":1000`, 1), want: "unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload, err := ParsePayload([]byte(tt.data))
			if payload != nil {
				payload.ZeroSecrets()
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParsePayload() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// A rekey-to list's root is compiled from the parameters and its entries are
// rebuilt on every listed rekey, so a record whose parameters disagree with its
// metadata is refused when it loads, not after an operator approves a rekey.
func TestParsePayloadChecksTheRekeyToListParameters(t *testing.T) {
	bytecodeHex := hex.EncodeToString(canonicalOffCurveBytecode(t))
	root := strings.Repeat("ab", 32)
	entry := "AEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKE3PRHE"
	base := `{"format_version":1,"category":"dsa_lsig","key_type":"test.bounded.v1","public_key":"01","private_key":"02","lsig_bytecode":"` + bytecodeHex +
		`","signing_metadata_version":1,"base_key_type":"test.base.v1","parameters":{"rekey_to_root":"` + root + `","rekey_to":"` + entry +
		`"},"host":{"contract":"bounded2","base_signature_arg_layout":{"count":1,"max_sizes":[4]},"rekey":"refused","rekey_list":{"contract":"rekey_list1","depth":4,"root":"` + root +
		`"},"runtime_args":[],"derived_args":[{"name":"rekey_list_proof","kind":"rekey_list_proof","parameter":"rekey_to","max_size":160}],"argument_layout":[{"index":0,"name":"base_signature_0","source":"base_signature","max_size":4,"paths":{"spend":"required","spending_rekey":"required","listed_rekey":"required"}},{"index":1,"name":"rekey_list_proof","source":"derived","max_size":160,"paths":{"spend":"forbidden","spending_rekey":"forbidden","listed_rekey":"required"}}],"bounds":{"spend_effects":["axfer"],"max_fee":1000,"layer3_policy":"custom"}},"created_at":"2026-07-10T12:34:56Z"}`
	if payload, err := ParsePayload([]byte(base)); err != nil {
		t.Fatalf("ParsePayload(base) error = %v", err)
	} else {
		payload.ZeroSecrets()
	}
	for name, test := range map[string]struct{ data, want string }{
		"another root in the parameters": {strings.Replace(base, `"rekey_to_root":"`+root, `"rekey_to_root":"`+strings.Repeat("cd", 32), 1), "rekey-to list root does not match"},
		"no root in the parameters":      {strings.Replace(base, `"rekey_to_root":"`+root+`",`, ``, 1), "rekey-to list root does not match"},
		// The root's name before it lost its prefix is no root at all.
		"the root under its retired name": {strings.Replace(base, `"rekey_to_root":"`+root, `"bounded_rekey_to_root":"`+root, 1), "rekey-to list root does not match parameters.rekey_to_root"},
		"unreadable entries":              {strings.Replace(base, `"rekey_to":"`+entry, `"rekey_to":"NOTANADDRESS`, 1), "invalid parameters.rekey_to"},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := ParsePayload([]byte(test.data))
			if payload != nil {
				payload.ZeroSecrets()
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ParsePayload() error = %v, want %q", err, test.want)
			}
		})
	}
}

// A key file written before salt_counter was retired carries the field, which
// the strict decoder refuses as unknown: the file must be regenerated.
func TestParsePayloadRefusesTheRetiredSaltCounter(t *testing.T) {
	bytecodeHex := hex.EncodeToString(canonicalOffCurveBytecode(t))
	autoSaltedHex := hex.EncodeToString(canonicalOffCurveBytecodeForVersion(t, 13))
	const want = `incompatible key file format: failed to decode canonical payload: json: unknown field "salt_counter"; restore or regenerate the key file using the current key schema`
	for name, record := range map[string]string{
		"unsalted generic": `{"format_version":1,"category":"generic_lsig","key_type":"test.generic.v1","lsig_bytecode":"` + bytecodeHex +
			`","salt_counter":0,"signing_metadata_version":1,"created_at":"2026-07-10T12:34:56Z"}`,
		"unsalted dsa": `{"format_version":1,"category":"dsa_lsig","key_type":"test.dsa.v1","public_key":"01","private_key":"02","lsig_bytecode":"` + bytecodeHex +
			`","salt_counter":0,"signing_metadata_version":1,"base_key_type":"test.base.v1","created_at":"2026-07-10T12:34:56Z"}`,
		"auto-salted generic": `{"format_version":1,"category":"generic_lsig","key_type":"test.generic.v1","lsig_bytecode":"` + autoSaltedHex +
			`","lsig_derivation":"algod_v13_auto_salt","lsig_opcode_profile":{"default":20000},"salt_counter":0,"signing_metadata_version":1,"created_at":"2026-07-10T12:34:56Z"}`,
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := ParsePayload([]byte(record))
			if payload != nil {
				payload.ZeroSecrets()
			}
			if !errors.Is(err, ErrIncompatibleKeyFormat) || err.Error() != want {
				t.Fatalf("ParsePayload() error = %v, want %q", err, want)
			}
			// The same record without the field is accepted.
			payload, err = ParsePayload([]byte(strings.Replace(record, `"salt_counter":0,`, "", 1)))
			if err != nil {
				t.Fatalf("ParsePayload(without salt_counter) error = %v", err)
			}
			payload.ZeroSecrets()
		})
	}
}

func TestParsePayloadRejectsNonCanonicalJSON(t *testing.T) {
	bytecodeHex := hex.EncodeToString(canonicalOffCurveBytecode(t))
	base := `{"format_version":1,"category":"generic_lsig","key_type":"test.generic.v1","lsig_bytecode":"` + bytecodeHex + `","signing_metadata_version":1,"created_at":"2026-07-10T12:34:56Z"}`

	tests := []struct {
		name string
		data string
		want string
	}{
		{name: "unknown field", data: strings.TrimSuffix(base, "}") + `,"params":{}}`, want: "unknown field"},
		{name: "bytecode alias", data: strings.Replace(base, `"lsig_bytecode"`, `"bytecode_hex"`, 1), want: "unknown field"},
		{name: "top-level duplicate", data: strings.TrimSuffix(base, "}") + `,"key_type":"other"}`, want: `duplicate object member "key_type"`},
		{name: "parameter duplicate", data: strings.TrimSuffix(base, "}") + `,"parameters":{"recipient":"A","recipient":"B"}}`, want: `duplicate object member "recipient"`},
		{name: "signing arg duplicate", data: strings.TrimSuffix(base, "}") + `,"signing_args":[{"name":"proof","name":"other","type":"bytes"}]}`, want: `duplicate object member "name"`},
		{name: "nested duplicate before unknown rejection", data: strings.TrimSuffix(base, "}") + `,"future":{"nested":{"x":1,"x":2}}}`, want: `duplicate object member "x"`},
		{name: "null", data: strings.Replace(base, `"key_type":"test.generic.v1"`, `"key_type":null`, 1), want: "null values are not canonical"},
		{name: "trailing value", data: base + `{}`, want: "trailing JSON value"},
		{name: "top-level array", data: `[]`, want: "top-level value must be an object"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload, err := ParsePayload([]byte(tt.data))
			if payload != nil {
				payload.ZeroSecrets()
				t.Fatalf("ParsePayload() payload = %#v, want nil", payload)
			}
			if !errors.Is(err, ErrIncompatibleKeyFormat) {
				t.Fatalf("ParsePayload() error = %v, want %v", err, ErrIncompatibleKeyFormat)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParsePayload() error = %q, want substring %q", err, tt.want)
			}
		})
	}
}

func TestPayloadCategoryValidation(t *testing.T) {
	publicKey, privateKey := canonicalEd25519Pair(t, 0x22)
	bytecode := canonicalOffCurveBytecode(t)

	tests := []struct {
		name    string
		payload *Payload
		want    string
	}{
		{
			name: "native forbids parameters",
			payload: func() *Payload {
				p := NewEd25519Payload(publicKey, privateKey)
				p.Parameters = map[string]string{"unexpected": "value"}
				return p
			}(),
			want: "forbids LogicSig fields",
		},
		{
			name: "only native_pq keeps recovery entropy",
			payload: func() *Payload {
				p := NewEd25519Payload(publicKey, privateKey)
				p.RecoveryEntropy = make([]byte, 32)
				return p
			}(),
			want: `incompatible key file format: category "ed25519" forbids recovery_entropy; `,
		},
		{
			name: "logic sig forbids recovery entropy",
			payload: func() *Payload {
				p := NewGenericLSigPayload("test.generic.v1", nil, bytecode, "", nil, "")
				p.RecoveryEntropy = make([]byte, 32)
				return p
			}(),
			want: `incompatible key file format: category "generic_lsig" forbids recovery_entropy; `,
		},
		{
			name: "every category is format 1",
			payload: func() *Payload {
				p := NewEd25519Payload(publicKey, privateKey)
				p.FormatVersion = 2
				return p
			}(),
			want: `incompatible key file format: format_version 2 is not supported by this runtime; expected 1; `,
		},
		{
			name: "generic forbids private key",
			payload: func() *Payload {
				p := NewGenericLSigPayload("test.generic.v1", nil, bytecode, "", nil, "")
				p.PrivateKey = []byte{0x01}
				return p
			}(),
			want: "forbids public_key and private_key",
		},
		{
			name: "dsa requires base key type",
			payload: NewDSALSigPayload(
				"test.dsa.v1", "", []byte{0x01}, []byte{0x02}, nil, bytecode, "", nil, "",
			),
			want: "requires canonical base_key_type",
		},
		{
			name: "duplicate signing arg",
			payload: NewGenericLSigPayload(
				"test.generic.v1", nil, bytecode, "",
				[]StoredSigningArg{{Name: "proof", Type: "bytes"}, {Name: "proof", Type: "bytes"}}, "",
			),
			want: "duplicate name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer tt.payload.ZeroSecrets()
			tt.payload.CreatedAt = canonicalTestTime
			err := tt.payload.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

// TestGenesisHashIsRotatingOnly checks that only a rotating account may carry
// a genesis hash.
func TestGenesisHashIsRotatingOnly(t *testing.T) {
	publicKey, privateKey := canonicalEd25519Pair(t, 0x13)
	payload := NewEd25519Payload(publicKey, privateKey)
	defer payload.ZeroSecrets()
	payload.GenesisHash = make([]byte, 32)
	if _, err := MarshalPayload(payload); err == nil || !strings.Contains(err.Error(), "genesis_hash") {
		t.Fatalf("ed25519 payload with genesis_hash: err = %v", err)
	}
}

func TestAutoSaltedLogicSigPayloadContract(t *testing.T) {
	bytecode := canonicalOffCurveBytecodeForVersion(t, 13)
	payload := NewAutoSaltedGenericLSigPayload(
		"test.generic.v1", nil, bytecode, "#pragma version 13\nint 1", nil, "",
	)
	payloadWithOpcodeProfile(t, payload, false)
	payload.CreatedAt = canonicalTestTime
	if err := payload.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	encoded, err := MarshalPayload(payload)
	if err != nil {
		t.Fatalf("MarshalPayload() error = %v", err)
	}
	if !strings.Contains(string(encoded), `"lsig_derivation": "algod_v13_auto_salt"`) ||
		!strings.Contains(string(encoded), `"lsig_opcode_profile"`) {
		t.Fatalf("auto-salted payload JSON = %s", encoded)
	}
	decoded, err := ParsePayload(encoded)
	if err != nil {
		t.Fatalf("ParsePayload() error = %v", err)
	}
	defer decoded.ZeroSecrets()
	if decoded.LogicSigDerivation != LogicSigDerivationAlgodV13AutoSalt {
		t.Fatalf("decoded derivation = %q", decoded.LogicSigDerivation)
	}

	oldVersion := *payload
	oldVersion.LogicSigBytecode = canonicalOffCurveBytecodeForVersion(t, 12)
	if err := oldVersion.Validate(); err == nil || !strings.Contains(err.Error(), "requires final TEAL v13+") {
		t.Fatalf("Validate(auto-salted v12) error = %v", err)
	}
	unknown := *payload
	unknown.LogicSigDerivation = "future"
	if err := unknown.Validate(); err == nil || !strings.Contains(err.Error(), "unsupported lsig_derivation") {
		t.Fatalf("Validate(unknown derivation) error = %v", err)
	}
}

// An auto-salted record must carry a valid opcode profile for its kind: the
// default path alone for a key without bounded_authorization.
func TestAutoSaltedLogicSigPayloadRequiresAValidOpcodeProfile(t *testing.T) {
	bytecodeHex := hex.EncodeToString(canonicalOffCurveBytecodeForVersion(t, 13))
	record := func(profile string) string {
		return `{"format_version":1,"category":"generic_lsig","key_type":"test.generic.v1","lsig_bytecode":"` + bytecodeHex +
			`","lsig_derivation":"algod_v13_auto_salt"` + profile + `,"signing_metadata_version":1,"created_at":"2026-07-10T12:34:56Z"}`
	}
	const prefix = "incompatible key file format: invalid lsig_opcode_profile: invalid LogicSig resource usage: "
	const suffix = "; restore or regenerate the key file using the current key schema"
	for name, test := range map[string]struct{ profile, want string }{
		"missing":          {"", "default opcode ceiling is missing"},
		"empty":            {`,"lsig_opcode_profile":{}`, "default opcode ceiling is missing"},
		"bounded path":     {`,"lsig_opcode_profile":{"default":20000,"spend":20000}`, "spend opcode ceiling is not valid for this profile"},
		"over the maximum": {`,"lsig_opcode_profile":{"default":320001}`, "default opcode ceiling 320001 exceeds maximum 320000"},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := ParsePayload([]byte(record(test.profile)))
			if payload != nil {
				payload.ZeroSecrets()
			}
			if want := prefix + test.want + suffix; !errors.Is(err, ErrIncompatibleKeyFormat) || err.Error() != want {
				t.Fatalf("ParsePayload() error = %v, want %q", err, want)
			}
		})
	}
	payload, err := ParsePayload([]byte(record(`,"lsig_opcode_profile":{"default":20000}`)))
	if err != nil {
		t.Fatalf("ParsePayload(valid profile) error = %v", err)
	}
	payload.ZeroSecrets()
}

func TestPayloadSelectorsComeFromAuthoritativeMaterial(t *testing.T) {
	publicKey, privateKey := canonicalEd25519Pair(t, 0x33)
	componentPublicKey, componentPrivateKey := canonicalFalconComponentPair(t, 0x34)
	bytecode := canonicalOffCurveBytecode(t)

	native := NewEd25519Payload(publicKey, privateKey)
	defer native.ZeroSecrets()
	native.CreatedAt = canonicalTestTime
	var nativeAddress types.Address
	copy(nativeAddress[:], publicKey)
	wantNative := nativeAddress.String()
	gotNative, err := native.Selector()
	if err != nil {
		t.Fatalf("native Selector() error = %v", err)
	}
	if gotNative != wantNative {
		t.Fatalf("native Selector() = %q, want %q", gotNative, wantNative)
	}

	component := NewWitnessPayload(witness.Falcon1024V1, componentPublicKey, componentPrivateKey)
	defer component.ZeroSecrets()
	component.CreatedAt = canonicalTestTime
	wantComponent, err := witness.ID(component.KeyType, componentPublicKey)
	if err != nil {
		t.Fatalf("witness.ID() error = %v", err)
	}
	gotComponent, err := component.Selector()
	if err != nil {
		t.Fatalf("component Selector() error = %v", err)
	}
	if gotComponent != wantComponent {
		t.Fatalf("component Selector() = %q, want %q", gotComponent, wantComponent)
	}

	generic := NewGenericLSigPayload("test.generic.v1", nil, bytecode, "", nil, "")
	generic.CreatedAt = canonicalTestTime
	wantLogicSig, err := logicSigAddress(bytecode)
	if err != nil {
		t.Fatalf("logicSigAddress() error = %v", err)
	}
	gotLogicSig, err := generic.Selector()
	if err != nil {
		t.Fatalf("generic Selector() error = %v", err)
	}
	if gotLogicSig != wantLogicSig {
		t.Fatalf("generic Selector() = %q, want %q", gotLogicSig, wantLogicSig)
	}
}

func TestPayloadZeroSecrets(t *testing.T) {
	publicKey, privateKey := canonicalEd25519Pair(t, 0x44)
	payload := NewEd25519Payload(publicKey, privateKey)
	owned := payload.PrivateKey
	payload.ZeroSecrets()
	if payload.PrivateKey != nil {
		t.Fatalf("PrivateKey = %x, want nil", payload.PrivateKey)
	}
	if !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatalf("owned private key was not zeroed: %x", owned)
	}
}

func TestParsePayloadRejectsUppercaseHex(t *testing.T) {
	publicKey, privateKey := canonicalEd25519Pair(t, 0x55)
	payload := NewEd25519Payload(publicKey, privateKey)
	payload.CreatedAt = canonicalTestTime
	encoded, err := MarshalPayload(payload)
	payload.ZeroSecrets()
	if err != nil {
		t.Fatalf("MarshalPayload() error = %v", err)
	}
	defer zeroTestBytes(encoded)
	encoded = bytes.Replace(encoded, []byte(hex.EncodeToString(publicKey)), []byte(strings.ToUpper(hex.EncodeToString(publicKey))), 1)
	parsed, err := ParsePayload(encoded)
	if parsed != nil {
		parsed.ZeroSecrets()
	}
	if err == nil || !strings.Contains(err.Error(), "public_key must be non-empty lowercase hex") {
		t.Fatalf("ParsePayload() error = %v, want lowercase rejection", err)
	}
}

// TestValidateEd25519PayloadRejectsSeedSuffixMismatch pins that validation
// re-derives from the seed: a payload whose private_key suffix and public_key
// agree with each other but not with the seed (which PrivateKey.Public() alone
// cannot detect) must be rejected instead of importing as an unusable key.
func TestValidateEd25519PayloadRejectsSeedSuffixMismatch(t *testing.T) {
	_, privA := canonicalEd25519Pair(t, 1)
	pubB, privB := canonicalEd25519Pair(t, 2)

	forged := append(append([]byte(nil), privA[:ed25519.SeedSize]...), pubB...)
	p := NewEd25519Payload(pubB, forged)
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "suffix does not match its seed") {
		t.Fatalf("Validate() error = %v, want seed/suffix mismatch rejection", err)
	}

	q := NewEd25519Payload(pubB, privA)
	if err := q.Validate(); err == nil || !strings.Contains(err.Error(), "public key does not match private key") {
		t.Fatalf("Validate() error = %v, want public-key mismatch rejection", err)
	}

	if err := NewEd25519Payload(pubB, privB).Validate(); err != nil {
		t.Fatalf("Validate(consistent pair) error = %v", err)
	}
}

func canonicalEd25519Pair(t *testing.T, fill byte) ([]byte, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{fill}, ed25519.SeedSize)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return bytes.Clone(publicKey), bytes.Clone(privateKey)
}

func canonicalFalconComponentPair(t *testing.T, fill byte) ([]byte, []byte) {
	t.Helper()
	registerFalconComponentTestValidator.Do(func() {
		witness.RegisterPairValidator(witness.Falcon1024V1, func(publicKey, privateKey []byte) error {
			message := []byte("APLANE_COMPONENT_KEY_TEST_V1")
			signature, err := signerops.New().Sign(privateKey, message)
			if err != nil {
				return err
			}
			return sigverify.Verify(sigconstruction.Falcon1024(), publicKey, message, signature)
		})
	})
	publicKey, privateKey, err := signerops.New().GenerateKeypair(bytes.Repeat([]byte{fill}, 64))
	if err != nil {
		t.Fatalf("GenerateKeypair() error = %v", err)
	}
	return publicKey, privateKey
}

var registerFalconComponentTestValidator sync.Once

func canonicalOffCurveBytecode(t *testing.T) []byte {
	return canonicalOffCurveBytecodeForVersion(t, 6)
}

func canonicalOffCurveBytecodeForVersion(t *testing.T, version byte) []byte {
	t.Helper()
	for counter := 0; counter < 256; counter++ {
		bytecode := []byte{version, 0x81, 0x01, byte(counter)}
		address, err := logicSigAddressBytes(bytecode)
		if err != nil {
			t.Fatalf("logicSigAddressBytes() error = %v", err)
		}
		if !lsigsalt.IsOnCurve(address) {
			return bytecode
		}
	}
	t.Fatal("failed to find off-curve test LogicSig bytecode")
	return nil
}

func canonicalOnCurveBytecode(t *testing.T) []byte {
	t.Helper()
	for counter := 0; counter < 256; counter++ {
		bytecode := []byte{0x06, 0x81, 0x01, byte(counter)}
		address, err := logicSigAddressBytes(bytecode)
		if err != nil {
			t.Fatalf("logicSigAddressBytes() error = %v", err)
		}
		if lsigsalt.IsOnCurve(address) {
			return bytecode
		}
	}
	t.Fatal("failed to find on-curve test LogicSig bytecode")
	return nil
}

func zeroTestBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

// A LogicSig key must carry the current signing metadata version, the one
// version every LogicSig key records. The signer relies on this refusal alone: a key
// that loads has a version it can sign with (S2).
func TestLogicSigPayloadRequiresTheCurrentSigningMetadataVersion(t *testing.T) {
	bytecode := canonicalOffCurveBytecode(t)
	builds := map[string]func() *Payload{
		CategoryGenericLsig: func() *Payload {
			return NewGenericLSigPayload("test.generic.v1", nil, bytecode, "", nil, "")
		},
		CategoryDSALsig: func() *Payload {
			return NewDSALSigPayload("test.dsa.v1", "test.base.v1", []byte{0x01}, []byte{0x02}, nil, bytecode, "", nil, "")
		},
	}
	for category, build := range builds {
		for _, version := range []int{0, 2} {
			t.Run(fmt.Sprintf("%s version %d", category, version), func(t *testing.T) {
				p := build()
				defer p.ZeroSecrets()
				p.CreatedAt = canonicalTestTime
				p.SigningMetadataVersion = version
				want := fmt.Sprintf("%s requires signing_metadata_version %d", category, CurrentSigningMetadataVersion)
				if err := p.Validate(); err == nil || !errors.Is(err, ErrIncompatibleKeyFormat) || !strings.Contains(err.Error(), want) {
					t.Fatalf("Validate() error = %v, want %q", err, want)
				}
			})
		}
	}
}

// A key file whose cosigner checks each transaction ID, the retired contract
// cosigner1, is an incompatible format: the key scan skips it with a warning,
// as it does any retired schema.
func TestRetiredCosignerContractIsAnIncompatibleFormat(t *testing.T) {
	payload := cosignedTestPayload(t, hostmeta.DefaultCosignerComponentKeyType, "")
	encoded, err := MarshalPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	retired := bytes.Replace(encoded, []byte(`"contract": "cosigner2"`), []byte(`"contract": "cosigner1"`), 1)
	if bytes.Equal(retired, encoded) {
		t.Fatal("the encoded payload names no cosigner2 contract")
	}
	if _, err := ParsePayload(retired); !errors.Is(err, ErrIncompatibleKeyFormat) {
		t.Fatalf("ParsePayload(cosigner1) error = %v, want an incompatible key format", err)
	}
	if code := keyPayloadScanWarningCode(fmt.Errorf("scan: %w", ErrIncompatibleKeyFormat)); code != KeyScanWarningIncompatibleFormat {
		t.Fatalf("scan warning = %s", code)
	}
}

// TestParsePayloadRefusesBareNativeKeyTypes pins that a native key file from
// before native key types took the "native." prefix is an incompatible format:
// a restore skips it, and a generation that holds it fails validation.
func TestParsePayloadRefusesBareNativeKeyTypes(t *testing.T) {
	registerGoldenTestCodecs()
	edPublic, edPrivate := canonicalEd25519Pair(t, 0x11)
	for name, tc := range map[string]struct {
		payload *Payload
		current string
		bare    string
	}{
		"ed25519":    {NewEd25519Payload(edPublic, edPrivate), `"key_type": "native.ed25519"`, `"key_type": "ed25519"`},
		"falcon1024": {goldenNativeFalconPayload(t), `"key_type": "native.falcon1024"`, `"key_type": "falcon1024"`},
	} {
		t.Run(name, func(t *testing.T) {
			defer tc.payload.ZeroSecrets()
			encoded, err := MarshalPayload(tc.payload)
			if err != nil {
				t.Fatalf("MarshalPayload() error = %v", err)
			}
			defer zeroTestBytes(encoded)
			if !bytes.Contains(encoded, []byte(tc.current)) {
				t.Fatalf("encoded payload has no %s", tc.current)
			}
			bare := bytes.Replace(encoded, []byte(tc.current), []byte(tc.bare), 1)
			defer zeroTestBytes(bare)
			payload, err := ParsePayload(bare)
			if payload != nil {
				payload.ZeroSecrets()
			}
			if !errors.Is(err, ErrIncompatibleKeyFormat) {
				t.Fatalf("ParsePayload(bare native key type) error = %v, want an incompatible key file format", err)
			}
		})
	}
}
