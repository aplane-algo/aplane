// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package generictemplate

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/lsigsalt/lsigsalttest"
	"github.com/aplane-algo/aplane/internal/tealtemplate"
	"github.com/aplane-algo/aplane/internal/templatespec"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
)

// testBase returns a BaseTemplateSpec with common test values and the only
// supported derivation contract, TEAL v13 compiler auto-salting.
func testBase() templatespec.BaseTemplateSpec {
	derivationVersion := templatespec.DerivationVersionAlgodAutoSalt
	return templatespec.BaseTemplateSpec{
		DerivationVersion: &derivationVersion,
		Publisher:         "test",
		Family:            "test",
		Version:           1,
		DisplayName:       "Test",
		MaxOpcodeCost:     ptrUint64(20_000),
	}
}

func testBaseWithoutDerivationVersion() templatespec.BaseTemplateSpec {
	base := testBase()
	base.DerivationVersion = nil
	return base
}

func testBaseWithDerivationVersion(version int) templatespec.BaseTemplateSpec {
	base := testBase()
	base.DerivationVersion = &version
	return base
}

type compileMockTransport struct {
	bytecode []byte
	hash     string
}

func (m compileMockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost || req.URL.Path != "/v2/teal/compile" {
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":"unexpected request"}`)),
			Request:    req,
		}, nil
	}
	if _, err := io.ReadAll(req.Body); err != nil {
		return nil, err
	}
	hash := m.hash
	if hash == "" {
		hash = "ignored-unsalted-hash"
	}
	body := `{"result":"` + base64.StdEncoding.EncodeToString(m.bytecode) + `","hash":"` + hash + `"}`
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func TestSubstituteVariables(t *testing.T) {
	spec := &TemplateSpec{
		Parameters: []ParameterSpec{
			{Name: "recipient", Type: "address"},
			{Name: "unlock_round", Type: "uint64"},
			{Name: "hash", Type: "bytes"},
		},
	}

	tests := []struct {
		name     string
		teal     string
		params   map[string]string
		expected string
		wantErr  bool
	}{
		{
			name: "address and uint64",
			teal: "addr @recipient\nint @unlock_round",
			params: map[string]string{
				"recipient":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
				"unlock_round": "12345",
			},
			expected: "addr AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ\nint 12345",
			wantErr:  false,
		},
		{
			name: "bytes adds 0x prefix",
			teal: "byte @hash",
			params: map[string]string{
				"hash": "deadbeef",
			},
			expected: "byte 0xdeadbeef",
			wantErr:  false,
		},
		{
			name: "bytes with existing 0x prefix normalized",
			teal: "byte @hash",
			params: map[string]string{
				"hash": "0xdeadbeef",
			},
			expected: "byte 0xdeadbeef",
			wantErr:  false,
		},
		{
			name: "bytes with existing 0X prefix normalized",
			teal: "byte @hash",
			params: map[string]string{
				"hash": "0XDEADBEEF",
			},
			expected: "byte 0xDEADBEEF",
			wantErr:  false,
		},
		{
			name:    "missing variable",
			teal:    "int @unknown",
			params:  map[string]string{},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := tealtemplate.SubstituteVariables(tc.teal, tc.params, tealParamDefs(spec))
			if tc.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if result != tc.expected {
				t.Errorf("expected %q, got %q", tc.expected, result)
			}
		})
	}
}

func TestValidateParameterValue(t *testing.T) {
	tests := []struct {
		name       string
		value      string
		paramType  string
		byteLength int
		wantErr    bool
	}{
		// Address tests
		{
			name:      "valid address",
			value:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
			paramType: "address",
			wantErr:   false,
		},
		{
			name:      "invalid address length",
			value:     "INVALID",
			paramType: "address",
			wantErr:   true,
		},

		// Uint64 tests
		{
			name:      "valid uint64",
			value:     "12345",
			paramType: "uint64",
			wantErr:   false,
		},
		{
			name:      "valid uint64 zero",
			value:     "0",
			paramType: "uint64",
			wantErr:   false,
		},
		{
			name:      "invalid uint64 negative",
			value:     "-1",
			paramType: "uint64",
			wantErr:   true,
		},
		{
			name:      "invalid uint64 hex",
			value:     "0x123",
			paramType: "uint64",
			wantErr:   true,
		},
		{
			name:      "invalid uint64 letters",
			value:     "abc",
			paramType: "uint64",
			wantErr:   true,
		},

		// Bytes tests
		{
			name:      "valid bytes",
			value:     "deadbeef",
			paramType: "bytes",
			wantErr:   false,
		},
		{
			name:       "valid bytes with length",
			value:      "deadbeefdeadbeef",
			paramType:  "bytes",
			byteLength: 8,
			wantErr:    false,
		},
		{
			name:       "invalid bytes wrong length",
			value:      "deadbeef",
			paramType:  "bytes",
			byteLength: 8,
			wantErr:    true,
		},
		{
			name:      "invalid bytes not hex",
			value:     "zzzz",
			paramType: "bytes",
			wantErr:   true,
		},
		{
			name:      "valid bytes with 0x prefix",
			value:     "0xdeadbeef",
			paramType: "bytes",
			wantErr:   false,
		},
		{
			name:      "valid bytes with 0X prefix",
			value:     "0Xdeadbeef",
			paramType: "bytes",
			wantErr:   false,
		},
		{
			name:      "invalid bytes just 0x prefix",
			value:     "0x",
			paramType: "bytes",
			wantErr:   true,
		},

		// Unknown type
		{
			name:      "valid string",
			value:     "test",
			paramType: "string",
			wantErr:   false,
		},
		{
			name:      "valid select",
			value:     "choice",
			paramType: "select",
			wantErr:   false,
		},
		{
			name:      "unknown type",
			value:     "test",
			paramType: "unknown",
			wantErr:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateParameterValue(tc.value, tc.paramType, tc.byteLength)
			if tc.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateParametersAddressList(t *testing.T) {
	spec := &TemplateSpec{
		Parameters: []ParameterSpec{
			{Name: "recipients", Type: "address[]", Required: true, MinItems: 1, MaxItems: 3},
		},
	}

	err := ValidateParameters(map[string]string{
		"recipients": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ, AEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEA5RCDXMI",
	}, spec)
	if err != nil {
		t.Fatalf("ValidateParameters(valid address[]) error = %v", err)
	}

	err = ValidateParameters(map[string]string{
		"recipients": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ, AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
	}, spec)
	if err == nil {
		t.Fatal("ValidateParameters(duplicate address[]) error = nil, want duplicate rejection")
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("ValidateParameters(duplicate address[]) error = %v, want duplicate rejection", err)
	}
}

func TestYAMLTemplateAddressListCanonicalizesTEALByDefault(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		Parameters: []ParameterSpec{{
			Name:     "recipients",
			Type:     "address[]",
			Required: true,
			MinItems: 1,
			MaxItems: 3,
		}},
		TemplateMode: "generated",
		TEAL:         "{{range @recipients}}addr {{.}}\n{{end}}return",
	}
	tmpl := NewYAMLTemplate(spec)

	addrA := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	addrB := "AEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEA5RCDXMI"

	first, err := tmpl.GenerateTEAL(map[string]string{"recipients": addrA + "," + addrB})
	if err != nil {
		t.Fatalf("GenerateTEAL(first) error = %v", err)
	}
	second, err := tmpl.GenerateTEAL(map[string]string{"recipients": addrB + "," + addrA})
	if err != nil {
		t.Fatalf("GenerateTEAL(second) error = %v", err)
	}

	if first != second {
		t.Fatalf("GenerateTEAL differs for reordered allowlist:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

func TestYAMLTemplateCompileWithSaltUsesCallerContext(t *testing.T) {
	tmpl := NewYAMLTemplate(&TemplateSpec{
		BaseTemplateSpec: testBase(),
		TemplateMode:     "generated",
		TEAL:             "int 1",
	})
	client, err := algod.MakeClient("http://127.0.0.1:1", "")
	if err != nil {
		t.Fatalf("MakeClient() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = tmpl.CompileWithSalt(ctx, nil, client)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CompileWithSalt() error = %v, want context canceled", err)
	}
}

func TestValidateParametersUnknown(t *testing.T) {
	spec := &TemplateSpec{
		Parameters: []ParameterSpec{
			{Name: "recipient", Type: "address", Required: true},
		},
	}

	// Valid parameter
	err := ValidateParameters(map[string]string{
		"recipient": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
	}, spec)
	if err != nil {
		t.Errorf("unexpected error for valid params: %v", err)
	}

	// Unknown parameter (typo)
	err = ValidateParameters(map[string]string{
		"recepient": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
	}, spec)
	if err == nil {
		t.Error("expected error for unknown parameter 'recepient', got nil")
	}
	if !strings.Contains(err.Error(), "unknown parameter") {
		t.Errorf("expected 'unknown parameter' error, got: %v", err)
	}

	// Of several, the first in name order is reported, its name escaped. Map
	// order varies by call, so one call proves little.
	for range 50 {
		err = ValidateParameters(map[string]string{"d": "", "b\n\x1b[31m": "", "c": "", "e": ""}, spec)
		if want := `unknown parameter: "b\n\x1b[31m"`; err == nil || err.Error() != want {
			t.Fatalf("ValidateParameters(several unknown) error = %v, want %s", err, want)
		}
	}
}

func TestParameterSpecToParameterDefsPreservesInputModes(t *testing.T) {
	defs := ParameterSpecToParameterDefs([]ParameterSpec{{
		Name:      "hash",
		Type:      "bytes",
		Required:  true,
		MaxLength: 64,
		InputModes: []InputModeSpec{
			{Name: "preimage", Label: "Preimage", Transform: "sha256", InputType: "string"},
			{Name: "hash", Label: "SHA256 Hash"},
		},
	}})

	if len(defs) != 1 || len(defs[0].InputModes) != 2 {
		t.Fatalf("defs = %#v, want two input modes", defs)
	}
	want := lsigprovider.InputMode{Name: "preimage", Label: "Preimage", Transform: "sha256", InputType: "string"}
	if defs[0].InputModes[0] != want {
		t.Fatalf("first input mode = %#v, want %#v", defs[0].InputModes[0], want)
	}
}

func TestValidateSpec(t *testing.T) {
	tests := []struct {
		name    string
		spec    *TemplateSpec
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid spec",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "addr", Type: "address"},
				},
				TemplateMode: "generated",
				TEAL:         "addr @addr\nreturn",
			},
			wantErr: false,
		},
		{
			name: "valid address list spec",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "recipients", Type: "address[]", Required: true, MinItems: 1, MaxItems: 30},
				},
				TemplateMode: "generated",
				TEAL:         "{{range @recipients}}\naddr {{.}}\n{{end}}\nreturn",
			},
			wantErr: false,
		},
		{
			name: "generic rejects base key type",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					TemplateType: "generic",
					BaseKeyType:  "aplane.falcon1024.v1",
					Publisher:    "test",
					Family:       "test",
					Version:      1,
					DisplayName:  "Test",
				},
				TemplateMode: "generated",
				TEAL:         "return",
			},
			wantErr: true,
			errMsg:  "base_key_type must not be set for generic templates",
		},
		{
			name: "missing family",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					Publisher:   "test",
					Version:     1,
					DisplayName: "Test",
				},
				TemplateMode: "generated",
				TEAL:         "return",
			},
			wantErr: true,
			errMsg:  "family is required",
		},
		{
			name: "invalid version",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					Publisher:   "test",
					Family:      "test",
					DisplayName: "Test",
				},
				TemplateMode: "generated",
				TEAL:         "return",
			},
			wantErr: true,
			errMsg:  "version must be >= 1",
		},
		{
			name: "invalid parameter type",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "foo", Type: "string"},
				},
				TemplateMode: "generated",
				TEAL:         "return",
			},
			wantErr: true,
			errMsg:  "invalid type",
		},
		{
			name: "invalid input mode transform",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{
						Name:      "hash",
						Type:      "bytes",
						Required:  true,
						MaxLength: 64,
						InputModes: []InputModeSpec{
							{Name: "preimage", Transform: "md5"},
						},
					},
				},
				TemplateMode: "generated",
				TEAL:         "return",
			},
			wantErr: true,
			errMsg:  "unsupported transform",
		},
		{
			name: "undefined variable in TEAL",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters:       []ParameterSpec{},
				TemplateMode:     "generated",
				TEAL:             "int @undefined_var\nreturn",
			},
			wantErr: true,
			errMsg:  "undefined parameters",
		},
		{
			name: "duplicate parameter name",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "addr", Type: "address"},
					{Name: "addr", Type: "uint64"},
				},
				TemplateMode: "generated",
				TEAL:         "addr @addr\nreturn",
			},
			wantErr: true,
			errMsg:  "duplicate parameter name",
		},
		{
			name: "future schema version rejected",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					SchemaVersion: 999,
					Publisher:     "test",
					Family:        "test",
					Version:       1,
					DisplayName:   "Test",
					MaxOpcodeCost: ptrUint64(20_000),
				},
				TemplateMode: "generated",
				TEAL:         "return",
			},
			wantErr: true,
			errMsg:  "newer than supported",
		},
		{
			name: "min/max only for uint64",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "addr", Type: "address", Min: ptrUint64(1)},
				},
				TemplateMode: "generated",
				TEAL:         "addr @addr\nreturn",
			},
			wantErr: true,
			errMsg:  "min/max constraints only valid for uint64",
		},
		{
			name: "min greater than max",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "val", Type: "uint64", Min: ptrUint64(100), Max: ptrUint64(50)},
				},
				TemplateMode: "generated",
				TEAL:         "int @val\nreturn",
			},
			wantErr: true,
			errMsg:  "min (100) cannot be greater than max (50)",
		},
		{
			name: "valid min/max constraints",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "val", Type: "uint64", Min: ptrUint64(1), Max: ptrUint64(100)},
				},
				TemplateMode: "generated",
				TEAL:         "int @val\nreturn",
			},
			wantErr: false,
		},
		{
			name: "valid schema v1 strict spec",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					SchemaVersion: 1,
					Publisher:     "test",
					Family:        "test",
					Version:       1,
					DisplayName:   "Test",
					MaxOpcodeCost: ptrUint64(20_000),
				},
				TemplateMode: TemplateModeStrict,
				Parameters: []ParameterSpec{
					{Name: "unlock_round", Type: "uint64", Required: true},
				},
				TemplateVariables: []tealtemplate.TemplateVariable{
					{
						Name:      "unlock_round",
						Source:    tealtemplate.SourceParameter,
						Parameter: "unlock_round",
						Type:      "uint64",
						Constant:  tealtemplate.ConstantInt,
					},
				},
				TEAL: "txn FirstValid\n$unlock_round\n>=\nassert",
			},
			wantErr: false,
		},
		{
			name: "omitted opcode ceiling uses default",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					SchemaVersion: 1,
					Publisher:     "test",
					Family:        "missing-opcode-ceiling",
					Version:       1,
					DisplayName:   "Missing Opcode Ceiling",
				},
				TemplateMode: TemplateModeGenerated,
				TEAL:         "int 1\nreturn",
			},
			wantErr: false,
		},
		{
			name: "explicit zero opcode ceiling",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					SchemaVersion: 1,
					Publisher:     "test",
					Family:        "zero-opcode-ceiling",
					Version:       1,
					DisplayName:   "Zero Opcode Ceiling",
					MaxOpcodeCost: ptrUint64(0),
				},
				TemplateMode: TemplateModeGenerated,
				TEAL:         "int 1\nreturn",
			},
			wantErr: true,
			errMsg:  "max_opcode_cost must be greater than zero",
		},
		{
			name: "schema v1 strict rejects legacy scalar substitution",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					SchemaVersion: 1,
					Publisher:     "test",
					Family:        "test",
					Version:       1,
					DisplayName:   "Test",
				},
				TemplateMode: TemplateModeStrict,
				Parameters: []ParameterSpec{
					{Name: "unlock_round", Type: "uint64", Required: true},
				},
				TemplateVariables: []tealtemplate.TemplateVariable{
					{
						Name:      "unlock_round",
						Source:    tealtemplate.SourceParameter,
						Parameter: "unlock_round",
						Type:      "uint64",
						Constant:  tealtemplate.ConstantInt,
					},
				},
				TEAL: "int @unlock_round",
			},
			wantErr: true,
			errMsg:  "@variable substitution",
		},
		{
			name: "schema v1 strict validates variable parameter mapping",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					SchemaVersion: 1,
					Publisher:     "test",
					Family:        "test",
					Version:       1,
					DisplayName:   "Test",
				},
				TemplateMode: TemplateModeStrict,
				Parameters: []ParameterSpec{
					{Name: "unlock_round", Type: "uint64", Required: true},
				},
				TemplateVariables: []tealtemplate.TemplateVariable{
					{
						Name:      "unlock_round",
						Source:    tealtemplate.SourceParameter,
						Parameter: "missing",
						Type:      "uint64",
						Constant:  tealtemplate.ConstantInt,
					},
				},
				TEAL: "$unlock_round",
			},
			wantErr: true,
			errMsg:  "unknown parameter",
		},
		{
			name: "schema v1 generated rejects unsupported template syntax",
			spec: &TemplateSpec{
				BaseTemplateSpec: templatespec.BaseTemplateSpec{
					SchemaVersion: 1,
					Publisher:     "test",
					Family:        "test",
					Version:       1,
					DisplayName:   "Test",
				},
				TemplateMode: TemplateModeGenerated,
				Parameters: []ParameterSpec{
					{Name: "recipients", Type: "address[]", Required: true},
				},
				TEAL: "{{len @recipients}}",
			},
			wantErr: true,
			errMsg:  "unsupported",
		},
		{
			name: "invalid default value",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "val", Type: "uint64", Default: "notanumber"},
				},
				TemplateMode: "generated",
				TEAL:         "int @val\nreturn",
			},
			wantErr: true,
			errMsg:  "invalid default",
		},
		{
			name: "default violates min constraint",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				Parameters: []ParameterSpec{
					{Name: "val", Type: "uint64", Min: ptrUint64(10), Default: "5"},
				},
				TemplateMode: "generated",
				TEAL:         "int @val\nreturn",
			},
			wantErr: true,
			errMsg:  "invalid default",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSpec(tc.spec)
			if tc.wantErr {
				if err == nil {
					t.Error("expected error, got nil")
					return
				}
				if tc.errMsg != "" && !strings.Contains(err.Error(), tc.errMsg) {
					t.Errorf("expected error containing %q, got %q", tc.errMsg, err.Error())
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestYAMLTemplateInterface(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: templatespec.BaseTemplateSpec{
			Publisher:    "test",
			Family:       "test",
			Version:      1,
			DisplayName:  "Test Template",
			Description:  "A test template",
			DisplayColor: "32",
		},
		Parameters: []ParameterSpec{
			{
				Name:        "recipient",
				Label:       "Recipient",
				Description: "The recipient address",
				Type:        "address",
				Required:    true,
			},
			{
				Name:        "amount",
				Label:       "Amount",
				Description: "The amount",
				Type:        "uint64",
				Required:    true,
			},
		},
		TemplateMode: "generated",
		TEAL:         "addr @recipient\nint @amount\nreturn",
	}

	tmpl := NewYAMLTemplate(spec)

	// Test identity methods
	if tmpl.KeyType() != "test.test.v1" {
		t.Errorf("expected KeyType test.test.v1, got %s", tmpl.KeyType())
	}
	if tmpl.RoutingFamily() != "test" {
		t.Errorf("expected Family test, got %s", tmpl.RoutingFamily())
	}
	if tmpl.Version() != 1 {
		t.Errorf("expected Version 1, got %d", tmpl.Version())
	}

	// Test display methods
	if tmpl.DisplayName() != "Test Template" {
		t.Errorf("expected DisplayName 'Test Template', got %s", tmpl.DisplayName())
	}
	if tmpl.Description() != "A test template" {
		t.Errorf("expected Description 'A test template', got %s", tmpl.Description())
	}
	if tmpl.DisplayColor() != "32" {
		t.Errorf("expected DisplayColor 32, got %s", tmpl.DisplayColor())
	}

	// Test Parameters
	params := tmpl.CreationParams()
	if len(params) != 2 {
		t.Errorf("expected 2 parameters, got %d", len(params))
	}

	// Test RuntimeArgs (should be nil)
	if args := tmpl.RuntimeArgs(); args != nil {
		t.Errorf("expected RuntimeArgs nil, got %v", args)
	}
}

func TestYAMLTemplateGenerateTEAL(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		Parameters: []ParameterSpec{
			{Name: "recipient", Type: "address", Required: true},
			{Name: "unlock_round", Type: "uint64", Required: true},
		},
		TemplateMode: "generated",
		TEAL:         "addr @recipient\nint @unlock_round\nreturn",
	}

	tmpl := NewYAMLTemplate(spec)

	// Test successful generation
	params := map[string]string{
		"recipient":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
		"unlock_round": "12345",
	}

	teal, err := tmpl.GenerateTEAL(params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Auto-salt leaves template TEAL untouched; the v13 assembler owns the salt.
	expected := "addr AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ\nint 12345\nreturn"
	if teal != expected {
		t.Errorf("expected:\n%s\ngot:\n%s", expected, teal)
	}

	// Test missing required parameter
	_, err = tmpl.GenerateTEAL(map[string]string{"recipient": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"})
	if err == nil {
		t.Error("expected error for missing required parameter")
	}

	// TEAL would compile "int 012345" as octal 5349, not the 12345 the key shows.
	_, err = tmpl.GenerateTEAL(map[string]string{
		"recipient":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
		"unlock_round": "012345",
	})
	if err == nil || !strings.Contains(err.Error(), "octal") {
		t.Errorf("GenerateTEAL(unlock_round=012345) error = %v, want a leading-zero refusal", err)
	}
}

func TestYAMLTemplateGenerateTEALOmittedDerivationIsUnsalted(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBaseWithoutDerivationVersion(),
		Parameters: []ParameterSpec{
			{Name: "recipient", Type: "address", Required: true},
			{Name: "unlock_round", Type: "uint64", Required: true},
		},
		TemplateMode: "generated",
		TEAL:         "addr @recipient\nint @unlock_round\nreturn",
	}

	tmpl := NewYAMLTemplate(spec)
	teal, err := tmpl.GenerateTEAL(map[string]string{
		"recipient":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ",
		"unlock_round": "12345",
	})
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}

	expected := "addr AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ\nint 12345\nreturn"
	if teal != expected {
		t.Errorf("expected:\n%s\ngot:\n%s", expected, teal)
	}
}

// Retired derivation contracts must not be resurrectable by a hand-authored
// template: ValidateBase rejects every version but the TEAL v13 auto-salt one,
// and GenerateTEAL refuses an unvalidated spec with one before rendering.
func TestYAMLTemplateRejectsRetiredDerivationVersions(t *testing.T) {
	for _, version := range []int{1, 2, 4} {
		spec := &TemplateSpec{
			BaseTemplateSpec: testBaseWithDerivationVersion(version),
			TemplateMode:     "generated",
			TEAL:             "int 1\nreturn",
		}
		want := fmt.Sprintf("derivation_version %d is not supported", version)
		if err := ValidateSpec(spec); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ValidateSpec(derivation_version %d) error = %v, want %q", version, err, want)
		}
		if teal, err := NewYAMLTemplate(spec).GenerateTEAL(nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("GenerateTEAL(derivation_version %d) = %q, %v; want %q", version, teal, err, want)
		}
	}
}

func TestYAMLTemplateGenerateTEALStrict(t *testing.T) {
	derivationVersion := templatespec.DerivationVersionAlgodAutoSalt
	spec := &TemplateSpec{
		BaseTemplateSpec: templatespec.BaseTemplateSpec{
			SchemaVersion:     1,
			DerivationVersion: &derivationVersion,
			Publisher:         "test",
			Family:            "strict",
			Version:           1,
			DisplayName:       "Strict",
		},
		TemplateMode: TemplateModeStrict,
		Parameters: []ParameterSpec{
			{Name: "unlock_round", Type: "uint64", Required: true},
			{Name: "hash", Type: "bytes", Required: true, MaxLength: 4},
		},
		TemplateVariables: []tealtemplate.TemplateVariable{
			{
				Name:      "unlock_round",
				Source:    tealtemplate.SourceParameter,
				Parameter: "unlock_round",
				Type:      "uint64",
				Constant:  tealtemplate.ConstantInt,
			},
			{
				Name:      "hash",
				Source:    tealtemplate.SourceParameter,
				Parameter: "hash",
				Type:      "bytes",
				Constant:  tealtemplate.ConstantByte,
			},
		},
		TEAL: `#pragma version 10
txn FirstValid
$unlock_round
>=
assert
arg 0
sha256
$hash
==
assert`,
	}

	tmpl := NewYAMLTemplate(spec)
	teal, err := tmpl.GenerateTEAL(map[string]string{
		"unlock_round": "42",
		"hash":         "0XABCD",
	})
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}

	want := `#pragma version 10
intcblock 42
bytecblock 0xabcd

txn FirstValid
intc_0
>=
assert
arg 0
sha256
bytec_0
==
assert`
	if teal != want {
		t.Fatalf("GenerateTEAL() =\n%s\nwant\n%s", teal, want)
	}
}

func TestYAMLTemplateCompileWithSaltOmittedDerivationUsesUnmodifiedBytecode(t *testing.T) {
	tmpl := NewYAMLTemplate(&TemplateSpec{
		BaseTemplateSpec: testBaseWithoutDerivationVersion(),
		TemplateMode:     "generated",
		TEAL: `#pragma version 10
int 1
return`,
	})
	compiled := unsaltedOffCurveBytecodeForTest(t)
	client, err := algod.MakeClientWithTransport("http://mock-algod", "", nil, compileMockTransport{bytecode: compiled})
	if err != nil {
		t.Fatalf("MakeClientWithTransport() error = %v", err)
	}

	want, err := lsigsalt.UseUnmodifiedOffCurve(compiled)
	if err != nil {
		t.Fatalf("UseUnmodifiedOffCurve() error = %v", err)
	}
	got, err := tmpl.CompileWithSalt(context.Background(), nil, client)
	if err != nil {
		t.Fatalf("CompileWithSalt() error = %v", err)
	}
	if got.Address != want.Address || !bytes.Equal(got.Bytecode, want.Bytecode) {
		t.Fatalf("CompileWithSalt() = %+v, want %+v", got, want)
	}
}

// Creating an account refuses a compiled program whose address is on the curve,
// whether the template is unsalted or auto-salted, even when the compiler
// reports that address.
func TestYAMLTemplateCompileWithSaltRefusesOnCurveCompileReply(t *testing.T) {
	for _, test := range []struct {
		name    string
		base    templatespec.BaseTemplateSpec
		version byte
	}{
		{name: "unsalted", base: testBaseWithoutDerivationVersion(), version: 10},
		{name: "auto-salt", base: testBaseWithDerivationVersion(templatespec.DerivationVersionAlgodAutoSalt), version: 13},
	} {
		t.Run(test.name, func(t *testing.T) {
			tmpl := NewYAMLTemplate(&TemplateSpec{
				BaseTemplateSpec: test.base,
				TemplateMode:     "generated",
				TEAL:             fmt.Sprintf("#pragma version %d\nint 1\nreturn", test.version),
			})
			program, address := lsigsalttest.OnCurve(t, []byte{test.version, 0x81, 0}, 2)
			client, err := algod.MakeClientWithTransport("http://mock-algod", "", nil, compileMockTransport{bytecode: program, hash: address.String()})
			if err != nil {
				t.Fatalf("MakeClientWithTransport() error = %v", err)
			}
			if _, err := tmpl.CompileWithSalt(context.Background(), nil, client); !errors.Is(err, lsigsalt.ErrUnsaltedAddressOnCurve) {
				t.Fatalf("CompileWithSalt() error = %v, want %v", err, lsigsalt.ErrUnsaltedAddressOnCurve)
			}
		})
	}
}

func TestYAMLTemplateCompileWithAlgodV13AutoSalt(t *testing.T) {
	tmpl := NewYAMLTemplate(&TemplateSpec{
		BaseTemplateSpec: testBaseWithDerivationVersion(templatespec.DerivationVersionAlgodAutoSalt),
		TemplateMode:     "generated",
		TEAL: `#pragma version 13
int 1
return`,
	})
	compiled := unsaltedOffCurveBytecodeForVersion(t, 13)
	want, err := lsigsalt.UseUnmodifiedOffCurve(compiled)
	if err != nil {
		t.Fatalf("UseUnmodifiedOffCurve() error = %v", err)
	}
	client, err := algod.MakeClientWithTransport("http://mock-algod", "", nil, compileMockTransport{
		bytecode: compiled,
		hash:     want.Address.String(),
	})
	if err != nil {
		t.Fatalf("MakeClientWithTransport() error = %v", err)
	}
	got, err := tmpl.CompileWithSalt(context.Background(), nil, client)
	if err != nil {
		t.Fatalf("CompileWithSalt() error = %v", err)
	}
	if !got.CompilerAutoSalted || got.Address != want.Address || !bytes.Equal(got.Bytecode, compiled) {
		t.Fatalf("CompileWithSalt() = %+v, want compiler-owned bytes/address", got)
	}
	generated, err := tmpl.GenerateTEAL(nil)
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}
	if strings.Contains(generated, "Salt byte") || strings.Contains(generated, "bytecblock 0x00") {
		t.Fatalf("auto-salted source contains APlane salt anchor:\n%s", generated)
	}
}

func TestYAMLTemplateGenerateTEALWithAddressList(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		Parameters: []ParameterSpec{
			{Name: "recipients", Type: "address[]", Required: true, MinItems: 1, MaxItems: 3},
		},
		TemplateMode: "generated",
		TEAL:         "{{range @recipients}}\naddr {{.}}\n{{end}}\nreturn",
	}

	tmpl := NewYAMLTemplate(spec)

	params := map[string]string{
		"recipients": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ, AEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEA5RCDXMI",
	}

	teal, err := tmpl.GenerateTEAL(params)
	if err != nil {
		t.Fatalf("GenerateTEAL() error = %v", err)
	}

	if !strings.Contains(teal, "addr AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ") {
		t.Fatalf("GenerateTEAL() missing first recipient:\n%s", teal)
	}
	if !strings.Contains(teal, "addr AEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEA5RCDXMI") {
		t.Fatalf("GenerateTEAL() missing second recipient:\n%s", teal)
	}
}

func TestPrepareKeystoreTemplateRegistrationRejectsStateKeyTypeMismatch(t *testing.T) {
	data := []byte(`
schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: from-yaml
version: 1
display_name: "From YAML"
valid_rekey_target: false
max_opcode_cost: 20000
parameters: []
runtime_args: []
teal: |
  #pragma version 8
  int 1
  return
`)
	if _, err := PrepareKeystoreTemplateRegistration("test.from-state.v1", data); err == nil || !strings.Contains(err.Error(), `does not match state key type`) {
		t.Fatalf("PrepareKeystoreTemplateRegistration() error = %v, want state key type mismatch", err)
	}
}

func TestParseTemplateSpecRejectsSaltStyle(t *testing.T) {
	data := []byte(`
schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: salt-style
version: 1
display_name: "Salt Style"
valid_rekey_target: false
salt_style: pushbytes
teal: |
  int 1
  return
`)
	_, err := ParseTemplateSpec(data)
	if err == nil {
		t.Fatal("ParseTemplateSpec() error = nil, want salt_style rejection")
	}
	if !strings.Contains(err.Error(), "salt_style is not supported") {
		t.Fatalf("ParseTemplateSpec() error = %v, want salt_style rejection", err)
	}
}

func TestTemplateLibraryGenericTemplates(t *testing.T) {
	for _, name := range []string{
		"aplane.htlc.v1.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "library", "templates", name))
			if err != nil {
				t.Fatalf("failed to read template library file: %v", err)
			}

			spec, err := ParseTemplateSpec(data)
			if err != nil {
				t.Fatalf("template library file has invalid YAML: %v", err)
			}
			if err := ValidateSpec(spec); err != nil {
				t.Fatalf("template library file fails validation: %v", err)
			}
			tmpl := NewYAMLTemplate(spec)
			switch name {
			case "aplane.htlc.v1.yaml":
				const destination = "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI"
				params := map[string]string{
					"hash":           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
					"recipient":      destination,
					"refund_address": destination,
					"timeout_round":  "12345",
				}
				teal, err := tmpl.GenerateTEAL(params)
				if err != nil {
					t.Fatalf("GenerateTEAL() error = %v", err)
				}
				for _, want := range []string{
					"txn Fee\nint 10000\n<=\nassert",
					"txn TypeEnum\nint pay\n==\nassert",
					"txn LastValid\nint 12345\n<\nassert",
					"addr " + destination + "\n==\nassert\n\nint 1\nreturn",
					"txn CloseRemainderTo\nglobal ZeroAddress\n!=\nassert",
				} {
					if !strings.Contains(teal, want) {
						t.Fatalf("htlc TEAL missing %q:\n%s", want, teal)
					}
				}
				// Each path must close the account, or anyone could burn the
				// balance in fees with repeated partial payments.
				if strings.Count(teal, "txn CloseRemainderTo\naddr ") != 2 {
					t.Fatalf("htlc TEAL must require close-out on both paths:\n%s", teal)
				}
				if strings.Contains(teal, "axfer") || strings.Contains(teal, "txn XferAsset") {
					t.Fatalf("htlc TEAL must stay ALGO-only:\n%s", teal)
				}
				assertCompileWithSaltOffCurve(t, tmpl, params)
			}
		})
	}
}

// A zero destination would make the close-out check pass with no close-out, so
// each path could repeat and burn the balance in fees.
func TestHTLCRejectsZeroDestinations(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "library", "templates", "aplane.htlc.v1.yaml"))
	if err != nil {
		t.Fatalf("failed to read template library file: %v", err)
	}
	spec, err := ParseTemplateSpec(data)
	if err != nil {
		t.Fatalf("template library file has invalid YAML: %v", err)
	}
	const zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ"
	valid := map[string]string{
		"hash":           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"recipient":      "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI",
		"refund_address": "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM",
		"timeout_round":  "12345",
	}
	if err := ValidateParameters(valid, spec); err != nil {
		t.Fatalf("valid params rejected: %v", err)
	}
	for _, name := range []string{"recipient", "refund_address"} {
		t.Run(name, func(t *testing.T) {
			params := maps.Clone(valid)
			params[name] = zero
			err := ValidateParameters(params, spec)
			if err == nil || !strings.Contains(err.Error(), "invalid "+name) ||
				!strings.Contains(err.Error(), "zero address") {
				t.Fatalf("ValidateParameters() error = %v, want a zero address rejection of %s", err, name)
			}
		})
	}
	for _, param := range spec.Parameters {
		if param.Type != "address" {
			continue
		}
		if !param.NonZero {
			t.Errorf("parameter %s must be nonzero", param.Name)
		}
		if param.Example == zero {
			t.Errorf("parameter %s must not offer the zero address as its example", param.Name)
		}
	}
}

func TestNonZeroConstraintOnlyAppliesToAddresses(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "library", "templates", "aplane.htlc.v1.yaml"))
	if err != nil {
		t.Fatalf("failed to read template library file: %v", err)
	}
	spec, err := ParseTemplateSpec(data)
	if err != nil {
		t.Fatalf("template library file has invalid YAML: %v", err)
	}
	for i := range spec.Parameters {
		if spec.Parameters[i].NonZero {
			spec.Parameters[i].Type = "uint64"
			break
		}
	}
	err = ValidateSpec(spec)
	if err == nil || !strings.Contains(err.Error(), "nonzero is only valid for address type") {
		t.Fatalf("ValidateSpec() error = %v, want a nonzero type rejection", err)
	}
}

// A generated template puts a uint64 into its TEAL as written, and TEAL reads a
// leading 0 as octal, so generation and template install refuse one. Load does
// not: a store never refuses a template it installed.
func TestUint64LeadingZeroIsRefusedOnAdmissionOnly(t *testing.T) {
	defs := []lsigprovider.ParameterDef{{Name: "unlock_round", Type: "uint64", Required: true}}
	for _, value := range []string{"050000000", "00", "09"} {
		err := ValidateParameterValues(map[string]string{"unlock_round": value}, defs)
		if err == nil || !strings.Contains(err.Error(), "must not start with 0") {
			t.Errorf("ValidateParameterValues(unlock_round=%s) error = %v, want a leading-zero refusal", value, err)
		}
	}
	for _, value := range []string{"0", "50000000"} {
		if err := ValidateParameterValues(map[string]string{"unlock_round": value}, defs); err != nil {
			t.Errorf("ValidateParameterValues(unlock_round=%s) error = %v", value, err)
		}
	}

	data := []byte(`schema_version: 1
derivation_version: 3
template_mode: generated
publisher: test
family: leading-zero-default
version: 1
display_name: "Leading Zero Default"
valid_rekey_target: false
max_opcode_cost: 20000
parameters:
  - name: unlock_round
    type: uint64
    default: "010"
teal: |
  txn FirstValid
  int @unlock_round
  >=
`)
	spec, err := ParseTemplateSpec(data)
	if err != nil {
		t.Fatalf("ParseTemplateSpec() error = %v", err)
	}
	if err := ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec() error = %v, want none: the default is an admission check", err)
	}
	if _, err := PrepareKeystoreTemplateRegistration("test.leading-zero-default.v1", data); err != nil {
		t.Fatalf("PrepareKeystoreTemplateRegistration() error = %v, want none: a stored template still loads", err)
	}
	if err := ValidateSpecAdmission(spec); err == nil || !strings.Contains(err.Error(), "parameter unlock_round: invalid default") {
		t.Fatalf("ValidateSpecAdmission() error = %v, want the default refused", err)
	}
	if _, err := NewYAMLTemplate(spec).GenerateTEAL(map[string]string{}); err == nil || !strings.Contains(err.Error(), "must not start with 0") {
		t.Fatalf("GenerateTEAL() with the default error = %v, want a leading-zero refusal", err)
	}
}

// The HTLC's program takes only a 32-byte preimage, and its runtime argument
// says so, so the signer refuses another length before building anything.
func TestHTLCPreimageIsExactly32Bytes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "library", "templates", "aplane.htlc.v1.yaml"))
	if err != nil {
		t.Fatalf("failed to read template: %v", err)
	}
	spec, err := ParseTemplateSpec(data)
	if err != nil {
		t.Fatalf("ParseTemplateSpec() error = %v", err)
	}
	if !strings.Contains(spec.TEAL, "arg 0\ndup\nlen\nint 32\n==\nassert\n") {
		t.Fatalf("HTLC program does not check the preimage length:\n%s", spec.TEAL)
	}
	tmpl := NewYAMLTemplate(spec)

	args := tmpl.RuntimeArgs()
	if len(args) != 1 || args[0].ByteLength != 32 || args[0].MaxSize != 0 {
		t.Fatalf("RuntimeArgs() = %+v, want one 32-byte arg", args)
	}
	if _, err := lsigprovider.ValidateAndOrderArgs(args, map[string][]byte{"preimage": make([]byte, 32)}); err != nil {
		t.Errorf("32-byte preimage rejected: %v", err)
	}
	for _, size := range []int{1, 31, 33, 64} {
		_, err := lsigprovider.ValidateAndOrderArgs(args, map[string][]byte{"preimage": make([]byte, size)})
		if want := fmt.Sprintf("expected 32 bytes, got %d", size); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d-byte preimage error = %v, want %q", size, err, want)
		}
	}
}

func assertCompileWithSaltOffCurve(t *testing.T, tmpl *YAMLTemplate, params map[string]string) {
	t.Helper()

	var compiled []byte
	if tmpl.spec.DerivationVersion == nil {
		compiled = unsaltedOffCurveBytecodeForTest(t)
	} else {
		switch *tmpl.spec.DerivationVersion {
		case templatespec.DerivationVersionAlgodAutoSalt:
			compiled = unsaltedOffCurveBytecodeForVersion(t, 13)
		default:
			t.Fatalf("unsupported derivation version %d", *tmpl.spec.DerivationVersion)
		}
	}
	transport := compileMockTransport{bytecode: compiled}
	if tmpl.spec.DerivationVersion != nil && *tmpl.spec.DerivationVersion == templatespec.DerivationVersionAlgodAutoSalt {
		result, err := lsigsalt.UseUnmodifiedOffCurve(compiled)
		if err != nil {
			t.Fatalf("UseUnmodifiedOffCurve() error = %v", err)
		}
		transport.hash = result.Address.String()
	}
	client, err := algod.MakeClientWithTransport("http://mock-algod", "", nil, transport)
	if err != nil {
		t.Fatalf("MakeClientWithTransport() error = %v", err)
	}
	result, err := tmpl.CompileWithSalt(context.Background(), params, client)
	if err != nil {
		t.Fatalf("CompileWithSalt() error = %v", err)
	}
	if lsigsalt.IsOnCurve(result.Address) {
		t.Fatalf("CompileWithSalt() returned on-curve address %s", result.Address.String())
	}
}

func unsaltedOffCurveBytecodeForTest(t *testing.T) []byte {
	return unsaltedOffCurveBytecodeForVersion(t, 10)
}

func unsaltedOffCurveBytecodeForVersion(t *testing.T, version byte) []byte {
	t.Helper()
	return lsigsalttest.OffCurve(t, []byte{version, 0x81, 0x00}, 2).Bytecode
}

func TestDefaultDisplayColor(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		TemplateMode:     "generated",
		TEAL:             "return",
		// DisplayColor not set in testBase()
	}

	tmpl := NewYAMLTemplate(spec)

	if tmpl.DisplayColor() != "35" {
		t.Errorf("expected default color '35', got %q", tmpl.DisplayColor())
	}
}

func TestValidateSpecRejectsNonRelocatableTEAL(t *testing.T) {
	tests := []struct {
		name string
		teal string
	}{
		{
			name: "bytecblock",
			teal: "bytecblock 0xabcd\nbytec 0\nreturn",
		},
		{
			name: "intcblock",
			teal: "intcblock 1 2\nintc 0\nreturn",
		},
		{
			name: "bytec numeric reference",
			teal: "bytec 0\nreturn",
		},
		{
			name: "intc numeric reference",
			teal: "intc 0\nreturn",
		},
		{
			name: "bytec shorthand",
			teal: "bytec_0\nreturn",
		},
		{
			name: "intc shorthand",
			teal: "intc_1\nreturn",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec := &TemplateSpec{
				BaseTemplateSpec: testBase(),
				TemplateMode:     "generated",
				TEAL:             tc.teal,
			}
			err := ValidateSpec(spec)
			if err == nil {
				t.Fatal("ValidateSpec() error = nil, want relocatable TEAL error")
			}
			if !strings.Contains(err.Error(), "template TEAL must be relocatable") {
				t.Fatalf("ValidateSpec() error = %v, want relocatable TEAL error", err)
			}
		})
	}
}

func TestValidateSpecRelocatableTEALAllowsCommentsAndSymbolicVariables(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		Parameters: []ParameterSpec{
			{Name: "hash", Type: "bytes", Required: true, MaxLength: 32},
		},
		TemplateMode: "generated",
		TEAL: `// bytecblock 0xabcd is ignored in comments
arg 0 // bytec 0 in an inline comment is ignored
sha256
byte @hash
==
return`,
	}
	if err := ValidateSpec(spec); err != nil {
		t.Fatalf("ValidateSpec() error = %v, want nil", err)
	}
}

func TestValidateUint64Constraints(t *testing.T) {
	min10 := uint64(10)
	max100 := uint64(100)

	tests := []struct {
		name    string
		value   string
		min     *uint64
		max     *uint64
		wantErr bool
	}{
		{"within range", "50", &min10, &max100, false},
		{"at min", "10", &min10, &max100, false},
		{"at max", "100", &min10, &max100, false},
		{"below min", "5", &min10, nil, true},
		{"above max", "150", nil, &max100, true},
		{"no constraints", "999", nil, nil, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateUint64Constraints(tc.value, tc.min, tc.max)
			if tc.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestParametersWithConstraints(t *testing.T) {
	min1 := uint64(1)
	max1000 := uint64(1000)
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		Parameters: []ParameterSpec{
			{
				Name:        "amount",
				Label:       "Amount",
				Type:        "uint64",
				Required:    true,
				Min:         &min1,
				Max:         &max1000,
				Example:     "500",
				Placeholder: "Enter amount",
				Default:     "100",
			},
		},
		TemplateMode: "generated",
		TEAL:         "int @amount\nreturn",
	}

	tmpl := NewYAMLTemplate(spec)
	params := tmpl.CreationParams()

	if len(params) != 1 {
		t.Fatalf("expected 1 parameter, got %d", len(params))
	}

	p := params[0]
	if p.Example != "500" {
		t.Errorf("expected Example '500', got %q", p.Example)
	}
	if p.Placeholder != "Enter amount" {
		t.Errorf("expected Placeholder 'Enter amount', got %q", p.Placeholder)
	}
	if p.Min == nil || *p.Min != 1 {
		t.Error("expected Min to be 1")
	}
	if p.Max == nil || *p.Max != 1000 {
		t.Error("expected Max to be 1000")
	}
	if p.Default != "100" {
		t.Errorf("expected Default '100', got %q", p.Default)
	}
}

func TestValidateParametersWithMinMax(t *testing.T) {
	min10 := uint64(10)
	max100 := uint64(100)
	spec := &TemplateSpec{
		Parameters: []ParameterSpec{
			{Name: "val", Type: "uint64", Required: true, Min: &min10, Max: &max100},
		},
	}

	// Valid value
	err := ValidateParameters(map[string]string{"val": "50"}, spec)
	if err != nil {
		t.Errorf("unexpected error for valid value: %v", err)
	}

	// Below min
	err = ValidateParameters(map[string]string{"val": "5"}, spec)
	if err == nil {
		t.Error("expected error for value below min")
	}

	// Above max
	err = ValidateParameters(map[string]string{"val": "150"}, spec)
	if err == nil {
		t.Error("expected error for value above max")
	}
}

// ptrUint64 returns a pointer to a uint64 value (helper for tests)
func ptrUint64(v uint64) *uint64 {
	return &v
}

func TestRuntimeArgs(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		TemplateMode:     "generated",
		TEAL:             "return",
		RuntimeArgs: []RuntimeArgSpec{
			{
				Name:        "preimage",
				Label:       "Preimage",
				Description: "The secret",
				Type:        "bytes",
				Required:    true,
				ByteLength:  32,
			},
		},
	}

	tmpl := NewYAMLTemplate(spec)
	args := tmpl.RuntimeArgs()

	if len(args) != 1 {
		t.Fatalf("expected 1 runtime arg, got %d", len(args))
	}

	arg := args[0]
	if arg.Name != "preimage" {
		t.Errorf("expected name 'preimage', got %q", arg.Name)
	}
	if arg.Label != "Preimage" {
		t.Errorf("expected label 'Preimage', got %q", arg.Label)
	}
	if arg.Type != "bytes" {
		t.Errorf("expected type 'bytes', got %q", arg.Type)
	}
	if !arg.Required {
		t.Error("expected Required true, got false")
	}
	if arg.ByteLength != 32 {
		t.Errorf("expected ByteLength 32, got %d", arg.ByteLength)
	}
}

func TestBuildArgsValidation(t *testing.T) {
	spec := &TemplateSpec{
		BaseTemplateSpec: testBase(),
		TemplateMode:     "generated",
		TEAL:             "return",
		RuntimeArgs: []RuntimeArgSpec{
			{Name: "preimage", Type: "bytes", Required: true, ByteLength: 4},
			{Name: "optional", Type: "bytes"},
		},
	}
	tmpl := NewYAMLTemplate(spec)

	t.Run("valid args", func(t *testing.T) {
		args, err := tmpl.BuildArgs(nil, map[string][]byte{
			"preimage": {0xde, 0xad, 0xbe, 0xef},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(args) != 1 {
			t.Errorf("expected 1 arg, got %d", len(args))
		}
	})

	t.Run("missing required arg", func(t *testing.T) {
		_, err := tmpl.BuildArgs(nil, map[string][]byte{})
		if err == nil || !strings.Contains(err.Error(), "missing required arg") {
			t.Errorf("expected missing required arg error, got: %v", err)
		}
	})

	t.Run("wrong byte length", func(t *testing.T) {
		_, err := tmpl.BuildArgs(nil, map[string][]byte{
			"preimage": {0xde, 0xad}, // 2 bytes, expected 4
		})
		if err == nil || !strings.Contains(err.Error(), "expected 4 bytes, got 2") {
			t.Errorf("expected byte length error, got: %v", err)
		}
	})

	t.Run("unknown arg rejected", func(t *testing.T) {
		_, err := tmpl.BuildArgs(nil, map[string][]byte{
			"preimage": {0xde, 0xad, 0xbe, 0xef},
			"typo":     {0x01},
		})
		if err == nil || !strings.Contains(err.Error(), "unknown arg") {
			t.Errorf("expected unknown arg error, got: %v", err)
		}
	})
}

func TestRuntimeArgsValidation(t *testing.T) {
	tests := []struct {
		name    string
		spec    *TemplateSpec
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid runtime arg",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				TemplateMode:     "generated",
				TEAL:             "return",
				RuntimeArgs: []RuntimeArgSpec{
					{Name: "preimage", Type: "bytes"},
				},
			},
			wantErr: false,
		},
		{
			name: "empty runtime arg name",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				TemplateMode:     "generated",
				TEAL:             "return",
				RuntimeArgs: []RuntimeArgSpec{
					{Name: "", Type: "bytes"},
				},
			},
			wantErr: true,
			errMsg:  "runtime_arg name is required",
		},
		{
			name: "duplicate runtime arg name",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				TemplateMode:     "generated",
				TEAL:             "return",
				RuntimeArgs: []RuntimeArgSpec{
					{Name: "preimage", Type: "bytes"},
					{Name: "preimage", Type: "string"},
				},
			},
			wantErr: true,
			errMsg:  "duplicate runtime_arg name",
		},
		{
			name: "invalid runtime arg type",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				TemplateMode:     "generated",
				TEAL:             "return",
				RuntimeArgs: []RuntimeArgSpec{
					{Name: "arg", Type: "invalid"},
				},
			},
			wantErr: true,
			errMsg:  "invalid type",
		},
		{
			name: "string type is valid",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				TemplateMode:     "generated",
				TEAL:             "return",
				RuntimeArgs: []RuntimeArgSpec{
					{Name: "password", Type: "string"},
				},
			},
			wantErr: false,
		},
		{
			name: "uint64 type is valid",
			spec: &TemplateSpec{
				BaseTemplateSpec: testBase(),
				TemplateMode:     "generated",
				TEAL:             "return",
				RuntimeArgs: []RuntimeArgSpec{
					{Name: "nonce", Type: "uint64"},
				},
			},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSpec(tc.spec)
			if tc.wantErr {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tc.errMsg)
				} else if !strings.Contains(err.Error(), tc.errMsg) {
					t.Errorf("expected error containing %q, got %q", tc.errMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}

func TestValidateDefaultValueMatchesRuntimeByteLength(t *testing.T) {
	// A bytes param with unset MaxLength gets a 64-hex-char (32-byte) default
	// at runtime; spec-time default validation must enforce the same length
	// instead of silently accepting a default that fails at use time.
	short := ParameterSpec{Name: "k", Type: "bytes", Default: "00"}
	if err := validateDefaultValue(short); err == nil {
		t.Fatal("1-byte default with unset MaxLength must fail spec validation (runtime enforces 32 bytes)")
	}

	ok := ParameterSpec{Name: "k", Type: "bytes", Default: strings.Repeat("ab", 32)}
	if err := validateDefaultValue(ok); err != nil {
		t.Fatalf("32-byte default should pass: %v", err)
	}

	explicit := ParameterSpec{Name: "k", Type: "bytes", MaxLength: 8, Default: "00112233"}
	if err := validateDefaultValue(explicit); err != nil {
		t.Fatalf("explicit MaxLength default should pass: %v", err)
	}
}

// RequireStringScalars lets a named field hold a whole number as well as text,
// and says so when the field holds anything else YAML typed: a fraction, an
// exponent, a number too large for YAML to read as an integer, a boolean or a
// null. Any other field still must be text, and a named field's nested values
// are not excused.
func TestRequireStringScalarsNamesAnIntegerField(t *testing.T) {
	type document struct {
		Name  string   `yaml:"name"`
		Limit *string  `yaml:"limit"`
		Other *string  `yaml:"other"`
		Items []string `yaml:"items"`
	}
	decode := func(body string) (document, error) {
		var out document
		err := DecodeStrictYAML([]byte(body), &out, RequireStringScalars("limit"))
		return out, err
	}
	for _, test := range []struct {
		line, want string
	}{
		{"limit: 20000", "20000"},
		{"limit: \"20000\"", "20000"},
		{"limit: '010'", "010"},
		{"limit: 0", "0"},
		// YAML reads these as integers, so they pass as the text written: what
		// the text means is the field's reader to decide.
		{"limit: 010", "010"},
		{"limit: 0x10", "0x10"},
		{"limit: -1", "-1"},
		{"limit: 10_000", "10_000"},
		{"limit: 18446744073709551615", "18446744073709551615"},
		{"limit: abc", "abc"},
	} {
		got, err := decode("name: a\n" + test.line + "\n")
		if err != nil || got.Limit == nil || *got.Limit != test.want {
			t.Errorf("%q: limit = %v, error = %v; want %q", test.line, got.Limit, err, test.want)
		}
	}
	for _, test := range []struct {
		line, want string
	}{
		{"limit: 1.5", `YAML parse error: limit on line 2 must be a whole number: "1.5"`},
		{"limit: 1.0", `YAML parse error: limit on line 2 must be a whole number: "1.0"`},
		{"limit: 1e4", `YAML parse error: limit on line 2 must be a whole number: "1e4"`},
		{"limit: .inf", `YAML parse error: limit on line 2 must be a whole number: ".inf"`},
		{"limit: 18446744073709551616", `YAML parse error: limit on line 2 must be a whole number: "18446744073709551616"`},
		{"limit: true", `YAML parse error: limit on line 2 must be a whole number: "true"`},
		{"limit:", `YAML parse error: limit on line 2 is empty`},
		{"limit: ~", `YAML parse error: limit on line 2 must be a whole number: "~"`},
		{"limit: null", `YAML parse error: limit on line 2 must be a whole number: "null"`},
		{"limit: 2001-01-01", `YAML parse error: limit on line 2 must be a whole number: "2001-01-01"`},
		// Not a scalar: the value inside is judged as any other.
		{"limit: [20000]", `YAML parse error: value "20000" on line 2 must be a string`},
		{"limit: {a: 1}", `YAML parse error: value "1" on line 2 must be a string`},
		// A field that was not named.
		{"other: 20000", `YAML parse error: value "20000" on line 2 must be a string`},
		{"other: 1.5", `YAML parse error: value "1.5" on line 2 must be a string`},
		{"other: true", `YAML parse error: value "true" on line 2 must be a string`},
		{"other:", `YAML parse error: value "" on line 2 must be a string`},
		{"items: [limit, 5]", `YAML parse error: value "5" on line 2 must be a string`},
	} {
		if _, err := decode("name: a\n" + test.line + "\n"); err == nil || err.Error() != test.want {
			t.Errorf("%q: error = %v, want %q", test.line, err, test.want)
		}
	}
	// With no field named, a whole number is refused like any other non-text.
	var out document
	if err := DecodeStrictYAML([]byte("name: a\nlimit: 20000\n"), &out, RequireStringScalars()); err == nil || !strings.Contains(err.Error(), `value "20000" on line 2 must be a string`) {
		t.Errorf("RequireStringScalars(): error = %v", err)
	}
}

// The network refuses a LogicSig with more than 255 arguments or one argument
// over 4,096 bytes, and no group shape lifts either, so a template can't declare
// them.
func TestValidateRuntimeArgLimits(t *testing.T) {
	args := func(count int) []RuntimeArgSpec {
		out := make([]RuntimeArgSpec, count)
		for i := range out {
			out[i] = RuntimeArgSpec{Name: fmt.Sprintf("arg%d", i), Type: "bytes", MaxSize: 1}
		}
		return out
	}
	tests := []struct {
		name string
		args []RuntimeArgSpec
		want string
	}{
		{name: "255 arguments", args: args(255)},
		{name: "256 arguments", args: args(256), want: "256 runtime_args: a LogicSig carries at most 255 arguments"},
		{name: "unsized", args: []RuntimeArgSpec{{Name: "blob", Type: "bytes"}}, want: "runtime_arg blob must set byte_length or max_size"},
		{name: "max_size 4096", args: []RuntimeArgSpec{{Name: "blob", Type: "bytes", MaxSize: 4096}}},
		{name: "max_size 4097", args: []RuntimeArgSpec{{Name: "blob", Type: "bytes", MaxSize: 4097}}, want: "runtime_arg blob is 4097 bytes: a LogicSig argument is at most 4096"},
		{name: "byte_length 4096", args: []RuntimeArgSpec{{Name: "blob", Type: "bytes", ByteLength: 4096}}},
		{name: "byte_length 4097", args: []RuntimeArgSpec{{Name: "blob", Type: "bytes", ByteLength: 4097}}, want: "runtime_arg blob is 4097 bytes: a LogicSig argument is at most 4096"},
		{name: "oversized string argument", args: []RuntimeArgSpec{{Name: "note", Type: "string", MaxSize: 4097}}, want: "runtime_arg note is 4097 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The structure check a store runs at load never applies a limit.
			if err := ValidateRuntimeArgSpecs(tt.args); err != nil {
				t.Fatalf("ValidateRuntimeArgSpecs() error = %v, want none: limits are an admission check", err)
			}
			err := ValidateRuntimeArgLimits(tt.args)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("ValidateRuntimeArgLimits() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ValidateRuntimeArgLimits() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// The same limits through the YAML an operator installs: refused at admission,
// never by the validation a store runs at load.
func TestTemplateYAMLAdmissionRefusesLogicSigArgumentsTheNetworkRefuses(t *testing.T) {
	template := func(runtimeArgs string) []byte {
		return []byte(`schema_version: 1
derivation_version: 3
template_mode: generated
publisher: test
family: arg-limits
version: 1
display_name: "Arg Limits"
valid_rekey_target: false
max_opcode_cost: 20000
runtime_args:
` + runtimeArgs + `teal: |
  arg 0
  len
  return
`)
	}
	sized := func(field string, size int) string {
		return fmt.Sprintf("  - name: blob\n    type: bytes\n    %s: %d\n", field, size)
	}
	counted := func(count int) string {
		var b strings.Builder
		for i := range count {
			fmt.Fprintf(&b, "  - name: arg%d\n    type: bytes\n    max_size: 1\n", i)
		}
		return b.String()
	}
	tests := []struct {
		name        string
		runtimeArgs string
		want        string
	}{
		{name: "max_size at the limit", runtimeArgs: sized("max_size", 4096)},
		{name: "max_size over the limit", runtimeArgs: sized("max_size", 4097), want: "runtime_arg blob is 4097 bytes: a LogicSig argument is at most 4096"},
		{name: "byte_length at the limit", runtimeArgs: sized("byte_length", 4096)},
		{name: "byte_length over the limit", runtimeArgs: sized("byte_length", 4097), want: "runtime_arg blob is 4097 bytes: a LogicSig argument is at most 4096"},
		{name: "255 arguments", runtimeArgs: counted(255)},
		{name: "256 arguments", runtimeArgs: counted(256), want: "256 runtime_args: a LogicSig carries at most 255 arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := template(tt.runtimeArgs)
			spec, err := ParseTemplateSpec(data)
			if err != nil {
				t.Fatalf("ParseTemplateSpec() error = %v", err)
			}
			// Admission refuses; what a store runs at load does not, so a template
			// installed before the limits existed keeps loading.
			if err := ValidateSpec(spec); err != nil {
				t.Fatalf("ValidateSpec() error = %v, want none: limits are an admission check", err)
			}
			if _, err := PrepareKeystoreTemplateRegistration("test.arg-limits.v1", data); err != nil {
				t.Fatalf("PrepareKeystoreTemplateRegistration() error = %v, want none: a stored template still loads", err)
			}
			err = ValidateSpecAdmission(spec)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("ValidateSpecAdmission() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ValidateSpecAdmission() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// valid_rekey_target is required to install a template, and the provider
// reads the declared value.
func TestValidRekeyTargetIsRequiredAtAdmission(t *testing.T) {
	const base = `schema_version: 1
template_type: generic
template_mode: generated
publisher: test
family: rekey-target-declaration
version: 1
display_name: "Rekey Target Declaration"
max_opcode_cost: 20000
%steal: |
  int 1
  return
`
	for _, tc := range []struct {
		name        string
		declaration string
		want        bool
		admitted    bool
	}{
		{"absent", "", false, false},
		{"false", "valid_rekey_target: false\n", false, true},
		{"true", "valid_rekey_target: true\n", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := ParseTemplateSpec([]byte(fmt.Sprintf(base, tc.declaration)))
			if err != nil {
				t.Fatal(err)
			}
			// A template loaded without the field declares nothing.
			if valid, declared := NewYAMLTemplate(spec).RekeyTargetDeclaration(); valid != tc.want || declared != tc.admitted {
				t.Fatalf("RekeyTargetDeclaration() = %v, %v; want %v, %v", valid, declared, tc.want, tc.admitted)
			}
			err = ValidateSpecAdmission(spec)
			if !tc.admitted {
				if err == nil || !strings.Contains(err.Error(), "valid_rekey_target is required") {
					t.Fatalf("ValidateSpecAdmission() error = %v, want valid_rekey_target required", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateSpecAdmission() error = %v", err)
			}
		})
	}
}

// A wrong valid_rekey_target is corrected by a new version of the template.
// The new version is another definition (another fingerprint), but with the
// same program and parameters it renders the same TEAL, so a key generated
// from it has the same LogicSig address as the old version's key.
func TestNewVersionWithCorrectedDeclarationRendersTheSameProgram(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "library", "templates", "aplane.htlc.v1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	corrected := strings.NewReplacer("\nversion: 1\n", "\nversion: 2\n", "valid_rekey_target: false", "valid_rekey_target: true").Replace(string(data))
	params := map[string]string{
		"hash":           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"recipient":      "EIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRDOHSEZI",
		"refund_address": "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEI7JH2AYM",
		"timeout_round":  "12345",
	}
	render := func(yaml string) (keyType, fingerprint, teal string) {
		t.Helper()
		spec, err := ParseTemplateSpec([]byte(yaml))
		if err != nil {
			t.Fatal(err)
		}
		tmpl := NewYAMLTemplate(spec)
		teal, err = tmpl.GenerateTEAL(params)
		if err != nil {
			t.Fatal(err)
		}
		return tmpl.KeyType(), tmpl.CompatibilityFingerprint(), teal
	}
	oldType, oldFingerprint, oldTEAL := render(string(data))
	newType, newFingerprint, newTEAL := render(corrected)
	if oldType == newType || oldFingerprint == newFingerprint {
		t.Fatalf("key types %s and %s, fingerprints %s and %s: want a new key type and a new definition", oldType, newType, oldFingerprint, newFingerprint)
	}
	if oldTEAL != newTEAL {
		t.Fatalf("the corrected version renders another program:\n%s\nwant\n%s", newTEAL, oldTEAL)
	}
}
