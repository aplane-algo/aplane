// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package generictemplate

import (
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
)

// ValidateParameterValue validates a single parameter value against its type.
// Supported types:
//   - address: 58-char Algorand address with checksum validation
//   - uint64: decimal number fitting in uint64
//   - uint64[]: comma-separated decimal uint64 values
//   - bytes: valid hexadecimal string (optionally with length enforcement)
//   - string/select: non-empty scalar strings; select membership is checked by
//     ValidateParameterValues when options are provided.
func ValidateParameterValue(value, paramType string, byteLength int) error {
	switch paramType {
	case "address":
		return validateAddress(value)
	case "uint64":
		return validateUint64(value)
	case "bytes":
		return validateBytes(value, byteLength)
	case "string", "select":
		return nil
	default:
		return fmt.Errorf("unsupported parameter type: %s", paramType)
	}
}

// validateAddress validates an Algorand address.
// Uses the SDK's DecodeAddress which verifies length and checksum.
func validateAddress(value string) error {
	if len(value) != 58 {
		return fmt.Errorf("address must be 58 characters, got %d", len(value))
	}

	_, err := types.DecodeAddress(value)
	if err != nil {
		return fmt.Errorf("invalid address: %w", err)
	}

	return nil
}

// validateUint64 validates a uint64 value in decimal format.
func validateUint64(value string) error {
	if value == "" {
		return fmt.Errorf("value cannot be empty")
	}

	// Check for digits only (no negative numbers, no hex, no scientific notation)
	for _, c := range value {
		if c < '0' || c > '9' {
			return fmt.Errorf("uint64 must contain only digits 0-9, found '%c'", c)
		}
	}

	_, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid uint64: %w", err)
	}

	return nil
}

// refuseLeadingZero refuses a uint64 written with a leading zero. A generated
// template puts the value into its TEAL as written, and TEAL reads a leading 0
// as octal: "050000000" would be shown as 50000000 but compiled as 10485760.
// It is an admission check, made at generation and template install, never on
// load.
func refuseLeadingZero(value string) error {
	if len(value) > 1 && value[0] == '0' {
		return fmt.Errorf("uint64 %q must not start with 0, which TEAL reads as octal", value)
	}
	return nil
}

// ValidateParameterDefaultsAdmission refuses a uint64 default with a leading
// zero when a template is installed, as generation would refuse the default
// once used.
func ValidateParameterDefaultsAdmission(params []ParameterSpec) error {
	for _, p := range params {
		if p.Type != "uint64" || p.Default == "" {
			continue
		}
		if err := refuseLeadingZero(p.Default); err != nil {
			return fmt.Errorf("parameter %s: invalid default: %w", p.Name, err)
		}
	}
	return nil
}

// validateUint64Constraints checks min/max constraints on a uint64 value.
// Assumes the value has already been validated as a valid uint64.
func validateUint64Constraints(value string, min, max *uint64) error {
	v, _ := strconv.ParseUint(value, 10, 64) // Already validated

	if min != nil && v < *min {
		return fmt.Errorf("value %d is below minimum %d", v, *min)
	}
	if max != nil && v > *max {
		return fmt.Errorf("value %d exceeds maximum %d", v, *max)
	}

	return nil
}

// validateBytes validates a hex-encoded byte string.
// If byteLength > 0, enforces exact byte length (not hex char length).
// Accepts input with or without 0x prefix for convenience.
func validateBytes(value string, byteLength int) error {
	if value == "" {
		return fmt.Errorf("value cannot be empty")
	}

	// Strip 0x prefix if present (user convenience)
	hexValue := value
	if len(value) >= 2 && (value[:2] == "0x" || value[:2] == "0X") {
		hexValue = value[2:]
	}

	// Reject empty hex after prefix strip (e.g., just "0x")
	if hexValue == "" {
		return fmt.Errorf("value cannot be empty")
	}

	// Validate hex characters
	decoded, err := hex.DecodeString(hexValue)
	if err != nil {
		return fmt.Errorf("invalid hex: %w", err)
	}

	// Enforce length if specified
	if byteLength > 0 && len(decoded) != byteLength {
		return fmt.Errorf("expected %d bytes, got %d", byteLength, len(decoded))
	}

	return nil
}

// ValidateParameterSpecs validates a slice of parameter specifications for
// correct names, types, and constraints. Used by both generictemplate and
// composeddsa validation.
func ValidateParameterSpecs(params []ParameterSpec) error {
	seenNames := make(map[string]bool)
	for _, p := range params {
		if p.Name == "" {
			return fmt.Errorf("parameter name is required")
		}
		if seenNames[p.Name] {
			return fmt.Errorf("duplicate parameter name: %s", p.Name)
		}
		seenNames[p.Name] = true

		switch p.Type {
		case "address", "address[]", "uint64", "uint64[]", "bytes":
			// Valid types
		default:
			return fmt.Errorf("parameter %s has invalid type %q (must be address, address[], uint64, uint64[], or bytes)", p.Name, p.Type)
		}
		if err := validateInputModeSpecs(p); err != nil {
			return err
		}

		// Validate min/max only apply to uint64
		if (p.Min != nil || p.Max != nil) && p.Type != "uint64" {
			return fmt.Errorf("parameter %s: min/max constraints only valid for uint64 type", p.Name)
		}
		if p.NonZero && p.Type != "address" {
			return fmt.Errorf("parameter %s: nonzero is only valid for address type", p.Name)
		}

		if p.Type == "address[]" || p.Type == "uint64[]" {
			if p.MinItems < 0 || p.MaxItems < 0 {
				return fmt.Errorf("parameter %s: min_items/max_items cannot be negative", p.Name)
			}
			if p.MaxItems > 0 && p.MinItems > p.MaxItems {
				return fmt.Errorf("parameter %s: min_items (%d) cannot be greater than max_items (%d)", p.Name, p.MinItems, p.MaxItems)
			}
			if p.Min != nil || p.Max != nil {
				return fmt.Errorf("parameter %s: min/max constraints are not valid for %s", p.Name, p.Type)
			}
		}

		// Validate min <= max if both specified
		if p.Min != nil && p.Max != nil && *p.Min > *p.Max {
			return fmt.Errorf("parameter %s: min (%d) cannot be greater than max (%d)", p.Name, *p.Min, *p.Max)
		}

		// Validate default value if specified
		if p.Default != "" {
			if err := validateDefaultValue(p); err != nil {
				return fmt.Errorf("parameter %s: invalid default: %w", p.Name, err)
			}
		}
	}
	return nil
}

func validateInputModeSpecs(param ParameterSpec) error {
	seenNames := make(map[string]bool)
	for _, mode := range param.InputModes {
		if mode.Name == "" {
			return fmt.Errorf("parameter %s: input mode name is required", param.Name)
		}
		if seenNames[mode.Name] {
			return fmt.Errorf("parameter %s: duplicate input mode name: %s", param.Name, mode.Name)
		}
		seenNames[mode.Name] = true
		switch mode.Transform {
		case "", "sha256", "sha512_256":
		default:
			return fmt.Errorf("parameter %s input mode %s has unsupported transform %q", param.Name, mode.Name, mode.Transform)
		}
		if (mode.Transform == "sha256" || mode.Transform == "sha512_256") && param.Type != "bytes" {
			return fmt.Errorf("parameter %s input mode %s: %s transform requires bytes parameter type", param.Name, mode.Name, mode.Transform)
		}
		if mode.ByteLength < 0 {
			return fmt.Errorf("parameter %s input mode %s: byte_length cannot be negative", param.Name, mode.Name)
		}
		switch mode.InputType {
		case "", "string":
		default:
			return fmt.Errorf("parameter %s input mode %s has unsupported input_type %q", param.Name, mode.Name, mode.InputType)
		}
	}
	return nil
}

// ValidateRuntimeArgSpecs validates a slice of runtime argument specifications.
// Used by both generictemplate and composeddsa validation.
func ValidateRuntimeArgSpecs(args []RuntimeArgSpec) error {
	seenNames := make(map[string]bool)
	for _, a := range args {
		if a.Name == "" {
			return fmt.Errorf("runtime_arg name is required")
		}
		if seenNames[a.Name] {
			return fmt.Errorf("duplicate runtime_arg name: %s", a.Name)
		}
		seenNames[a.Name] = true

		switch a.Type {
		case "bytes", "string", "uint64":
			// Valid types
		default:
			return fmt.Errorf("runtime_arg %s has invalid type %q (must be bytes, string, or uint64)", a.Name, a.Type)
		}
		if a.MaxSize < 0 {
			return fmt.Errorf("runtime_arg %s has negative max_size", a.Name)
		}
		if a.ByteLength > 0 && a.MaxSize > 0 {
			return fmt.Errorf("runtime_arg %s cannot set both byte_length and max_size", a.Name)
		}
	}
	return nil
}

// ValidateRuntimeArgLimits refuses runtime arguments the network would refuse on
// any transaction: more than one LogicSig carries, or one larger than a LogicSig
// argument may be. Every argument declares its size, fixed or a
// ceiling, so the signer can size the LogicSig before it sees a value. No group shape lifts either. A caller that adds arguments of
// its own, such as signatures, checks the total.
//
// It is an admission check, for a template being installed. It is not part of
// spec validation, which also runs when a store reloads: a template already
// installed must keep loading, or one template would take the whole store down.
func ValidateRuntimeArgLimits(args []RuntimeArgSpec) error {
	if len(args) > lsigresource.MaxLogicSigArgs {
		return fmt.Errorf("%d runtime_args: a LogicSig carries at most %d arguments", len(args), lsigresource.MaxLogicSigArgs)
	}
	for _, a := range args {
		if a.ByteLength <= 0 && a.MaxSize <= 0 {
			return fmt.Errorf("runtime_arg %s must set byte_length or max_size: the signer sizes the LogicSig from it", a.Name)
		}
		if size := max(a.ByteLength, a.MaxSize); size > lsigresource.MaxLogicSigArgBytes {
			return fmt.Errorf("runtime_arg %s is %d bytes: a LogicSig argument is at most %d", a.Name, size, lsigresource.MaxLogicSigArgBytes)
		}
	}
	return nil
}

// ValidateSpecAdmission is what a generic template must pass to be installed,
// beyond ValidateSpec: the checks that apply to a new template and never to one
// already in a store.
func ValidateSpecAdmission(spec *TemplateSpec) error {
	if spec == nil {
		return fmt.Errorf("template spec is nil")
	}
	if err := spec.ValidateRekeyTargetDeclaration(); err != nil {
		return err
	}
	if err := ValidateParameterDefaultsAdmission(spec.Parameters); err != nil {
		return err
	}
	return ValidateRuntimeArgLimits(spec.RuntimeArgs)
}

// ValidateParameterValues validates user-provided parameter values against
// parameter definitions. Checks for unknown parameters, missing required
// values, type correctness, byte lengths, and min/max constraints.
// This is the canonical validation function used by both generic templates
// and Falcon DSA compositions.
func ValidateParameterValues(params map[string]string, defs []lsigprovider.ParameterDef) error {
	// Build set of valid parameter names
	validNames := make(map[string]bool)
	for _, def := range defs {
		validNames[def.Name] = true
	}

	// Check for unknown parameters (catches typos like "recepient")
	for _, name := range slices.Sorted(maps.Keys(params)) {
		if !validNames[name] {
			return fmt.Errorf("unknown parameter: %q", name)
		}
	}

	// Validate each defined parameter
	for _, def := range defs {
		value, ok := params[def.Name]

		// Check required parameters
		if def.Required && (!ok || value == "") {
			return fmt.Errorf("missing required parameter: %s", def.Name)
		}

		// Skip validation for empty optional parameters
		if !ok || value == "" {
			continue
		}
		if len(def.Options) > 0 && !slices.Contains(def.Options, value) {
			return fmt.Errorf("invalid %s: %q is not a valid option", def.Name, value)
		}

		// Determine byte length for bytes type (from MaxLength in hex chars)
		byteLength := 0
		if def.Type == "bytes" && def.MaxLength > 0 {
			byteLength = def.MaxLength / 2 // hex chars to bytes
		}

		if def.IsList() {
			if err := validateListParameterValue(value, def); err != nil {
				return fmt.Errorf("invalid %s: %w", def.Name, err)
			}
			continue
		}

		// Validate the value
		if err := ValidateParameterValue(value, def.Type, byteLength); err != nil {
			return fmt.Errorf("invalid %s: %w", def.Name, err)
		}
		if def.Type == "uint64" {
			if err := refuseLeadingZero(value); err != nil {
				return fmt.Errorf("invalid %s: %w", def.Name, err)
			}
		}

		// Check min/max constraints for uint64
		if def.Type == "uint64" && (def.Min != nil || def.Max != nil) {
			if err := validateUint64Constraints(value, def.Min, def.Max); err != nil {
				return fmt.Errorf("invalid %s: %w", def.Name, err)
			}
		}

		if def.NonZero {
			address, err := types.DecodeAddress(value)
			if err != nil {
				return fmt.Errorf("invalid %s: %w", def.Name, err)
			}
			if address == types.ZeroAddress {
				return fmt.Errorf("invalid %s: the zero address is not allowed", def.Name)
			}
		}
	}

	return nil
}

// ValidateParameters validates all parameters against a template spec.
// Convenience wrapper around ValidateParameterValues for TemplateSpec callers.
func ValidateParameters(params map[string]string, spec *TemplateSpec) error {
	return ValidateParameterValues(params, ParameterSpecToParameterDefs(spec.Parameters))
}

func validateListParameterValue(value string, def lsigprovider.ParameterDef) error {
	if !def.IsList() {
		return fmt.Errorf("parameter %s is not list-typed", def.Name)
	}

	parts := strings.Split(value, ",")
	items := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			return fmt.Errorf("list contains an empty item")
		}
		if _, ok := seen[item]; ok {
			return fmt.Errorf("duplicate list item: %s", item)
		}
		seen[item] = struct{}{}
		items = append(items, item)
	}

	if def.MinItems > 0 && len(items) < def.MinItems {
		return fmt.Errorf("expected at least %d items, got %d", def.MinItems, len(items))
	}
	if def.MaxItems > 0 && len(items) > def.MaxItems {
		return fmt.Errorf("expected at most %d items, got %d", def.MaxItems, len(items))
	}

	elemType := def.ElementType()
	for _, item := range items {
		if err := ValidateParameterValue(item, elemType, 0); err != nil {
			return err
		}
	}
	return nil
}
