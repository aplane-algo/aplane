// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package boundary

import (
	"slices"
	"strings"
)

// DefaultSpendEffects is a new bounded account's transfer kinds: every one,
// key registration included, so the account is bounded3. Leaving keyreg out
// gives bounded2.
const DefaultSpendEffects = "pay,axfer,asset_opt_in,keyreg"

// Preset is a named arrangement of the grammar. Fixed holds the choices the preset
// makes; Fields names what the operator supplies. Presets are the one definition
// that both the guided screens and sample boundary files come from.
type Preset struct {
	Name        string
	Title       string
	Description string
	Fixed       map[string]string
	Fields      []string
}

// Presets returns the guided arrangements. A narrower transfer list, such as
// ALGO only or no key registrations, needs a boundary file or custom bounds:
// presets do not ask about it. No preset sets a fee ceiling, and a bounded3
// account has none by default.
func Presets() []Preset {
	return []Preset{
		{
			Name:        "allowlist",
			Title:       "Allowlist",
			Description: "Pays only listed recipients. The spending key alone can rekey it.",
			Fixed: map[string]string{
				ParameterSpendEffects:   DefaultSpendEffects,
				ParameterRekeyAuthority: RekeySpendingKey,
				ParameterListEncoding:   EncodingAuto,
			},
			Fields: []string{ParameterRecipients},
		},
		{
			Name:        "guarded-allowlist",
			Title:       "Guarded Allowlist",
			Description: "Pays only listed recipients with the spending key alone. Rekeying requires the cosigner too.",
			Fixed: map[string]string{
				ParameterSpendEffects:   DefaultSpendEffects,
				ParameterRekeyAuthority: RekeySpendingKey,
				ParameterListEncoding:   EncodingAuto,
				ParameterCosignerScope:  CosignerScopeRekeyOnly,
			},
			Fields: []string{ParameterRecipients, ParameterCosigner},
		},
		{
			Name:        "locked-allowlist",
			Title:       "Locked Allowlist",
			Description: "Pays only listed recipients. It can be rekeyed only to an address on its rekey-to list.",
			Fixed: map[string]string{
				ParameterSpendEffects:   DefaultSpendEffects,
				ParameterRekeyAuthority: RekeyOnlyThese,
				ParameterListEncoding:   EncodingAuto,
			},
			Fields: []string{ParameterRecipients, ParameterRekeyTo},
		},
		{
			Name:        "corridor",
			Title:       "Corridor",
			Description: "A Merkle list and a cosigner on every spend. It can be rekeyed only to an address on its rekey-to list, with the spending key alone.",
			Fixed: map[string]string{
				ParameterSpendEffects:   DefaultSpendEffects,
				ParameterRekeyAuthority: RekeyOnlyThese,
				ParameterListEncoding:   EncodingMerkle,
			},
			Fields: []string{ParameterRecipients, ParameterRekeyTo, ParameterCosigner},
		},
	}
}

// SampleValues are what an operator supplies to a preset.
type SampleValues struct {
	Recipients []string
	Cosigner   string
	RekeyTo    []string
}

// SampleBoundaryFile renders the preset as a boundary file with the operator's
// values filled in. It writes only the fields the preset uses.
func (p Preset) SampleBoundaryFile(values SampleValues) string {
	var sb strings.Builder
	sb.WriteString("schema: " + SchemaV1 + "\n")
	sb.WriteString("spend: [" + strings.ReplaceAll(p.Fixed[ParameterSpendEffects], ",", ", ") + "]\n")
	if slices.Contains(p.Fields, ParameterRecipients) {
		sb.WriteString("recipients:\n")
		for _, recipient := range values.Recipients {
			sb.WriteString("  - " + recipient + "\n")
		}
		sb.WriteString("encoding: " + p.Fixed[ParameterListEncoding] + "\n")
	}
	sb.WriteString("rekey:\n  authority: " + p.Fixed[ParameterRekeyAuthority] + "\n")
	if slices.Contains(p.Fields, ParameterRekeyTo) {
		sb.WriteString("  to:\n")
		for _, target := range values.RekeyTo {
			sb.WriteString("    - " + target + "\n")
		}
	}
	if slices.Contains(p.Fields, ParameterCosigner) {
		sb.WriteString("cosigner: " + values.Cosigner + "\n")
	}
	if scope := p.Fixed[ParameterCosignerScope]; scope != "" {
		sb.WriteString(ParameterCosignerScope + ": " + scope + "\n")
	}
	return sb.String()
}
