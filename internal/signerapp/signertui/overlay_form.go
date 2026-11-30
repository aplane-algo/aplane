// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
)

// The overlay choices. On a key type that takes the overlays (the plain hosts),
// Generate shows the bounds a preset screen choice asks for as one block, then
// three controls over its cosigner, rekey_to and rekey_authority parameters:
//
//   - Optional cosigner: the cosigner picker; "Cosigner (required)" on a
//     preset that needs one. Left empty, the account has none.
//   - Add rekey-to addresses: the list. With addresses, the rekey control is its
//     option: only these addresses, or these plus others with the cosigner.
//   - Allow rekeys: without a list, refused or by the spending key (with the
//     cosigner when there is one).
//
// Every combination the type declares is offered, and nothing here refuses or
// gates a choice: the review states what the account can do, and the signer
// checks the request. The stored rekey value is the operator's (or the
// preset's) last choice; while the control doesn't offer it, the control shows
// and sends its first option instead, and the choice returns when it fits again.
const (
	overlayCosigner      = boundary.ParameterCosigner
	overlayCosignerScope = boundary.ParameterCosignerScope
	overlayList          = boundary.ParameterRekeyTo
	overlayRekey         = boundary.ParameterRekeyAuthority

	overlaySectionBounds   = "Bounds"
	overlaySectionOverlays = "Cosigner and rekeys"
)

// isOverlayParameter reports whether the overlay controls own name. The raw
// cosigner key and list root are filled by the signer from the picker's choice
// and the list, so they are never typed here.
func isOverlayParameter(name string) bool {
	switch name {
	case overlayCosigner, overlayCosignerScope, overlayList, overlayRekey,
		hostmeta.CosignerPublicKeyParameter, hostmeta.CosignerKeyTypeParameter, hostmeta.RekeyListRootParameter:
		return true
	}
	return false
}

func paramNamed(params []lsigprovider.ParameterDef, name string) (lsigprovider.ParameterDef, bool) {
	for _, param := range params {
		if param.Name == name {
			return param, true
		}
	}
	return lsigprovider.ParameterDef{}, false
}

// overlayRekeyOptions is what the rekey control offers: the type's declared
// rekey settings that fit whether there is a list, a cosigner, and whether the
// cosigner guards rekeys only. Plus cosigned needs a cosigner; rekey-only
// cosigning requires spending_key (unlisted) or plus_cosigned (listed).
func overlayRekeyOptions(declared []string, listed, cosigned, rekeyOnly bool) []string {
	options := make([]string, 0, 2)
	for _, option := range declared {
		switch option {
		case boundary.RekeyRefused:
			if !listed && !rekeyOnly {
				options = append(options, option)
			}
		case boundary.RekeySpendingKey:
			if !listed {
				options = append(options, option)
			}
		case boundary.RekeyOnlyThese:
			if listed && !rekeyOnly {
				options = append(options, option)
			}
		case boundary.RekeyPlusCosigned:
			if listed && (cosigned || rekeyOnly) {
				options = append(options, option)
			}
		}
	}
	return options
}

// overlayCosignerScopeLabel names a cosigner scope for the control.
func overlayCosignerScopeLabel(value string) string {
	switch value {
	case boundary.CosignerScopeAll, "":
		return "Spends and rekeys"
	case boundary.CosignerScopeRekeyOnly:
		return "Rekeys only"
	}
	return value
}

// overlayRekeyLabel names a rekey setting for the control.
func overlayRekeyLabel(value string, cosigned bool) string {
	switch value {
	case boundary.RekeyRefused:
		return "No, never"
	case boundary.RekeySpendingKey:
		if cosigned {
			return "Yes, spending key and cosigner"
		}
		return "Yes, spending key alone"
	case boundary.RekeyOnlyThese:
		return "Only these addresses"
	case boundary.RekeyPlusCosigned:
		return "These, plus others with the cosigner"
	}
	return value
}

// overlaySpec is the Generate form of a type that takes the overlays, or nil for
// any other type. preset, when set, chooses the bounds and which overlays it
// needs; the operator can still change every overlay choice.
func (m Model) overlaySpec(keyType string, spec *paramSpec, preset *boundary.Preset) *paramSpec {
	info, ok := findServerKeyType(keyType)
	if !ok || !info.PerKeyContract || len(info.CosignerComponentKeyTypes) == 0 {
		return nil
	}
	rekeyDef, hasRekey := paramNamed(spec.Params, overlayRekey)
	listDef, hasList := paramNamed(spec.Params, overlayList)
	if !hasRekey || len(rekeyDef.Options) == 0 || !hasList {
		return nil
	}

	title, description := spec.DisplayName, spec.Description
	needs := map[string]bool{}
	var bounds []lsigprovider.ParameterDef
	if preset != nil {
		title, description = preset.Title, preset.Description
		// Custom bounds offers every bounds field as the type declares it; the
		// transfer kinds are what make it a bounded account, so they are
		// required. A preset asks for each of its fields.
		custom := preset.Name == customBoundsPreset.Name
		for _, field := range preset.Fields {
			if isOverlayParameter(field) {
				needs[field] = true
				continue
			}
			if def, ok := paramNamed(spec.Params, field); ok {
				def.Required = !custom || field == boundary.ParameterSpendEffects
				bounds = append(bounds, def)
			}
		}
	}
	// Without a preset (the Cosigners manager opens the form directly) the form
	// has no bounds, as No bounds does. An optional bounds choice, which only
	// Custom bounds offers, can be left unset: its first option is "".
	for i, def := range bounds {
		if !def.Required && len(def.Options) > 0 {
			bounds[i].Options = append([]string{""}, def.Options...)
			bounds[i].Default = ""
		}
	}

	values := m.forms.genericLSigParams
	cosigned := strings.TrimSpace(values[overlayCosigner]) != ""
	// A preset that needs a list shows the list's options from the start.
	listed := strings.TrimSpace(values[overlayList]) != "" || needs[overlayList]
	_, hasScope := paramNamed(spec.Params, overlayCosignerScope)
	showScope := hasScope && (cosigned || needs[overlayCosigner])
	rekeyOnly := showScope && values[overlayCosignerScope] == boundary.CosignerScopeRekeyOnly

	// A preset that needs a cosigner marks it "(required)", so its label
	// drops "Optional".
	cosignerLabel := "Optional cosigner"
	if needs[overlayCosigner] {
		cosignerLabel = "Cosigner"
	}
	cosigner := lsigprovider.ParameterDef{
		Name:        overlayCosigner,
		Label:       cosignerLabel,
		Description: "An enrolled cosigner that guards spends and rekeys, or rekeys only. Leave it empty for none.",
		Type:        "select",
		Required:    needs[overlayCosigner],
	}
	list := listDef
	list.Label = "Add rekey-to addresses"
	list.Required = needs[overlayList]
	rekey := rekeyDef
	rekey.Required = true
	rekey.Default = ""
	rekey.Options = overlayRekeyOptions(rekeyDef.Options, listed, cosigned, rekeyOnly)
	rekey.Label = "Allow rekeys"
	if listed {
		rekey.Label = "Rekey-to option"
	}

	params := make([]lsigprovider.ParameterDef, 0, len(bounds)+4)
	params = append(params, bounds...)
	params = append(params, cosigner)
	if showScope {
		params = append(params, lsigprovider.ParameterDef{
			Name:        overlayCosignerScope,
			Label:       "Cosigner on",
			Description: "Whether the cosigner guards spends and rekeys, or rekeys only.",
			Type:        "string",
			Options:     []string{boundary.CosignerScopeAll, boundary.CosignerScopeRekeyOnly},
			Required:    true,
		})
	}
	params = append(params, list, rekey)
	var sections []paramSection
	if len(bounds) > 0 {
		sections = append(sections, paramSection{Start: 0, Title: overlaySectionBounds})
	}
	sections = append(sections, paramSection{Start: len(bounds), Title: overlaySectionOverlays})
	return &paramSpec{
		DisplayName: title,
		Description: description,
		Params:      params,
		Sections:    sections,
		Overlay:     true,
		Validate:    validateParams(params),
		OptionLabel: func(name, value string) string {
			switch {
			case name == overlayCosignerScope:
				return overlayCosignerScopeLabel(value)
			case name == overlayRekey:
				return overlayRekeyLabel(value, cosigned || needs[overlayCosigner])
			case value == "":
				return "Not set"
			}
			return value
		},
	}
}

// dropEmptyParameters leaves out the fields left empty and default overlay
// values (such as cosigner_scope=all): an overlay form sends only what was
// chosen, so an empty cosigner or list is no cosigner or list.
func dropEmptyParameters(params map[string]string) map[string]string {
	out := make(map[string]string, len(params))
	for name, value := range params {
		if strings.TrimSpace(value) == "" {
			continue
		}
		if name == overlayCosignerScope && value == boundary.CosignerScopeAll {
			continue
		}
		out[name] = value
	}
	return out
}
