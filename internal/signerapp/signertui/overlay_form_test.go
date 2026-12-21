// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/clientreg"
)

const (
	plainFalconKeyType  = "aplane.falcon1024.v1"
	plainEd25519KeyType = "aplane.ed25519.v1"
	// boundedHostKeyType is the plain host the bounded tests use.
	boundedHostKeyType = plainFalconKeyType
)

// overlayInventory reports the overlay types as the signer does, with the
// providers' own parameters, so the form is built from what production declares.
func overlayInventory(t *testing.T) []protocol.KeyTypeInfo {
	t.Helper()
	clientreg.RegisterClient()
	var infos []protocol.KeyTypeInfo
	for _, keyType := range []string{plainFalconKeyType, plainEd25519KeyType} {
		provider := lsigprovider.Get(keyType)
		if provider == nil {
			t.Fatalf("%s is not registered", keyType)
		}
		info := protocol.KeyTypeInfo{
			KeyType:                   keyType,
			DisplayName:               provider.DisplayName(),
			CosignerComponentKeyTypes: []string{witness.Falcon1024V1},
			PerKeyContract:            true,
			BoundarySchema:            boundary.SchemaV1,
		}
		for _, def := range provider.CreationParams() {
			info.CreationParams = append(info.CreationParams, protocol.TemplateParamInfo{
				Name: def.Name, Label: def.Label, Description: def.Description, Type: def.Type,
				Required: def.Required, MaxLength: def.MaxLength, Options: def.Options,
				MinItems: def.MinItems, MaxItems: def.MaxItems, Min: def.Min, Max: def.Max, Default: def.Default,
			})
		}
		infos = append(infos, info)
	}
	setServerKeyTypes(infos)
	t.Cleanup(func() { setServerKeyTypes(nil) })
	return infos
}

func testAddress(seed byte) string {
	return types.Address{seed, 0x11, 0x22}.String()
}

// The preset screen's choices, as overlayForm takes them: an index into
// boundary.Presets(), or one of these.
const (
	standardCosigned = -1
	customBounds     = -2
)

// overlayForm opens Generate's form for keyType through a preset screen choice,
// as Enter on the key type list and the preset screen does.
func overlayForm(t *testing.T, keyType string, presetIndex int) Model {
	t.Helper()
	index, ok := keyTypeIndex(keyType, generateKeyTypeIDs())
	if !ok {
		t.Fatalf("%s is not on the Generate list", keyType)
	}
	m := Model{viewState: ViewGenerateForm, cosigner: cosignerState{loaded: true}}
	m.forms.generateKeyType = index
	next, _ := m.handleGenerateFormKeys(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.viewState != ViewBoundaryPreset {
		t.Fatalf("%s: view = %v, want the preset screen", keyType, m.viewState)
	}
	name := customBoundsPreset.Name
	switch presetIndex {
	case standardCosigned:
		name = standardCosignedPreset.Name
	case customBounds:
	default:
		name = boundary.Presets()[presetIndex].Name
	}
	m.forms.boundaryPresetIndex = slices.IndexFunc(boundaryPresetChoices(), func(p boundary.Preset) bool { return p.Name == name })
	next, _ = m.handleBoundaryPresetKeys(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.viewState != ViewGenerateParams {
		t.Fatalf("%s: view = %v, want the parameter form", keyType, m.viewState)
	}
	return m
}

func (m Model) formSpec(t *testing.T) *paramSpec {
	t.Helper()
	spec := m.paramSpecFor(m.generateSelection())
	if spec == nil || !spec.Overlay {
		t.Fatalf("%s: not the overlay form", m.generateSelection())
	}
	return spec
}

func paramNames(params []lsigprovider.ParameterDef) []string {
	names := make([]string, len(params))
	for i, param := range params {
		names[i] = param.Name
	}
	return names
}

// pressOnField focuses the named field and sends a key there.
func (m Model) pressOnField(t *testing.T, name string, key tea.KeyMsg) Model {
	t.Helper()
	index := slices.Index(paramNames(m.formSpec(t).Params), name)
	if index < 0 {
		t.Fatalf("the form has no %s field", name)
	}
	m.forms.generateFocus = index
	next, _ := m.handleGenerateParamsKeys(key)
	return next.(Model)
}

// The bounds come first as one group, then the three overlay controls, and the
// raw cosigner key and list root are never fields.
func TestOverlayFormPutsTheBoundsBeforeTheOverlays(t *testing.T) {
	overlayInventory(t)
	for _, test := range []struct {
		keyType  string
		preset   int
		bounds   []string
		overlays []string
	}{
		{plainFalconKeyType, standardCosigned, nil, []string{overlayCosigner, overlayCosignerScope, overlayList, overlayRekey}},
		{plainEd25519KeyType, standardCosigned, nil, []string{overlayCosigner, overlayCosignerScope, overlayList, overlayRekey}},
		{boundedHostKeyType, 0, []string{boundary.ParameterRecipients}, []string{overlayCosigner, overlayList, overlayRekey}},
		{boundedHostKeyType, 1, []string{boundary.ParameterRecipients}, []string{overlayCosigner, overlayCosignerScope, overlayList, overlayRekey}},
		{plainEd25519KeyType, 2, []string{boundary.ParameterRecipients}, []string{overlayCosigner, overlayList, overlayRekey}},
		{boundedHostKeyType, 3, []string{boundary.ParameterRecipients}, []string{overlayCosigner, overlayCosignerScope, overlayList, overlayRekey}},
		{boundedHostKeyType, customBounds, customBoundsPreset.Fields, []string{overlayCosigner, overlayList, overlayRekey}},
		{plainEd25519KeyType, customBounds, customBoundsPreset.Fields, []string{overlayCosigner, overlayList, overlayRekey}},
	} {
		spec := overlayForm(t, test.keyType, test.preset).formSpec(t)
		want := append(append([]string(nil), test.bounds...), test.overlays...)
		if got := paramNames(spec.Params); !slices.Equal(got, want) {
			t.Errorf("%s preset %d: fields = %v, want %v", test.keyType, test.preset, got, want)
		}
		wantSections := []paramSection{{Start: len(test.bounds), Title: overlaySectionOverlays}}
		if len(test.bounds) > 0 {
			wantSections = append([]paramSection{{Start: 0, Title: overlaySectionBounds}}, wantSections...)
		}
		if !slices.Equal(spec.Sections, wantSections) {
			t.Errorf("%s preset %d: sections = %v", test.keyType, test.preset, spec.Sections)
		}
	}
}

// Each type offers every rekey setting it declares that fits the list and the
// cosigner: plus cosigned only with both, the general type no refused rekey.
func TestOverlayRekeyControlOffersWhatTheTypeDeclares(t *testing.T) {
	overlayInventory(t)
	for _, test := range []struct {
		keyType          string
		preset           int
		listed, cosigned bool
		want             []string
	}{
		{plainFalconKeyType, standardCosigned, false, false, []string{boundary.RekeyRefused, boundary.RekeySpendingKey}},
		{plainFalconKeyType, standardCosigned, false, true, []string{boundary.RekeyRefused, boundary.RekeySpendingKey}},
		{plainFalconKeyType, standardCosigned, true, false, []string{boundary.RekeyOnlyThese}},
		{plainFalconKeyType, standardCosigned, true, true, []string{boundary.RekeyOnlyThese, boundary.RekeyPlusCosigned}},
		{plainEd25519KeyType, standardCosigned, true, true, []string{boundary.RekeyOnlyThese, boundary.RekeyPlusCosigned}},
		// Bounds take every rekey setting too (ninth amendment).
		{boundedHostKeyType, 0, false, false, []string{boundary.RekeyRefused, boundary.RekeySpendingKey}},
		{boundedHostKeyType, 0, false, true, []string{boundary.RekeyRefused, boundary.RekeySpendingKey}},
		{boundedHostKeyType, 0, true, false, []string{boundary.RekeyOnlyThese}},
		{boundedHostKeyType, 0, true, true, []string{boundary.RekeyOnlyThese, boundary.RekeyPlusCosigned}},
		{plainEd25519KeyType, customBounds, true, true, []string{boundary.RekeyOnlyThese, boundary.RekeyPlusCosigned}},
	} {
		m := overlayForm(t, test.keyType, test.preset)
		if test.listed {
			m.forms.genericLSigParams[overlayList] = testAddress(1)
		}
		if test.cosigned {
			m.forms.genericLSigParams[overlayCosigner] = "WITNESS"
		}
		rekey, _ := paramNamed(m.formSpec(t).Params, overlayRekey)
		if !slices.Equal(rekey.Options, test.want) {
			t.Errorf("%s listed=%v cosigned=%v: options = %v, want %v", test.keyType, test.listed, test.cosigned, rekey.Options, test.want)
		}
		wantLabel := "Allow rekeys"
		if test.listed {
			wantLabel = "Rekey-to option"
		}
		if rekey.Label != wantLabel {
			t.Errorf("%s listed=%v: label = %q, want %q", test.keyType, test.listed, rekey.Label, wantLabel)
		}
	}
}

// What the operator chose is what is sent: empty overlays are left out, and a
// preset's own rekey setting gives way to the operator's.
func TestOverlayFormSendsTheChoices(t *testing.T) {
	overlayInventory(t)
	target, recipient := testAddress(1), testAddress(2)
	for _, test := range []struct {
		name    string
		keyType string
		preset  int
		values  map[string]string
		want    map[string]string
	}{
		{
			name:    "standard cosigned, only the cosigner chosen: rekeys by the spending key and the cosigner",
			keyType: plainFalconKeyType, preset: standardCosigned,
			values: map[string]string{overlayCosigner: "WITNESS"},
			want:   map[string]string{overlayCosigner: "WITNESS", overlayRekey: boundary.RekeySpendingKey},
		},
		{
			name: "standard cosigned, never rekeyed", keyType: plainEd25519KeyType, preset: standardCosigned,
			values: map[string]string{overlayCosigner: "WITNESS", overlayRekey: boundary.RekeyRefused},
			want:   map[string]string{overlayCosigner: "WITNESS", overlayRekey: boundary.RekeyRefused},
		},
		{
			name: "standard cosigned, a list moves the choice to only these", keyType: plainFalconKeyType, preset: standardCosigned,
			values: map[string]string{overlayCosigner: "WITNESS", overlayList: target},
			want:   map[string]string{overlayCosigner: "WITNESS", overlayList: target, overlayRekey: boundary.RekeyOnlyThese},
		},
		{
			name: "custom bounds, nothing chosen: never rekeyed", keyType: plainEd25519KeyType, preset: customBounds,
			values: map[string]string{boundary.ParameterSpendEffects: "pay"},
			want:   map[string]string{boundary.ParameterSpendEffects: "pay", overlayRekey: boundary.RekeyRefused},
		},
		{
			// Custom bounds starts with every transfer kind, key registrations
			// included, and no fee limit.
			name: "custom bounds, transfer kinds left as they start", keyType: plainEd25519KeyType, preset: customBounds,
			values: map[string]string{boundary.ParameterRecipientScope: boundary.RecipientScopeAny},
			want: map[string]string{
				boundary.ParameterSpendEffects: "pay,axfer,asset_opt_in,keyreg", boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
				overlayRekey: boundary.RekeyRefused,
			},
		},
		{
			name: "standard cosigned, plus others", keyType: plainFalconKeyType, preset: standardCosigned,
			values: map[string]string{overlayCosigner: "WITNESS", overlayList: target, overlayRekey: boundary.RekeyPlusCosigned},
			want:   map[string]string{overlayCosigner: "WITNESS", overlayList: target, overlayRekey: boundary.RekeyPlusCosigned},
		},
		{
			name: "allowlist with a list", keyType: boundedHostKeyType, preset: 0,
			values: map[string]string{boundary.ParameterRecipients: recipient, overlayList: target, overlayRekey: boundary.RekeyOnlyThese},
			want: map[string]string{
				boundary.ParameterRecipients: recipient, overlayList: target, overlayRekey: boundary.RekeyOnlyThese,
				// The preset takes key registrations and sets no fee limit:
				// a bounded3 account has none by default.
				boundary.ParameterSpendEffects: "pay,axfer,asset_opt_in,keyreg", boundary.ParameterListEncoding: boundary.EncodingAuto,
			},
		},
		{
			name: "an unoffered choice falls back to the first, no rekeys", keyType: boundedHostKeyType, preset: 0,
			values: map[string]string{boundary.ParameterRecipients: recipient, overlayCosigner: "WITNESS", overlayRekey: boundary.RekeyOnlyThese},
			want: map[string]string{
				boundary.ParameterRecipients: recipient, overlayCosigner: "WITNESS", overlayRekey: boundary.RekeyRefused,
				// The preset takes key registrations and sets no fee limit:
				// a bounded3 account has none by default.
				boundary.ParameterSpendEffects: "pay,axfer,asset_opt_in,keyreg", boundary.ParameterListEncoding: boundary.EncodingAuto,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := overlayForm(t, test.keyType, test.preset)
			for name, value := range test.values {
				m.forms.genericLSigParams[name] = value
			}
			m.forms.generateFocus = len(m.formSpec(t).Params)
			next, _ := m.handleGenerateParamsKeys(tea.KeyMsg{Type: tea.KeyEnter})
			got := next.(Model)
			if got.viewState != ViewGenerating {
				t.Fatalf("view = %v, error = %q", got.viewState, got.forms.generateError)
			}
			if fmt.Sprint(got.forms.pendingGenerateParams) != fmt.Sprint(test.want) {
				t.Fatalf("sent %v, want %v", got.forms.pendingGenerateParams, test.want)
			}
		})
	}
}

// shownRekey is the rekey setting the control shows and the form would send.
func (m Model) shownRekey(t *testing.T) string {
	t.Helper()
	rekey, _ := paramNamed(m.formSpec(t).Params, overlayRekey)
	return shownOption(rekey, m.forms.genericLSigParams[overlayRekey])
}

// Adding or clearing the list, or removing the cosigner, moves the rekey control
// to a setting it still offers, and the operator's choice returns when it fits
// again. An optional cosigner can be removed.
func TestOverlayRekeyFollowsTheListAndTheCosigner(t *testing.T) {
	overlayInventory(t)
	m := overlayForm(t, plainFalconKeyType, 0)
	if got := m.shownRekey(t); got != boundary.RekeySpendingKey {
		t.Fatalf("initial rekey = %q, want Allowlist's spending_key", got)
	}
	m.forms.genericLSigParams[overlayCosigner] = "WITNESS"
	m = m.pressOnField(t, overlayList, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(testAddress(1))})
	if got := m.shownRekey(t); got != boundary.RekeyOnlyThese {
		t.Fatalf("with a list, rekey = %q, want only_these", got)
	}
	m = m.pressOnField(t, overlayRekey, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(">")})
	if got := m.shownRekey(t); got != boundary.RekeyPlusCosigned {
		t.Fatalf("after >, rekey = %q, want plus_cosigned", got)
	}
	m = m.pressOnField(t, overlayCosigner, tea.KeyMsg{Type: tea.KeyBackspace})
	if got := m.forms.genericLSigParams[overlayCosigner]; got != "" {
		t.Fatalf("backspace left the optional cosigner %q", got)
	}
	if got := m.shownRekey(t); got != boundary.RekeyOnlyThese {
		t.Fatalf("without the cosigner, rekey = %q, want only_these", got)
	}
	m.forms.genericLSigParams[overlayCosigner] = "WITNESS"
	if got := m.shownRekey(t); got != boundary.RekeyPlusCosigned {
		t.Fatalf("with the cosigner back, rekey = %q, want the operator's plus_cosigned", got)
	}
	m.forms.genericLSigParams[overlayList] = ""
	before := m.shownRekey(t)
	m = m.pressOnField(t, overlayRekey, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(">")})
	if got := m.shownRekey(t); got == before || !slices.Contains([]string{boundary.RekeyRefused, boundary.RekeySpendingKey}, got) {
		t.Fatalf("without a list, > moved %q to %q", before, got)
	}

	// A preset that needs a cosigner keeps it required.
	for _, preset := range []int{standardCosigned, 3} {
		required := overlayForm(t, boundedHostKeyType, preset)
		required.forms.genericLSigParams[overlayCosigner] = "WITNESS"
		required = required.pressOnField(t, overlayCosigner, tea.KeyMsg{Type: tea.KeyBackspace})
		if got := required.forms.genericLSigParams[overlayCosigner]; got != "WITNESS" {
			t.Fatalf("preset %d: backspace removed the required cosigner: %q", preset, got)
		}
	}
}

// A preset's form opens as the preset describes it: one that needs a list
// offers the list's options at once, and its fixed rekey setting is the
// initial choice. A form never starts from an earlier form's values.
func TestOverlayFormStartsAsThePresetSays(t *testing.T) {
	overlayInventory(t)
	for index, preset := range boundary.Presets() {
		m := overlayForm(t, boundedHostKeyType, index)
		if got, want := m.shownRekey(t), preset.Fixed[boundary.ParameterRekeyAuthority]; got != want {
			t.Errorf("%s: opens with rekey %q, want %q", preset.Name, got, want)
		}
		rekey, _ := paramNamed(m.formSpec(t).Params, overlayRekey)
		needsList := slices.Contains(preset.Fields, boundary.ParameterRekeyTo)
		if wantLabel := map[bool]string{true: "Rekey-to option", false: "Allow rekeys"}[needsList]; rekey.Label != wantLabel {
			t.Errorf("%s: rekey control %q, want %q", preset.Name, rekey.Label, wantLabel)
		}
	}

	// Standard Cosigned starts with rekeys by the spending key and the cosigner.
	m := overlayForm(t, plainFalconKeyType, standardCosigned)
	spec := m.formSpec(t)
	if got := m.shownRekey(t); got != boundary.RekeySpendingKey {
		t.Fatalf("Standard Cosigned opens with rekey %q, want spending_key", got)
	}
	if got := spec.optionLabel(overlayRekey, boundary.RekeySpendingKey); got != "Yes, spending key and cosigner" {
		t.Fatalf("Standard Cosigned's rekey choice reads %q", got)
	}
	if spec.DisplayName != "Standard Cosigned" {
		t.Fatalf("form title = %q", spec.DisplayName)
	}

	m.forms.genericLSigParams[overlayCosigner] = "WITNESS"
	m.forms.genericLSigParams[overlayList] = testAddress(1)
	m.forms.genericLSigParams[overlayRekey] = boundary.RekeyPlusCosigned
	m = m.initGenericLSigParamsForKeyType(plainFalconKeyType)
	if got := m.shownRekey(t); got != boundary.RekeySpendingKey || m.forms.genericLSigParams[overlayRekey] != boundary.RekeySpendingKey {
		t.Fatalf("a reopened form starts from the old one: rekey %q", m.forms.genericLSigParams[overlayRekey])
	}
}

// Every field of every overlay arrangement fits 80x24, and the screen names the
// choices in words.
func TestOverlayFormFitsAt80x24(t *testing.T) {
	overlayInventory(t)
	type arrangement struct {
		cosigned, listed bool
	}
	seen := map[string]bool{}
	for _, form := range []struct {
		keyType string
		preset  int
	}{
		{plainFalconKeyType, standardCosigned}, {plainEd25519KeyType, standardCosigned},
		{boundedHostKeyType, 0}, {boundedHostKeyType, 1}, {boundedHostKeyType, 2}, {boundedHostKeyType, 3},
		{plainEd25519KeyType, 2}, {boundedHostKeyType, customBounds}, {plainEd25519KeyType, customBounds},
	} {
		for _, a := range []arrangement{{false, false}, {true, false}, {false, true}, {true, true}} {
			m := overlayForm(t, form.keyType, form.preset)
			// As apadmin runs: its own terminal, connected, with and without an error.
			m.standalone = true
			m.connectionState = ConnectionConnected
			if a.cosigned {
				m.forms.genericLSigParams[overlayCosigner] = "WITNESS"
			}
			if a.listed {
				m.forms.genericLSigParams[overlayList] = testAddress(1) + "\n" + testAddress(2)
			}
			if a.cosigned && a.listed {
				m.forms.genericLSigParams[overlayRekey] = boundary.RekeyPlusCosigned
			}
			spec := m.formSpec(t)
			for focus := 0; focus <= 2*len(spec.Params)+1; focus++ {
				m.forms.generateFocus = focus % (len(spec.Params) + 1)
				m.forms.generateError = ""
				if focus > len(spec.Params) {
					// The signer's longest refusal, which wraps.
					m.forms.generateError = "this signer requires new accounts to pay only listed recipients and to refuse rekeys or take only listed ones (require_contained)"
				}
				m = m.ensureParamVisible(min(m.forms.generateFocus, len(spec.Params)-1), m.getMaxVisibleParams())
				sized := sizedForTest(t, m, MinWidth, MinHeight)
				view := stripANSI(assertFitsWindow(t, sized))
				if strings.Contains(view, "Panel lines") {
					t.Fatalf("%s preset %d %+v focus %d: falls back to the panel scroller:\n%s", form.keyType, form.preset, a, focus, view)
				}
				for _, phrase := range []string{"Optional cosigner", "Cosigner (required)", "Add rekey-to addresses", "Allow rekeys",
					"Rekey-to option", "No, never", "Yes, spending key alone", "Yes, spending key and cosigner",
					"Only these addresses", "These, plus others with the cosigner", "None (Enter to choose one)",
					"── Bounds ──", "── Cosigner and rekeys ──"} {
					if strings.Contains(view, phrase) {
						seen[phrase] = true
					}
				}
			}
		}
	}
	for _, phrase := range []string{"Optional cosigner", "Cosigner (required)", "Add rekey-to addresses", "Allow rekeys",
		"Rekey-to option", "No, never", "Yes, spending key alone", "Yes, spending key and cosigner",
		"Only these addresses", "These, plus others with the cosigner", "None (Enter to choose one)",
		"── Bounds ──", "── Cosigner and rekeys ──"} {
		if !seen[phrase] {
			t.Errorf("no overlay form at 80x24 shows %q", phrase)
		}
	}
}

// A cosigner imported from the overlay form fills its cosigner control when the
// signer's key types come back, with or without a preset, and keeps what the
// operator had typed.
func TestImportedCosignerFillsTheOverlayForm(t *testing.T) {
	infos := overlayInventory(t)
	for _, keyType := range []string{boundedHostKeyType, plainFalconKeyType} {
		m := Model{viewState: ViewGenerateParams, cosigner: cosignerState{loaded: true}}
		index, _ := keyTypeIndex(keyType, generateKeyTypeIDs())
		m.forms.generateKeyType = index
		m = m.initGenericLSigParamsForKeyType(keyType)
		m.forms.genericLSigParams[overlayList] = "typed"
		m.cosigner.pendingKeyType = keyType
		m.cosigner.pendingWitnessID = "WITNESS"

		next, _ := m.Update(KeyTypesMsg{KeyTypes: infos})
		got := next.(Model)
		if got.forms.genericLSigParams[overlayCosigner] != "WITNESS" || got.forms.genericLSigParams[overlayList] != "typed" {
			t.Fatalf("%s: cosigner = %q, list = %q", keyType, got.forms.genericLSigParams[overlayCosigner], got.forms.genericLSigParams[overlayList])
		}
		if got.cosigner.pendingWitnessID != "" {
			t.Fatalf("%s: the pending import was not consumed", keyType)
		}
	}
}

// Custom bounds leaves an optional choice unset until the operator picks one,
// so a limits-only account can be made without a file; and the Cosigners
// manager's form is Standard Cosigned, with no bounds.
func TestCustomBoundsLeavesChoicesUnsetAndTheManagerFormIsStandardCosigned(t *testing.T) {
	overlayInventory(t)
	for name, test := range map[string]struct {
		values  map[string]string
		absent  []string
		present map[string]string
	}{
		"limits-only": {
			values:  map[string]string{boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipientScope: boundary.RecipientScopeAny, overlayRekey: boundary.RekeyRefused},
			absent:  []string{boundary.ParameterListEncoding, boundary.ParameterRecipients, boundary.ParameterMaxFee, "unlock_round"},
			present: map[string]string{boundary.ParameterRecipientScope: boundary.RecipientScopeAny},
		},
		// The fee limit is a field of the custom form: sent when set, to any value.
		"fee limit above the default": {
			values: map[string]string{boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
				boundary.ParameterMaxFee: "20000", overlayRekey: boundary.RekeyRefused},
			absent:  []string{boundary.ParameterListEncoding, boundary.ParameterRecipients},
			present: map[string]string{boundary.ParameterMaxFee: "20000", boundary.ParameterRecipientScope: boundary.RecipientScopeAny},
		},
		"fee limit of zero": {
			values: map[string]string{boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
				boundary.ParameterMaxFee: "0", overlayRekey: boundary.RekeyRefused},
			absent:  []string{boundary.ParameterListEncoding, boundary.ParameterRecipients},
			present: map[string]string{boundary.ParameterMaxFee: "0"},
		},
	} {
		m := overlayForm(t, plainEd25519KeyType, customBounds)
		for field, value := range test.values {
			m.forms.genericLSigParams[field] = value
		}
		spec := m.formSpec(t)
		scope, _ := paramNamed(spec.Params, boundary.ParameterRecipientScope)
		if scope.Options[0] != "" || spec.optionLabel(scope.Name, "") != "Not set" {
			t.Fatalf("%s: recipient scope offers %v", name, scope.Options)
		}
		if fee, ok := paramNamed(spec.Params, boundary.ParameterMaxFee); !ok || fee.Required || fee.Label != "Fee Limit" {
			t.Fatalf("%s: fee limit field = %+v (present %v)", name, fee, ok)
		}
		m.forms.generateFocus = len(spec.Params)
		next, _ := m.handleGenerateParamsKeys(tea.KeyMsg{Type: tea.KeyEnter})
		got := next.(Model)
		if got.viewState != ViewGenerating {
			t.Fatalf("%s: view = %v, error = %q", name, got.viewState, got.forms.generateError)
		}
		for _, field := range test.absent {
			if _, ok := got.forms.pendingGenerateParams[field]; ok {
				t.Errorf("%s: sent %s: %v", name, field, got.forms.pendingGenerateParams)
			}
		}
		for field, value := range test.present {
			if got.forms.pendingGenerateParams[field] != value {
				t.Errorf("%s: %s = %q", name, field, got.forms.pendingGenerateParams[field])
			}
		}
	}

	// The manager opens Standard Cosigned with its cosigner chosen.
	m := Model{viewState: ViewCosignerReferenceDetails, cosigner: cosignerState{loaded: true}}
	index, _ := keyTypeIndex(plainFalconKeyType, generateKeyTypeIDs())
	opened, _ := m.beginGenerateWithCosignerReference(index, CosignerReferenceInfo{Name: "lab", ComponentKey: "WITNESS", KeyType: witness.Falcon1024V1})
	m = opened.(Model)
	spec := m.formSpec(t)
	if got := paramNames(spec.Params); !slices.Equal(got, []string{overlayCosigner, overlayCosignerScope, overlayList, overlayRekey}) {
		t.Fatalf("manager form fields = %v, want the overlays alone", got)
	}
	if cosigner, _ := paramNamed(spec.Params, overlayCosigner); spec.DisplayName != "Standard Cosigned" || !cosigner.Required {
		t.Fatalf("manager form %q, cosigner required %v", spec.DisplayName, cosigner.Required)
	}
	m.forms.generateFocus = len(spec.Params)
	next, _ := m.handleGenerateParamsKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if sent := next.(Model).forms.pendingGenerateParams; fmt.Sprint(sent) != fmt.Sprint(map[string]string{overlayCosigner: "WITNESS", overlayRekey: boundary.RekeySpendingKey}) {
		t.Fatalf("manager form sent %v", sent)
	}
}

// Cosigner scope appears when a cosigner is set or required by preset, limits
// rekey choices when rekey_only is selected, clears with an optional cosigner,
// and submits cosigner_scope=rekey_only only when chosen (omitting default all).
func TestOverlayCosignerScopeTransitionsAndGuardedAllowlist(t *testing.T) {
	overlayInventory(t)
	recipient, target := testAddress(1), testAddress(2)

	// Guarded Allowlist opens with cosigner_scope=rekey_only and rekey=spending_key.
	guarded := overlayForm(t, boundedHostKeyType, 1)
	spec := guarded.formSpec(t)
	scope, ok := paramNamed(spec.Params, overlayCosignerScope)
	if !ok || shownOption(scope, guarded.forms.genericLSigParams[overlayCosignerScope]) != boundary.CosignerScopeRekeyOnly {
		t.Fatalf("Guarded Allowlist scope = %+v (val=%q)", scope, guarded.forms.genericLSigParams[overlayCosignerScope])
	}
	if got := guarded.shownRekey(t); got != boundary.RekeySpendingKey {
		t.Fatalf("Guarded Allowlist rekey = %q, want spending_key", got)
	}
	rekey, _ := paramNamed(spec.Params, overlayRekey)
	if !slices.Equal(rekey.Options, []string{boundary.RekeySpendingKey}) {
		t.Fatalf("Guarded Allowlist rekey options = %v, want [spending_key]", rekey.Options)
	}

	// Submitting Guarded Allowlist sends cosigner_scope=rekey_only and spending_key.
	guarded.forms.genericLSigParams[boundary.ParameterRecipients] = recipient
	guarded.forms.genericLSigParams[overlayCosigner] = "WITNESS"
	guarded.forms.generateFocus = len(guarded.formSpec(t).Params)
	next, _ := guarded.handleGenerateParamsKeys(tea.KeyMsg{Type: tea.KeyEnter})
	submitted := next.(Model)
	if submitted.viewState != ViewGenerating {
		t.Fatalf("Guarded Allowlist submit view = %v, err = %q", submitted.viewState, submitted.forms.generateError)
	}
	if submitted.forms.pendingGenerateParams[overlayCosignerScope] != boundary.CosignerScopeRekeyOnly ||
		submitted.forms.pendingGenerateParams[overlayRekey] != boundary.RekeySpendingKey {
		t.Fatalf("Guarded Allowlist sent %v", submitted.forms.pendingGenerateParams)
	}

	// Switching Guarded Allowlist's Cosigner on to "all" restores refused rekey
	// and omits default cosigner_scope=all on submit.
	switched := overlayForm(t, boundedHostKeyType, 1)
	switched.forms.genericLSigParams[boundary.ParameterRecipients] = recipient
	switched.forms.genericLSigParams[overlayCosigner] = "WITNESS"
	switched = switched.pressOnField(t, overlayCosignerScope, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(">")})
	if switched.forms.genericLSigParams[overlayCosignerScope] != boundary.CosignerScopeAll {
		t.Fatalf("after cycling scope: %q, want all", switched.forms.genericLSigParams[overlayCosignerScope])
	}
	rekey, _ = paramNamed(switched.formSpec(t).Params, overlayRekey)
	if !slices.Equal(rekey.Options, []string{boundary.RekeyRefused, boundary.RekeySpendingKey}) {
		t.Fatalf("after switching to all, rekey options = %v", rekey.Options)
	}
	switched.forms.generateFocus = len(switched.formSpec(t).Params)
	next, _ = switched.handleGenerateParamsKeys(tea.KeyMsg{Type: tea.KeyEnter})
	if _, hasScope := next.(Model).forms.pendingGenerateParams[overlayCosignerScope]; hasScope {
		t.Fatalf("default cosigner_scope=all should be omitted: %v", next.(Model).forms.pendingGenerateParams)
	}

	// Under Custom bounds: adding a cosigner reveals Cosigner on; switching to
	// rekey_only restricts rekey to spending_key (unlisted) or plus_cosigned
	// (listed); clearing the optional cosigner clears and hides cosigner_scope.
	plain := overlayForm(t, plainEd25519KeyType, customBounds)
	if _, has := paramNamed(plain.formSpec(t).Params, overlayCosignerScope); has {
		t.Fatal("cosigner_scope shown without a cosigner")
	}
	plain.forms.genericLSigParams[overlayCosigner] = "WITNESS"
	plain = plain.pressOnField(t, overlayCosignerScope, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(">")})
	if plain.forms.genericLSigParams[overlayCosignerScope] != boundary.CosignerScopeRekeyOnly {
		t.Fatalf("scope = %q, want rekey_only", plain.forms.genericLSigParams[overlayCosignerScope])
	}
	if got := plain.shownRekey(t); got != boundary.RekeySpendingKey {
		t.Fatalf("unlisted rekey_only shownRekey = %q, want spending_key", got)
	}
	plain.forms.genericLSigParams[overlayList] = target
	rekey, _ = paramNamed(plain.formSpec(t).Params, overlayRekey)
	if !slices.Equal(rekey.Options, []string{boundary.RekeyPlusCosigned}) || plain.shownRekey(t) != boundary.RekeyPlusCosigned {
		t.Fatalf("listed rekey_only options = %v, shown = %q", rekey.Options, plain.shownRekey(t))
	}
	plain = plain.pressOnField(t, overlayCosigner, tea.KeyMsg{Type: tea.KeyBackspace})
	if plain.forms.genericLSigParams[overlayCosigner] != "" || plain.forms.genericLSigParams[overlayCosignerScope] != "" {
		t.Fatalf("clearing cosigner left cosigner=%q scope=%q", plain.forms.genericLSigParams[overlayCosigner], plain.forms.genericLSigParams[overlayCosignerScope])
	}
	if _, has := paramNamed(plain.formSpec(t).Params, overlayCosignerScope); has {
		t.Fatal("cosigner_scope remained visible after clearing cosigner")
	}

	// Importing a new cosigner from an optional-cosigner form must preserve a
	// chosen rekey_only scope and rekey setting instead of silently resetting them.
	for _, tc := range []struct {
		name   string
		preset int
	}{
		{"standard cosigned", standardCosigned},
		{"allowlist", 0},
		{"locked allowlist", 2},
		{"custom bounds", customBounds},
	} {
		t.Run("resumeCosignerImport preserves scope on "+tc.name, func(t *testing.T) {
			m := overlayForm(t, boundedHostKeyType, tc.preset)
			m.forms.genericLSigParams[overlayCosigner] = "OLD_WITNESS"
			m.forms.genericLSigParams[overlayCosignerScope] = boundary.CosignerScopeRekeyOnly
			m.forms.genericLSigParams[overlayRekey] = boundary.RekeySpendingKey
			m.cosigner.pendingKeyType = boundedHostKeyType
			m.cosigner.pendingWitnessID = "NEW_WITNESS"
			m = m.resumeCosignerImport()
			if got := m.forms.genericLSigParams[overlayCosigner]; got != "NEW_WITNESS" {
				t.Fatalf("cosigner = %q, want NEW_WITNESS", got)
			}
			if got := m.forms.genericLSigParams[overlayCosignerScope]; got != boundary.CosignerScopeRekeyOnly {
				t.Fatalf("cosigner_scope = %q, want rekey_only", got)
			}
			wantRekey := boundary.RekeySpendingKey
			if tc.preset == 2 {
				wantRekey = boundary.RekeyPlusCosigned
			}
			if got := m.shownRekey(t); got != wantRekey {
				t.Fatalf("shownRekey = %q, want %q", got, wantRekey)
			}
		})
	}
}

// A cosigner imported from the form comes back focused and in view: at 80x24 a
// bounds preset scrolls, and a keystroke on a hidden field would act on what
// the operator can't see.
func TestImportedCosignerIsFocusedInView(t *testing.T) {
	overlayInventory(t)
	for preset := range boundary.Presets() {
		m := sizedForTest(t, overlayForm(t, boundedHostKeyType, preset), MinWidth, MinHeight)
		_, hasRecipients := m.forms.genericLSigParams[boundary.ParameterRecipients]
		if hasRecipients {
			m.forms.genericLSigParams[boundary.ParameterRecipients] = testAddress(1)
		}
		m.cosigner.pendingKeyType = boundedHostKeyType
		m.cosigner.pendingWitnessID = "WITNESS"
		m = m.resumeCosignerImport()
		focus := m.forms.genericLSigParamOrder[m.forms.generateFocus]
		if focus != overlayCosigner || m.forms.genericLSigParams[overlayCosigner] != "WITNESS" {
			t.Fatalf("preset %d: focus %q, cosigner %q", preset, focus, m.forms.genericLSigParams[overlayCosigner])
		}
		if hasRecipients && m.forms.genericLSigParams[boundary.ParameterRecipients] != testAddress(1) {
			t.Fatalf("preset %d: the typed recipients were lost", preset)
		}
		if offset := m.forms.generateParamScrollOffset; m.forms.generateFocus < offset || m.forms.generateFocus >= offset+m.getMaxVisibleParams() {
			t.Fatalf("preset %d: focus %d is outside the visible rows from %d", preset, m.forms.generateFocus, offset)
		}
		if view := stripANSI(assertFitsWindow(t, m)); !strings.Contains(view, "Optional cosigner") && !strings.Contains(view, "Cosigner (required)") {
			t.Fatalf("preset %d: the focused cosigner control is not on screen:\n%s", preset, view)
		}
	}
}
