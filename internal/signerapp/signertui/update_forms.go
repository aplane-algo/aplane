// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

// Form handlers for import, generate, and delete operations.

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/cosigner/cosignerrefs"
	"github.com/aplane-algo/aplane/internal/keyinput"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/secretbuf"
	"github.com/aplane-algo/aplane/internal/textkeys"
)

// clearBackupPassphrases zeroes and drops the backup form's export and
// confirm passphrases.
func (m *Model) clearBackupPassphrases() {
	m.backup.exportPassphrase.Zero()
	m.backup.confirmPassphrase.Zero()
	m.backup.exportPassphrase = nil
	m.backup.confirmPassphrase = nil
}

// clearImportMnemonic drops the import form's recovery phrase, and the text area
// that held it. Its copies can't be zeroed (docs/ARCH_SECURITY.md, "Residual
// Copies").
func (m *Model) clearImportMnemonic() {
	m.forms.importMnemonicInput = newImportMnemonicInput()
}

func (m Model) handleBackupConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.clearBackupPassphrases()
		m.backup.confirmError = ""
		m.viewState = ViewBackups
		return m, nil
	case "tab", "shift+tab":
		m.backup.confirmFocus = (m.backup.confirmFocus + 1) % 2
		return m, nil
	case "enter":
		if m.backup.confirmFocus == 0 {
			m.backup.confirmFocus = 1
			return m, nil
		}
		if len(m.backup.exportPassphrase) == 0 {
			m.backup.confirmError = "Please enter an export passphrase"
			return m, nil
		}
		if !bytes.Equal(m.backup.exportPassphrase, m.backup.confirmPassphrase) {
			m.backup.confirmError = "Passphrases do not match"
			return m, nil
		}
		id := m.beginOperation(ViewBackingUp)
		send := m.sendBackupCmd(m.backup.exportPassphrase, id)
		m.clearBackupPassphrases()
		m.backup.confirmError = ""
		return m, send
	case "backspace":
		if m.backup.confirmFocus == 0 {
			m.backup.exportPassphrase = secretbuf.TrimRune(m.backup.exportPassphrase)
		} else {
			m.backup.confirmPassphrase = secretbuf.TrimRune(m.backup.confirmPassphrase)
		}
		m.backup.confirmError = ""
		return m, nil
	default:
		field := &m.backup.exportPassphrase
		if m.backup.confirmFocus != 0 {
			field = &m.backup.confirmPassphrase
		}
		if keyinput.EachRune(msg, func(r rune) { *field = secretbuf.AppendRune(*field, r) }) {
			m.backup.confirmError = ""
		}
	}
	return m, nil
}

func (m Model) handleBackupDisplayKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "esc", "enter", " ":
		created := filepath.Base(m.backup.archivePath)
		m.backup.archivePath = ""
		next, cmd := m.returnToBackups(created)
		return next, cmd
	}
	return m, nil
}

// handleGenerateDisplayKeys handles keyboard input on generate display screen
func (m Model) handleGenerateDisplayKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.forms.generatedWarningsOpen {
		// The full warnings cover the summary; any of these goes back to it.
		switch msg.String() {
		case "w", "W", "q", "esc", "enter", " ":
			m.forms.generatedWarningsOpen = false
		}
		return m, nil
	}
	switch msg.String() {
	case "e":
		return m.openCosignerExportFor(m.forms.generatedAddress, m.forms.generatedKeyType, ViewGenerateDisplay)
	case "s", "S":
		return m.saveGeneratedReceipt(), nil
	case "w", "W":
		m.forms.generatedWarningsOpen = len(m.forms.generatedWarnings) > 0
	case "q", "esc", "enter", " ":
		m.selectKeyByAddress(m.forms.generatedAddress)
		m.forms.generatedAddress = ""
		m.forms.generatedKeyType = ""
		m.forms.generatedWarnings = nil
		m.forms.generatedWarningsOpen = false
		m.forms.receipt = nil
		m.forms.receiptPath = ""
		m.forms.receiptError = ""
		m.viewState = ViewKeyList
	}

	return m, nil
}

// handleImportDisplayKeys handles keyboard input on import display screen
func (m Model) handleImportDisplayKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "esc", "enter", " ":
		// Return to key list
		m.forms.importedAddress = ""
		m.forms.importedKeyType = ""
		m.viewState = ViewKeyList
	}

	return m, nil
}

// Focus positions on the key import form.
const (
	keyImportFocusType = iota
	keyImportFocusMnemonic
	keyImportFocusLabel
	keyImportFocusButton
	keyImportFocusCount
)

// handleImportFormKeys handles keyboard input on import form
func (m Model) handleImportFormKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.forms.importFocus {
	case keyImportFocusMnemonic:
		switch msg.String() {
		case "esc":
			m.clearImportMnemonic()
			m.forms.importError = ""
			m.viewState = ViewKeyList
			return m, nil
		case "tab":
			return m.setImportFocus(keyImportFocusLabel)
		case "shift+tab":
			return m.setImportFocus(keyImportFocusType)
		case "enter":
			return m.submitImport()
		}

		if msg.Type == tea.KeySpace {
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}}
		}
		var cmd tea.Cmd
		m.forms.importMnemonicInput, cmd = textkeys.Update(m.forms.importMnemonicInput, msg)
		m.forms.importError = ""
		return m, cmd
	case keyImportFocusLabel:
		switch msg.String() {
		case "esc", "tab", "shift+tab", "enter":
			// As on the other fields.
		default:
			if edited, handled := editLabelField(m.forms.importLabel, msg); handled {
				m.forms.importLabel = edited
				m.forms.importError = ""
			}
			return m, nil
		}
	}

	switch msg.String() {
	case "esc":
		// Cancel and return to key list
		m.clearImportMnemonic()
		m.forms.importError = ""
		m.viewState = ViewKeyList
		return m, nil

	case "tab":
		return m.setImportFocus((m.forms.importFocus + 1) % keyImportFocusCount)

	case "shift+tab":
		return m.setImportFocus((m.forms.importFocus + keyImportFocusCount - 1) % keyImportFocusCount)

	case "up", "k":
		if m.forms.importFocus == keyImportFocusType && m.forms.importKeyType > 0 {
			m.forms.importKeyType--
		}
		return m, nil

	case "down", "j":
		// Dynamic bounds: the list is the signer's.
		if m.forms.importFocus == keyImportFocusType && m.forms.importKeyType < len(importKeyTypeIDs())-1 {
			m.forms.importKeyType++
		}
		return m, nil

	case "enter":
		switch m.forms.importFocus {
		case keyImportFocusType:
			return m.setImportFocus(keyImportFocusMnemonic)
		case keyImportFocusLabel, keyImportFocusButton:
			return m.submitImport()
		}
		return m, nil

	case " ":
		// Space submits on the button; the text fields take it above.
		if m.forms.importFocus == keyImportFocusButton {
			return m.submitImport()
		}
	}

	return m, nil
}

func (m Model) setImportFocus(focus int) (tea.Model, tea.Cmd) {
	m.forms.importFocus = focus
	if m.forms.importFocus == keyImportFocusMnemonic {
		return m, m.forms.importMnemonicInput.Focus()
	}
	m.forms.importMnemonicInput.Blur()
	return m, nil
}

func (m Model) importMnemonic() string {
	return strings.Join(strings.Fields(m.forms.importMnemonicInput.Value()), " ")
}

func (m Model) submitImport() (tea.Model, tea.Cmd) {
	mnemonic := m.importMnemonic()
	if mnemonic == "" {
		m.forms.importError = "Please enter a mnemonic phrase"
		return m, nil
	}
	if wordCount, expected := len(strings.Fields(mnemonic)), getExpectedImportWordCount(m.forms.importKeyType); wordCount != expected {
		m.forms.importError = fmt.Sprintf("Recovery phrase must contain %d words, got %d", expected, wordCount)
		return m, nil
	}

	keyType := getImportKeyTypeByIndex(m.forms.importKeyType)
	if keyType == "" {
		m.forms.importError = "Invalid key type selected"
		return m, nil
	}

	if spec := getParamSpecForKeyType(keyType); spec != nil {
		m = m.initGenericLSigParamsForKeyType(keyType)
		m.forms.generateFocus = 0
		m.forms.importError = ""
		m.viewState = ViewImportParams
		return m, nil
	}

	id := m.beginOperation(ViewImporting)
	return m, m.sendImportKeyCmd(keyType, mnemonic, nil, m.forms.importLabel, id)
}

// handleImportParamsKeys handles keyboard input on parameter input modal for import.
func (m Model) handleImportParamsKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	mnemonic := m.importMnemonic()
	submitFn := func(keyType string, params map[string]string, id string) tea.Cmd {
		return m.sendImportKeyCmd(keyType, mnemonic, params, m.forms.importLabel, id)
	}
	m, cmd, errStr := m.handleParamModalKeys(msg, getImportKeyTypeByIndex(m.forms.importKeyType), ViewImportForm, ViewImporting, submitFn)
	if errStr != "" || m.viewState == ViewImporting || m.viewState == ViewImportForm {
		m.forms.importError = errStr
	}
	return m, cmd
}

// handleGenerateFormKeys handles keyboard input on key type selection form.
// This is a clean selection screen - parameter input happens in ViewGenerateParams.
func (m Model) handleGenerateFormKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.forms.generateLabelFocused {
		switch msg.String() {
		case "tab", "shift+tab", "up":
			m.forms.generateLabelFocused = false
			return m, nil
		case "enter", "esc":
			// As on the list.
		default:
			if edited, handled := editLabelField(m.forms.generateLabel, msg); handled {
				m.forms.generateLabel = edited
				m.forms.generateError = ""
			}
			return m, nil
		}
	}
	switch msg.String() {
	case "tab", "shift+tab":
		m.forms.generateLabelFocused = true
		return m, nil

	case "esc":
		// Cancel and return to key list
		m.forms.generateError = ""
		m.viewState = ViewKeyList
		return m, nil

	case "up", "k":
		// Move to previous key type. A cursor key is a deliberate choice even at
		// the end of the list, so it clears generateNeedsChoice either way.
		m.forms.generateNeedsChoice = false
		if m.forms.generateKeyType > 0 {
			m.forms.generateKeyType--
		}
		return m, nil

	case "down", "j":
		// Move to next key type
		m.forms.generateNeedsChoice = false
		if m.forms.generateKeyType < len(generateKeyTypeIDs())-1 {
			m.forms.generateKeyType++
		}
		return m, nil

	case "t", "T":
		keyType := getKeyTypeByIndex(m.forms.generateKeyType)
		tmpl, ok := m.generateTemplateDetailsForKeyType(keyType)
		if !ok {
			m.forms.generateError = fmt.Sprintf("%s has no template details available", displayKeyType(keyType))
			return m, nil
		}
		next, cmd, errMsg := m.openLibraryTemplateDetails(tmpl, ViewGenerateForm)
		if errMsg != "" {
			next.forms.generateError = errMsg
			return next, nil
		}
		next.forms.generateError = ""
		return next, cmd

	case "enter", " ":
		if m.forms.generateNeedsChoice {
			m.forms.generateError = "Choose a key type first."
			return m, nil
		}
		if refusal := m.generateLabelRefusal(); refusal != "" {
			m.forms.generateError = refusal
			m.forms.generateLabelFocused = true
			return m, nil
		}
		keyType := getKeyTypeByIndex(m.forms.generateKeyType)
		if keyType == "" {
			m.forms.generateError = "Invalid key type selected"
			return m, nil
		}

		// A compiled list can stand in until the signer's arrives, so a selected type
		// may not be classified yet. Missing inventory isn't an answer that the type
		// is ordinary: the plain form would create the wrong request for a per-key one.
		takesBoundary, known := keyTypeTakesBoundary(keyType)
		if !known {
			m.forms.generateError = generateKeyTypesNotLoaded
			return m, m.sendListKeyTypesCmd()
		}
		m = m.endBoundaryFlow()
		if takesBoundary {
			m.forms.generateError = ""
			m.forms.boundaryKeyType = keyType
			m.forms.boundaryPresetIndex = 0
			m.viewState = ViewBoundaryPreset
			return m, nil
		}

		// For parameterized LSigs, transition to parameter input modal
		if spec := getParamSpecForKeyType(keyType); spec != nil {
			m = m.initGenericLSigParamsForKeyType(keyType)
			m.forms.generateFocus = 0 // Start at first parameter
			m.forms.generateError = ""
			m.viewState = ViewGenerateParams
			return m, nil
		}

		// For non-parameterized keys, generate immediately
		m.forms.generateError = ""
		id := m.beginOperation(ViewGenerating)
		return m, m.sendGenerateKeyCmd(keyType, nil, m.forms.generateLabel, id)
	}

	return m, nil
}

func (m Model) generateTemplateDetailsForKeyType(keyType string) (LibraryTemplateInfo, bool) {
	if tmpl, ok := m.findLibraryTemplateForKeyType(keyType); ok {
		return tmpl, true
	}
	info, ok := findServerKeyType(keyType)
	if !ok || info.AuthorizationKind != string(algorithm.AuthorizationLogicSig) {
		return LibraryTemplateInfo{}, false
	}
	return LibraryTemplateInfo{
		KeyType:      info.KeyType,
		TemplateType: libraryTypeCompiledProvider,
		DisplayName:  info.DisplayName,
		Description:  info.Description,
		Parameters:   info.CreationParams,
		RuntimeArgs:  info.RuntimeArgs,
		Installed:    true,
		Enabled:      true,
	}, true
}

func (m Model) findLibraryTemplateForKeyType(keyType string) (LibraryTemplateInfo, bool) {
	for _, tmpl := range m.library.templates {
		if tmpl.KeyType == keyType {
			return tmpl, true
		}
	}
	return LibraryTemplateInfo{}, false
}

// handleGenerateParamsKeys handles keyboard input on parameter input modal for generate.
func (m Model) handleGenerateParamsKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "esc" && m.cosigner.generateFromManager {
		m.cosigner.generateFromManager = false
		m.forms.generateError = ""
		m.viewState = ViewCosignerReferenceDetails
		return m, nil
	}
	submitFn := func(keyType string, params map[string]string, id string) tea.Cmd {
		return m.sendPrepareGenerateKeyCmd(keyType, params, m.forms.generateLabel, id)
	}
	escView := ViewGenerateForm
	if m.forms.boundaryPreset != nil {
		escView = ViewBoundaryPreset
	}
	m, cmd, errStr := m.handleParamModalKeys(msg, getKeyTypeByIndex(m.forms.generateKeyType), escView, ViewGenerating, submitFn)
	if errStr != "" || m.viewState == ViewGenerating || m.viewState == escView {
		m.forms.generateError = errStr
	}
	return m, cmd
}

// handleParamModalKeys is the shared handler for parameter input modals
// (generate and import) for keyType, the type the form was opened for.
// Returns the updated model, a tea.Cmd, and an error string for the caller to assign.
// Focus 0..len(params)-1 are the fields; len(params) is the submit button.
func (m Model) handleParamModalKeys(
	msg tea.KeyMsg,
	keyType string,
	escView, submitView ViewState,
	submitFn func(keyType string, params map[string]string, id string) tea.Cmd,
) (Model, tea.Cmd, string) {
	spec := m.paramSpecFor(keyType)
	if spec == nil {
		m.viewState = escView
		return m, nil, "Parameters not found"
	}
	params := spec.Params

	if param, ok := focusedParam(m.forms.generateFocus, params); ok && m.isCosignerSelectorParam(keyType, param) {
		if next, handled, errText := m.handleCosignerSelectorKey(msg, keyType, param); handled {
			return next, nil, errText
		}
	}
	if input, ok := paramTextInput(msg, m.forms.generateFocus, params); ok {
		return m.typeIntoCurrentParam(input, params)
	}

	focused, onField := focusedParam(m.forms.generateFocus, params)
	multiline := onField && isMultilineParamType(focused.Type)
	switch key := msg.String(); key {
	case "esc":
		m.viewState = escView
	case "tab":
		m = m.wrapParamFocusForward(params)
	case "up", "down":
		delta := 1
		if key == "up" {
			delta = -1
		}
		if multiline {
			m = m.scrollCurrentParamInput(params, delta)
		} else {
			m = m.moveParamFocus(delta, params)
		}
	case "shift+tab", "k":
		m = m.moveParamFocus(-1, params)
	case "j":
		m = m.moveParamFocus(1, params)
	case "<", ">":
		if onField {
			m = m.cycleParamChoiceOrMode(focused, params, key == ">")
		}
	case "left", "right":
		if onField && len(focused.Options) > 0 {
			m = m.cycleCurrentParamOption(params, choiceDelta(key == "right"))
		}
	case "backspace":
		if onField {
			m = m.deleteLastParamChar(focused.Name, params)
		}
	case "enter", " ":
		switch {
		case multiline:
			m = m.appendToCurrentParam("\n", params)
		case m.forms.generateFocus == len(params) || key == "enter":
			return m.submitParamModal(keyType, spec, submitView, submitFn)
		default:
			m = m.moveParamFocus(1, params)
		}
	case "pgup", "pgdown":
		if multiline {
			page := getFieldHeightForType(focused.Type)
			if key == "pgup" {
				page = -page
			}
			m = m.scrollCurrentParamInput(params, page)
		}
	case "home":
		if onField {
			m.setParamScroll(focused.Name, 0)
		}
	case "end":
		if onField {
			m = m.ensureCurrentParamInputVisible(params)
		}
	default:
		// Only printable input types; any other key would type its name.
		if msg.Type == tea.KeyRunes && onField {
			return m.typeIntoCurrentParam(string(msg.Runes), params)
		}
	}
	return m, nil, ""
}

// focusedParam returns the field at focus, or false when focus is on the
// submit button or out of range.
func focusedParam(focus int, params []lsigprovider.ParameterDef) (lsigprovider.ParameterDef, bool) {
	if focus < 0 || focus >= len(params) {
		return lsigprovider.ParameterDef{}, false
	}
	return params[focus], true
}

func choiceDelta(forward bool) int {
	if forward {
		return 1
	}
	return -1
}

// handleCosignerSelectorKey handles a key on a cosigner selector field, which
// is chosen from a picker rather than typed. It reports false for keys the
// generic handler should process (navigation).
func (m Model) handleCosignerSelectorKey(msg tea.KeyMsg, keyType string, param lsigprovider.ParameterDef) (Model, bool, string) {
	switch msg.String() {
	case "enter", " ":
		next, errText := m.openCosignerPicker(keyType, param.Name)
		return next, true, errText
	case "backspace", "delete":
		// An optional cosigner, as on the overlay form, can be removed again.
		// Clearing the cosigner also clears any chosen cosigner scope.
		if !param.Required && m.forms.genericLSigParams != nil {
			m.forms.genericLSigParams[param.Name] = ""
			if param.Name == overlayCosigner {
				m.forms.genericLSigParams[overlayCosignerScope] = ""
			}
		}
		return m, true, ""
	case "left", "right", "<", ">", "insert":
		return m, true, ""
	}
	if msg.Type == tea.KeyRunes {
		return m, true, ""
	}
	return m, false, ""
}

// typeIntoCurrentParam appends typed text to the focused field.
func (m Model) typeIntoCurrentParam(input string, params []lsigprovider.ParameterDef) (Model, tea.Cmd, string) {
	if !isASCIIText(input) {
		return m, nil, errParamNonASCII
	}
	return m.appendToCurrentParam(input, params), nil, ""
}

// moveParamFocus moves focus one step toward the fields' end (delta > 0) or
// start (delta < 0), stopping at the submit button and the first field, and
// keeps a newly focused field scrolled into view.
func (m Model) moveParamFocus(delta int, params []lsigprovider.ParameterDef) Model {
	switch {
	case delta < 0 && m.forms.generateFocus > 0:
		m.forms.generateFocus--
	case delta > 0 && m.forms.generateFocus < len(params):
		m.forms.generateFocus++
	default:
		return m
	}
	if m.forms.generateFocus < len(params) {
		m = m.ensureParamVisible(m.forms.generateFocus, m.getMaxVisibleParams())
	}
	return m
}

// wrapParamFocusForward moves focus forward, wrapping from the submit button
// to the first field.
func (m Model) wrapParamFocusForward(params []lsigprovider.ParameterDef) Model {
	m.forms.generateFocus = (m.forms.generateFocus + 1) % (len(params) + 1)
	if m.forms.generateFocus < len(params) {
		m = m.ensureParamVisible(m.forms.generateFocus, m.getMaxVisibleParams())
	}
	return m
}

// cycleParamChoiceOrMode steps a choice field to its next or previous option,
// or a field with several input modes to its next or previous mode, clearing
// the value typed in the old mode.
func (m Model) cycleParamChoiceOrMode(param lsigprovider.ParameterDef, params []lsigprovider.ParameterDef, forward bool) Model {
	if len(param.Options) > 0 {
		return m.cycleCurrentParamOption(params, choiceDelta(forward))
	}
	if modes := len(param.InputModes); modes > 1 {
		mode := (m.forms.genericLSigParamModes[param.Name] + choiceDelta(forward) + modes) % modes
		m.forms.genericLSigParamModes[param.Name] = mode
		m.forms.genericLSigParams[param.Name] = ""
		m.setParamScroll(param.Name, 0)
	}
	return m
}

func (m Model) deleteLastParamChar(name string, params []lsigprovider.ParameterDef) Model {
	if val := m.forms.genericLSigParams[name]; val != "" {
		m.forms.genericLSigParams[name] = val[:len(val)-1]
	}
	return m.ensureCurrentParamInputVisible(params)
}

// submitParamModal validates the form and starts the submit operation.
func (m Model) submitParamModal(
	keyType string,
	spec *paramSpec,
	submitView ViewState,
	submitFn func(keyType string, params map[string]string, id string) tea.Cmd,
) (Model, tea.Cmd, string) {
	// An optional cosigner, as on a plain host, may be left empty.
	for _, param := range spec.Params {
		if param.Required && m.isCosignerSelectorParam(keyType, param) && strings.TrimSpace(m.forms.genericLSigParams[param.Name]) == "" {
			return m, nil, "Choose a cosigner before continuing"
		}
	}
	transformedParams, err := m.applyInputModeTransforms(spec.Params)
	if err != nil {
		return m, nil, err.Error()
	}
	if err := spec.Validate(transformedParams); err != nil {
		return m, nil, err.Error()
	}
	if spec.Overlay {
		transformedParams = dropEmptyParameters(transformedParams)
	}
	if preset := m.activeBoundaryPreset(keyType); preset != nil {
		// A preset's choice the form shows, such as the overlay form's rekey
		// setting, is the operator's to change, so only the rest are fixed.
		for name, value := range preset.Fixed {
			if _, shown := paramNamed(spec.Params, name); !shown {
				transformedParams[name] = value
			}
		}
	}
	m.forms.pendingGenerateParams = transformedParams
	id := m.beginOperation(submitView)
	return m, submitFn(keyType, transformedParams, id), ""
}

const errParamNonASCII = "Parameters accept ASCII characters only"

// paramTextInput returns the text a key types into the focused parameter when
// that key would otherwise navigate. j, k, space, < and > move focus or cycle
// choices elsewhere, but type into a free-text field. Choice fields and the
// submit button keep the navigation meaning.
func paramTextInput(msg tea.KeyMsg, focus int, params []lsigprovider.ParameterDef) (string, bool) {
	if focus < 0 || focus >= len(params) || len(params[focus].Options) > 0 || msg.Paste {
		return "", false
	}
	switch key := msg.String(); key {
	case "j", "k", " ":
		return key, true
	case "<", ">":
		return key, len(params[focus].InputModes) <= 1
	}
	return "", false
}

func isASCIIText(input string) bool {
	for _, r := range input {
		if r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

// initGenericLSigParamsForKeyType initializes the parameter map for a generic
// LogicSig of keyType.
func (m Model) initGenericLSigParamsForKeyType(keyType string) Model {
	// The form is built from empty values, never from an earlier form's.
	previous := m.forms.genericLSigParams
	m.forms.genericLSigParams = make(map[string]string)
	spec := m.paramSpecFor(keyType)
	if spec == nil {
		m.forms.genericLSigParams = previous
		return m
	}

	params := spec.Params
	m.forms.genericLSigParamOrder = make([]string, len(params))
	m.forms.genericLSigParamModes = make(map[string]int)
	m.forms.genericLSigParamScroll = make(map[string]int)
	preset := m.activeBoundaryPreset(keyType)
	for i, p := range params {
		m.forms.genericLSigParamOrder[i] = p.Name
		m.forms.genericLSigParams[p.Name] = defaultParamValue(p)
		// A preset's choice the form shows, such as the overlay form's rekey
		// setting, starts as the preset made it.
		if preset != nil {
			if value, ok := preset.Fixed[p.Name]; ok {
				m.forms.genericLSigParams[p.Name] = value
			}
		}
		m.forms.genericLSigParamModes[p.Name] = 0 // Default to first input mode
		m.forms.genericLSigParamScroll[p.Name] = 0
	}
	m.forms.generateParamScrollOffset = 0 // Reset scroll when initializing params
	return m
}

// resumeCosignerImport refills the form after a cosigner imported from it: what
// the operator typed stays, the cosigner field takes the import, and focus moves
// to that field, scrolled into view, so the next keystroke acts on what the
// operator sees.
func (m Model) resumeCosignerImport() Model {
	oldParams := m.forms.genericLSigParams
	keyType := m.cosigner.pendingKeyType
	m = m.initGenericLSigParamsForKeyType(keyType)
	for name, value := range oldParams {
		if _, ok := m.forms.genericLSigParams[name]; ok {
			m.forms.genericLSigParams[name] = value
		}
	}
	if _, ok := m.forms.genericLSigParams[cosignerrefs.ParamCosignerName]; ok {
		m.forms.genericLSigParams[cosignerrefs.ParamCosignerName] = m.cosigner.pendingWitnessID
		// Re-resolve the form now that a cosigner is filled so dynamic overlay
		// fields (such as cosigner_scope) keep any value the operator chose.
		if spec := m.paramSpecFor(keyType); spec != nil {
			m.forms.genericLSigParamOrder = make([]string, len(spec.Params))
			for i, p := range spec.Params {
				m.forms.genericLSigParamOrder[i] = p.Name
				if p.Name == cosignerrefs.ParamCosignerName {
					continue
				}
				if value, existed := oldParams[p.Name]; existed {
					m.forms.genericLSigParams[p.Name] = value
				} else if _, present := m.forms.genericLSigParams[p.Name]; !present {
					m.forms.genericLSigParams[p.Name] = defaultParamValue(p)
				}
			}
		}
		for index, name := range m.forms.genericLSigParamOrder {
			if name == cosignerrefs.ParamCosignerName {
				m.forms.generateFocus = index
				m = m.ensureParamVisible(index, m.getMaxVisibleParams())
				break
			}
		}
	}
	m.cosigner.pendingKeyType = ""
	m.cosigner.pendingWitnessID = ""
	m.cosigner.requiredKeyTypes = nil
	return m
}

// ensureParamVisible adjusts scroll offset to ensure the focused parameter is visible.
func (m Model) ensureParamVisible(paramIdx, maxVisibleParams int) Model {
	if paramIdx < 0 {
		return m
	}
	// Scroll up if focused param is above visible area
	if paramIdx < m.forms.generateParamScrollOffset {
		m.forms.generateParamScrollOffset = paramIdx
	}
	// Scroll down if focused param is below visible area
	if paramIdx >= m.forms.generateParamScrollOffset+maxVisibleParams {
		m.forms.generateParamScrollOffset = paramIdx - maxVisibleParams + 1
	}
	return m
}

// getMaxVisibleParams returns max visible params based on the popup's
// height, which follows the status bar as drawn.
func (m Model) getMaxVisibleParams() int {
	reservedLines := 12
	availableHeight := m.popupContentHeight() - reservedLines
	if availableHeight < 8 {
		availableHeight = 8
	}
	maxVisibleParams := availableHeight / 8
	if maxVisibleParams < 1 {
		maxVisibleParams = 1
	}
	return maxVisibleParams
}

// appendToCurrentParam appends input to the currently focused parameter field.
// It strips bracketed paste sequences and other non-printable characters.
// In ViewGenerateParams, focus 0..N-1 are the parameters. Every way into a
// parameter form fills genericLSigParams first, and the views a failed
// generate or import returns to (generateErrorView, importErrorView, the
// generating case of failOperationInProgress) open one only when it is
// filled.
func (m Model) appendToCurrentParam(input string, params []lsigprovider.ParameterDef) Model {
	paramIdx := m.forms.generateFocus
	if paramIdx < 0 || paramIdx >= len(params) {
		return m
	}

	paramDef := params[paramIdx]
	if len(paramDef.Options) > 0 {
		return m
	}
	currentVal := m.forms.genericLSigParams[paramDef.Name]

	effectiveType := m.effectiveParamInputType(paramDef)
	maxLen := getMaxInputLengthForType(effectiveType, paramDef.MaxLength)
	lineMaxLen := 0
	if effectiveType == "address[]" {
		lineMaxLen = max(getFieldWidthForType(effectiveType, paramDef.MaxLength)-1, 1)
	}

	for _, r := range input {
		char, allowed := paramInputChar(effectiveType, r)
		if !allowed || len(currentVal) >= maxLen {
			continue
		}
		if lineMaxLen > 0 && char != '\n' && currentParamLineLength(currentVal) >= lineMaxLen {
			continue
		}
		currentVal += string(char)
	}

	m.forms.genericLSigParams[paramDef.Name] = currentVal
	m = m.ensureCurrentParamInputVisible(params)
	return m
}

// effectiveParamInputType is the type that governs what may be typed into a
// field: the selected input mode's type overrides the declared type.
func (m Model) effectiveParamInputType(paramDef lsigprovider.ParameterDef) string {
	if len(paramDef.InputModes) > 1 && m.forms.genericLSigParamModes != nil {
		modeIdx := m.forms.genericLSigParamModes[paramDef.Name]
		if modeIdx >= 0 && modeIdx < len(paramDef.InputModes) && paramDef.InputModes[modeIdx].InputType != "" {
			return paramDef.InputModes[modeIdx].InputType
		}
	}
	return paramDef.Type
}

// paramInputChar normalizes one typed rune for a field of the given type and
// reports whether the field accepts it. Non-ASCII runes are never accepted,
// so a wider rune is never narrowed to the ASCII byte it happens to end in.
func paramInputChar(inputType string, r rune) (byte, bool) {
	if r > unicode.MaxASCII {
		return 0, false
	}
	char := byte(r)
	isDigit := char >= '0' && char <= '9'
	switch inputType {
	case "address":
		// Algorand addresses are base32: uppercase alphanumeric.
		if char >= 'a' && char <= 'z' {
			char = char - 'a' + 'A'
		}
		return char, (char >= 'A' && char <= 'Z') || isDigit
	case "address[]":
		switch char {
		case '\r':
			return 0, false
		case ',', ' ':
			char = '\n'
		}
		isLetter := (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z')
		return char, char == '\n' || char == '@' || isLetter || isDigit
	case "uint64":
		return char, isDigit
	case "bytes":
		// Hex, normalized to lowercase.
		if char >= 'A' && char <= 'F' {
			char = char - 'A' + 'a'
		}
		return char, (char >= 'a' && char <= 'f') || isDigit
	default:
		// Printable ASCII only: strips escape sequences and paste brackets.
		return char, char >= 32 && char <= 126
	}
}

func defaultParamValue(paramDef lsigprovider.ParameterDef) string {
	if paramDef.Name == cosignerrefs.ParamCosignerName && len(paramDef.Options) > 1 {
		return ""
	}
	if paramDef.Default != "" {
		return paramDef.Default
	}
	if len(paramDef.Options) > 0 {
		return paramDef.Options[0]
	}
	return ""
}

func (m Model) cycleCurrentParamOption(params []lsigprovider.ParameterDef, delta int) Model {
	if m.forms.generateFocus < 0 || m.forms.generateFocus >= len(params) {
		return m
	}
	paramDef := params[m.forms.generateFocus]
	if len(paramDef.Options) == 0 {
		return m
	}
	// Step from the option on screen, which a stored value the field no longer
	// offers is not.
	current := max(indexOfOption(paramDef.Options, shownOption(paramDef, m.forms.genericLSigParams[paramDef.Name])), 0)
	current = (current + delta + len(paramDef.Options)) % len(paramDef.Options)
	m.forms.genericLSigParams[paramDef.Name] = paramDef.Options[current]
	return m
}

func indexOfOption(options []string, value string) int {
	for i, option := range options {
		if option == value {
			return i
		}
	}
	return -1
}

func (m Model) ensureCurrentParamInputVisible(params []lsigprovider.ParameterDef) Model {
	paramIdx := m.forms.generateFocus
	if paramIdx < 0 || paramIdx >= len(params) {
		return m
	}
	paramDef := params[paramIdx]
	if !isMultilineParamType(paramDef.Type) {
		return m
	}
	lines := strings.Split(m.forms.genericLSigParams[paramDef.Name], "\n")
	maxOffset := maxParamInputScrollOffset(lines, getFieldHeightForType(paramDef.Type))
	m.setParamScroll(paramDef.Name, maxOffset)
	return m
}

func (m Model) scrollCurrentParamInput(params []lsigprovider.ParameterDef, delta int) Model {
	paramIdx := m.forms.generateFocus
	if paramIdx < 0 || paramIdx >= len(params) {
		return m
	}
	paramDef := params[paramIdx]
	if !isMultilineParamType(paramDef.Type) {
		return m
	}
	lines := strings.Split(m.forms.genericLSigParams[paramDef.Name], "\n")
	maxOffset := maxParamInputScrollOffset(lines, getFieldHeightForType(paramDef.Type))
	next := m.forms.genericLSigParamScroll[paramDef.Name] + delta
	if next < 0 {
		next = 0
	}
	if next > maxOffset {
		next = maxOffset
	}
	m.setParamScroll(paramDef.Name, next)
	return m
}

func (m *Model) setParamScroll(paramName string, offset int) {
	if m.forms.genericLSigParamScroll == nil {
		m.forms.genericLSigParamScroll = make(map[string]int)
	}
	m.forms.genericLSigParamScroll[paramName] = offset
}

func maxParamInputScrollOffset(lines []string, fieldHeight int) int {
	if fieldHeight < 1 {
		fieldHeight = 1
	}
	maxOffset := len(lines) - fieldHeight
	if maxOffset < 0 {
		return 0
	}
	return maxOffset
}

func currentParamLineLength(value string) int {
	lastNewline := strings.LastIndex(value, "\n")
	if lastNewline >= 0 {
		value = value[lastNewline+1:]
	}
	return len([]rune(value))
}

// handleDeleteConfirmKeys handles keyboard input on delete confirmation dialog
func (m Model) handleDeleteConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "n":
		return m.cancelDeleteConfirm(), nil

	case "tab", "left", "right", "h", "l":
		// Toggle between Cancel and Delete buttons
		m.del.focus = (m.del.focus + 1) % 2
		return m, nil

	case "enter", " ":
		if m.del.focus == 0 {
			return m.cancelDeleteConfirm(), nil
		}
		return m.sendDeleteConfirm()

	case "y":
		// Quick confirm delete
		return m.sendDeleteConfirm()
	}

	return m, nil
}

// cancelDeleteConfirm closes the delete dialog and returns to the key list.
func (m Model) cancelDeleteConfirm() Model {
	m.del.address = ""
	m.del.keyType = ""
	m.viewState = ViewKeyList
	return m
}

// sendDeleteConfirm sends the delete the dialog confirms.
func (m Model) sendDeleteConfirm() (tea.Model, tea.Cmd) {
	id := m.beginOperation(ViewDeleting)
	return m, m.sendDeleteKeyCmd(m.del.address, id)
}

func (m Model) openManualLockConfirm() (tea.Model, tea.Cmd) {
	m.manualLock.focus = 0
	m.manualLock.returnView = m.viewState
	m.viewState = ViewLockConfirm
	return m, nil
}

// handleLockConfirmKeys handles keyboard input on the manual lock confirmation dialog.
func (m Model) handleLockConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "n":
		m.manualLock.focus = 0
		m.viewState = m.lockConfirmReturnView()
		return m, nil

	case "tab", "left", "right", "h", "l":
		m.manualLock.focus = (m.manualLock.focus + 1) % 2
		return m, nil

	case "enter", " ":
		if m.manualLock.focus == 0 {
			m.viewState = m.lockConfirmReturnView()
			return m, nil
		}
		return m.startManualLock()

	case "y":
		return m.startManualLock()
	}

	return m, nil
}

func (m Model) startManualLock() (tea.Model, tea.Cmd) {
	m.manualLock.pending = true
	m.manualLock.focus = 0
	m.viewState = m.lockConfirmReturnView()
	m.lastError = ""
	return m, m.sendLockIdentityCmd(manualLockReason)
}

// handleDisplaceConfirmKeys handles keyboard input on the displacement confirmation modal
func (m Model) handleDisplaceConfirmKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "n":
		// Cancel - disconnect and exit
		m.disconnectAdminClient()
		return m, tea.Quit

	case "y":
		// Quick confirm - displace the existing client
		return m, m.sendDisplaceConfirmCmd()

	case "tab", "left", "right", "h", "l":
		// Toggle between Cancel and Proceed buttons
		m.displaceConfirmFocus = (m.displaceConfirmFocus + 1) % 2
		return m, nil

	case "enter", " ":
		if m.displaceConfirmFocus == 1 {
			// Proceed - displace the existing client
			return m, m.sendDisplaceConfirmCmd()
		}
		// Cancel - disconnect and exit
		m.disconnectAdminClient()
		return m, tea.Quit
	}

	return m, nil
}

// applyInputModeTransforms applies any transforms required by selected input modes.
// For example, if a user selected "preimage" mode for a hash parameter, this hashes the input.
func (m Model) applyInputModeTransforms(params []lsigprovider.ParameterDef) (map[string]string, error) {
	result := make(map[string]string)

	for _, paramDef := range params {
		value := m.forms.genericLSigParams[paramDef.Name]
		if len(paramDef.Options) > 0 {
			// What the field shows is what is sent.
			value = shownOption(paramDef, value)
		}
		if paramDef.Type == "address[]" {
			var err error
			value, err = resolveAddressListValue(value)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", paramDef.Name, err)
			}
		}

		// Check if this parameter has input modes and the selected mode requires a transform.
		if modeIdx := m.forms.genericLSigParamModes[paramDef.Name]; modeIdx >= 0 && modeIdx < len(paramDef.InputModes) {
			var err error
			value, err = transformInput(paramDef.Name, paramDef.InputModes[modeIdx], value)
			if err != nil {
				return nil, err
			}
		}

		result[paramDef.Name] = value
	}

	return lsigprovider.NormalizeCreationParams(result, params)
}

// transformInput is what is sent for a value typed in an input mode: its
// SHA-256 or SHA-512/256 hash in hex where the mode asks for one, taken over
// the text or over the bytes its hex names, and otherwise the value itself.
// An empty value is not hashed.
func transformInput(param string, mode lsigprovider.InputMode, value string) (string, error) {
	if (mode.Transform != "sha256" && mode.Transform != "sha512_256") || value == "" {
		return value, nil
	}
	// String input: use raw bytes directly
	inputBytes := []byte(value)
	if mode.InputType != "string" {
		// Hex input: decode first
		decoded, err := hex.DecodeString(value)
		if err != nil {
			return "", fmt.Errorf("%s: invalid hex input for %s mode", param, mode.Name)
		}
		inputBytes = decoded
	}
	if mode.Transform == "sha256" {
		hash := sha256.Sum256(inputBytes)
		return hex.EncodeToString(hash[:]), nil
	}
	hash := sha512.Sum512_256(inputBytes)
	return hex.EncodeToString(hash[:]), nil
}

// selectKeyByAddress sets the selected key index to the key matching the given address.
// It also adjusts scrollOffset to ensure the key is visible.
func (m *Model) selectKeyByAddress(address string) {
	for _, k := range m.keylist.keys {
		if k.Address == address {
			m.keylist.cosignerKeys = m.isCosignerNode()
			m.keylist.selectedKey = 0
			displayKeys := m.filteredKeys()
			for i, displayKey := range displayKeys {
				if displayKey.Address == address {
					m.keylist.selectedKey = i
					break
				}
			}
			m.keylist.scrollOffset = m.keyListScrollOffset(len(displayKeys))
			return
		}
	}
}
