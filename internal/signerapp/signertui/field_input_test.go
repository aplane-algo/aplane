// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

type textField struct {
	m     Model
	value func(Model) string
}

// textFields is every text field, keyed by name, each in a model that has it
// focused and takes keys.
func textFields() map[string]textField {
	cosignerExport := Model{viewState: ViewCosignerExportPath}
	cosignerExport.cosigner.exportWitnessID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	backupExport := Model{viewState: ViewBackupExport}
	backupExport.backups.export.target = BackupInfo{FileName: "aplane-backup-x.tar.gz"}
	clientPath := Model{viewState: ViewImportClientKey}
	clientPath.clients.importFocus = importClientKeyFocusPath
	clientLabel := Model{viewState: ViewImportClientKey}
	clientLabel.clients.importFocus = importClientKeyFocusLabel
	cosignerName := Model{viewState: ViewCosignerImportForm}
	cosignerName.cosigner.importFocus = 1
	importPassphrase := Model{viewState: ViewBackupImport}
	importPassphrase.backups.imp.source.Path = "lab.tar.gz"
	backupConfirm := Model{viewState: ViewBackupConfirm}
	backupConfirm.backup.confirmFocus = 1
	adminEdit := Model{viewState: ViewAdminPanel}
	adminEdit.admin.settings = &AdminSettings{PassphraseMethod: "none", Theme: "auto"}
	adminEdit.admin.editingRow = 2 // the passphrase timeout, typed as text
	keyFilter := Model{viewState: ViewKeyList}
	keyFilter.keylist.filterActive = true

	fields := map[string]textField{
		"backup export directory":  {backupExport, func(m Model) string { return m.backups.export.dir }},
		"backup import path":       {Model{viewState: ViewBackupImport}, func(m Model) string { return m.backups.imp.path }},
		"backup import passphrase": {importPassphrase, func(m Model) string { return string(m.backups.imp.passphrase) }},
		"cosigner export path":     {cosignerExport, func(m Model) string { return m.cosigner.exportPath }},
		"cosigner import path":     {Model{viewState: ViewCosignerImportForm}, func(m Model) string { return m.cosigner.importPath }},
		"cosigner import name":     {cosignerName, func(m Model) string { return m.cosigner.importName }},
		"client key path":          {clientPath, func(m Model) string { return m.clients.importPath }},
		"client key label":         {clientLabel, func(m Model) string { return m.clients.importLabel }},
		"policy apply path":        {policyApplyFormModel(""), func(m Model) string { return m.policies.apply.path }},
		"policy export path":       {Model{viewState: ViewPolicyExportForm}, func(m Model) string { return m.policies.export.path }},
		"node preset name":         {Model{viewState: ViewPolicyPresetName}, func(m Model) string { return m.policies.nodePresets.name.name }},
		"login passphrase":         {Model{viewState: ViewAuth}, func(m Model) string { return string(m.auth.passphraseInput) }},
		"unlock passphrase":        {Model{viewState: ViewUnlock}, func(m Model) string { return string(m.auth.passphraseInput) }},
		"backup passphrase":        {Model{viewState: ViewBackupConfirm}, func(m Model) string { return string(m.backup.exportPassphrase) }},
		"backup confirmation":      {backupConfirm, func(m Model) string { return string(m.backup.confirmPassphrase) }},
		"restore passphrase":       {Model{viewState: ViewRestorePassphrase}, func(m Model) string { return string(m.restore.passphrase) }},
		"mnemonic export":          {Model{viewState: ViewMnemonicExport}, func(m Model) string { return string(m.mnemonicExport.passphrase) }},
		"source token":             {sourceTokensFormModel(), func(m Model) string { return string(m.sourceTokens.token) }},
		"admin setting":            {adminEdit, func(m Model) string { return m.admin.editValue }},
		"key filter":               {keyFilter, func(m Model) string { return m.keylist.filterInput }},
		"change reject reason":     {Model{viewState: ViewChangeReject}, func(m Model) string { return m.changes.reject.reason }},
	}
	for name, field := range fields {
		field.m.connectionState = ConnectionConnected
		field.m.signerState = signerRuntimeUnlocked
		fields[name] = field
	}
	return fields
}

func typeKeys(m Model, keys ...tea.KeyMsg) Model {
	for _, key := range keys {
		next, _ := m.handleKeyPress(key)
		m = next.(Model)
	}
	return m
}

func runesKey(text string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(text)} }

// Every text field takes what is typed: a space, which the terminal delivers
// as a key of its own type, any script's characters, and a paste. Control
// characters in a paste are dropped, and backspace removes a whole character.
// Each field's own check decides what its value may hold.
func TestEveryTextFieldTakesWhatIsTyped(t *testing.T) {
	for name, field := range textFields() {
		m := typeKeys(field.m,
			runesKey("a"),
			tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}},
			runesKey("é"),
			tea.KeyMsg{Type: tea.KeyBackspace},
			runesKey("ü"),
			tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("\tж\x1b[2J\n"), Paste: true},
		)
		if got := field.value(m); got != "a üж[2J" {
			t.Errorf("%s: got %q, want %q", name, got, "a üж[2J")
		}
	}
}

// No field draws what is typed into it raw: a bidirectional override typed or
// pasted into any field shows escaped, so it cannot reorder what the operator
// sees. The view escapes it before layout, so the box is measured as shown,
// not only in the whole-screen pass View adds. The login passphrase is
// checked unmasked, its zero value here.
func TestNoTextFieldDrawsAFormatCharacter(t *testing.T) {
	for name, field := range textFields() {
		m := sizedForTest(t, field.m, MinWidth, MinHeight)
		m = typeKeys(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x\u202ey"), Paste: true})
		if field.value(m) != "x\u202ey" {
			t.Fatalf("%s: took %q", name, field.value(m))
		}
		if view := m.renderViewContent(); strings.ContainsRune(view, '\u202e') {
			t.Errorf("%s: lays out U+202E raw:\n%s", name, stripANSI(view))
		}
	}
}

// A masked field shows one star for each character, so the stars do not tell
// a non-ASCII character from an ASCII one.
func TestSecretFieldsShowOneStarPerCharacter(t *testing.T) {
	login := textFields()["login passphrase"]
	login.m.auth.passphraseMasked = true
	for name, field := range map[string]textField{
		"login passphrase":         login,
		"backup passphrase":        textFields()["backup passphrase"],
		"backup confirmation":      textFields()["backup confirmation"],
		"restore passphrase":       textFields()["restore passphrase"],
		"backup import passphrase": textFields()["backup import passphrase"],
		"mnemonic export":          textFields()["mnemonic export"],
		"source token":             textFields()["source token"],
	} {
		m := sizedForTest(t, field.m, MinWidth, MinHeight)
		m = typeKeys(m, runesKey("äöü"))
		view := stripANSI(m.View())
		if !strings.Contains(view, "***") || strings.Contains(view, "****") {
			t.Errorf("%s: three characters do not show as three stars:\n%s", name, view)
		}
	}
}
