// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// Every text field takes a typed space. The terminal delivers it as a key of
// its own type, not as runes, so a field that reads only runes drops it; each
// field's own check decides whether its value may hold one.
func TestEveryTextFieldTakesATypedSpace(t *testing.T) {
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
	adminEdit.admin.editingRow = 0
	keyFilter := Model{viewState: ViewKeyList}
	keyFilter.keylist.filterActive = true

	for name, field := range map[string]struct {
		m     Model
		value func(Model) string
	}{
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
	} {
		m := field.m
		m.connectionState = ConnectionConnected
		m.signerState = signerRuntimeUnlocked
		for _, key := range []tea.KeyMsg{
			{Type: tea.KeyRunes, Runes: []rune("a")},
			{Type: tea.KeySpace, Runes: []rune{' '}},
			{Type: tea.KeyRunes, Runes: []rune("b")},
		} {
			next, _ := m.handleKeyPress(key)
			m = next.(Model)
		}
		if got := field.value(m); got != "a b" {
			t.Errorf("%s: typing a, space, b gave %q", name, got)
		}
	}
}
