// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func writeImportArchive(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(strings.Repeat("archive ", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The passphrase page shows the file the file page chose, typed or picked
// in the browser, as text that no key changes, and offers no browser.
func TestBackupImportPassphrasePageFixesTheFile(t *testing.T) {
	dir := t.TempDir()
	path := writeImportArchive(t, dir, "lab.tar.gz")
	choose := map[string]func(*testing.T, Model) Model{
		"typed": func(t *testing.T, m Model) Model { return chooseImportFile(t, m, path) },
		"picked": func(t *testing.T, m Model) Model {
			m.backups.imp.path = dir + string(filepath.Separator)
			m = selectBrowserEntry(t, press(t, m, "ctrl+o"), "lab.tar.gz")
			m, cmd := pressKey(t, m, "enter")
			if m.browser.active() || m.backups.imp.phase != importChecking {
				t.Fatalf("choosing in the browser: browser open %v, phase %v; want the check started", m.browser.active(), m.backups.imp.phase)
			}
			m, _ = update(t, m, findMsg(cmd, isMsg[backupImportPreparedMsg]))
			return m
		},
	}
	for name, choose := range choose {
		t.Run(name, func(t *testing.T) {
			m := backupsModel()
			m, _ = pressKey(t, m, "i")
			m = choose(t, m)
			if !m.backups.imp.onPassphrasePage() || m.backups.imp.source.Path != path || m.backups.imp.focus != importFocusPassphrase {
				t.Fatalf("source %q focus %d, want %s on the passphrase page with the passphrase focused", m.backups.imp.source.Path, m.backups.imp.focus, path)
			}
			m, _ = pressKey(t, m, "x")
			if string(m.backups.imp.passphrase) != "x" {
				t.Fatalf("typing went to %q, not the passphrase", m.backups.imp.path)
			}
			for _, focus := range []int{importFocusPassphrase, importFocusButton} {
				m.backups.imp.focus = focus
				m, _ = pressKey(t, m, "backspace", "y", "ctrl+o")
				if m.browser.active() || m.backups.imp.source.Path != path {
					t.Fatalf("focus %d: browser open %v, source %q; the file must stay %s", focus, m.browser.active(), m.backups.imp.source.Path, path)
				}
			}
			view := stripANSI(m.renderViewContent())
			if !strings.Contains(view, path) || strings.Contains(view, "ctrl+o") || strings.Contains(m.viewFooterText(), "ctrl+o") {
				t.Fatalf("the page must show %s as text and offer no browser:\n%s\nfooter %q", path, view, m.viewFooterText())
			}
		})
	}
}

// esc on the passphrase page goes back to the file page, which keeps the path
// and offers the browser again, and clears the passphrase; esc there leaves.
func TestBackupImportEscGoesBackToTheFilePage(t *testing.T) {
	m, _, _ := importFixture(t)
	path := m.backups.imp.path
	secret := m.backups.imp.passphrase
	m, _ = pressKey(t, m, "esc")
	if m.viewState != ViewBackupImport || m.backups.imp.onPassphrasePage() || m.backups.imp.path != path {
		t.Fatalf("esc: view %v, passphrase page %v, path %q; want the file page with %s", m.viewState, m.backups.imp.onPassphrasePage(), m.backups.imp.path, path)
	}
	if m.backups.imp.passphrase != nil || !allZero(secret) {
		t.Fatalf("esc kept the passphrase: %q, buffer %q", m.backups.imp.passphrase, secret)
	}
	if view := stripANSI(m.renderViewContent()); !strings.Contains(view, "ctrl+o browses") {
		t.Fatalf("the file page does not offer the browser:\n%s", view)
	}
	m, _ = pressKey(t, m, "esc")
	if m.viewState != ViewBackups {
		t.Fatalf("esc on the file page: view %v, want Backups", m.viewState)
	}
}

// A file the check refuses stays on the file page, with the reason, before
// the passphrase is asked for.
func TestBackupImportRefusedFileStaysOnTheFilePage(t *testing.T) {
	for name, file := range map[string]string{
		"missing":      filepath.Join(t.TempDir(), "missing.tar.gz"),
		"not archives": writeImportArchive(t, t.TempDir(), "lab.json"),
	} {
		m := backupsModel()
		m, _ = pressKey(t, m, "i")
		m.backups.imp.path = file
		m, cmd := pressKey(t, m, "enter")
		m, _ = update(t, m, findMsg(cmd, isMsg[backupImportPreparedMsg]))
		if m.backups.imp.onPassphrasePage() || m.backups.imp.phase != importIdle || m.backups.imp.err == "" {
			t.Fatalf("%s: passphrase page %v, phase %v, error %q; want the file page with the reason", name, m.backups.imp.onPassphrasePage(), m.backups.imp.phase, m.backups.imp.err)
		}
	}
}

// The upload is the file the passphrase page showed: one that changed after
// it was chosen is refused before any request.
func TestBackupImportRefusesAFileChangedAfterItWasChosen(t *testing.T) {
	m, _, _ := importFixture(t)
	if err := os.WriteFile(m.backups.imp.source.Path, []byte(strings.Repeat("ARCHIVE ", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	m, cmd := pressKey(t, m, "enter")
	if m.backups.imp.phase != importPreparing {
		t.Fatalf("enter: phase %v, want the file checked again", m.backups.imp.phase)
	}
	m, cmd = update(t, m, findMsg(cmd, isMsg[backupImportPreparedMsg]))
	if ids := sentRequestIDs(cmd); ids != nil || m.backups.imp.phase != importIdle || !strings.Contains(m.backups.imp.err, "changed after it was chosen") {
		t.Fatalf("sent %v, phase %v, error %q; want the import refused", ids, m.backups.imp.phase, m.backups.imp.err)
	}
}

// A space typed into the path or the passphrase is kept: it arrives as a key
// of its own, not as runes.
func TestBackupImportFieldsTakeSpaces(t *testing.T) {
	space := func(m Model) Model {
		next, _ := m.handleKeyPress(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
		return next.(Model)
	}
	m := backupsModel()
	m.connectionState = ConnectionConnected
	m, _ = pressKey(t, m, "i", "a")
	m, _ = pressKey(t, space(m), "b")
	if m.backups.imp.path != "a b" {
		t.Fatalf("path %q, want %q", m.backups.imp.path, "a b")
	}
	m.backups.imp.source.Path = "lab.tar.gz"
	m, _ = pressKey(t, m, "c")
	m, _ = pressKey(t, space(m), "d")
	if string(m.backups.imp.passphrase) != "c d" {
		t.Fatalf("passphrase %q, want %q", m.backups.imp.passphrase, "c d")
	}
}

// Both pages fit the minimum window without the panel scroller, with a
// refusal of the length the signer gives, which stays in view: the file page
// with a path of a usual length, which its field and the refusal both show,
// and the passphrase page with any path, which it cuts to one line.
func TestBackupImportPagesFitAt80x24(t *testing.T) {
	usual := "/home/operator/aplane/backups/offsite-2026/aplane-backup-20261210-101500.123456789.tar.gz"
	long := "/" + strings.Repeat("a-long-directory-name/", 8) + "aplane-backup-20261210.tar.gz"
	filePage := Model{viewState: ViewBackupImport, standalone: true, connectionState: ConnectionConnected}
	filePage.backups.imp.path = usual
	filePage.backups.imp.err = "backup source unavailable: open " + usual + ": no such file or directory"
	passphrasePage := filePage
	passphrasePage.backups.imp.source.Path = long
	passphrasePage.backups.imp.source.Size = 1 << 20
	passphrasePage.backups.imp.passphrase = []byte("secret")
	passphrasePage.backups.imp.err = "Import failed: invalid backup contents: decrypt backup manifest: failed to decrypt data: cipher: message authentication failed"
	for name, m := range map[string]Model{"file page": filePage, "passphrase page": passphrasePage} {
		view := stripANSI(assertFitsWindow(t, sizedForTest(t, m, MinWidth, MinHeight)))
		if strings.Contains(view, "Panel lines") {
			t.Fatalf("%s: falls back to the panel scroller:\n%s", name, view)
		}
		for _, line := range strings.Split(view, "\n") {
			if visibleWidth(line) > MinWidth {
				t.Fatalf("%s: a line is wider than %d:\n%s", name, MinWidth, view)
			}
		}
		if !strings.Contains(view, "no such file or directory") && !strings.Contains(view, "message authentication failed") {
			t.Fatalf("%s: the refusal is not in view:\n%s", name, view)
		}
		if name == "passphrase page" && (!strings.Contains(view, "aplane-backup-20261210.tar.gz") || !strings.Contains(view, "IMPORT")) {
			t.Fatalf("%s: the file's name or the button is cut:\n%s", name, view)
		}
	}
}
