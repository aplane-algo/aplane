// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package tui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/adminproto"
	"github.com/aplane-algo/aplane/internal/apadminapp"
	"github.com/aplane-algo/aplane/internal/backup"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/protocol"
	"github.com/aplane-algo/aplane/internal/secretbuf"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// Importing adds an archive from this machine to the signer's repository, as
// apadmin backup import does: begin an upload, append it in chunks, then
// commit with the backup passphrase, which the signer uses to check every
// key before publishing the archive. Import never changes keys.
//
// The form has two pages. The file page takes the archive's path, typed or
// chosen with ctrl+o, and checks the file. The passphrase page shows that
// file, which it cannot change, and takes the passphrase; esc goes back to
// the file page.
//
// Two replies may arrive after the page has stopped waiting, and both are
// kept by request ID rather than ignored:
//   - a begin abandoned before its reply: the reply names an upload that is
//     then aborted;
//   - a commit whose outcome is unresolved: once sent, the signer finishes
//     validating and publishing whatever the client does, so its reply, when
//     it comes, settles the outcome. If the connection was lost, no reply
//     will come, and the next list settles it instead: listed with the same
//     checksum means it succeeded; absent means it may still be validating,
//     never that it failed.

type backupImportPhase int

const (
	importIdle backupImportPhase = iota
	// importChecking and importPreparing check and hash the local archive
	// off the event loop; a large file on slow storage must not freeze the
	// TUI. importChecking checks the file the file page chose;
	// importPreparing checks it again when the import starts.
	importChecking
	importPreparing
	importBeginning
	importUploading
	importCommitting
)

// Focus positions on the passphrase page.
const (
	importFocusPassphrase = iota
	importFocusButton
)

type backupImportState struct {
	// path is the file page's field.
	path       string
	passphrase []byte
	focus      int
	err        string

	phase backupImportPhase
	// source is the checked archive the passphrase page shows and imports;
	// the form is on that page while it is set.
	source    apadminapp.BackupImportSource
	file      *os.File
	uploadID  string
	pendingID string
	offset    int64

	// canceledBegins are begin requests abandoned before their reply.
	canceledBegins map[string]bool
	// unresolved are committed imports whose outcome is not known yet. There
	// can be several: an import left unresolved by a lost connection is
	// still tracked while a later one is left by esc.
	unresolved []unresolvedBackupImport
}

// backupCommitWait is how long the page waits on a commit before leaving its
// outcome unresolved; the signer's validation has no such limit.
var backupCommitWait = apadminapp.BackupCommitTimeout

// onPassphrasePage reports whether the form is on its passphrase page.
func (imp *backupImportState) onPassphrasePage() bool {
	return imp.source.Path != ""
}

// backupImportPreparedMsg carries the local archive check, run off the event
// loop. token names the attempt; a stale result is ignored.
type backupImportPreparedMsg struct {
	token  string
	source apadminapp.BackupImportSource
	err    error
}

// backupCommitTimeoutMsg fires when the page stops waiting on a commit.
type backupCommitTimeoutMsg struct{ id string }

type unresolvedBackupImport struct {
	name     string
	checksum string
	size     int64
	// commitID names the commit whose reply would settle the outcome; it is
	// empty once the connection that sent it is gone.
	commitID string
}

// openBackupImport opens a fresh form. A recovery keeps an import going and
// takes the operator off the form, so one may be in flight: it ends as leaving
// the form ends it.
func (m Model) openBackupImport() (tea.Model, tea.Cmd) {
	m, cmd := m.endBackupImportTransfer()
	imp := &m.backups.imp
	crypto.ZeroBytes(imp.passphrase)
	*imp = backupImportState{canceledBegins: imp.canceledBegins, unresolved: imp.unresolved}
	m.viewState = ViewBackupImport
	return m, cmd
}

func (m Model) handleBackupImportKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	if imp.phase != importIdle {
		if msg.String() == "esc" {
			return m.leaveBackupImport()
		}
		return m, nil
	}
	if imp.onPassphrasePage() {
		return m.handleBackupImportPassphraseKeys(msg)
	}
	switch msg.String() {
	case "esc":
		m = m.closeBackupImportForm()
		m.viewState = ViewBackups
		return m, nil
	case fileBrowserKey:
		return m.openFileBrowser(browseBackupImportFile, imp.path, ""), nil
	case "enter":
		next, cmd := m.checkBackupImportFile()
		return next, cmd
	case "backspace", "delete":
		imp.path = trimLastRune(imp.path)
		imp.err = ""
		return m, nil
	}
	if text := typedRunes(msg); text != nil {
		imp.path += string(text)
		imp.err = ""
	}
	return m, nil
}

func (m Model) handleBackupImportPassphraseKeys(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	switch msg.String() {
	case "esc":
		m = m.closeBackupImportForm()
		imp.source = apadminapp.BackupImportSource{}
		imp.focus = importFocusPassphrase
		return m, nil
	case "tab", "down", "shift+tab", "up":
		imp.focus = (imp.focus + 1) % 2
		return m, nil
	case "enter":
		return m.startBackupImport()
	case "backspace", "delete":
		if imp.focus == importFocusPassphrase {
			imp.passphrase = secretbuf.TrimRune(imp.passphrase)
		}
		imp.err = ""
		return m, nil
	}
	if text := typedRunes(msg); text != nil && imp.focus == importFocusPassphrase {
		for _, r := range text {
			imp.passphrase = secretbuf.AppendRune(imp.passphrase, r)
		}
		imp.err = ""
	}
	return m, nil
}

// typedRunes returns the text a key types into a field: its runes, or a
// space, which arrives as a key of its own.
func typedRunes(msg tea.KeyMsg) []rune {
	switch msg.Type {
	case tea.KeyRunes:
		return msg.Runes
	case tea.KeySpace:
		return []rune{' '}
	}
	return nil
}

// closeBackupImportForm forgets the form's input, zeroing the passphrase.
func (m Model) closeBackupImportForm() Model {
	imp := &m.backups.imp
	crypto.ZeroBytes(imp.passphrase)
	imp.passphrase = nil
	imp.err = ""
	return m
}

// checkBackupImportFile checks the file page's path, off the event loop; the
// passphrase page shows the file once it passes.
func (m Model) checkBackupImportFile() (Model, tea.Cmd) {
	imp := &m.backups.imp
	path := strings.TrimSpace(imp.path)
	if path == "" {
		imp.err = "An archive file is required"
		return m, nil
	}
	expanded, err := expandHomePath(path)
	if err != nil {
		imp.err = err.Error()
		return m, nil
	}
	return m.prepareBackupImport(importChecking, expanded)
}

func (m Model) startBackupImport() (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	if len(imp.passphrase) == 0 {
		imp.err = "The backup passphrase is required"
		imp.focus = importFocusPassphrase
		return m, nil
	}
	// Checked again: the passphrase page may stay open for any time, and the
	// file opened for the upload must be checked just before, as it was when
	// it was chosen.
	next, cmd := m.prepareBackupImport(importPreparing, imp.source.Path)
	return next, cmd
}

// prepareBackupImport checks and hashes the archive at path off the event
// loop, in phase.
func (m Model) prepareBackupImport(phase backupImportPhase, path string) (Model, tea.Cmd) {
	imp := &m.backups.imp
	imp.err = ""
	imp.phase = phase
	imp.pendingID = newRequestID("backup-import-prepare")
	token := imp.pendingID
	return m, func() tea.Msg {
		source, err := apadminapp.PrepareBackupImportSource(path)
		return backupImportPreparedMsg{token: token, source: source, err: err}
	}
}

func (m Model) handleBackupImportPrepared(msg backupImportPreparedMsg) (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	if msg.token == "" || msg.token != imp.pendingID {
		return m, nil
	}
	switch imp.phase {
	case importChecking:
		return m.showCheckedBackupImport(msg), nil
	case importPreparing:
		next, cmd := m.beginBackupImport(msg)
		return next, cmd
	}
	return m, nil
}

// showCheckedBackupImport moves to the passphrase page with the checked file,
// or reports why it was refused on the file page.
func (m Model) showCheckedBackupImport(msg backupImportPreparedMsg) Model {
	m = m.resetBackupImportTransfer()
	imp := &m.backups.imp
	if msg.err != nil {
		imp.err = msg.err.Error()
		return m
	}
	imp.source = msg.source
	imp.focus = importFocusPassphrase
	return m
}

// beginBackupImport starts the upload of the file the passphrase page shows,
// as long as it is still what that page showed.
func (m Model) beginBackupImport(msg backupImportPreparedMsg) (Model, tea.Cmd) {
	imp := &m.backups.imp
	imp.pendingID = ""
	if msg.err != nil {
		return m.failBackupImport(msg.err), nil
	}
	if msg.source.Checksum != imp.source.Checksum || msg.source.Size != imp.source.Size {
		return m.failBackupImport(errors.New("the archive changed after it was chosen; choose it again")), nil
	}
	file, err := os.Open(msg.source.Path)
	if err != nil {
		return m.failBackupImport(err), nil
	}
	imp.file = file
	imp.offset = 0
	imp.uploadID = ""
	imp.phase = importBeginning
	imp.pendingID = newRequestID("backup-import-begin")
	return m, m.sendBeginBackupImportCmd(imp.pendingID, imp.source.Name)
}

func (m Model) handleBeginBackupImportResult(msg BeginBackupImportResultMsg) (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	id := msg.Result.ID
	if id != "" && imp.canceledBegins[id] {
		delete(imp.canceledBegins, id)
		if msg.Result.Success && msg.Result.UploadID != "" {
			return m, m.sendAbortBackupImportCmd(msg.Result.UploadID)
		}
		return m, nil
	}
	if id == "" || id != imp.pendingID || imp.phase != importBeginning {
		return m, nil
	}
	imp.pendingID = ""
	if !msg.Result.Success {
		m = m.failBackupImport(errors.New(backupResultText(msg.Result.Error, "the upload could not start")))
		return m, nil
	}
	imp.uploadID = msg.Result.UploadID
	imp.phase = importUploading
	return m.sendNextBackupImportStep()
}

// sendNextBackupImportStep appends the next chunk, or commits once the whole
// file is uploaded.
func (m Model) sendNextBackupImportStep() (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	if imp.offset >= imp.source.Size {
		return m.commitBackupImport()
	}
	buffer := make([]byte, min(int64(adminproto.BackupTransferChunkBytes), imp.source.Size-imp.offset))
	n, err := imp.file.ReadAt(buffer, imp.offset)
	if n < len(buffer) {
		if err == nil || errors.Is(err, io.EOF) {
			err = errors.New("the archive file changed while it was being uploaded")
		}
		next, cmd := m.abortBackupImport(err)
		return next, cmd
	}
	imp.pendingID = newRequestID("backup-import-append")
	return m, m.sendAppendBackupImportCmd(imp.pendingID, imp.uploadID, imp.offset, buffer)
}

func (m Model) handleAppendBackupImportResult(msg AppendBackupImportResultMsg) (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	if msg.Result.ID == "" || msg.Result.ID != imp.pendingID || imp.phase != importUploading {
		return m, nil
	}
	imp.pendingID = ""
	if !msg.Result.Success {
		next, cmd := m.abortBackupImport(errors.New(backupResultText(msg.Result.Error, "the upload failed")))
		return next, cmd
	}
	if msg.Result.NextOffset <= imp.offset || msg.Result.NextOffset > imp.source.Size {
		next, cmd := m.abortBackupImport(fmt.Errorf("the signer reported offset %d after %d", msg.Result.NextOffset, imp.offset))
		return next, cmd
	}
	imp.offset = msg.Result.NextOffset
	return m.sendNextBackupImportStep()
}

func (m Model) commitBackupImport() (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	m = m.closeBackupImportFile()
	imp.phase = importCommitting
	imp.pendingID = newRequestID("backup-import-commit")
	cmd := m.sendCommitBackupImportCmd(imp.pendingID, imp.uploadID, imp.source.Name, imp.source.Size, imp.source.Checksum, imp.passphrase)
	crypto.ZeroBytes(imp.passphrase)
	imp.passphrase = nil
	id := imp.pendingID
	timeout := tea.Tick(backupCommitWait, func(time.Time) tea.Msg { return backupCommitTimeoutMsg{id: id} })
	return m, tea.Batch(cmd, timeout)
}

// handleBackupCommitTimeout stops waiting on a commit that has not replied.
// The outcome becomes unresolved, keeping the commit's ID for a late reply.
func (m Model) handleBackupCommitTimeout(msg backupCommitTimeoutMsg) (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	if msg.id == "" || msg.id != imp.pendingID || imp.phase != importCommitting {
		return m, nil
	}
	m.markBackupImportUnresolved(imp.pendingID)
	m = m.resetBackupImportTransfer()
	m = m.closeBackupImportForm()
	if m.viewState == ViewBackupImport {
		m.viewState = ViewBackups
	}
	return m, nil
}

func (m Model) handleCommitBackupImportResult(msg CommitBackupImportResultMsg) (tea.Model, tea.Cmd) {
	imp := &m.backups.imp
	id := msg.Result.ID
	if id == "" {
		return m, nil
	}
	if id == imp.pendingID && imp.phase == importCommitting {
		imp.pendingID = ""
		imp.phase = importIdle
		if !msg.Result.Success {
			imp.err = "Import failed: " + backupResultText(msg.Result.Error, "the signer refused the archive")
			return m, nil
		}
		m.setBackupsStatus(importedStatus(imp.source.Name, msg.Result), false)
		if m.viewState != ViewBackupImport {
			return m, nil
		}
		next, cmd := m.returnToBackups(imp.source.Name)
		return next, cmd
	}
	name := m.takeUnresolvedImport(id)
	if name == "" {
		return m, nil
	}
	if !msg.Result.Success {
		m.setBackupsStatus("Import of "+name+" failed: "+backupResultText(msg.Result.Error, "the signer refused the archive"), true)
	} else {
		m.setBackupsStatus(importedStatus(name, msg.Result), false)
	}
	if m.viewState == ViewBackups {
		next, cmd := m.refreshBackups()
		return next, cmd
	}
	return m, nil
}

// importStatusSkips and importStatusKeyWidth keep an import's skipped keys
// to a few lines of the Backups page, so the backup list stays in view at
// the minimum window. The batch import and the backup's restore preview
// list up to 64 of them, with each reason in full, and count the rest.
const (
	importStatusSkips    = 3
	importStatusKeyWidth = 70
)

// importedStatus reports an import that committed, with the count of keys in
// it a restore would skip and the first few, each on one line.
func importedStatus(name string, result protocol.CommitBackupImportResultMessage) string {
	status := "Imported " + name + ". Restoring from it is a separate step."
	if result.Warning != "" {
		status += "\nWarning: " + result.Warning
	}
	if heading := apadminapp.ImportSkipHeading(result); heading != "" {
		status += "\n" + heading
	}
	shown := result.Skipped[:min(len(result.Skipped), importStatusSkips)]
	for _, skipped := range shown {
		key := ellipsizeMiddle(terminalSafe(skipped.Selector), keyAddressShortWidth)
		status += "\n  " + ellipsize(key+": "+terminalSafe(skipped.Reason), importStatusKeyWidth)
	}
	if more := len(result.Skipped) + result.SkippedOmitted - len(shown); more > 0 {
		status += fmt.Sprintf("\n  and %d more; the backup's preview lists up to 64", more)
	}
	return status
}

// leaveBackupImport handles esc while a transfer runs: before commit it
// cancels the upload; after commit it leaves the outcome unresolved.
func (m Model) leaveBackupImport() (tea.Model, tea.Cmd) {
	m, cmd := m.endBackupImportTransfer()
	m = m.closeBackupImportForm()
	m.viewState = ViewBackups
	return m, cmd
}

// endBackupImportTransfer ends the import in flight, if there is one: a begin
// is abandoned, an upload aborted, and a commit's outcome is left to arrive.
func (m Model) endBackupImportTransfer() (Model, tea.Cmd) {
	imp := &m.backups.imp
	var cmd tea.Cmd
	switch imp.phase {
	case importPreparing:
		m.setBackupsStatus("Import canceled.", false)
	case importBeginning:
		m.cancelBackupImportBegin()
		m.setBackupsStatus("Import canceled.", false)
	case importUploading:
		cmd = m.sendAbortBackupImportCmd(imp.uploadID)
		m.setBackupsStatus("Import canceled.", false)
	case importCommitting:
		m.markBackupImportUnresolved(imp.pendingID)
	}
	return m.resetBackupImportTransfer(), cmd
}

func (m *Model) cancelBackupImportBegin() {
	imp := &m.backups.imp
	if imp.pendingID == "" {
		return
	}
	if imp.canceledBegins == nil {
		imp.canceledBegins = make(map[string]bool)
	}
	imp.canceledBegins[imp.pendingID] = true
}

func (m *Model) markBackupImportUnresolved(commitID string) {
	imp := &m.backups.imp
	imp.unresolved = append(imp.unresolved, unresolvedBackupImport{
		name: imp.source.Name, checksum: imp.source.Checksum, size: imp.source.Size, commitID: commitID,
	})
}

// takeUnresolvedImport removes the unresolved import whose commit is id and
// returns its name; "" when there is none.
func (m *Model) takeUnresolvedImport(id string) string {
	imp := &m.backups.imp
	for i, pending := range imp.unresolved {
		if pending.commitID != "" && pending.commitID == id {
			imp.unresolved = append(imp.unresolved[:i:i], imp.unresolved[i+1:]...)
			return pending.name
		}
	}
	return ""
}

// abortBackupImport ends an upload that began, telling the signer to remove
// it, and reports err on the form.
func (m Model) abortBackupImport(err error) (Model, tea.Cmd) {
	imp := &m.backups.imp
	var cmd tea.Cmd
	if imp.uploadID != "" {
		cmd = m.sendAbortBackupImportCmd(imp.uploadID)
	}
	return m.failBackupImport(err), cmd
}

// failBackupImport ends the import and reports err on the form, which keeps the
// passphrase for another try. Off the form, where a recovery takes the operator,
// nothing would clear it: opening the form starts over.
func (m Model) failBackupImport(err error) Model {
	m = m.resetBackupImportTransfer()
	if m.viewState != ViewBackupImport {
		m = m.closeBackupImportForm()
	}
	m.backups.imp.err = "Import failed: " + err.Error()
	return m
}

func (m Model) resetBackupImportTransfer() Model {
	m = m.closeBackupImportFile()
	imp := &m.backups.imp
	imp.phase = importIdle
	imp.pendingID = ""
	imp.uploadID = ""
	imp.offset = 0
	return m
}

func (m Model) closeBackupImportFile() Model {
	imp := &m.backups.imp
	if imp.file != nil {
		_ = imp.file.Close()
		imp.file = nil
	}
	return m
}

// failPendingBackupImport routes an untyped failure (a send error, an
// authorization denial) for the import's request or for an unresolved
// commit. It reports false for any other request.
func (m Model) failPendingBackupImport(id string, err error) (Model, tea.Cmd, bool) {
	imp := &m.backups.imp
	if id == "" {
		return m, nil, false
	}
	if name := m.takeUnresolvedImport(id); name != "" {
		m.setBackupsStatus("Import of "+name+" failed: "+err.Error(), true)
		return m, nil, true
	}
	if id != imp.pendingID {
		return m, nil, false
	}
	next, cmd := m.abortBackupImport(err)
	return next, cmd, true
}

// interruptBackupTransfers stops the page's transfers when the session can
// no longer continue them. With a live connection (the signer locked) an
// upload not yet committed is aborted now, which the signer allows while
// locked; a lost connection leaves that to the signer's own cleanup. A
// committed import's outcome becomes unresolved; its reply can still arrive
// only on a live connection.
func (m *Model) interruptBackupTransfers(connectionLive bool) tea.Cmd {
	if m.backups.export.writer != nil {
		*m = m.stopBackupExport()
		m.backups.export.err = "Export stopped: the signer session ended."
	}
	imp := &m.backups.imp
	var cmd tea.Cmd
	switch imp.phase {
	case importBeginning:
		if connectionLive {
			m.cancelBackupImportBegin()
		}
	case importUploading:
		if connectionLive && imp.uploadID != "" {
			cmd = m.sendAbortBackupImportCmd(imp.uploadID)
		}
	case importCommitting:
		commitID := imp.pendingID
		if !connectionLive {
			commitID = ""
		}
		m.markBackupImportUnresolved(commitID)
	}
	if !connectionLive {
		imp.canceledBegins = nil
		for i := range imp.unresolved {
			imp.unresolved[i].commitID = ""
		}
	}
	if imp.phase != importIdle {
		*m = m.resetBackupImportTransfer()
	}
	return cmd
}

// reconcileUnresolvedImport settles an unresolved import from a fresh list,
// when it can: a listed backup with its name decides it; absence does not,
// since the signer may still be validating it.
func (m Model) reconcileUnresolvedImport() Model {
	imp := &m.backups.imp
	var still []unresolvedBackupImport
	var settled []string
	failed := false
	for _, pending := range imp.unresolved {
		listed := false
		for _, item := range m.restore.backups {
			if item.FileName != pending.name {
				continue
			}
			listed = true
			if item.Checksum == pending.checksum && item.Size == pending.size {
				settled = append(settled, "Imported "+pending.name+".")
			} else {
				settled = append(settled, "A different backup named "+pending.name+" is in the repository; the import did not publish.")
				failed = true
			}
			break
		}
		if !listed {
			still = append(still, pending)
		}
	}
	imp.unresolved = still
	if len(settled) > 0 {
		m.setBackupsStatus(strings.Join(settled, "\n"), failed)
	}
	return m
}

func (m Model) unresolvedImportBanner() string {
	var lines []string
	for _, pending := range m.backups.imp.unresolved {
		line := "Import of " + terminalSafe(pending.name) + ": outcome unknown. The signer may still be checking it."
		if pending.commitID != "" {
			line += " The result shows here when it replies; r checks the list."
		} else {
			line += " r checks again."
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func (m Model) renderBackupImport() string {
	imp := m.backups.imp
	width := m.popupBodyWidth(90)
	var body strings.Builder
	body.WriteString(titleStyle.Render("Import Backup"))
	body.WriteString("\n")
	body.WriteString(subtitleStyle.Render(wrapPlainText("Adds an archive to the signer's backups; keys change only on restore.", width)))
	body.WriteString("\n\n")
	if imp.onPassphrasePage() {
		body.WriteString(m.renderBackupImportPassphrasePage(width))
	} else {
		body.WriteString("Archive file (.tar.gz or .tgz)  " + helpStyle.Render("ctrl+o browses") + "\n")
		body.WriteString(inputActiveStyle.Width(m.constrainParameterFieldWidth(60)).Render(terminalSafe(imp.path)))
		body.WriteString("\n")
	}

	switch imp.phase {
	case importChecking, importPreparing:
		body.WriteString("\n" + subtitleStyle.Render("Checking the file...") + "\n")
	case importBeginning:
		body.WriteString("\n" + subtitleStyle.Render("Starting the upload...") + "\n")
	case importUploading:
		body.WriteString("\n" + subtitleStyle.Render(fmt.Sprintf("Uploading... %s of %s",
			backup.FormatFileSize(imp.offset), backup.FormatFileSize(imp.source.Size))) + "\n")
	case importCommitting:
		body.WriteString("\n" + subtitleStyle.Render("Checking the archive... esc leaves") + "\n")
	}
	if imp.err != "" {
		body.WriteString("\n" + errorStyle.Render(wrapPlainText(terminalSafeLines(imp.err), width)) + "\n")
	}
	return m.renderPopup(90, body.String())
}

// renderBackupImportPassphrasePage shows the chosen file as text, not a
// field: this page imports that file or none.
func (m Model) renderBackupImportPassphrasePage(width int) string {
	imp := m.backups.imp
	var body strings.Builder
	// One line for the file keeps the page, with a two-line refusal, within
	// the minimum window.
	const label = "Archive file  "
	size := backup.FormatFileSize(imp.source.Size)
	path := archivePathWithin(terminalSafe(imp.source.Path), width-len(label)-len(size)-2)
	body.WriteString(label + path + "  " + helpStyle.Render(size) + "\n")
	passStyle := inputInactiveStyle
	if imp.focus == importFocusPassphrase {
		passStyle = inputActiveStyle
	}
	body.WriteString("Backup passphrase\n")
	body.WriteString(passStyle.Width(m.constrainParameterFieldWidth(44)).Render(strings.Repeat("*", len(imp.passphrase))))
	body.WriteString("\n\n")
	button := buttonInactiveStyle.Render("IMPORT")
	if imp.focus == importFocusButton {
		button = buttonActiveStyle.Render("IMPORT")
	}
	body.WriteString(button + "\n")
	return body.String()
}

// archivePathWithin cuts path to width columns in its directory, keeping the
// file's name whole while there is room for it.
func archivePathWithin(path string, width int) string {
	if ansi.StringWidth(path) <= width {
		return path
	}
	dir, name := filepath.Split(path)
	if room := width - ansi.StringWidth(name); dir != "" && room > 3 {
		return ellipsizeMiddle(dir, room) + name
	}
	return ellipsizeMiddle(path, width)
}

func (m Model) backupImportFooterText() string {
	switch m.backups.imp.phase {
	case importIdle:
		if m.backups.imp.onPassphrasePage() {
			return "Tab: Next | Enter: Import | Esc: Back"
		}
		return "ctrl+o: Browse | Enter: Next | Esc: Back"
	case importCommitting:
		return "esc: Leave (the result is reported later)"
	default:
		return "esc: Cancel"
	}
}
