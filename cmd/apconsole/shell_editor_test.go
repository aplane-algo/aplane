// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/aplane-algo/aplane/internal/neteditor"
	"github.com/aplane-algo/aplane/internal/netlang"
)

type editedFile struct{ text string }

func (f *editedFile) Name() string                  { return "mesh.net" }
func (f *editedFile) Text() string                  { return f.text }
func (f *editedFile) Check(string) netlang.Problems { return nil }
func (f *editedFile) Save(text string) error        { f.text = text; return nil }

// consoleEditing is a console whose shell pane has an editor open for a running
// command.
func consoleEditing(t *testing.T) (m model, exec *fakeShellExecutor, file *editedFile, left chan struct{}) {
	t.Helper()
	exec, file, left = &fakeShellExecutor{}, &editedFile{text: "one\ntwo\n"}, make(chan struct{})
	editor, err := neteditor.New(file)
	if err != nil {
		t.Fatal(err)
	}
	m = model{focus: paneShell, signer: recordingTeaModel{}, shell: newShellModel(exec, nil), width: splitMinWidth, height: splitMinHeight}
	m.shell.startupRunning, m.shell.running = false, true
	// It opens whichever pane has the focus.
	m.focus = paneSigner
	m = send(m, shellEditorMsg{editor: editor, left: left})
	m.focus = paneShell
	return m, exec, file, left
}

func send(m model, msgs ...tea.Msg) model {
	for _, msg := range msgs {
		next, _ := m.Update(msg)
		m = next.(model)
	}
	return m
}

func isClosed(left chan struct{}) bool {
	select {
	case <-left:
		return true
	default:
		return false
	}
}

// The editor has every key that types, the console's own among them, until the
// person leaves it.
func TestEditorTakesThePanesKeys(t *testing.T) {
	m, exec, file, left := consoleEditing(t)
	m = send(m, runes("?"), key(tea.KeyPgDown), key(tea.KeyEnd), runes("q"), key(tea.KeyCtrlS))
	if file.text != "?one\ntwo\nq\n" || m.help {
		t.Fatalf("saved %q, help %v", file.text, m.help)
	}
	view := ansi.Strip(m.View())
	for _, want := range []string{"  1 ?one", "saved", "ctrl+x: leave", "Editing mesh.net · "} {
		if !strings.Contains(view, want) {
			t.Errorf("no %q in:\n%s", want, view)
		}
	}
	if isClosed(left) {
		t.Fatal("left on its own")
	}
	m = send(m, key(tea.KeyCtrlX))
	if !isClosed(left) || m.shell.editing != nil || strings.Contains(ansi.Strip(m.View()), "ctrl+x: leave") {
		t.Fatal("the editor is still open after ctrl+x")
	}
	if exec.cancelled {
		t.Fatal("leaving the editor cancelled the command")
	}
}

// Ctrl+C would end the command, and with it what is not saved.
func TestEditorAsksOnCtrlC(t *testing.T) {
	m, exec, file, left := consoleEditing(t)
	m = send(m, runes("x"), key(tea.KeyCtrlC))
	if exec.cancelled || m.quitConfirm || isClosed(left) || !strings.Contains(ansi.Strip(m.View()), "Save the changes to mesh.net?") {
		t.Fatalf("cancelled %v, quitting %v:\n%s", exec.cancelled, m.quitConfirm, ansi.Strip(m.View()))
	}
	send(m, runes("y"))
	if !isClosed(left) || file.text != "xone\ntwo\n" {
		t.Fatalf("saved %q", file.text)
	}
}

// The other panes can be reached and used while an editor is open, to approve a
// request, say. Quitting from one says what would be lost.
func TestOtherPanesWorkBesideTheEditor(t *testing.T) {
	m, _, file, left := consoleEditing(t)
	m = send(m, runes("x"), key(tea.KeyF1), runes("y"))
	if updates := m.signer.(recordingTeaModel).updates; m.focus != paneSigner || updates == 0 {
		t.Fatalf("focus %v, and the signer pane had %d messages", m.focus, updates)
	}
	m = send(m, key(tea.KeyCtrlC))
	if view := ansi.Strip(m.View()); !strings.Contains(view, "The changes to mesh.net are not saved.") {
		t.Fatalf("the question is:\n%s", view)
	}
	m = send(m, runes("n"), key(tea.KeyShiftRight), key(tea.KeyCtrlS), key(tea.KeyF4))
	if m.focus != paneShell || !m.zoomed || file.text != "xone\ntwo\n" || isClosed(left) {
		t.Fatalf("focus %v, zoomed %v, saved %q", m.focus, m.zoomed, file.text)
	}
	m = send(m, key(tea.KeyF1), key(tea.KeyCtrlC))
	if strings.Contains(ansi.Strip(m.View()), "not saved") {
		t.Fatal("quitting warns of changes that are saved")
	}
}

// Ctrl+C over the help asks too: an editor under it may hold changes.
func TestQuittingFromTheHelpAsks(t *testing.T) {
	m, _, _, _ := consoleEditing(t)
	m = send(m, runes("x"), key(tea.KeyF5))
	if !m.help {
		t.Fatal("F5 did not open the help over the editor")
	}
	m = send(m, key(tea.KeyCtrlC))
	if view := ansi.Strip(m.View()); m.help || !m.quitConfirm || !strings.Contains(view, "The changes to mesh.net are not saved.") {
		t.Fatalf("help %v, asking %v:\n%s", m.help, m.quitConfirm, view)
	}
}

// An account may be named as a pane's key is, and its letters come together
// over a slow link.
func TestAKeysNameIsText(t *testing.T) {
	m, _, file, _ := consoleEditing(t)
	if m = send(m, runes("f1"), key(tea.KeyCtrlS)); m.focus != paneShell || file.text != "f1one\ntwo\n" {
		t.Fatalf("focus %v, saved %q", m.focus, file.text)
	}
}

// A command that ended takes its editor with it, and no other.
func TestEditorClosesWithItsCommand(t *testing.T) {
	m, _, _, left := consoleEditing(t)
	m.focus = paneSigner
	if m = send(m, shellPromptCanceledMsg{lineResponse: make(chan string)}, shellPromptCanceledMsg{editorLeft: make(chan struct{})}); m.shell.editing == nil {
		t.Fatal("another prompt's end closed the editor")
	}
	if m = send(m, shellPromptCanceledMsg{editorLeft: left}); m.shell.editing != nil {
		t.Fatal("the editor outlived its command")
	}
}
