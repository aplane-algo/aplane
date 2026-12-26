// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/neteditor"
)

// Keys a person presses in an editor, beside the text they type.
const (
	save  = tea.KeyCtrlS
	leave = tea.KeyCtrlX
	end   = tea.KeyCtrlEnd
)

// inEditor types text, and presses keys, in an editor.
func inEditor(editor neteditor.Model, input ...any) neteditor.Model {
	editor = editor.SetSize(80, 24)
	for _, in := range input {
		if key, ok := in.(tea.KeyType); ok {
			editor = editor.Key(tea.KeyMsg{Type: key})
		} else {
			editor = editor.Key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(in.(string)), Paste: true})
		}
	}
	return editor
}

func TestDeployEdit(t *testing.T) {
	const start = "aplane network v1\nnetwork mainnet\nsigner vault\n"
	for name, tt := range map[string]struct {
		holds string
		input []any
		saved string
		says  []string
	}{
		"a new file": {
			"", []any{"network mainnet\nsigner vault\naccount x : ed25519, unrestricted", save, leave},
			start + "account x : ed25519, unrestricted\n", []string{"mesh.net is saved. deploy show says what it means"},
		},
		"unfinished": {
			start, []any{end, "account x : falcon, bounded\nx fee at most 0.01 algo", leave, tea.KeyEsc, save, leave},
			start + "account x : falcon, bounded\nx fee at most 0.01 algo\n", []string{"mesh.net is saved, and not finished:\n  line 4: nothing says what x may send", "\n  line 4: nothing says whether x may be rekeyed"},
		},
		"nothing saved": {start, []any{"wrong", leave, tea.KeyEsc}, start, []string{"Nothing was saved."}},
		"none made":     {"", []any{leave}, "", []string{"Nothing was saved."}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newDeployShell(t, tt.holds)
			s.state.networkEditor = func(_ context.Context, editor neteditor.Model) error {
				inEditor(editor, tt.input...)
				return nil
			}
			out := s.ok("deploy edit " + s.file)
			for _, want := range tt.says {
				if !strings.Contains(out, want) {
					t.Errorf("no %q in:\n%s", want, out)
				}
			}
			data, err := os.ReadFile(s.file)
			if string(data) != tt.saved || (tt.saved == "") != errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the file holds %q, %v, want %q", data, err, tt.saved)
			}
		})
	}
}

// An editor that its host ended says nothing about the file: the command is
// over.
func TestDeployEditEndsWithItsCommand(t *testing.T) {
	s := newDeployShell(t, meshNetwork)
	s.state.networkEditor = func(context.Context, neteditor.Model) error { return context.Canceled }
	if out, err := s.run("deploy edit " + s.file); !errors.Is(err, context.Canceled) || out != "" {
		t.Fatalf("deploy edit = %v\n%s", err, out)
	}
}

func TestDeployEditRefuses(t *testing.T) {
	s := newDeployShell(t, meshNetwork+"# \x1b[2J\n")
	if _, err := s.run("deploy edit " + s.file); !errors.Is(err, neteditor.ErrNotEditable) || !strings.HasPrefix(err.Error(), "mesh.net: ") {
		t.Errorf("a file with an escape = %v", err)
	}
	s.write(meshNetwork)
	if _, err := s.run("deploy edit " + s.file); !errors.Is(err, errNoEditor) {
		t.Errorf("no terminal = %v", err)
	}
	if _, err := s.run("deploy edit " + s.file + ".txt"); err == nil {
		t.Error("a file of another kind was opened")
	}
}

// The full-screen editor ends when the person leaves it, and only then.
func TestEditorScreen(t *testing.T) {
	s := newDeployShell(t, meshNetwork)
	file, err := s.state.app().Deployer().OpenNetwork(s.file)
	if err != nil {
		t.Fatal(err)
	}
	editor, err := neteditor.New(file)
	if err != nil {
		t.Fatal(err)
	}
	var screen tea.Model = editorScreen{editor}
	send := func(msg tea.Msg) (cmd tea.Cmd) {
		screen, cmd = screen.Update(msg)
		return cmd
	}
	if cmd := send(tea.WindowSizeMsg{Width: 60, Height: 12}); cmd != nil || strings.Count(screen.View(), "\n") != 11 {
		t.Fatalf("the screen is\n%s", screen.View())
	}
	if cmd := send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("#")}); cmd != nil || !strings.Contains(screen.View(), "modified") {
		t.Fatalf("the screen is\n%s", screen.View())
	}
	if send(leaveKey) != nil {
		t.Fatal("left with a change not saved")
	}
	if cmd := send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("n")}); cmd == nil || cmd() != tea.Quit() {
		t.Fatal("the program goes on after the person left")
	}
}

var leaveKey = tea.KeyMsg{Type: leave}
