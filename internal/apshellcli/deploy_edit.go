// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"errors"
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aplane-algo/aplane/internal/clientlog"
	"github.com/aplane-algo/aplane/internal/neteditor"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

var (
	// errNoEditor is a deploy edit where nothing can show an editor.
	errNoEditor = errors.New("the editor needs a terminal: write the file with another program, and check it with deploy show")
	// errEditorEnded is an editor that a signal closed.
	errEditorEnded = errors.New("the editor was closed from outside: changes that were not saved are lost")
)

// deployEdit opens a network file in the editor, and says how the person left
// it.
func (r *REPLState) deployEdit(path string) error {
	file, err := r.app().Deployer().OpenNetwork(path)
	if err != nil {
		return deployError(err)
	}
	name := termsafe.Line(file.Name())
	editor, err := neteditor.New(file)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	show := r.networkEditor
	if show == nil {
		show = r.terminal.showEditor
	}
	if err := show(r.commandContext(), editor); err != nil {
		return err
	}
	problems := file.Check(file.Text())
	switch {
	case !file.Saved():
		writeln(r.Out, "Nothing was saved.")
	case len(problems) > 0:
		writef(r.Out, "%s is saved, and not finished:\n", name)
		writeNetworkProblems(r.Out, problems)
	default:
		writef(r.Out, "%s is saved. deploy show says what it means, and deploy plan what apply would do.\n", name)
	}
	return nil
}

// showEditor runs editor on the whole terminal until the person leaves it, or
// ctx ends. What the client logs meanwhile is written after it.
func (t *shellTerminal) showEditor(ctx context.Context, editor neteditor.Model) error {
	if !t.drawable() {
		return errNoEditor
	}
	held := clientlog.NewDeferred()
	clientlog.SetSink(held)
	defer func() {
		clientlog.SetSink(clientlog.WriterSink(t.logs))
		_ = held.Close(t.logs)
	}()
	last, err := tea.NewProgram(editorScreen{editor}, tea.WithAltScreen(), tea.WithInput(t.in), tea.WithOutput(t.out), tea.WithContext(ctx)).Run()
	if ctx.Err() != nil && !errors.Is(err, tea.ErrProgramPanic) {
		return ctx.Err()
	}
	if err == nil && !last.(editorScreen).editor.Done() {
		return errEditorEnded
	}
	return err
}

// editorScreen is an editor as a program of its own.
type editorScreen struct{ editor neteditor.Model }

func (s editorScreen) Init() tea.Cmd { return nil }

func (s editorScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		s.editor = s.editor.SetSize(msg.Width, msg.Height)
	case tea.KeyMsg:
		s.editor = s.editor.Key(msg)
		if s.editor.Done() {
			return s, tea.Quit
		}
	}
	return s, nil
}

func (s editorScreen) View() string { return s.editor.View() }
