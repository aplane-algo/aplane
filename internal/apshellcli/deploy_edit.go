// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/chzyer/readline"

	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const deployEditHelp = `Type a statement, and it is added to the file.

` + netlang.StatementForms + `

  list       the file's lines, numbered
  remove N   take line N out
  show       what the file means, account by account
  plan       what apply would do on the nodes; it changes nothing
  apply      show the file and the plan, ask, and carry it out
  exit       leave; the file has every line you added`

// deployEditCommands are the prompt's own commands. Each is a whole line, and so
// no statement.
var deployEditCommands = []string{"list", "remove", "show", "plan", "apply", "help", "exit"}

// deployEdit is the prompt that writes a network file. Its lines are read as any
// command's questions are, by whatever owns the terminal.
func (r *REPLState) deployEdit(file string) error {
	edit, err := r.app().Deployer().EditNetwork(file)
	if err != nil {
		return deployError(err)
	}
	return (&deployEditor{shell: r, edit: edit, file: file, out: r.Out}).run()
}

type deployEditor struct {
	shell *REPLState
	edit  *deployapp.NetworkEdit
	file  string
	out   io.Writer
}

// run takes lines until the person leaves, or interrupts the command.
func (e *deployEditor) run() error {
	name := filepath.Base(e.file)
	next := "help lists the statements and commands."
	if e.shell.completesPrompts() {
		next = "Tab shows what may come next, and " + next
	}
	writef(e.out, "Describing the network in %s. %s\nNothing reaches a node until you plan or apply.\n", termsafe.Line(name), next)
	problems, err := e.edit.Problems()
	if err != nil {
		return deployError(err)
	}
	e.left(problems)
	for {
		line, err := e.read(termsafe.Line(strings.TrimSuffix(name, filepath.Ext(name))) + "> ")
		switch {
		case e.shell.commandContext().Err() != nil:
			writeln(e.out, "Every line you added is in the file.")
			return nil
		case errors.Is(err, readline.ErrInterrupt):
			writeln(e.out, "exit leaves. Every line you added is in the file.")
			continue
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
		if line == "exit" {
			return nil
		}
		e.do(line)
	}
}

// read reads one line, with Tab offering what may come next.
func (e *deployEditor) read(prompt string) (string, error) {
	e.shell.promptCompleter.Store(&deployEditCompleter{e.edit, readline.GetScreenWidth})
	defer e.shell.promptCompleter.Store(nil)
	return e.shell.readPromptLine(prompt)
}

func (e *deployEditor) do(line string) {
	words := strings.Fields(line)
	switch {
	case line == "":
	case line == "help":
		writeln(e.out, deployEditHelp)
	case line == "list":
		e.list()
	case words[0] == "remove" && len(words) <= 2:
		e.remove(words[1:])
	case line == "show":
		e.show()
	case line == "plan":
		e.report(e.shell.deployPlan(e.file))
	case line == "apply":
		e.report(e.shell.deployApply(e.file))
	default:
		change, err := e.edit.Add(line)
		if err != nil {
			e.refuse("Not added", err)
			return
		}
		e.explain(change)
	}
}

// report writes the error a command ended with, if any.
func (e *deployEditor) report(err error) {
	if err != nil {
		writef(e.out, "Error: %v\n", err)
	}
}

func (e *deployEditor) refuse(what string, err error) {
	var invalid *netlang.Error
	if !errors.As(err, &invalid) {
		writef(e.out, "%s: %s\n", what, termsafe.Line(err.Error()))
		return
	}
	writeln(e.out, what+":")
	writeNetworkProblems(e.out, invalid.Problems)
	if errors.Is(err, deployapp.ErrUnreadable) {
		writeln(e.out, "  Nothing is added while a line can't be read: remove N takes line N out.")
	} else if invalid.Unread() {
		writeln(e.out, "  help lists the statements.")
	}
}

func (e *deployEditor) list() {
	lines, err := e.edit.Lines()
	if err != nil {
		e.refuse("Not listed", err)
		return
	}
	for i, line := range lines {
		writef(e.out, "%3d  %s\n", i+1, termsafe.Line(strings.ReplaceAll(line, "\t", "    ")))
	}
}

func (e *deployEditor) remove(operands []string) {
	n := 0
	if len(operands) == 1 {
		n, _ = strconv.Atoi(operands[0])
	}
	if n < 1 {
		writeln(e.out, "usage: remove N, a line's number in list")
		return
	}
	removed, change, err := e.edit.Remove(n)
	if err != nil {
		e.refuse("Not removed", err)
		return
	}
	writef(e.out, "Removed: %s\n", termsafe.Line(removed))
	e.explain(change)
}

func (e *deployEditor) show() {
	description, err := e.edit.Show()
	if err != nil {
		e.refuse("The file is not finished", err)
		return
	}
	renderDescription(e.out, description)
}

// explain writes what a change made the file say, once for all the accounts it
// says the same of, and what the file lacks.
func (e *deployEditor) explain(change deployapp.NetworkChange) {
	described := change.New.Accounts
	change.New.Accounts = nil
	for len(described) > 0 {
		first := described[0]
		same := func(a netlang.AccountDescription) bool {
			return a.Kind == first.Kind && slices.Equal(a.Rules, first.Rules)
		}
		var names []string
		for _, account := range described {
			if same(account) {
				names = append(names, account.Name)
			}
		}
		change.New.Accounts = append(change.New.Accounts, netlang.AccountDescription{Name: strings.Join(names, ", "), Kind: first.Kind, Rules: first.Rules})
		described = slices.DeleteFunc(described, same)
	}
	renderRules(e.out, change.New)
	e.left(change.Problems)
}

// left writes what is wrong with the file, and what it lacks: once for all the
// accounts that lack the same.
func (e *deployEditor) left(problems netlang.Problems) {
	var wrong netlang.Problems
	lacks := map[string][]string{}
	var accounts []string
	for _, problem := range problems {
		if problem.Lacks == "" {
			wrong = append(wrong, problem)
			continue
		}
		if !slices.Contains(accounts, problem.Account) {
			accounts = append(accounts, problem.Account)
		}
		lacks[problem.Account] = append(lacks[problem.Account], problem.Lacks)
	}
	writeln(e.out, "")
	if len(wrong) > 0 {
		writeln(e.out, "Wrong in the file:")
		writeNetworkProblems(e.out, wrong)
	}
	for len(accounts) > 0 {
		what := lacks[accounts[0]]
		same := func(account string) bool { return slices.Equal(lacks[account], what) }
		var of []string
		for _, account := range accounts {
			if same(account) && account != "" {
				of = append(of, account)
			}
		}
		about := ""
		if len(of) > 0 {
			about = " for " + strings.Join(of, ", ")
		}
		writef(e.out, "Still needed%s: %s\n", about, strings.Join(what, ", "))
		accounts = slices.DeleteFunc(accounts, same)
	}
	if len(problems) == 0 {
		writeln(e.out, "The description is complete: show says what it means, and plan what apply would do.")
	}
}

// deployEditCompleter offers readline what may come next.
type deployEditCompleter struct {
	edit  *deployapp.NetworkEdit
	width func() int
}

func (c deployEditCompleter) Do(line []rune, pos int) ([][]rune, int) {
	typed := strings.TrimLeft(string(line[:pos]), " \t")
	options, partial := c.edit.Complete(typed)
	var out [][]rune
	for _, option := range options {
		out = append(out, []rune(option[len(partial):]+" "))
	}
	for _, command := range deployEditCommands {
		if rest, ok := strings.CutPrefix(command, typed); ok {
			partial, out = typed, append(out, []rune(rest+" "))
		}
	}
	typedOf := min(len(partial), pos)
	// readline divides by zero over a choice wider than the terminal.
	if len(out) > 1 && slices.ContainsFunc(out, func(rest []rune) bool { return typedOf+len(rest)+2 > c.width() }) {
		return nil, 0
	}
	return out, typedOf
}
