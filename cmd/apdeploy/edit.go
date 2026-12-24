// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/chzyer/readline"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const editHelp = `Type a statement, and it is added to the file. Tab shows what may come next.

` + netlang.StatementForms + `

  list       the file's lines, numbered
  remove N   take line N out
  show       what the file means, account by account
  plan       what apply would do on the nodes; it changes nothing
  apply      show the plan, ask, and carry it out
  exit       leave; the file has every line you added`

// editCommands are the prompt's own commands. Each is a whole line, and so no
// statement.
var editCommands = []string{"list", "remove", "show", "plan", "apply", "help", "exit"}

// runEdit is the prompt that writes a network file.
func runEdit(ctx context.Context, dir, file string, stdin io.Reader, stdout, stderr io.Writer) int {
	in, _ := stdin.(*os.File)
	if !isTerminal(stdin) || !isTerminal(stdout) {
		writeln(stderr, "apdeploy: edit needs a terminal. A network file is plain text: write it in any editor, and check it with apdeploy show")
		return exitUsage
	}
	agent, file, err := openForDeployment(dir, file)
	if err != nil {
		return fail(stderr, err)
	}
	edit, err := agent.EditNetwork(file)
	if err != nil {
		return fail(stderr, err)
	}
	terminal, err := readline.NewEx(&readline.Config{Stdin: in, Stdout: stdout, Stderr: stderr, AutoComplete: editCompleter{edit, readline.GetScreenWidth}, InterruptPrompt: "^C"})
	if err != nil {
		return fail(stderr, err)
	}
	defer func() { _ = terminal.Close() }()
	e := &editor{edit: edit, name: filepath.Base(file), out: stdout, read: func(prompt string) (string, error) {
		terminal.SetPrompt(prompt)
		return terminal.Readline()
	}}
	e.plan = func() (*apdeployapp.Plan, int) { return showPlan(ctx, dir, file, false, stdout, stderr) }
	e.apply = func(agreed *apdeployapp.Plan) int {
		return runApply(ctx, dir, apdeployapp.ApplyRequest{File: file, Agreed: agreed}, false, e.ask, stdout, stderr)
	}
	return e.run()
}

// editor is the prompt, whatever its lines come from.
type editor struct {
	edit *apdeployapp.NetworkEdit
	name string
	out  io.Writer
	// read asks for a line. It fails with readline.ErrInterrupt for Ctrl-C.
	read  func(prompt string) (string, error)
	plan  func() (*apdeployapp.Plan, int)
	apply func(agreed *apdeployapp.Plan) int
}

// run takes lines until the person leaves.
func (e *editor) run() int {
	writef(e.out, "Describing the network in %s. Tab shows what may come next, and help lists the commands.\nNothing reaches a node until you plan or apply.\n", termsafe.Line(e.name))
	problems, err := e.edit.Problems()
	if err != nil {
		return fail(e.out, err)
	}
	e.left(problems)
	for {
		line, err := e.read(termsafe.Line(strings.TrimSuffix(e.name, filepath.Ext(e.name))) + "> ")
		switch {
		case errors.Is(err, readline.ErrInterrupt):
			writeln(e.out, "exit leaves. Every line you added is in the file.")
			continue
		case errors.Is(err, io.EOF):
			return exitOK
		case err != nil:
			return fail(e.out, err)
		}
		if line = strings.TrimSpace(line); line == "exit" {
			return exitOK
		}
		e.do(line)
	}
}

func (e *editor) do(line string) {
	words := strings.Fields(line)
	switch {
	case line == "":
	case line == "help":
		writeln(e.out, editHelp)
	case line == "list":
		e.list()
	case words[0] == "remove" && len(words) <= 2:
		e.remove(words[1:])
	case line == "show":
		e.show()
	case line == "plan":
		e.plan()
	case line == "apply":
		plan, code := e.plan()
		if code != exitOK {
			writeln(e.out, "\nNot applied: see to that first.")
			return
		}
		if e.ask("\nApply this? [y/N]: ") {
			e.apply(plan)
		}
	default:
		change, err := e.edit.Add(line)
		if err != nil {
			e.refuse("Not added", err)
			return
		}
		e.explain(change)
	}
}

func (e *editor) ask(question string) bool {
	// readline's prompt is one line.
	if text, ok := strings.CutPrefix(question, "\n"); ok {
		writeln(e.out, "")
		question = text
	}
	answer, err := e.read(question)
	return err == nil && isYes(answer)
}

func (e *editor) refuse(what string, err error) {
	var invalid *netlang.Error
	if !errors.As(err, &invalid) {
		writef(e.out, "%s: %s\n", what, termsafe.Line(err.Error()))
		return
	}
	writeln(e.out, what+":")
	writeNetworkProblems(e.out, invalid.Problems)
	if errors.Is(err, apdeployapp.ErrUnreadable) {
		writeln(e.out, "  Nothing is added while a line can't be read: remove N takes line N out.")
	} else if invalid.Unread() {
		writeln(e.out, "  help lists the statements, and Tab shows what may come next.")
	}
}

func (e *editor) list() {
	lines, err := e.edit.Lines()
	if err != nil {
		e.refuse("Not listed", err)
		return
	}
	for i, line := range lines {
		writef(e.out, "%3d  %s\n", i+1, termsafe.Line(strings.ReplaceAll(line, "\t", "    ")))
	}
}

func (e *editor) remove(operands []string) {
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

func (e *editor) show() {
	description, err := e.edit.Show()
	if err != nil {
		e.refuse("The file is not finished", err)
		return
	}
	renderDescription(e.out, description)
}

// explain writes what a change made the file say, once for all the accounts it
// says the same of, and what the file lacks.
func (e *editor) explain(change apdeployapp.NetworkChange) {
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
func (e *editor) left(problems netlang.Problems) {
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

// editCompleter offers readline what may come next.
type editCompleter struct {
	edit  *apdeployapp.NetworkEdit
	width func() int
}

func (c editCompleter) Do(line []rune, pos int) ([][]rune, int) {
	typed := strings.TrimLeft(string(line[:pos]), " \t")
	options, partial := c.edit.Complete(typed)
	var out [][]rune
	for _, option := range options {
		out = append(out, []rune(option[len(partial):]+" "))
	}
	for _, command := range editCommands {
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
