// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

func runShow(dir, file string, asJSON bool, stdout, stderr io.Writer) int {
	agent, file, err := openForDeployment(dir, file)
	if err != nil {
		return fail(stderr, err)
	}
	description, err := agent.Show(file)
	if err != nil {
		return fail(stderr, err)
	}
	if asJSON {
		writeJSON(stdout, description)
	} else {
		renderDescription(stdout, description)
	}
	return exitOK
}

func runExport(dir, file, to string, stdout, stderr io.Writer) int {
	agent, file, err := openForDeployment(dir, file)
	if err != nil {
		return fail(stderr, err)
	}
	names, err := agent.Export(file, to)
	if err != nil {
		return fail(stderr, err)
	}
	for _, name := range names {
		writef(stdout, "wrote %s\n", termsafe.Line(filepath.Join(to, name)))
	}
	return exitOK
}

// heldBy says what enforces a rule, and how lasting that is.
var heldBy = map[netlang.Holder]string{
	netlang.HeldByProgram:  "on chain, permanent",
	netlang.HeldByPolicy:   "signer policy, can be changed",
	netlang.HeldByCosigner: "cosigner policy, can be changed",
}

func renderDescription(w io.Writer, d netlang.Description) {
	writef(w, "Network %s, signer %s", d.Network, d.Signer)
	if len(d.Cosigners) > 0 {
		writef(w, ", cosigned by %s", strings.Join(d.Cosigners, ", "))
	}
	writeln(w, "")
	renderRules(w, d)
}

// renderRules writes each account's rules, the names they use and the notes.
func renderRules(w io.Writer, d netlang.Description) {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, account := range d.Accounts {
		writef(table, "\n%s: %s\n", account.Name, account.Kind)
		for _, rule := range account.Rules {
			if holder := heldBy[rule.HeldBy]; holder != "" {
				writef(table, "  %s\t%s\n", termsafe.Line(rule.Text), holder)
			} else {
				writef(table, "  %s\n", termsafe.Line(rule.Text))
			}
		}
		_ = table.Flush()
	}
	renderNames(w, d.Names)
	if len(d.Notes) > 0 {
		writeln(w, "")
	}
	for _, note := range d.Notes {
		writeln(w, termsafe.Line(note))
	}
}

// renderNames lists apshell's names a network file uses, with every address in
// full: a program holds them for good.
func renderNames(w io.Writer, names []netlang.ResolvedName) {
	if len(names) == 0 {
		return
	}
	writeln(w, "\nNames from apshell")
	for _, name := range names {
		for i, address := range name.Addresses {
			label := name.Name
			if i > 0 {
				label = ""
			}
			writef(w, "  %-20s  %s\n", termsafe.Line(label), termsafe.Line(address))
		}
	}
}

// writeNetworkProblems writes a network file's problems, a line or more each.
func writeNetworkProblems(w io.Writer, problems netlang.Problems) {
	for _, problem := range problems {
		at := ""
		if problem.Line > 0 {
			at = fmt.Sprintf("line %d: ", problem.Line)
		}
		writeLines(w, "  "+at, problem.Detail)
	}
}

// writeLines writes text's lines, the first after start and the others as they
// are.
func writeLines(w io.Writer, start, text string) {
	for _, line := range strings.Split(text, "\n") {
		writeln(w, start+termsafe.Line(line))
		start = "  "
	}
}
