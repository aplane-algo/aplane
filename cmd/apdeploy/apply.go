// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// runApply applies req's file. ask puts a yes or no question to the person, if
// there is one to ask.
func runApply(ctx context.Context, dir string, req apdeployapp.ApplyRequest, asJSON bool, ask func(question string) bool, stdout, stderr io.Writer) int {
	ctx, stop := interruptible(ctx)
	defer stop()
	agent, file, err := openForDeployment(dir, req.File)
	if err != nil {
		return fail(stderr, err)
	}
	req.File = file
	result, err := agent.Apply(ctx, req)
	// A run that began and was interrupted still says what it wrote.
	if err == nil || result.Writes != nil {
		if asJSON {
			writeJSON(stdout, result)
		} else {
			renderApply(stdout, result)
		}
	}
	if err != nil {
		return fail(stderr, err)
	}
	if !asJSON && ask != nil {
		// Ctrl-C ends the question again, and not only the apply.
		stop()
		if err := offerAliases(agent, result.Aliases, ask, stdout); err != nil {
			return fail(stderr, fmt.Errorf("the deployment is as shown, but its aliases are not saved: %w", err))
		}
	}
	if !result.Plan.Settled() {
		return exitFailed
	}
	return exitOK
}

// offerAliases saves aliases in apshell's data once the person agrees.
func offerAliases(agent *apdeployapp.Agent, aliases []apdeployapp.SuggestedAlias, ask func(string) bool, stdout io.Writer) error {
	if len(aliases) == 0 {
		return nil
	}
	writeln(stdout, "\nNew names for apshell")
	renderAliases(stdout, aliases)
	if !ask("Save them as aliases? [y/N]: ") {
		return nil
	}
	saved, err := agent.SaveAliases(aliases)
	if err != nil {
		return err
	}
	if len(saved) == 0 {
		writeln(stdout, "None saved: apshell has since used each name or named each account.")
		return nil
	}
	names := make([]string, len(saved))
	for i, alias := range saved {
		names[i] = alias.Name
	}
	writef(stdout, "Saved %s.\n", strings.Join(names, ", "))
	return nil
}

func renderAliases(w io.Writer, aliases []apdeployapp.SuggestedAlias) {
	for _, alias := range aliases {
		writef(w, "  %-20s  %s\n", alias.Name, alias.Address)
	}
}

// askAt asks at a terminal. It is nil when stdin or stdout is none.
func askAt(stdin io.Reader, stdout io.Writer) func(question string) bool {
	if !isTerminal(stdin) || !isTerminal(stdout) {
		return nil
	}
	return func(question string) bool {
		writes(stdout, question)
		return saysYes(bufio.NewReader(stdin))
	}
}

func isTerminal(stream any) bool {
	file, ok := stream.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

// renderApply writes what an apply wrote, where the deployment stands after
// it, and who acts next. Everything a node or the files sent is escaped.
func renderApply(w io.Writer, result apdeployapp.ApplyResult) {
	writef(w, "APPLY    %s sent\n", count(len(result.Writes), "write"))
	if len(result.Writes) > 0 {
		writeln(w, "\nWrites")
		table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, write := range result.Writes {
			writef(table, "  %s\t%s\t%s\t%s\n", termsafe.Line(write.Op), write.Kind, write.Result, writeDetail(write))
		}
		_ = table.Flush()
		for _, write := range result.Writes {
			for _, warning := range write.Warnings {
				writef(w, "    warning %s: %s\n", termsafe.Line(write.Op), termsafe.Line(warning))
			}
		}
	}
	if result.Plan == nil {
		if len(result.Writes) == 0 {
			writeln(w, "\nInterrupted before the first write.")
			return
		}
		writeln(w, "\nInterrupted. The nodes were not read after these writes: apdeploy plan shows where they stand, and apply goes on from there.")
		return
	}
	renderNames(w, result.Plan.Names)
	renderNodes(w, *result.Plan)
	renderOps(w, result.Plan.Ops)
	renderAdvice(w, *result.Plan)
	writeln(w, "\nNext")
	if len(result.Next) == 0 {
		writeln(w, "  Nothing: the deployment is in place.")
	}
	renderNext(w, result.Next)
}

func renderNext(w io.Writer, steps []apdeployapp.NextStep) {
	for _, step := range steps {
		writef(w, "  %s\n", termsafe.Line(nextText(step)))
	}
}

func writeDetail(write apdeployapp.Write) string {
	var parts []string
	if write.Selector != "" {
		parts = append(parts, write.Selector)
	}
	switch {
	case write.Change == nil:
	case write.Change.ID != "":
		parts = append(parts, "change "+write.Change.ID)
	default:
		parts = append(parts, "request "+write.Change.RequestID)
	}
	if write.Change != nil && write.Change.Reason != "" {
		parts = append(parts, "reason: "+write.Change.Reason)
	}
	if write.Detail != "" {
		parts = append(parts, write.Detail)
	}
	return termsafe.Line(strings.Join(parts, "; "))
}

// nextText says who acts and how.
func nextText(step apdeployapp.NextStep) string {
	ops := strings.Join(step.Ops, ", ")
	switch step.Code {
	case apdeployapp.NextResolveConflict:
		return fmt.Sprintf("Resolve the conflict in %s: change the file, or have the node's operator change what it holds. Apply writes nothing until then.", ops)
	case apdeployapp.NextReviewChanges:
		changes := strings.Join(step.Changes, ", ")
		if changes == "" {
			changes = "the changes that are pending"
		}
		return fmt.Sprintf("%s's operator reviews %s in apadmin. Then run apply again.", step.Node, changes)
	case apdeployapp.NextNodeOperator:
		return fmt.Sprintf("%s's operator acts on %s, as shown above. Then run apply again.", step.Node, ops)
	case apdeployapp.NextFixDeployment:
		return fmt.Sprintf("Correct what blocks %s, as shown above. Then run apply again.", ops)
	case apdeployapp.NextApplyAgain:
		return fmt.Sprintf("Run apply again later, for %s.", ops)
	case apdeployapp.NextStatus:
		return fmt.Sprintf("Run apdeploy status, or run it again after a minute, for %s: it reads who authorizes each account now, and says what is left to people.", ops)
	case apdeployapp.NextDecideRekey:
		return fmt.Sprintf("Each account's holder decides whether to rekey it: %s. It was probably recovered, which the rekey would undo.", ops)
	case apdeployapp.NextRekey:
		return fmt.Sprintf("Each account's holder rekeys it, as the human steps say: %s. apdeploy never rekeys.", ops)
	case apdeployapp.NextApply:
		return fmt.Sprintf("Run apply, for %s.", ops)
	}
	return string(step.Code) + ": " + ops
}
