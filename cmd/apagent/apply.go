// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

func runApply(ctx context.Context, dir, file string, asJSON bool, stdout, stderr io.Writer) int {
	ctx, stop := interruptible(ctx)
	defer stop()
	agent, file, err := openForDeployment(dir, file)
	if err != nil {
		return fail(stderr, err)
	}
	result, err := agent.Apply(ctx, apagentapp.ApplyRequest{File: file})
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
	if !result.Plan.Settled() {
		return exitFailed
	}
	return exitOK
}

// renderApply writes what an apply wrote, where the deployment stands after
// it, and who acts next. Everything a node or the files sent is escaped.
func renderApply(w io.Writer, result apagentapp.ApplyResult) {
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
		writeln(w, "\nInterrupted. The nodes were not read after these writes: apagent deployment plan shows where they stand, and apply goes on from there.")
		return
	}
	renderNodes(w, *result.Plan)
	renderOps(w, result.Plan.Ops)
	renderAdvice(w, *result.Plan)
	writeln(w, "\nNext")
	if len(result.Next) == 0 {
		writeln(w, "  Nothing: the deployment is in place.")
	}
	renderNext(w, result.Next)
}

func renderNext(w io.Writer, steps []apagentapp.NextStep) {
	for _, step := range steps {
		writef(w, "  %s\n", termsafe.Line(nextText(step)))
	}
}

func writeDetail(write apagentapp.Write) string {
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
func nextText(step apagentapp.NextStep) string {
	ops := strings.Join(step.Ops, ", ")
	switch step.Code {
	case apagentapp.NextResolveConflict:
		return fmt.Sprintf("Resolve the conflict in %s: change the file, or have the node's operator change what it holds. Apply writes nothing until then.", ops)
	case apagentapp.NextReviewChanges:
		changes := strings.Join(step.Changes, ", ")
		if changes == "" {
			changes = "the changes that are pending"
		}
		return fmt.Sprintf("%s's operator reviews %s in apadmin. Then run apply again.", step.Node, changes)
	case apagentapp.NextNodeOperator:
		return fmt.Sprintf("%s's operator acts on %s, as shown above. Then run apply again.", step.Node, ops)
	case apagentapp.NextFixDeployment:
		return fmt.Sprintf("Correct what blocks %s, as shown above. Then run apply again.", ops)
	case apagentapp.NextApplyAgain:
		return fmt.Sprintf("Run apply again later, for %s.", ops)
	case apagentapp.NextStatus:
		return fmt.Sprintf("Run apagent deployment status, or run it again after a minute, for %s: it reads who authorizes each account now, and says what is left to people.", ops)
	case apagentapp.NextDecideRekey:
		return fmt.Sprintf("Each account's holder decides whether to rekey it: %s. It was probably recovered, which the rekey would undo.", ops)
	case apagentapp.NextRekey:
		return fmt.Sprintf("Each account's holder rekeys it, as the human steps say: %s. apagent never rekeys.", ops)
	case apagentapp.NextApply:
		return fmt.Sprintf("Run apply, for %s.", ops)
	}
	return string(step.Code) + ": " + ops
}
