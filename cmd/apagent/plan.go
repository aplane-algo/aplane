// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/aplane-algo/aplane/internal/apagentapp"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

func runPlan(ctx context.Context, dir, file string, asJSON bool, stdout, stderr io.Writer) int {
	// The first interrupt ends the plan and closes its connections; a
	// second one, if that takes long, ends the process.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop)
	agent, err := apagentapp.Open(dir)
	if err != nil {
		return fail(stderr, err)
	}
	file, err = filepath.Abs(file)
	if err != nil {
		return fail(stderr, err)
	}
	plan, err := agent.Plan(ctx, apagentapp.PlanRequest{File: file})
	if err != nil {
		return fail(stderr, err)
	}
	if asJSON {
		data, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			return fail(stderr, err)
		}
		writeln(stdout, string(termsafe.JSON(data)))
	} else {
		renderPlan(stdout, plan)
	}
	if !plan.Settled() {
		return exitFailed
	}
	return exitOK
}

// planSections are the plan's operations by status, in the order a reader
// acts on them: what stops apply first, what apply does, what waits, and
// what is done.
var planSections = []struct {
	status apagentapp.OpStatus
	title  string
}{
	{apagentapp.StatusConflict, "Conflict"},
	{apagentapp.StatusBlocked, "Blocked"},
	{apagentapp.StatusWithdraw, "Withdraw"},
	{apagentapp.StatusCreate, "Create now"},
	{apagentapp.StatusPropose, "Propose"},
	{apagentapp.StatusWaiting, "Waiting"},
	{apagentapp.StatusMatched, "Matched"},
}

// renderPlan writes a plan: its nodes and networks, its operations by
// status, then its warnings and the checks it could not make in full.
// Everything a node or the files sent is escaped.
func renderPlan(w io.Writer, plan apagentapp.Plan) {
	counts := map[apagentapp.OpKind]int{}
	for _, op := range plan.Ops {
		counts[op.Kind]++
	}
	writef(w, "PLAN    No writes    %s    %s    %s    %s    %s\n",
		count(len(plan.Nodes), "node"), count(counts[apagentapp.OpGenerate], "key"),
		count(counts[apagentapp.OpReference], "reference"), count(counts[apagentapp.OpAsset], "asset"),
		count(counts[apagentapp.OpRekey], "rekey"))

	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	writeln(table, "\nNODE\tROLE\tREAD\tSTATE\tCHANGES\tROUNDS\tENDPOINT")
	for _, node := range plan.Nodes {
		writef(table, "%s\t%s\t%s\t%s\t%s\t%d\t%s %s\n", node.Name, node.Role, node.Read,
			field(node.State), field(node.AgentChanges), node.Rounds, node.Endpoint, node.URL)
	}
	_ = table.Flush()
	for _, node := range plan.Nodes {
		if node.Detail != "" {
			writef(w, "%s: %s\n", node.Name, termsafe.Line(node.Detail))
		}
	}
	if len(plan.Networks) > 0 {
		writeln(table, "\nNETWORK\tGENESIS\tAGREED BY")
		for _, network := range plan.Networks {
			writef(table, "%s\t%s\t%s\n", network.Name, termsafe.Line(network.GenesisHash), strings.Join(network.Nodes, ", "))
		}
		_ = table.Flush()
	}

	for _, section := range planSections {
		var ops []apagentapp.Op
		for _, op := range plan.Ops {
			if op.Status == section.status {
				ops = append(ops, op)
			}
		}
		if len(ops) == 0 {
			continue
		}
		writef(w, "\n%s\n", section.title)
		for _, op := range ops {
			writeOp(table, op)
		}
		_ = table.Flush()
		for _, op := range ops {
			writeProblems(w, op)
		}
	}

	for _, node := range plan.Nodes {
		if node.DefaultEffect == "" {
			continue
		}
		writef(w, "\nNew keys on %s follow its current default until a new default or their own policy is live\n", node.Name)
		for _, line := range strings.Split(strings.TrimRight(node.DefaultEffect, "\n"), "\n") {
			if line != "" {
				line = "  " + termsafe.Line(line)
			}
			writeln(w, line)
		}
	}
	if len(plan.Warnings) > 0 {
		writeln(w, "\nWarnings")
		for _, warning := range plan.Warnings {
			writef(table, "  %s\t%s\t%s\n", termsafe.Line(warning.Subject), warning.Code, termsafe.Line(warning.Detail))
		}
		_ = table.Flush()
	}
	if len(plan.Unresolved) > 0 {
		writeln(w, "\nUnresolved")
		for _, u := range plan.Unresolved {
			writef(table, "  %s\t%s\t%s\n", u.Op, u.Code, termsafe.Line(u.Detail))
		}
		_ = table.Flush()
	}
}

// writeOp writes one operation's line: its ID, its code, and what it does
// or waits for, with the change it files or stands on.
func writeOp(w io.Writer, op apagentapp.Op) {
	detail := termsafe.Line(op.Detail)
	if op.Code == apagentapp.CodeDependency {
		detail = "after " + strings.Join(op.DependsOn, ", ")
	}
	if op.Selector != "" {
		detail = termsafe.Line(op.Selector)
	}
	if op.Change != nil {
		change := op.Change.RequestID
		if op.Change.ID != "" {
			change = op.Change.ID + " " + op.Change.State
		}
		detail += " [" + termsafe.Line(change) + "]"
		if op.Change.Reason != "" {
			detail += " reason: " + termsafe.Line(op.Change.Reason)
		}
	}
	if len(op.Supersedes) > 0 {
		detail += "; withdraws " + termsafe.Line(strings.Join(op.Supersedes, ", "))
	}
	if len(op.Ends) > 0 {
		detail += "; ends the stale " + termsafe.Line(strings.Join(op.Ends, ", "))
	}
	if op.Unverified {
		detail += " (unverified)"
	}
	writef(w, "  %s\t%s\t%s\n", termsafe.Line(op.ID), field(string(op.Code)), detail)
}

// writeProblems lists a policies operation's local check, errors first.
func writeProblems(w io.Writer, op apagentapp.Op) {
	for _, severity := range []policyauthor.Severity{policyauthor.SeverityError, policyauthor.SeverityWarning} {
		for _, problem := range op.Problems {
			if problem.Severity == severity {
				writef(w, "    %s %s#%s: %s\n", severity, termsafe.Line(problem.Path), termsafe.Line(problem.Pointer), termsafe.Line(problem.Message))
			}
		}
	}
}

func count(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
