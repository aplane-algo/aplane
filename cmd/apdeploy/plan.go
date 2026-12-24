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

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// interruptible is ctx until the first interrupt, which ends a deployment
// command and closes its connections. A second one, if that takes long, ends
// the process.
func interruptible(ctx context.Context) (context.Context, context.CancelFunc) {
	stopping := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		stopping = append(stopping, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(ctx, stopping...)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// openForDeployment opens the credential directory, and returns the
// deployment file's absolute path.
func openForDeployment(dir, file string) (*apdeployapp.Agent, string, error) {
	agent, err := apdeployapp.Open(dir)
	if err != nil {
		return nil, "", err
	}
	file, err = filepath.Abs(file)
	return agent, file, err
}

func runPlan(ctx context.Context, dir, file string, asJSON bool, stdout, stderr io.Writer) int {
	_, code := showPlan(ctx, dir, file, asJSON, stdout, stderr)
	return code
}

// showPlan is runPlan, and returns the plan it showed.
func showPlan(ctx context.Context, dir, file string, asJSON bool, stdout, stderr io.Writer) (*apdeployapp.Plan, int) {
	ctx, stop := interruptible(ctx)
	defer stop()
	agent, file, err := openForDeployment(dir, file)
	if err != nil {
		return nil, fail(stderr, err)
	}
	plan, err := agent.Plan(ctx, apdeployapp.PlanRequest{File: file})
	if err != nil {
		return nil, fail(stderr, err)
	}
	if asJSON {
		writeJSON(stdout, plan)
	} else {
		renderPlan(stdout, plan)
	}
	if !plan.Settled() {
		return &plan, exitFailed
	}
	return &plan, exitOK
}

// writeJSON prints a result with nothing in it that acts on a terminal. The
// results are plain structs of text and numbers, which always encode.
func writeJSON(w io.Writer, result any) {
	data, _ := json.MarshalIndent(result, "", "  ")
	writeln(w, string(termsafe.JSON(data)))
}

// planSections are the plan's operations by status, in the order a reader
// acts on them: what stops apply first, what apply does, what waits, and
// what is done.
var planSections = []struct {
	status apdeployapp.OpStatus
	title  string
}{
	{apdeployapp.StatusConflict, "Conflict"},
	{apdeployapp.StatusBlocked, "Blocked"},
	{apdeployapp.StatusWithdraw, "Withdraw"},
	{apdeployapp.StatusCreate, "Create now"},
	{apdeployapp.StatusPropose, "Propose"},
	{apdeployapp.StatusWaiting, "Waiting"},
	{apdeployapp.StatusMatched, "Matched"},
}

// renderPlan writes a plan: its nodes and networks, its operations by
// status, then its warnings and the checks it could not make in full.
// Everything a node or the files sent is escaped.
func renderPlan(w io.Writer, plan apdeployapp.Plan) {
	renderPlanAs(w, "PLAN    No writes", plan)
}

// renderPlanAs is renderPlan under a heading of its own.
func renderPlanAs(w io.Writer, heading string, plan apdeployapp.Plan) {
	counts := map[apdeployapp.OpKind]int{}
	for _, op := range plan.Ops {
		counts[op.Kind]++
	}
	writef(w, heading+"    %s    %s    %s    %s    %s\n",
		count(len(plan.Nodes), "node"), count(counts[apdeployapp.OpGenerate], "key"),
		count(counts[apdeployapp.OpReference], "reference"), count(counts[apdeployapp.OpAsset], "asset"),
		count(counts[apdeployapp.OpRekey], "rekey"))
	renderNames(w, plan.Names)
	renderNodes(w, plan)
	renderOps(w, plan.Ops)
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
	renderAdvice(w, plan)
}

// renderNodes writes a row per node and, below the rows, why each that was
// not read in full was not, then a row per network.
func renderNodes(w io.Writer, plan apdeployapp.Plan) {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	writeln(table, "\nNODE\tROLE\tREAD\tSTATE\tCHANGES\tROUNDS\tENDPOINT")
	for _, node := range plan.Nodes {
		writef(table, "%s\t%s\t%s\t%s\t%s\t%d\t%s %s\n", node.Name, node.Role, node.Read,
			field(node.State), field(node.AgentChanges), node.Rounds, node.Endpoint, termsafe.Line(node.URL))
	}
	_ = table.Flush()
	for _, node := range plan.Nodes {
		if node.Detail != "" {
			writef(w, "%s: %s\n", node.Name, termsafe.Line(node.Detail))
		}
	}
	if len(plan.Networks) == 0 {
		return
	}
	writeln(table, "\nNETWORK\tGENESIS\tAGREED BY")
	for _, network := range plan.Networks {
		writef(table, "%s\t%s\t%s\n", network.Name, termsafe.Line(network.GenesisHash), strings.Join(network.Nodes, ", "))
	}
	_ = table.Flush()
}

// renderOps writes a plan's operations by status.
func renderOps(w io.Writer, all []apdeployapp.Op) {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, section := range planSections {
		var ops []apdeployapp.Op
		for _, op := range all {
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
}

// renderAdvice writes a plan's warnings and the checks it could not make in
// full.
func renderAdvice(w io.Writer, plan apdeployapp.Plan) {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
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
func writeOp(w io.Writer, op apdeployapp.Op) {
	detail := termsafe.Line(op.Detail)
	if op.Code == apdeployapp.CodeDependency {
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
	writef(w, "  %s\t%s\t%s\n", termsafe.Line(op.ID), field(string(op.Code)), detail)
}

// writeProblems lists a policies operation's local check, errors first.
func writeProblems(w io.Writer, op apdeployapp.Op) {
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
