// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// heldBy says what enforces a rule, and how lasting that is.
var heldBy = map[netlang.Holder]string{
	netlang.HeldByProgram:  "on chain, permanent",
	netlang.HeldByPolicy:   "signer policy, can be changed",
	netlang.HeldByCosigner: "cosigner policy, can be changed",
}

func renderDescription(w io.Writer, d netlang.Description) {
	label := "Network"
	if len(d.Networks) > 1 {
		label = "Networks"
	}
	writef(w, "%s %s, signer %s", label, strings.Join(d.Networks, ", "), d.Signer)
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

// planSections are the plan's operations by status, in the order a reader
// acts on them: what stops apply first, what apply does, what waits, and
// what is done.
var planSections = []struct {
	status deployapp.OpStatus
	title  string
}{
	{deployapp.StatusConflict, "Conflict"},
	{deployapp.StatusBlocked, "Blocked"},
	{deployapp.StatusWithdraw, "Withdraw"},
	{deployapp.StatusCreate, "Create now"},
	{deployapp.StatusPropose, "Propose"},
	{deployapp.StatusWaiting, "Waiting"},
	{deployapp.StatusMatched, "Matched"},
}

// renderPlan writes a plan: its nodes and networks, its operations by
// status, then its warnings and the checks it could not make in full.
// Everything a node or the files sent is escaped.
func renderPlan(w io.Writer, plan deployapp.Plan) {
	counts := map[deployapp.OpKind]int{}
	for _, op := range plan.Ops {
		counts[op.Kind]++
	}
	writef(w, "PLAN    %s    %s    %s    %s    %s\n",
		count(len(plan.Nodes), "node"), count(counts[deployapp.OpGenerate], "key"),
		count(counts[deployapp.OpReference], "reference"), count(counts[deployapp.OpAsset], "asset"),
		count(counts[deployapp.OpRekey], "rekey"))
	renderNames(w, plan.Names)
	renderNodes(w, plan)
	renderOps(w, plan.Ops)
	for _, node := range plan.Nodes {
		if node.DefaultEffect == "" {
			continue
		}
		writef(w, "\nNew keys on %s follow its current default until their own policy is live\n", node.Name)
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
func renderNodes(w io.Writer, plan deployapp.Plan) {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	writeln(table, "\nNODE\tROLE\tREAD\tSTATE\tROUNDS\tENDPOINT")
	for _, node := range plan.Nodes {
		writef(table, "%s\t%s\t%s\t%s\t%d\t%s %s\n", node.Name, node.Role, node.Read,
			field(node.State), node.Rounds, node.Endpoint, termsafe.Line(node.URL))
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
func renderOps(w io.Writer, all []deployapp.Op) {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, section := range planSections {
		var ops []deployapp.Op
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
func renderAdvice(w io.Writer, plan deployapp.Plan) {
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
func writeOp(w io.Writer, op deployapp.Op) {
	detail := termsafe.Line(op.Detail)
	if op.Code == deployapp.CodeDependency {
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

// writeProblems lists a policies operation's local check.
func writeProblems(w io.Writer, op deployapp.Op) {
	for _, problem := range op.Problems {
		writef(w, "    %s %s#%s: %s\n", problem.Severity, termsafe.Line(problem.Path), termsafe.Line(problem.Pointer), termsafe.Line(problem.Message))
	}
}

func count(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// renderApply writes what an apply wrote, where the deployment stands after
// it, and who acts next. Everything a node or the files sent is escaped.
func renderApply(w io.Writer, result deployapp.ApplyResult) {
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
		writeln(w, "\nInterrupted. The nodes were not read after these writes: deploy plan shows where they stand, and deploy apply goes on from there.")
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

func renderNext(w io.Writer, steps []deployapp.NextStep) {
	for _, step := range steps {
		writef(w, "  %s\n", termsafe.Line(nextText(step)))
	}
}

func writeDetail(write deployapp.Write) string {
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
func nextText(step deployapp.NextStep) string {
	ops := strings.Join(step.Ops, ", ")
	switch step.Code {
	case deployapp.NextResolveConflict:
		return fmt.Sprintf("Resolve the conflict in %s: change the file, or have the node's operator change what it holds. deploy apply writes nothing until then.", ops)
	case deployapp.NextReviewChanges:
		changes := strings.Join(step.Changes, ", ")
		if changes == "" {
			changes = "the changes that are pending"
		}
		return fmt.Sprintf("%s's operator reviews %s in apadmin. Then run deploy apply again.", step.Node, changes)
	case deployapp.NextAllowDeploy:
		return fmt.Sprintf("%s's operator turns on \"may deploy\" for this client's key in apadmin, as shown above. Then run the command again.", step.Node)
	case deployapp.NextNodeOperator:
		return fmt.Sprintf("%s's operator acts on %s, as shown above. Then run deploy apply again.", step.Node, ops)
	case deployapp.NextFixDeployment:
		return fmt.Sprintf("Correct what blocks %s, as shown above. Then run deploy apply again.", ops)
	case deployapp.NextApplyAgain:
		return fmt.Sprintf("Run deploy apply again later, for %s.", ops)
	case deployapp.NextStatus:
		return fmt.Sprintf("Run deploy status, or run it again after a minute, for %s: it reads who authorizes each account now, and says what is left to people.", ops)
	case deployapp.NextDecideRekey:
		return fmt.Sprintf("Each account's holder decides whether to rekey it: %s. It does not answer to its own key, so deploy finish leaves it alone. deploy status says how to rekey it by hand.", ops)
	case deployapp.NextRekey:
		return fmt.Sprintf("Run deploy finish, for %s. It asks before each rekey.", ops)
	case deployapp.NextApply:
		return fmt.Sprintf("Run deploy apply, for %s.", ops)
	}
	return string(step.Code) + ": " + ops
}

// field is a value the node sent, escaped, or "-" when it sent none.
func field(value string) string {
	if value == "" {
		return "-"
	}
	return termsafe.Line(value)
}

// writef and writeln write to the shell's output. There is nothing useful to do
// when it refuses, so the error is dropped.
func writef(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

func writeln(w io.Writer, s string) { _, _ = fmt.Fprintln(w, s) }
