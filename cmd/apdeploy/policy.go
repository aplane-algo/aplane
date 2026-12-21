// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/aplane-algo/aplane/internal/apdeployapp"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// policyFlags are the flags each policy verb takes.
var policyFlags = map[string][]string{
	"check":    {"json"},
	"explain":  nil,
	"try":      {"json", "from", "to", "amount", "asset-id", "network", "fee", "close-to", "clawback-from", "rekey-to", "rekey-held", "answer"},
	"context":  {"json"},
	"template": {"json", "role"},
}

// parsePolicy parses apdeploy policy's arguments: a verb, the deployment file,
// the policy file, and the verb's flags, as check_policy, explain_policy and
// try_policy take their arguments; or context and a node, or template and a
// node or a role, as policy_context and policy_template take theirs. It
// reports whether the command is offline, reading no credential directory.
func parsePolicy(ctx context.Context, args []string, stdout, stderr io.Writer) (func(dir string) int, bool, int, bool) {
	flags := newFlagSet("apdeploy policy", stderr)
	asJSON := flags.Bool("json", false, "print the result as JSON")
	role := flags.String("role", "", "template: signer or cosigner, for the default APlane ships")
	var try apdeployapp.TryPolicyParams
	flags.StringVar(&try.From, "from", "", "the sender: an address or @node.label")
	flags.StringVar(&try.To, "to", "", "the receiver, as --from, or self for the sender")
	flags.Func("amount", "the amount in base units: microAlgos, or the asset's raw units", func(text string) error {
		if _, err := strconv.ParseUint(text, 10, 64); err != nil {
			return errors.New("not decimal digits below 2^64")
		}
		try.Amount = text
		return nil
	})
	flags.Uint64Var(&try.AssetID, "asset-id", 0, "the asset, for an asset transfer; ALGO without one")
	flags.StringVar(&try.Network, "network", "", "the network the transaction is on")
	flags.Func("fee", "the fee in microAlgos (default 1000)", func(text string) error {
		fee, err := strconv.ParseUint(text, 10, 64)
		try.Fee = &fee
		return err
	})
	flags.StringVar(&try.CloseTo, "close-to", "", "close the sender's ALGO, or its holding of the asset, to this address")
	flags.StringVar(&try.ClawbackFrom, "clawback-from", "", "make an asset transfer a clawback from this holder")
	flags.StringVar(&try.RekeyTo, "rekey-to", "", "rekey the sender to this address")
	flags.BoolVar(&try.RekeyHeld, "rekey-held", false, "the signer holds the rekey target's key")
	var answers []string
	flags.Func("answer", "judge external check CHECK-ID on the answer in FILE, as CHECK-ID=FILE; repeatable", func(text string) error {
		answers = append(answers, text)
		return nil
	})
	operands, code, ok := parseOperands(flags, args)
	if !ok {
		return nil, false, code, false
	}
	verb := ""
	if len(operands) > 0 {
		verb = operands[0]
	}
	allowed, known := policyFlags[verb]
	problem := ""
	flags.Visit(func(f *flag.Flag) {
		if known && problem == "" && !slices.Contains(allowed, f.Name) {
			problem = "policy " + verb + " takes no --" + f.Name
		}
	})
	// The operands after the verb: a node, or with --role none, for the
	// verbs that read a node; the files for the others.
	want := 3
	switch {
	case verb == "context", verb == "template" && *role == "":
		want = 2
	case verb == "template":
		want = 1
	}
	switch {
	case !known || len(operands) != want || problem != "":
	case verb == "try" && (try.From == "" || try.To == "" || try.Network == ""):
		problem = "policy try needs --from, --to and --network"
	case try.RekeyHeld && try.RekeyTo == "":
		problem = "--rekey-held needs --rekey-to"
	}
	if !known || len(operands) != want || problem != "" {
		if problem != "" {
			writeln(stderr, "apdeploy: "+problem)
		}
		writeln(stderr, "usage: "+synopses["policy"])
		return nil, false, exitUsage, false
	}
	switch verb {
	case "context":
		return func(dir string) int { return runPolicyContext(ctx, dir, operands[1], *asJSON, stdout, stderr) }, false, exitOK, true
	case "template":
		req := apdeployapp.PolicyTemplateRequest{Role: *role}
		if want == 2 {
			req.Node = operands[1]
		}
		return func(dir string) int { return runPolicyTemplate(ctx, dir, req, *asJSON, stdout, stderr) }, req.Role != "", exitOK, true
	}
	return func(string) int {
		return runPolicy(verb, operands[1], operands[2], try, answers, *asJSON, stdout, stderr)
	}, true, exitOK, true
}

// runPolicy checks, explains or tries the policy file at path, as the
// deployment file names it: path is taken relative to the current directory
// and then to the deployment file's, which it must be in.
func runPolicy(verb, file, path string, try apdeployapp.TryPolicyParams, answers []string, asJSON bool, stdout, stderr io.Writer) int {
	file, err := filepath.Abs(file)
	if err != nil {
		return fail(stderr, err)
	}
	if path, err = filepath.Abs(path); err != nil {
		return fail(stderr, err)
	}
	dir := filepath.Dir(file)
	if path, err = filepath.Rel(dir, path); err != nil {
		return fail(stderr, err)
	}
	params := apdeployapp.PolicyFileParams{Path: filepath.ToSlash(path), Deployment: filepath.Base(file)}
	switch verb {
	case "check":
		report, err := apdeployapp.CheckPolicy(dir, params)
		if err != nil {
			return policyFailure(stderr, err)
		}
		if asJSON {
			writeJSON(stdout, report)
		} else {
			renderCheck(stdout, report)
		}
		if report.Errors > 0 {
			return exitFailed
		}
	case "explain":
		explanation, err := apdeployapp.ExplainPolicy(dir, params)
		if err != nil {
			return policyFailure(stderr, err)
		}
		writes(stdout, explanation.Explanation)
	case "try":
		parsed, err := policyauthor.ParseAnswerArgs(answers)
		if err != nil {
			writef(stderr, "apdeploy: %s\n", termsafe.Line(err.Error()))
			return exitUsage
		}
		try.Path, try.Deployment, try.Answers = params.Path, params.Deployment, map[string]string{}
		for check, answer := range parsed {
			try.Answers[check] = string(answer.Answer)
		}
		report, err := apdeployapp.TryPolicy(dir, try)
		if err != nil {
			return policyFailure(stderr, err)
		}
		if asJSON {
			writeJSON(stdout, report)
		} else {
			renderTry(stdout, report)
		}
	}
	return exitOK
}

// policyFailure reports err: a file that is no policy document with its
// problems, and exit 1; bad arguments, a path outside the deployment file's
// directory, or an invalid deployment file, exit 2.
func policyFailure(stderr io.Writer, err error) int {
	if !errors.Is(err, apdeployapp.ErrPolicyInvalid) {
		return fail(stderr, err)
	}
	writef(stderr, "apdeploy: %s\n", termsafe.Line(err.Error()))
	for _, problem := range apdeployapp.PolicyProblems(err) {
		writeln(stderr, "  "+problemLine(problem))
	}
	return exitFailed
}

// problemLine is a policy problem as appolicy check prints one.
func problemLine(p policyauthor.Problem) string {
	where := p.Path
	if p.Pointer != "" {
		where += " " + p.Pointer
	}
	return termsafe.Line(where + ": " + string(p.Severity) + ": " + p.Message)
}

func renderCheck(w io.Writer, report policyauthor.CheckReport) {
	for _, problem := range report.Problems {
		writeln(w, problemLine(problem))
	}
	writef(w, "%d error(s), %d warning(s); checked against %s\n", report.Errors, report.Warnings, termsafe.Line(report.Context))
}

// renderTry writes a try as appolicy try does.
func renderTry(w io.Writer, report policyauthor.TryReport) {
	writeln(w, termsafe.Line(report.File+" ("+report.Role+" document "+strconv.Quote(report.Key)+"): "+report.Summary))
	for _, violation := range report.Violations {
		writeln(w, termsafe.Line("  ["+violation.RuleID+"] "+violation.Message))
	}
	for _, line := range report.ExternalChecks.Lines() {
		writeln(w, termsafe.Line(line))
	}
	writeln(w, "assumed:")
	for _, assumed := range report.Assumes {
		writeln(w, termsafe.Line("  - "+assumed))
	}
}
