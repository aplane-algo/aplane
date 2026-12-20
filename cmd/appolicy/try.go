// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"encoding/json"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
)

// parseInterleaved parses fs over args with flags allowed before and after
// the positional arguments, which it returns.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// answerFlags collects each --answer check-id=FILE.
type answerFlags []string

func (a *answerFlags) String() string { return strings.Join(*a, " ") }

func (a *answerFlags) Set(v string) error {
	*a = append(*a, v)
	return nil
}

func runTry(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("try", stderr)
	var txn policyauthor.TryTxn
	fs.StringVar(&txn.Sender, "from", "", "sender address")
	fs.StringVar(&txn.Receiver, "to", "", `receiver address, or "self" for the sender`)
	fs.Uint64Var(&txn.Amount, "amount", 0, "amount in base units: microAlgos, or the asset's raw units")
	fs.Uint64Var(&txn.Asset, "asset", 0, "asset ID; omit for ALGO")
	fs.StringVar(&txn.Network, "network", "", "network the transaction is for (default testnet)")
	fs.Uint64Var(&txn.Fee, "fee", 1000, "fee in microAlgos")
	fs.StringVar(&txn.CloseTo, "close-to", "", "close the sender's ALGO, or its asset holding, to this address")
	fs.StringVar(&txn.ClawbackFrom, "clawback-from", "", "make an asset transfer a clawback from this holder")
	fs.StringVar(&txn.RekeyTo, "rekey-to", "", "rekey the sender to this address")
	fs.BoolVar(&txn.RekeyTargetHeld, "rekey-held", false, "the node holds the rekey target's key (default: it does not)")
	contextFile := fs.String("node-context", "", "use this export context instead of the one beside the file")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	var answerArgs answerFlags
	fs.Var(&answerArgs, "answer", "judge external check ID on the answer in FILE, as check-id=FILE; repeatable")
	files, err := parseInterleaved(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(files) != 1 {
		writeln(stderr, "appolicy try: name one policy file")
		return exitUsage
	}
	if txn.Receiver == "self" {
		txn.Receiver = txn.Sender
	}
	if txn.RekeyTargetHeld && txn.RekeyTo == "" {
		writeln(stderr, "appolicy try: --rekey-held needs --rekey-to")
		return exitUsage
	}
	f := policyauthor.LoadFile(files[0])
	if f.Document == nil {
		writef(stderr, "%s is %s; run appolicy check %s\n", f.Path, f.State, f.Path)
		return exitUsage
	}
	node, err := nodeContextFor([]string{f.Path}, *contextFile)
	if err != nil {
		writef(stderr, "appolicy try: %v\n", err)
		return exitUsage
	}
	networks, err := node.Networks(time.Now())
	if err != nil {
		writef(stderr, "appolicy try: %v\n", err)
		return exitUsage
	}
	answers, err := policyauthor.ParseAnswerArgs(answerArgs)
	if err != nil {
		writef(stderr, "appolicy try: %v\n", err)
		return exitUsage
	}
	result, err := policyauthor.TryWithAnswers(f, txn, answers, networks)
	if err != nil {
		writef(stderr, "appolicy try: %v\n", err)
		return exitUsage
	}
	report := policyauthor.NewTryReport(f, result)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			writef(stderr, "appolicy try: %v\n", err)
			return exitUsage
		}
		return exitOK
	}
	writef(stdout, "%s (%s document %q): %s\n", f.Path, result.Role, f.Key, result.Summary)
	for _, v := range result.Violations {
		writef(stdout, "  [%s] %s\n", v.RuleID, v.Message)
	}
	for _, line := range result.ExternalChecks.Lines() {
		writeln(stdout, line)
	}
	writeln(stdout, "assumed:")
	for _, a := range result.Assumes {
		writef(stdout, "  - %s\n", a)
	}
	return exitOK
}
