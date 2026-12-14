// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

// Transaction-related commands:
// - validate: Validate signing capability via 0 ALGO self-send
// - close: Close an account by sending all ALGO to destination
//
// See also:
// - send.go: Send/transfer commands (single, set, atomic)
// - sweep.go: Sweep command for balance consolidation
// - rekey.go: Rekey/unrekey commands

import (
	"fmt"
	"io"
	"strings"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/shellrepl"
	"github.com/aplane-algo/aplane/internal/submitwatch"
)

// parseValidateLsigArgs reads what may follow validate's account: arg:
// tokens only.
func parseValidateLsigArgs(args []string) (cmdspec.LsigArgs, error) {
	var lsigArgs cmdspec.LsigArgs
	for _, arg := range args {
		if !strings.HasPrefix(arg, "arg:") {
			return nil, fmt.Errorf("unknown validate argument: %s", arg)
		}
		if err := cmdspec.AddLsigArg(&lsigArgs, arg); err != nil {
			return nil, err
		}
	}
	return lsigArgs, nil
}

// cmdValidate handles the validate command by parsing args, delegating
// workflow to apshellapp, and rendering the result.
func (r *REPLState) cmdValidate(args []string, _ *command.Context) (command.Result, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("usage: validate <account> [arg:[<account>:]<name>=<value>]\n  Sends a 0 ALGO self-send transaction to validate account signing capability")
	}

	lsigArgs, err := parseValidateLsigArgs(args[1:])
	if err != nil {
		return nil, err
	}

	result, failed := r.app().Validate(r.commandContext(), apshellapp.ValidateRequest{
		Account:  args[0],
		LsigArgs: lsigArgs,
	})
	if result == nil {
		if failed == nil {
			failed = fmt.Errorf("validate returned no result")
		}
		return nil, failed
	}
	simulated := r.app().IsSimulateEnabled()
	projection := validateProjection{
		SuccessCount: result.SuccessCount, FailureCount: result.FailureCount,
		Simulated: simulated, Items: make([]validateItemProjection, len(result.Items)),
	}
	for i, item := range result.Items {
		projection.Items[i] = validateItemProjection{
			Address: item.Address, TxID: item.TxID, Confirmed: item.Confirmed, Error: item.Error,
			Submission: item.Submission,
		}
	}
	commandResult, err := newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			for idx, item := range result.Items {
				if len(result.Items) > 1 {
					r.printf("[%d/%d] Validating %s\n", idx+1, len(result.Items), r.app().FormatAddress(item.Address))
				}
				r.renderSubmissionOutput(item.Output)
				r.renderWarnings(item.Warnings)
				if item.Error != "" {
					r.printf("✗ Failed: %s\n", item.Error)
				}
				if item.Error == "" && !simulated {
					r.printf("✓ Validated successfully (txid: %s)\n", item.TxID)
				}
				if len(result.Items) > 1 {
					r.println()
				}
			}
			for _, line := range result.SummaryLines {
				r.println(line)
			}
		})
	}, projection)
	if err != nil {
		return nil, err
	}
	// A validate in which every item failed fails after its items are
	// drawn, which stops a script. MCP reads the structured result, each
	// item's error and submission with it, and never this failure.
	commandResult.(*shellCommandResult).terminalErr = failed
	return commandResult, nil
}

// cmdClose handles the close command by parsing args, delegating workflow to
// apshellapp, and rendering the result.
func (r *REPLState) cmdClose(args []string, _ *command.Context) (command.Result, error) {
	// Parse command using dedicated parser
	params, err := shellrepl.ParseCloseCommand(args)
	if err != nil {
		return nil, err
	}
	params.Wait = submitwatch.Wait(r.commandContext(), params.Wait)

	req := closeRequestFromParams(params)
	// Say what is about to be closed before it is signed, not with the result.
	req.BeforeSubmit = func(result *apshellapp.CloseCommandResult) {
		for _, line := range renderCloseLines(result.PreSubmitLines, result, r) {
			r.progressPrintln(line)
		}
	}
	result, err := r.app().Close(r.commandContext(), req)
	if err != nil {
		return nil, err
	}
	simulated := r.app().IsSimulateEnabled()
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			r.renderSubmissionOutput(result.Output)
			r.renderWarnings(result.Warnings)
			if !simulated {
				r.printf("Close transaction submitted: %s\n", result.TxID)
			}
			if result.Confirmed {
				for _, line := range renderCloseLines(result.ConfirmedLines, result, r) {
					r.println(line)
				}
			}
		})
	}, closeProjection{
		From: result.From, CloseTo: result.CloseTo, TxID: result.TxID,
		Confirmed: result.Confirmed, Simulated: simulated,
	})
}

func renderCloseLines(lines []string, result *apshellapp.CloseCommandResult, r *REPLState) []string {
	rendered := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.ReplaceAll(line, "{from}", r.app().FormatAddress(result.From))
		line = strings.ReplaceAll(line, "{to}", r.app().FormatAddress(result.CloseTo))
		rendered = append(rendered, line)
	}
	return rendered
}
