// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

// External plugin execution and transaction intent processing

import (
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/aplane-algo/aplane/internal/appresult"
	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	pluginmanager "github.com/aplane-algo/aplane/internal/plugin/manager"
	"github.com/aplane-algo/aplane/internal/submitwatch"
)

// execPlugin runs an external plugin command, for the REPL, scripts and MCP,
// and returns a structured result. Returns (nil, false) if the command is not
// a plugin command.
func execPlugin(r *REPLState, cmdName string, args []string, interactive bool) (*PluginResult, bool) {
	pluginArgs, lsigArgs, err := extractPluginLsigArgs(args)
	if err != nil {
		return &PluginResult{Plugin: appresult.Plugin{Plugin: cmdName, Success: false, Message: err.Error()}}, true
	}

	execution, err := r.app().ExecutePluginCommand(r.commandContext(), cmdName, pluginArgs, interactive)
	if err != nil {
		if errors.Is(err, pluginmanager.ErrNoPluginForCommand) {
			return nil, false
		}
		return &PluginResult{Plugin: appresult.Plugin{Plugin: cmdName, Success: false, Message: err.Error()}}, true
	}

	// Process result chain (may include continuations)
	pr := &PluginResult{Plugin: appresult.Plugin{Plugin: execution.Plugin.Manifest.Name}}

	if err := processPluginResultStructured(r, pr, execution, lsigArgs); err != nil {
		pr.Success = false
		pr.Message = err.Error()
	}

	return pr, true
}

// errPluginTransactionCancelled is the user declining a plugin step's
// transactions at the client review.
var errPluginTransactionCancelled = errors.New("transaction cancelled by user")

// errProviderChangeCancelled is the user declining a model provider's
// proposed change.
var errProviderChangeCancelled = errors.New("change cancelled by user")

const (
	// maxPluginContinuations bounds the steps that follow the first one. It is
	// far above what a real workflow needs, since the steps before it have
	// already been submitted and stopping there leaves the workflow half done.
	maxPluginContinuations = 64
	// maxEmptyPluginSteps bounds the steps in a row that have no transactions
	// and ask for another. Nothing is shown or asked in such a step, so a run
	// of them would hold an MCP session for good.
	maxEmptyPluginSteps = 8
	// maxProviderConfirmations bounds the times a provider's command asks
	// for a confirmation: once, and again each time its terms changed
	// before the follow-up.
	maxProviderConfirmations = 3
)

// processPluginResultStructured processes a plugin result chain, collecting structured output.
// Top-level Success, Message, and Data are always updated from the latest result in the chain,
// so the final MCP response reflects the last step's state. Each step's
// transactions are reviewed and submitted before its continuation runs. The
// chain ends when a step returns no continuation, and fails when one asks for
// another past maxPluginContinuations or maxEmptyPluginSteps. It is the one
// continuation loop: the REPL, MCP and JS plugin() all run plugins through it.
// The command's arg: words apply to the first result only, which, when it
// succeeds, must have transactions for them to reach; a failed first result
// is reported as the plugin's own failure. A continuation's results get none.
// A model provider's result that asks for a confirmation is shown and asked
// about, and on yes the command is sent again with the confirmed operation;
// the provider's answer is the next result.
func processPluginResultStructured(r *REPLState, pr *PluginResult, execution *apshellapp.PluginCommandExecution, lsigArgs cmdspec.LsigArgs) (err error) {
	defer func() { noteUnfinished(r, pr, err) }()
	result, plugin := execution.Result, execution.Plugin
	continuations, emptySteps, confirmations := 0, 0, 0
	for {
		confirmedGroup := false
		// Update top-level fields from the current result
		pr.Success = result.Success
		pr.Message = result.Message
		pr.Data = result.Data
		pr.Presentation = result.Presentation
		pr.presentationShown = false

		if result.Success && len(lsigArgs) > 0 && len(result.Transactions) == 0 {
			return apshellapp.ErrLsigArgsWithoutTransactions
		}
		if result.Confirm != nil {
			if confirmations == maxProviderConfirmations {
				return fmt.Errorf("plugin run stopped: it asked for confirmation more than %d times", maxProviderConfirmations)
			}
			confirmations++
			execution.Result = result
			next, err := confirmProviderChange(r, execution)
			if err != nil {
				return err
			}
			result = next
			continue
		}
		if len(result.Transactions) > 0 {
			group, cancelled, err := reviewPluginTransactions(r, result, lsigArgs, plugin.Manifest.ModelProvider)
			if err != nil {
				return err
			}
			pr.presentationShown = result.Presentation != nil
			if cancelled {
				return errPluginTransactionCancelled
			}

			submit, err := submitPluginTransactions(r, plugin.Manifest.Name, group)
			if err != nil {
				pr.Submissions = appresult.SubmissionsFromError(err)
				if submit != nil {
					pr.humanSteps = append(pr.humanSteps, pluginHumanStep{Output: submit.Output, Warnings: submit.Warnings})
					// Kept for JS plugin()'s error message only. The submission
					// returned them with its error; how far they got is in
					// pr.Submissions, when the failure came at or after
					// algod's submit call.
					pr.failedStepTxIDs = submit.TxIDs
				}
				return err
			}
			pr.humanSteps = append(pr.humanSteps, pluginHumanStep{Output: submit.Output, Warnings: submit.Warnings})
			pr.Steps = append(pr.Steps, appresult.PluginStep{Message: result.Message, TxIDs: submit.TxIDs})
			emptySteps = 0
			confirmedGroup = submit.Confirmed
		} else {
			emptySteps++
		}

		if result.Continuation == nil {
			// Flatten single-step results: promote TxIDs to top level
			if len(pr.Steps) == 1 {
				pr.TxIDs = pr.Steps[0].TxIDs
				pr.Steps = nil
			}
			return nil
		}

		if emptySteps > maxEmptyPluginSteps {
			return fmt.Errorf("plugin run stopped: more than %d steps in a row had no transactions and asked for another", maxEmptyPluginSteps)
		}
		if continuations == maxPluginContinuations {
			return fmt.Errorf("plugin run stopped: it asked for more than %d continuation steps", maxPluginContinuations)
		}
		continuations++

		var contResult *jsonrpc.ExecuteResult
		var err error
		if plugin.Manifest.ModelProvider {
			contResult, err = r.app().ContinueProviderCommand(r.commandContext(), execution, result.Continuation, continuations, confirmedGroup)
		} else {
			contResult, err = r.app().ContinuePluginCommand(r.commandContext(), plugin, result.Continuation)
		}
		if err != nil {
			return fmt.Errorf("continuation failed: %w", err)
		}

		result = contResult
		lsigArgs = nil
	}
}

// noteUnfinished tells the command's watch of a run that failed after a
// step it submitted, so is partly done. It does so before an MCP result or
// JS plugin() returns, since neither reports a plugin's failure as an error.
func noteUnfinished(r *REPLState, pr *PluginResult, err error) {
	if (err == nil && pr.Success) || (len(pr.Steps) == 0 && len(pr.TxIDs) == 0) {
		return
	}
	if watch := submitwatch.From(r.commandContext()); watch != nil {
		watch.Unfinished()
	}
}

// submitPluginTransactions submits a reviewed plugin group without UI output.
func submitPluginTransactions(r *REPLState, pluginName string, group *apshellapp.PluginGroup) (*apshellapp.GroupSubmitSummary, error) {
	return r.app().SubmitPluginTransactions(r.commandContext(), pluginName, group)
}

// reviewPluginTransactions is the client review of a plugin result. It decodes
// and checks the result with apshellapp.CheckPluginGroup, the step submission
// takes the group from: an unknown mode, an undecodable group, or a group the
// rekey rule refuses is refused with that error before anything is shown or
// asked, and so is a pregrouped-signed group under AutoConfirm, which can
// never be submitted, and a group the step's arg: words (lsigArgs) cannot be
// given to. It then reviews the group, which holds everything the review
// reads, for its mode and returns it for submission, unless the user
// cancelled.
func reviewPluginTransactions(r *REPLState, result *jsonrpc.ExecuteResult, lsigArgs cmdspec.LsigArgs, provider bool) (*apshellapp.PluginGroup, bool, error) {
	group, err := r.app().CheckPluginGroup(r.commandContext(), result, apshellapp.PluginCheckOptions{Interactive: !r.AutoConfirm, LsigArgs: lsigArgs, Provider: provider})
	if err != nil {
		return nil, false, err
	}
	renderPluginClaims(r, result.Presentation, "group")
	var cancelled bool
	switch group.Mode() {
	case "":
		cancelled, err = reviewDefaultDraft(r, group)
	case jsonrpc.GroupModePregroupedSigned:
		cancelled, err = reviewPregroupedSigned(r, group)
	case jsonrpc.GroupModePresignPlan:
		cancelled, err = reviewPresignPlan(r, group)
	default:
		err = apshellapp.ErrUncheckedPluginGroup
	}
	if err != nil || cancelled {
		return nil, cancelled, err
	}
	return group, false, nil
}

// renderPluginClaims shows the plugin's own presentation of a checked group,
// or of a change a provider asks to confirm (what), before APlane's review of
// it, so the reviewer sees what the plugin says it does (a swap's minimum
// output, say) next to what APlane checked. It is labelled as the plugin's,
// since APlane checks none of it, and pluginLines marks every line of it.
func renderPluginClaims(r *REPLState, presentation *jsonrpc.Presentation, what string) {
	if presentation == nil {
		return
	}
	r.println("\nPLUGIN — the plugin's description of this " + what + ", not checked by APlane")
	var text strings.Builder
	renderPluginPresentation(&text, presentation)
	r.println(pluginLines(text.String()))
}

const (
	// pluginMark starts every line of a plugin's text above a review.
	pluginMark = "| "
	// pluginLineWidth is the most cells a marked line takes: what the chat
	// window's question box holds at its narrowest, 80 columns.
	pluginLineWidth = 76
)

// pluginLines marks each line of a plugin's escaped text, so that no line of
// it can pass for APlane's review below. It breaks a long line itself: one
// the terminal wrapped would go on with no mark.
func pluginLines(text string) string {
	text = strings.ReplaceAll(strings.TrimRight(text, "\n"), "\t", "    ")
	text = ansi.Hardwrap(text, pluginLineWidth-len(pluginMark), true)
	return pluginMark + strings.ReplaceAll(text, "\n", "\n"+pluginMark)
}

// confirmPluginSubmission asks to sign and submit a reviewed plugin group,
// and reports whether the user cancelled.
func confirmPluginSubmission(r *REPLState) (bool, error) {
	r.println()
	proceed, err := r.confirm("Proceed with signing and submission? [y/N]: ")
	if err != nil || proceed {
		return false, err
	}
	r.println("Transaction cancelled by user")
	return true, nil
}

// reviewDefaultDraft is the default mode's review: unsigned transactions for
// APlane-managed accounts. The decoded draft is shown as information;
// apsigner's policy and approval over the final group are the gate, and this
// client prompt is asked only when the plugin requests it.
func reviewDefaultDraft(r *REPLState, group *apshellapp.PluginGroup) (bool, error) {
	if err := renderDefaultPluginDraft(r, group); err != nil {
		return false, err
	}

	if !group.RequiresApproval() || r.AutoConfirm {
		return false, nil
	}

	return confirmPluginSubmission(r)
}

// reviewPregroupedSigned is the mandatory client-side review for a fully
// plugin-signed, pre-grouped group. This path bypasses apsigner entirely, so this
// local review is the ONLY human-acceptance step: plugin-provided RequiresApproval
// is ignored, and non-interactive surfaces (AutoConfirm) fail closed rather than
// broadcast a group the user never saw — mirroring apsigner refusing to sign with
// no operator present. That refusal is CheckPluginGroup's, told the review is
// not interactive, before any key list is fetched; the group was decoded and
// validated, and its rekeys checked, before this is called.
func reviewPregroupedSigned(r *REPLState, group *apshellapp.PluginGroup) (bool, error) {
	if err := renderPregroupedSignedGroup(r, group); err != nil {
		return false, err
	}

	return confirmPluginSubmission(r)
}

// reviewPresignPlan renders the honest presign-plan draft (managed vs plugin-signed
// slots, fee attribution) and prompts. APlane canonicalizes this group and apsigner's
// /sign approval is the authoritative gate for the managed slots, so this client
// review is a confirm on top: it prompts interactively and otherwise proceeds.
func reviewPresignPlan(r *REPLState, group *apshellapp.PluginGroup) (bool, error) {
	txns, err := group.Transactions()
	if err != nil {
		return false, err
	}
	slots := presignReviewSlots(txns, group.PluginSigners())
	renderPluginGroupReview(r, "REVIEW — plugin group; apsigner signs the APlane-managed slots", slots, reviewFactsOf(group))
	renderDiscardedGroupIDNotice(r, group.GroupIDDiscarded())

	if r.AutoConfirm {
		return false, nil
	}
	return confirmPluginSubmission(r)
}
