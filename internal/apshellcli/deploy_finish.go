// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"text/tabwriter"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/asaset"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// deployFinish makes the rekeys that a network file asks for, and asks before
// each.
func (r *REPLState) deployFinish(file string) error {
	asked := false
	result, err := r.app().FinishDeployment(r.commandContext(), apshellapp.FinishDeploymentRequest{
		Path: file,
		Review: func(result apshellapp.FinishDeploymentResult) {
			renderFinishReview(r.Out, file, result)
		},
		Agree: func(rekey apshellapp.DeployRekey) bool {
			asked = true
			renderRekeyQuestion(r.Out, rekey)
			return r.agrees(fmt.Sprintf("Rekey %s? [y/N]: ", rekey.Step.Name))
		},
		BeforeSubmit: r.announceRekey,
		Made: func(made *apshellapp.RekeyCommandResult) {
			r.printRekey(made, true, false, "Rekey transaction submitted")
		},
	})
	if errors.Is(err, apshellapp.ErrNotInPlace) {
		renderNotInPlace(r.Out, result.Status)
	}
	if !asked {
		if err != nil {
			return fmt.Errorf("nothing was rekeyed: %w", deployError(err))
		}
	} else {
		writeln(r.Out, "\nWhere the rekeys stand")
		renderRekeys(r.Out, result.Rekeys)
	}
	if err != nil {
		return stoppedRekey(result, err)
	}
	renderFinishEnd(r.Out, file, result)
	return nil
}

// rekeyStates are the words for where a rekey stands.
var rekeyStates = map[apshellapp.DeployRekeyState]string{
	apshellapp.DeployRekeyReady:       "to make",
	apshellapp.DeployRekeyDone:        "done",
	apshellapp.DeployRekeyLeft:        "left alone",
	apshellapp.DeployRekeyElsewhere:   "to make later",
	apshellapp.DeployRekeyUnfunded:    "lacks ALGO",
	apshellapp.DeployRekeyMade:        "made now",
	apshellapp.DeployRekeyDeclined:    "not made",
	apshellapp.DeployRekeyFailed:      "not made",
	apshellapp.DeployRekeyUnconfirmed: "not confirmed",
}

func renderRekeys(w io.Writer, rekeys []apshellapp.DeployRekey) {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, rekey := range rekeys {
		detail := rekey.Detail
		switch rekey.State {
		case apshellapp.DeployRekeyReady, apshellapp.DeployRekeyMade, apshellapp.DeployRekeyFailed, apshellapp.DeployRekeyUnconfirmed:
			detail = fmt.Sprintf("%s to %s (%s)", rekey.Step.Account, rekey.Step.TargetAddress, rekey.Step.Target)
		case apshellapp.DeployRekeyUnfunded:
			detail = fmt.Sprintf("%s holds %s ALGO", rekey.Step.Account, asaset.FormatUnits(rekey.Balance, 6))
		case apshellapp.DeployRekeyDeclined:
			detail = "you did not agree to it"
		case apshellapp.DeployRekeyElsewhere:
			detail = "it is on " + rekey.Op.Network
		}
		writef(table, "  %s\t%s\t%s\n", termsafe.Line(rekey.Op.ID), rekeyStates[rekey.State], termsafe.Line(detail))
	}
	_ = table.Flush()
}

// renderFinishReview writes where each rekey stands before any is made, what to
// send the accounts that can't pay for theirs, and the advice to back up.
func renderFinishReview(w io.Writer, file string, result apshellapp.FinishDeploymentResult) {
	if len(result.Rekeys) == 0 {
		return
	}
	writef(w, "Rekeys of %s\n", termsafe.Line(filepath.Base(file)))
	renderRekeys(w, result.Rekeys)
	if result.Has(apshellapp.DeployRekeyUnfunded) {
		writeln(w, "\nFund those that lack ALGO from an account of yours, PAYER here:")
		for _, rekey := range result.Rekeys {
			if rekey.State == apshellapp.DeployRekeyUnfunded {
				writef(w, "    send %s algo from PAYER to %s\n", asaset.FormatUnits(rekey.Send, 6), rekey.Step.Account)
			}
		}
	}
	renderAdvice(w, result.Status.Plan)
	if i := slices.IndexFunc(result.Rekeys, func(rekey apshellapp.DeployRekey) bool { return rekey.State == apshellapp.DeployRekeyReady }); i >= 0 {
		writef(w, "\nBack %s up before you rekey, if you have not: the keys exist only there.\n", result.Rekeys[i].Step.Node)
	}
}

// renderRekeyQuestion writes what a person agrees to with one rekey.
func renderRekeyQuestion(w io.Writer, rekey apshellapp.DeployRekey) {
	step := rekey.Step
	writef(w, "\nAccount     %s  %s\nGoes to     %s  %s\nNetwork     %s\n", step.Name, step.Account, step.Target, step.TargetAddress, step.Network)
	for _, line := range step.Effect {
		writeln(w, line)
	}
}

// renderNotInPlace writes what the nodes lack of the file, with the advice a
// status gives.
func renderNotInPlace(w io.Writer, status deployapp.Status) {
	writeln(w, "Not in place yet")
	renderNodes(w, status.Plan)
	renderOps(w, slices.DeleteFunc(slices.Clone(status.Plan.Ops), func(op deployapp.Op) bool {
		return op.Kind == deployapp.OpRekey || op.Status == deployapp.StatusMatched
	}))
	renderAdvice(w, status.Plan)
	writeln(w, "\nNext")
	renderNext(w, status.Next)
}

// stoppedRekey is the error a finish ends with at a rekey that was not
// confirmed.
func stoppedRekey(result apshellapp.FinishDeploymentResult, err error) error {
	for _, rekey := range result.Rekeys {
		what := ""
		switch rekey.State {
		case apshellapp.DeployRekeyFailed:
			what = "is not rekeyed"
		case apshellapp.DeployRekeyUnconfirmed:
			what = "was not seen to be rekeyed, and may still be"
		default:
			continue
		}
		return fmt.Errorf("%s %s: %w. Nothing after it was tried. Run deploy finish again: it reads the chain first", rekey.Step.Name, what, deployError(err))
	}
	return deployError(err)
}

// renderFinishEnd writes what a finish that ended without an error leaves to do.
func renderFinishEnd(w io.Writer, file string, result apshellapp.FinishDeploymentResult) {
	name := termsafe.Line(file)
	elsewhere := slices.IndexFunc(result.Rekeys, func(rekey apshellapp.DeployRekey) bool { return rekey.State == apshellapp.DeployRekeyElsewhere })
	switch {
	case len(result.Rekeys) == 0:
		writef(w, "The file asks for no rekey. deploy status %s says where the network stands.\n", name)
	case result.Has(apshellapp.DeployRekeyDeclined) || result.Has(apshellapp.DeployRekeyUnfunded):
		writef(w, "\nNot every rekey is made. To go on, run deploy finish %s again.\n", name)
		return
	case result.Has(apshellapp.DeployRekeyLeft):
		writef(w, "\nNot every rekey is made: the list says why. deploy status %s says what to do about it.\n", name)
	case elsewhere < 0:
		writef(w, "\nNo rekey is left to make. deploy status %s says where the network stands.\n", name)
	}
	if elsewhere >= 0 {
		network := result.Rekeys[elsewhere].Op.Network
		writef(w, "\nThere are rekeys to make on %s: type \"network %s\", then deploy finish %s again.\n", network, network, name)
	}
}
