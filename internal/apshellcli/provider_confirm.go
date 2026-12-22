// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// confirmProviderChange shows the change a model provider proposes, checked
// against its status read now: its proposed settings beside its current
// ones, or a transfer from its payer, below the provider's own presentation
// of it. It asks, and on yes sends the command again with the confirmed
// operation, returning the provider's answer. A provider's commands run only
// from a line a person typed at the prompt, so there is always someone to
// ask.
func confirmProviderChange(r *REPLState, execution *apshellapp.PluginCommandExecution) (*jsonrpc.ExecuteResult, error) {
	text, question, err := providerConfirmation(r, execution)
	if err != nil {
		return nil, err
	}
	what := "change"
	if execution.Result.Confirm.Transfer != nil {
		what = "transfer"
	}
	renderPluginClaims(r, execution.Result.Presentation, what)
	r.print(text)
	proceed, err := r.confirm(question)
	if err != nil {
		return nil, err
	}
	if !proceed {
		return nil, errProviderChangeCancelled
	}
	return r.app().ConfirmPluginCommand(r.commandContext(), execution)
}

// providerConfirmation is what a provider's confirm shows, and the
// question it asks.
func providerConfirmation(r *REPLState, execution *apshellapp.PluginCommandExecution) (string, string, error) {
	provider := execution.Plugin.Manifest.Name
	if execution.Result.Confirm.Transfer != nil {
		transfer, err := r.app().CheckProviderTransfer(r.commandContext(), execution)
		if err != nil {
			return "", "", err
		}
		return providerTransferText(provider, transfer), "Make this transfer? [y/N]: ", nil
	}
	change, err := r.app().CheckProviderChange(r.commandContext(), execution)
	if err != nil {
		return "", "", err
	}
	return providerChangeText(provider, change), "Apply this change? [y/N]: ", nil
}

// providerTransferText describes a transfer from a provider's payer in
// apshell's own words, from its checked fields.
func providerTransferText(provider string, checked *apshellapp.ProviderTransfer) string {
	t, payer := checked.Transfer, checked.Payer
	asset := termsafe.Line(payer.Asset)
	from := fmt.Sprintf("the payer %s of the model provider %s", payer.Address, termsafe.Line(provider))
	algo := func(amount string) string { return modelask.AmountText(orZero(amount), 6) + " ALGO" }
	units := func(amount string) string { return modelask.AmountText(orZero(amount), payer.Decimals) + " " + asset }
	var lines []string
	row := func(name, value string) { lines = append(lines, fmt.Sprintf("  %-16s %s", name, value)) }
	switch t.Kind {
	case jsonrpc.PayerTransferWithdraw:
		if t.CloseAll {
			lines = append(lines, "", "Withdraw everything from "+from+":")
			row("to", t.To)
			row("ALGO", "all, now "+algo(t.Algo))
			row(asset, "all, now "+units(t.Asset))
			row("closes", "its ticket pool, its "+asset+" holding and its account")
			break
		}
		lines = append(lines, "", "Withdraw from "+from+":")
		row("to", t.To)
		if orZero(t.Algo) != "0" {
			row("ALGO", algo(t.Algo))
		}
		if orZero(t.Asset) != "0" {
			row(asset, units(t.Asset))
		}
	case jsonrpc.PayerTransferRefund:
		lines = append(lines, "", "Refund expired tickets to "+from+":")
		row("tickets", strconv.Itoa(t.Tickets))
		row(asset, units(t.Asset)+" back to the payer")
	case jsonrpc.PayerTransferDeposit:
		lines = append(lines, "", "Deposit into the ticket pool of "+from+":")
		row("ALGO", algo(t.Algo))
	}
	row("fees", algo(t.Fees)+", paid by the payer")
	return strings.Join(append(lines, ""), "\n")
}

// orZero is a checked amount in base units, with none as "0".
func orZero(amount string) string {
	if n, err := strconv.ParseUint(amount, 10, 64); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return "0"
}

// providerChangeText lists the settings a change alters, old and new, in
// apshell's own words.
func providerChangeText(provider string, change *apshellapp.ProviderChange) string {
	before, after := change.Current, change.Proposed
	lines := []string{"", fmt.Sprintf("Change the settings of the model provider %s:", termsafe.Line(provider))}
	row := func(name, old, new string) {
		if old != new {
			lines = append(lines, fmt.Sprintf("  %-16s %s → %s", name, old, new))
		}
	}
	row("model", termsafe.Line(before.Model), termsafe.Line(after.Model))
	row("relay", askRequired(before.RelayRequired), askRequired(after.RelayRequired))
	row("TEE attestation", askRequired(before.TEERequired), askRequired(after.TEERequired))
	if p, q := before.Payer, after.Payer; p != nil {
		unit := " " + termsafe.Line(p.Asset)
		row("per-ask limit", modelask.AmountText(p.PerAskLimit, p.Decimals)+unit, modelask.AmountText(q.PerAskLimit, q.Decimals)+unit)
		row("daily limit", modelask.AmountText(p.DailyLimit, p.Decimals)+unit, modelask.AmountText(q.DailyLimit, q.Decimals)+unit)
	}
	lines = append(lines, "The next ask asks for your consent again.", "")
	return strings.Join(lines, "\n")
}
