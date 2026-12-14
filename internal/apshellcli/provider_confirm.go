// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// confirmProviderChange shows a model provider's proposed settings beside
// its current ones, read now, asks, and on yes sends the command again with
// the confirmed operation. It returns the provider's answer. A provider's
// commands run only from a line a person typed at the prompt, so there is
// always someone to ask.
func confirmProviderChange(r *REPLState, execution *apshellapp.PluginCommandExecution) (*jsonrpc.ExecuteResult, error) {
	change, err := r.app().CheckProviderChange(r.commandContext(), execution)
	if err != nil {
		return nil, err
	}
	r.print(providerChangeText(execution.Plugin.Manifest.Name, change))
	proceed, err := r.confirm("Apply this change? [y/N]: ")
	if err != nil {
		return nil, err
	}
	if !proceed {
		return nil, errProviderChangeCancelled
	}
	return r.app().ConfirmPluginCommand(r.commandContext(), execution)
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
		row("per-ask limit", askAmountText(p.PerAskLimit, p.Decimals)+unit, askAmountText(q.PerAskLimit, q.Decimals)+unit)
		row("daily limit", askAmountText(p.DailyLimit, p.Decimals)+unit, askAmountText(q.DailyLimit, q.Decimals)+unit)
	}
	lines = append(lines, "The next ask asks for your consent again.", "")
	return strings.Join(lines, "\n")
}
