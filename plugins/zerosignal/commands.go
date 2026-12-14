// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"fmt"
	"strings"
)

const zsUsage = "usage: zs address | status"

// execute runs a zs command. The host runs a provider's commands only for a
// person at the prompt, never for a model or a script.
func (s *server) execute(params executeParams) executeResult {
	if params.Command != "zs" {
		return executeResult{Message: fmt.Sprintf("unknown command %q", params.Command)}
	}
	if s.state == nil {
		return executeResult{Message: errNotInitialized.Error()}
	}
	if len(params.Args) != 1 {
		return executeResult{Message: zsUsage}
	}
	switch params.Args[0] {
	case "address":
		return executeResult{Success: true, Message: s.state.addressText()}
	case "status":
		return executeResult{Success: true, Message: s.state.statusText()}
	case "help":
		return executeResult{Success: true, Message: zsUsage}
	default:
		return executeResult{Message: zsUsage}
	}
}

func (p *pluginState) addressText() string {
	return fmt.Sprintf(`ZeroSignal payer on Algorand mainnet: %s
Its key exists only in %s. Back that file up before you fund the payer, and keep in it only what you mean to spend on inference.`,
		p.settings.Payer, p.payerPath())
}

// statusText is the local part of the status: what the settings say. The
// payer's balances, tickets and cap usage need the chain.
func (p *pluginState) statusText() string {
	s := p.settings
	tee := "required"
	if !s.TEERequired {
		tee = "not required"
	}
	return strings.Join([]string{
		"Deployment:  ZeroSignal on Algorand mainnet",
		"Payer:       " + s.Payer,
		"Model:       " + s.Model,
		"Routing:     relay required, TEE attestation " + tee,
		fmt.Sprintf("Spend caps:  %s USDC per ask, %s USDC per UTC day", formatUSDC(s.PerAskLimit), formatUSDC(s.DailyLimit)),
		fmt.Sprintf("Settings:    revision %d", s.Revision),
		"Balances:    unknown (not read in this build)",
	}, "\n")
}

// formatUSDC renders whole microUSDC as USDC with at least two decimals.
func formatUSDC(micro uint64) string {
	whole, frac := micro/1_000_000, micro%1_000_000
	digits := strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
	for len(digits) < 2 {
		digits += "0"
	}
	return fmt.Sprintf("%d.%s", whole, digits)
}
