// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package main

import (
	"context"
	"fmt"
	"strings"
)

const zsUsage = "usage: zs address | status | fund <USDC> usdc from <account> | recover [restored] | withdraw <USDC> usdc to <account> | withdraw all to <account> | cap <per-ask USDC> <per-day USDC> | tee on|off | model [<name> [--any] | --find <text>]"

// execute runs a zs command. The host runs a provider's commands only for a
// person at the prompt, never for a model or a script.
func (s *server) execute(params executeParams) executeResult {
	if params.Command != "zs" {
		return executeResult{Message: fmt.Sprintf("unknown command %q", params.Command)}
	}
	if s.state == nil {
		return executeResult{Message: errNotInitialized.Error()}
	}
	args := params.Args
	switch {
	case len(args) == 1 && args[0] == "address":
		return executeResult{Success: true, Message: s.state.addressText()}
	case len(args) == 1 && args[0] == "status":
		return executeResult{Success: true, Message: s.state.statusText(s.readPayer())}
	case len(args) == 1 && args[0] == "help":
		return executeResult{Success: true, Message: zsUsage}
	case len(args) == 5 && args[0] == "fund" && args[2] == "usdc" && args[3] == "from":
		return s.fund(params, args[1], args[4])
	case len(args) == 1 && args[0] == "deposit":
		return s.deposit(params)
	case len(args) == 1 && args[0] == "recover":
		return s.recover(params)
	case len(args) == 2 && args[0] == "recover" && args[1] == "restored":
		return s.recoverRestored(params)
	case len(args) == 5 && args[0] == "withdraw" && args[2] == "usdc" && args[3] == "to":
		return s.withdraw(params, args[1], args[4])
	case len(args) == 4 && args[0] == "withdraw" && args[1] == "all" && args[2] == "to":
		return s.withdrawAll(params, args[3])
	case len(args) == 3 && args[0] == "cap":
		return s.proposeSettings(params, capEdit(args[1], args[2]))
	case len(args) == 2 && args[0] == "tee":
		return s.proposeSettings(params, teeEdit(args[1]))
	case len(args) == 1 && args[0] == "model":
		return s.listModels("")
	case len(args) == 3 && args[0] == "model" && args[1] == "--find":
		return s.listModels(args[2])
	case len(args) == 2 && args[0] == "model":
		return s.setModel(params, args[1], false)
	case len(args) == 3 && args[0] == "model" && args[2] == "--any":
		return s.setModel(params, args[1], true)
	default:
		return executeResult{Message: zsUsage}
	}
}

// readPayer reads the payer's state from mainnet, bounded.
func (s *server) readPayer() payerView {
	ctx, cancel := context.WithTimeout(context.Background(), chainReadWait)
	defer cancel()
	chain, err := s.openChain(ctx, s.state.settings.Payer)
	if err != nil {
		err = fmt.Errorf("could not reach mainnet: %w", err)
		return payerView{AccountErr: err, PoolErr: err, TermsErr: err}
	}
	return readPayer(ctx, chain)
}

func (p *pluginState) addressText() string {
	return fmt.Sprintf(`ZeroSignal payer on Algorand mainnet: %s
Its key exists only in %s, unencrypted, beside the settings, spend ledger and ticket journal that belong with it.
Before you fund the payer, stop apshell and back up an encrypted copy of the whole directory %s, and again after using the payer. After restoring a copy, run zs recover restored before the next ask.
Keep in the payer only what you mean to spend on inference.`,
		p.settings.Payer, p.payerPath(), p.dir)
}

// statusText is the payer's settings, its spend ledger and what the chain
// says about it.
func (p *pluginState) statusText(view payerView) string {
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
		p.ledgerText(view.closed()),
		view.text(),
	}, "\n")
}

// text renders a read of the payer, saying which parts are unknown.
func (v payerView) text() string {
	lines := []string{}
	switch {
	case v.AccountErr != nil:
		lines = append(lines, "ALGO:        unknown: "+v.AccountErr.Error(), "USDC:        unknown")
	case v.closed():
		lines = append(lines, "Account:     closed, as zs withdraw all leaves it, or never funded: it holds nothing")
	default:
		lines = append(lines, fmt.Sprintf("ALGO:        %s, %s of it held as minimum balance",
			formatMicro(v.Account.MicroAlgos, 1), formatMicro(max(v.Account.MinBalance, baseMinBalance), 1)))
		switch {
		case v.Account.USDC == nil:
			lines = append(lines, "USDC:        not opted in")
		case v.Account.USDCFrozen:
			lines = append(lines, "USDC:        "+formatUSDC(*v.Account.USDC)+", frozen: none of it can be spent on asks, so the balance asks are shown is 0")
		default:
			lines = append(lines, "USDC:        "+formatUSDC(*v.Account.USDC))
		}
	}
	switch {
	case v.PoolErr != nil:
		lines = append(lines, "Ticket pool: unknown: "+v.PoolErr.Error())
	case v.AccountErr == nil && !v.Account.EscrowOptedIn:
		lines = append(lines, "Ticket pool: not set up")
	default:
		lines = append(lines, fmt.Sprintf("Ticket pool: %s ALGO, %s open", formatMicro(v.Pool.AlgoBalance, 1), ticketsText(v.Pool.OpenTickets)))
	}
	short, err := v.algoShortfall()
	switch {
	case err != nil:
		lines = append(lines, "Funding:     unknown")
	case short == 0:
		lines = append(lines, "Funding:     ALGO enough for one ticket slot")
	default:
		lines = append(lines, fmt.Sprintf("Funding:     %s ALGO short of one ticket slot", formatMicro(short, 1)))
	}
	return strings.Join(lines, "\n")
}

// ledgerText is what the spend ledger counts against today's cap, and
// whether it admits spending. A closed payer's tickets can no longer
// settle: the ledger keeps them until their rounds pass.
func (p *pluginState) ledgerText(closed bool) string {
	sum := p.spend.summary()
	text := fmt.Sprintf("Today:       %s USDC counted against the daily cap", formatUSDC(sum.DayUsed))
	switch {
	case closed && sum.Unresolved == 1:
		text += ", 1 ticket kept in the ledger until its rounds pass"
	case closed && sum.Unresolved > 1:
		text += fmt.Sprintf(", %d tickets kept in the ledger until their rounds pass", sum.Unresolved)
	case sum.Unresolved == 1:
		text += ", 1 ticket at its ceiling until settled"
	case sum.Unresolved > 1:
		text += fmt.Sprintf(", %d tickets at their ceiling until settled", sum.Unresolved)
	}
	if sum.Blocked != nil {
		text += "\nAccounting:  " + sum.Blocked.Error()
	}
	for _, hold := range sum.Holds {
		text += "\nHold:        " + hold.Error()
	}
	return text
}

func ticketsText(n uint64) string {
	if n == 1 {
		return "1 ticket"
	}
	return fmt.Sprintf("%d tickets", n)
}

// formatUSDC renders whole microUSDC as USDC with at least two decimals.
func formatUSDC(micro uint64) string {
	return formatMicro(micro, 2)
}

// formatMicro renders a six-decimal amount with at least minDigits
// decimals.
func formatMicro(micro uint64, minDigits int) string {
	whole, frac := micro/1_000_000, micro%1_000_000
	digits := strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
	for len(digits) < minDigits {
		digits += "0"
	}
	return fmt.Sprintf("%d.%s", whole, digits)
}
