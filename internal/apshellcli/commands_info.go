// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

// Info and status commands: help, status, accounts, balance, holders, participation, signers, quit

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/aplane-algo/aplane/internal/appresult"
	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

func (r *REPLState) cmdHelp(args []string, _ *command.Context) (command.Result, error) {
	return newTerminalCommandResult(nil), r.runHelp(args)
}

func (r *REPLState) runHelp(args []string) error {
	if len(args) == 0 {
		command.ShowHelp(r.Out, r.CommandRegistry)
		showPluginHelpSummary(r)
	} else {
		// Show detailed help for specific command
		cmd, ok := r.CommandRegistry.Lookup(args[0])
		if ok {
			command.ShowCommandHelp(r.Out, cmd)
			return nil
		}

		pluginCmd, err := findPluginHelpCommand(r, args[0])
		if err != nil {
			return err
		}
		command.ShowCommandHelp(r.Out, pluginCmd)
	}
	return nil
}

func showPluginHelpSummary(r *REPLState) {
	plugins, err := discoverExternalPlugins(r)
	if err != nil {
		return
	}
	writePluginCommandSummary(r.Out, plugins)
}

// writePluginCommandSummary lists plugin commands by usage, as ShowHelp lists
// the built-in ones. A command name is what the user types and what help takes;
// a plugin's own name is neither.
func writePluginCommandSummary(w io.Writer, plugins []*discovery.Plugin) {
	var commands []manifest.Command
	for _, plugin := range plugins {
		commands = append(commands, plugin.Manifest.Commands...)
	}
	if len(commands) == 0 {
		return
	}
	sort.SliceStable(commands, func(i, j int) bool { return commands[i].Name < commands[j].Name })

	_, _ = fmt.Fprintf(w, "\n%s:\n", command.CategoryPlugin)
	for _, cmd := range commands {
		usage := cmd.Usage
		if usage == "" {
			usage = cmd.Name
		}
		_, _ = fmt.Fprintf(w, "  %s\n", usage)
	}
	_, _ = fmt.Fprintln(w, "\nFor help on a plugin command, type: help <command>")
}

func findPluginHelpCommand(r *REPLState, name string) (*command.Command, error) {
	plugins, err := discoverExternalPlugins(r)
	if err != nil {
		return nil, fmt.Errorf("failed to discover plugins: %w", err)
	}

	type pluginMatch struct {
		plugin *discovery.Plugin
		cmd    manifest.Command
	}

	var matches []pluginMatch
	for _, plugin := range plugins {
		if cmd := plugin.Manifest.FindCommand(name); cmd != nil {
			matches = append(matches, pluginMatch{plugin: plugin, cmd: *cmd})
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("unknown command: %s", name)
	}
	if len(matches) > 1 {
		pluginNames := make([]string, len(matches))
		for i, match := range matches {
			pluginNames[i] = match.plugin.Manifest.Name
		}
		sort.Strings(pluginNames)
		return nil, fmt.Errorf("ambiguous plugin command %q provided by: %s", name, strings.Join(pluginNames, ", "))
	}

	return pluginHelpCommand(matches[0].plugin, matches[0].cmd), nil
}

func pluginHelpCommand(plugin *discovery.Plugin, pluginCmd manifest.Command) *command.Command {
	longHelpParts := make([]string, 0, 2)
	if len(pluginCmd.Examples) > 0 {
		longHelpParts = append(longHelpParts, "Examples:\n  "+strings.Join(pluginCmd.Examples, "\n  "))
	}
	if len(plugin.Manifest.Networks) > 0 {
		longHelpParts = append(longHelpParts, "Networks:\n  "+strings.Join(plugin.Manifest.Networks, ", "))
	}

	return &command.Command{
		Name:        pluginCmd.Name,
		Usage:       pluginCmd.Usage,
		Description: pluginCmd.Description,
		LongHelp:    strings.Join(longHelpParts, "\n\n"),
		Category:    command.CategoryPlugin,
		IsPlugin:    true,
	}
}

func (r *REPLState) cmdStatus(_ []string, _ *command.Context) (command.Result, error) {
	result, err := r.app().Status(r.commandContext())
	if err != nil {
		return nil, err
	}

	projection := appresult.StatusToMCP(appresult.StatusView{
		Network:          result.Status.Network,
		IsConnected:      result.Status.IsConnected,
		ConnectionTarget: result.Status.ConnectionTarget,
		WriteMode:        result.Status.WriteMode,
		ASACacheCount:    result.Status.ASACacheCount,
		AliasCacheCount:  result.Status.AliasCacheCount,
		SetCacheCount:    result.Status.SetCacheCount,
		SignerKeyCount:   result.Status.SignerCacheCount,
	}, result.TunnelConnected)
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			r.println("Providers:")
			r.printf("  LogicSig DSA: %v\n", result.LogicSigTypes)
			r.printf("  Algorithms:   %v\n", result.Algorithms)
			r.println("Connection:")
			r.printf("  Network: %s\n", result.Status.Network)
			if result.Status.IsConnected {
				r.printf("  Signer: Connected (%s)\n", result.Status.ConnectionTarget)
			} else {
				r.println("  Signer: Not connected")
			}
			if result.TunnelConnected {
				r.println("  SSH Tunnel: Connected (public key)")
			} else {
				r.println("  SSH Tunnel: Not active")
			}
			r.println("Cache:")
			r.printf("  ASA entries: %d\n", result.Status.ASACacheCount)
			r.printf("  Aliases: %d\n", result.Status.AliasCacheCount)
			if result.Status.SignerCacheCount > 0 {
				r.printf("  Remote keys: %d\n", result.Status.SignerCacheCount)
			}
		})
	}, projection)
}

func (r *REPLState) cmdAccounts(_ []string, _ *command.Context) (command.Result, error) {
	result, err := r.app().Accounts(r.commandContext())
	if err != nil {
		return nil, err
	}
	projected := make([]appresult.MCPAccount, len(result.Accounts))
	for i, account := range result.Accounts {
		projected[i] = appresult.MCPAccount{
			Address: account.Address, Alias: account.Alias, Source: account.Source,
			IsSignable: account.IsSignable, KeyType: account.KeyType,
		}
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			if len(result.Accounts) == 0 {
				r.println("No accounts found.")
				r.println("Add accounts with: alias <name> <address>")
				r.println("Or connect to Signer to see signer accounts")
				return
			}
			r.printf("Accounts (%d total):\n", len(result.Accounts))
			for _, acct := range result.Accounts {
				r.printf("  %s\n", r.app().FormatAddress(acct.Address))
			}
		})
	}, projected)
}

func (r *REPLState) cmdBalance(args []string, _ *command.Context) (command.Result, error) {
	res, err := r.app().Balance(r.commandContext(), apshellapp.BalanceRequest{Args: args})
	if err != nil {
		return nil, err
	}
	// A full balance shows every holding; the other modes show one asset.
	asset := &res.Asset
	if res.Mode == apshellapp.BalanceModeSingleFull {
		asset = nil
	}
	var projection interface{}
	if res.Mode == apshellapp.BalanceModeMulti {
		projection = projectMultiBalance(res, asset)
	} else {
		projection = projectMCPBalanceForAsset(res.Single, asset)
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutputResult(w, func() error {
			switch res.Mode {
			case apshellapp.BalanceModeMulti:
				r.renderWarnings(res.Warnings)
				r.showMultiAccountBalances(res.Balances, res.Asset, false, len(res.Warnings))
				return nil
			case apshellapp.BalanceModeSingleFull:
				r.showFullBalance(res.Single)
				return nil
			case apshellapp.BalanceModeSingleAsset:
				r.showSingleAssetBalance(res.Single, res.Asset)
				return nil
			default:
				return fmt.Errorf("unsupported balance mode: %s", res.Mode)
			}
		})
	}, projection)
}

// cmdHolders shows accounts with non-zero balance of an asset
func (r *REPLState) cmdHolders(args []string, _ *command.Context) (command.Result, error) {
	result, err := r.app().Holders(r.commandContext(), args)
	if err != nil {
		return nil, err
	}
	projection := projectHolders(result)
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			r.renderWarnings(result.Warnings)
			if len(result.Addresses) == 0 {
				r.println("No accounts with non-zero balance found")
				return
			}
			r.showMultiAccountBalances(result.Balances, result.Asset, true, len(result.Warnings))
		})
	}, projection)
}

func (r *REPLState) cmdParticipation(args []string, _ *command.Context) (command.Result, error) {
	result, err := r.app().Participation(r.commandContext(), args)
	if err != nil {
		return nil, err
	}

	participation := result.Participation

	projection := appresult.ParticipationToMCP(appresult.ParticipationView{
		Address: participation.Address, IsOnline: participation.IsOnline,
		IncentiveEligible: participation.IncentiveEligible, VoteKey: participation.VoteKey,
		SelectionKey: participation.SelectionKey, StateProofKey: participation.StateProofKey,
		VoteFirstValid: participation.VoteFirstValid, VoteLastValid: participation.VoteLastValid,
		VoteKeyDilution: participation.VoteKeyDilution,
	}, result.IsRekeyed, result.AuthAddress)
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			r.printf("Account: %s\n", r.app().FormatAddress(participation.Address))
			r.println()
			if result.IsRekeyed {
				r.printf("⚠️  Auth Address: %s (account is rekeyed)\n", r.app().FormatAddress(result.AuthAddress))
				r.println()
			}
			r.println("Participation Status:")
			if participation.IsOnline {
				r.println("  Status: Online")
			} else {
				r.println("  Status: Offline")
			}
			r.println()
			r.println("Consensus Incentives:")
			if participation.IncentiveEligible {
				r.println("  Incentive Eligible: YES")
			} else {
				r.println("  Incentive Eligible: NO")
			}
			r.println()
			if participation.IsOnline && participation.VoteKey != "" {
				r.println("Participation Keys:")
				r.printf("  Vote Key: %s\n", participation.VoteKey)
				r.printf("  Selection Key: %s\n", participation.SelectionKey)
				if participation.StateProofKey != "" {
					r.printf("  State Proof Key: %s\n", participation.StateProofKey)
				}
				r.printf("  Valid Rounds: %d - %d\n", participation.VoteFirstValid, participation.VoteLastValid)
				r.printf("  Key Dilution: %d\n", participation.VoteKeyDilution)
			}
		})
	}, projection)
}

func (r *REPLState) cmdSigners(_ []string, _ *command.Context) (command.Result, error) {
	result, err := r.app().Signers(r.commandContext())
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() { renderKeys(r, result.Keys) })
	}, projectKeys(result.Keys))
}

func (r *REPLState) cmdKeytypes(_ []string, _ *command.Context) (command.Result, error) {
	result, err := r.app().KeyTypes(r.commandContext())
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			if result.SignerLocked {
				r.println("The signer is locked: only its built-in key types are listed. Unlock it in apadmin to see the rest.")
			}
			if len(result.KeyTypes) == 0 {
				r.println("No key types available")
				return
			}
			for _, kt := range result.KeyTypes {
				r.printf("%s\t%s\n", kt.KeyType, kt.Description)
			}
		})
	}, result.KeyTypes)
}

func (r *REPLState) cmdClear(_ []string, _ *command.Context) (command.Result, error) {
	return newTerminalCommandResult(func(w io.Writer) error {
		_, err := fmt.Fprint(w, "\033[H\033[2J")
		return err
	}), nil
}

// errQuit is what quit returns: the shell, or the script, ends with it and
// is not failed. It is matched by identity, never by its text, which a
// plugin's failure message could repeat.
var errQuit = errors.New("exit")

func (r *REPLState) cmdQuit(_ []string, _ *command.Context) (command.Result, error) {
	r.println("Goodbye!")
	_ = disconnectTunnel(r) // Best-effort cleanup on exit
	return newTerminalCommandResult(nil), errQuit
}
