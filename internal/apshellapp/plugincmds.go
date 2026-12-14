// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// PluginCommandExecution describes one executed plugin command step.
type PluginCommandExecution struct {
	Plugin *discovery.Plugin
	Result *jsonrpc.ExecuteResult
	// Command and Args are what the plugin was sent, operands resolved,
	// which a confirmed change is sent again with.
	Command string
	Args    []string
}

// validatePluginResult checks a plugin's execute result before anything in
// it is shown or acted on. provider says the plugin is a model provider,
// whose commands alone may ask for a confirmation.
func validatePluginResult(result *jsonrpc.ExecuteResult, provider bool) error {
	if result == nil {
		return fmt.Errorf("plugin returned nil result")
	}
	if !result.Success && len(result.Transactions) > 0 {
		return failedResultRefusal("transactions", result)
	}
	if !result.Success && result.Continuation != nil {
		return failedResultRefusal("continuation", result)
	}
	if result.Continuation != nil && result.Continuation.Command == "" {
		return fmt.Errorf("plugin continuation command is required")
	}
	if result.Confirm != nil {
		return checkConfirm(result, provider)
	}
	return nil
}

// failedResultRefusal refuses a result that reports failure but carries what,
// keeping the plugin's own message, when it gave one, so that the user still
// sees why the plugin failed.
func failedResultRefusal(what string, result *jsonrpc.ExecuteResult) error {
	if result.Message == "" {
		return fmt.Errorf("plugin returned %s with success=false", what)
	}
	return fmt.Errorf("plugin returned %s with success=false; it reported: %s", what, result.Message)
}

// ValidatePluginExecuteResult validates the execute result of a plugin that
// is not a model provider, using the app-owned rules.
func ValidatePluginExecuteResult(result *jsonrpc.ExecuteResult) error {
	return validatePluginResult(result, false)
}

func normalizePluginCommandArgs(plugin *discovery.Plugin, commandName string, args []string) []string {
	if plugin == nil {
		return args
	}
	if manifestCmd := plugin.Manifest.FindCommand(commandName); manifestCmd != nil && len(manifestCmd.ArgSpecs) > 0 {
		normalized, err := normalizePluginAddressArgs(manifestCmd.ArgSpecs, args)
		if err != nil {
			// Normalization only uppercases addresses, so a spec it cannot
			// read is no reason to refuse the command.
			logger().Debug("plugin arg_specs unreadable; the arguments from there on are passed as typed",
				"plugin", plugin.Manifest.Name, "command", commandName, "error", err)
		}
		return normalized
	}
	return args
}

// NormalizePluginCommandArgs normalizes plugin arguments using the app-owned ArgSpec rules.
func NormalizePluginCommandArgs(plugin *discovery.Plugin, commandName string, args []string) []string {
	return normalizePluginCommandArgs(plugin, commandName, args)
}

var pluginAddressArg = regexp.MustCompile(`^[A-Za-z2-7]{58}$`)

// normalizePluginAddressArgs uppercases the arguments the specs declare as
// addresses, reading branches with cmdspec.ArgSpecAt as completion does. At a
// branch it cannot read it stops and returns the reason: that argument and
// those after it stay as typed.
func normalizePluginAddressArgs(specs []cmdspec.ArgSpec, args []string) ([]string, error) {
	result := slices.Clone(args)
	for i := range result {
		spec, err := cmdspec.ArgSpecAt(specs, args, i)
		if err != nil {
			return result, err
		}
		if spec != nil && spec.Type == cmdspec.ArgTypeAddress && pluginAddressArg.MatchString(result[i]) {
			result[i] = strings.ToUpper(result[i])
		}
	}
	return result, nil
}

// logger returns the plugin logger. It is made at each call, because a logger
// kept from package initialization would miss the handler the host installs.
// The component matches plugin discovery's; "plugin" is reserved for what
// plugins themselves print.
func logger() *slog.Logger {
	return slog.With("component", "plugins")
}

// ErrProviderCommand is a model provider's command run other than from a
// line a person typed at an interactive prompt. A provider's commands
// administer the provider, so neither an agent nor a script may run them.
var ErrProviderCommand = errors.New("a model provider's commands run only when typed at an interactive shell prompt")

// ExecutePluginCommand resolves and executes a plugin command against the
// current network context. interactive says the command is a line a person
// typed at an interactive prompt, the only origin a model provider's
// commands accept.
func (a *App) ExecutePluginCommand(ctx context.Context, commandName string, args []string, interactive bool) (*PluginCommandExecution, error) {
	if a == nil || a.Plugins == nil {
		return nil, fmt.Errorf("plugin manager not initialized")
	}

	plugin, err := a.Plugins.FindByCommand(commandName)
	if err != nil {
		return nil, err
	}
	if plugin.Manifest.ModelProvider && !interactive {
		return nil, ErrProviderCommand
	}
	if !a.PluginSupportsCurrentNetwork(plugin) {
		return nil, fmt.Errorf("plugin '%s' does not support network '%s'", plugin.Manifest.Name, a.Network())
	}

	var pluginContext jsonrpc.Context
	normalizedArgs := normalizePluginCommandArgs(plugin, commandName, args)
	if plugin.Manifest.ModelProvider {
		// A provider gets the network and its command's operands, with
		// addresses resolved here, but no accounts, assets or aliases.
		normalizedArgs, err = a.providerOperands(ctx, plugin, commandName, normalizedArgs)
		if err != nil {
			return nil, err
		}
		pluginContext = jsonrpc.Context{Network: a.Network()}
	} else if pluginContext, err = a.BuildPluginContext(); err != nil {
		return nil, err
	}
	result, err := a.Plugins.ExecuteCommand(ctx, plugin.Manifest.Name, commandName, normalizedArgs, pluginContext)
	if err != nil {
		return nil, err
	}
	if err := validatePluginResult(result, plugin.Manifest.ModelProvider); err != nil {
		return nil, err
	}

	return &PluginCommandExecution{
		Plugin:  plugin,
		Result:  result,
		Command: commandName,
		Args:    normalizedArgs,
	}, nil
}

// ProviderOperandError is an address operand of a model provider's command
// that is not an account the signer can sign for, with a key it holds or
// through a rekey to one. A provider's commands move the person's own
// funds, so they take no other.
type ProviderOperandError struct {
	Operand, Address string
}

func (e *ProviderOperandError) Error() string {
	return fmt.Sprintf("%s (%s) is not an account your signer can sign for; a model provider's commands take only those", e.Operand, e.Address)
}

// providerOperands resolves the address operands of a provider's command,
// as its manifest's arg_specs declare them, to accounts the signer can sign
// for: the provider gets no alias map to resolve them itself. A spec it
// cannot read refuses the command, since the operands it covers could not
// be checked. Each is checked now (SignableNow), not from the caches: a
// provider's payer sends to an operand itself, and no signer sees that
// transfer to check it again. The check reads the shell's network, the one
// the provider's context names.
func (a *App) providerOperands(ctx context.Context, plugin *discovery.Plugin, commandName string, args []string) ([]string, error) {
	manifestCmd := plugin.Manifest.FindCommand(commandName)
	if manifestCmd == nil || len(manifestCmd.ArgSpecs) == 0 {
		return args, nil
	}
	operands := slices.Clone(args)
	for i, arg := range args {
		spec, err := cmdspec.ArgSpecAt(manifestCmd.ArgSpecs, args, i)
		if err != nil {
			return nil, fmt.Errorf("plugin '%s' command '%s': its arg_specs cannot be read: %w", plugin.Manifest.Name, commandName, err)
		}
		if spec == nil || spec.Type != cmdspec.ArgTypeAddress {
			continue
		}
		address, err := a.ResolveAddress(arg)
		if err != nil {
			return nil, err
		}
		signable, err := a.eng.SignableNow(ctx, address)
		if err != nil {
			return nil, fmt.Errorf("could not check that %s (%s) is an account your signer can sign for: %w", arg, address, err)
		}
		if !signable {
			return nil, &ProviderOperandError{Operand: arg, Address: address}
		}
		operands[i] = address
	}
	return operands, nil
}

// ContinuePluginCommand executes a plugin continuation step in the current runtime context.
func (a *App) ContinuePluginCommand(ctx context.Context, plugin *discovery.Plugin, cont *jsonrpc.Continuation) (*jsonrpc.ExecuteResult, error) {
	if a == nil || a.Plugins == nil {
		return nil, fmt.Errorf("plugin manager not initialized")
	}
	if plugin == nil {
		return nil, fmt.Errorf("plugin continuation requires plugin metadata")
	}
	if plugin.Manifest.ModelProvider {
		return nil, ErrProviderCommand
	}

	pluginContext, err := a.BuildPluginContext()
	if err != nil {
		return nil, err
	}
	pluginContext.Continuation = cont.Context

	normalizedArgs := normalizePluginCommandArgs(plugin, cont.Command, cont.Args)
	result, err := a.Plugins.ExecuteCommand(ctx, plugin.Manifest.Name, cont.Command, normalizedArgs, pluginContext)
	if err != nil {
		return nil, err
	}
	if err := validatePluginResult(result, false); err != nil {
		return nil, err
	}
	return result, nil
}
