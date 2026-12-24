// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

// Configuration and connection commands

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/config"
)

const endpointsUsage = "endpoints list | " +
	"endpoints show <alias> | " +
	"endpoints public-key [<alias>] | " +
	endpointsAddUsage + " | " +
	"endpoints create --alias <alias> --role signer|other-signer|cosigner --endpoint <url> [--dry-run] | " +
	"endpoints import --alias <alias> --role signer|other-signer|cosigner [--dry-run] <endpoint-json> | " +
	"endpoints discover-cosigners | " +
	"endpoints delete <alias>"

func (r *REPLState) cmdNetwork(args []string, _ *command.Context) (command.Result, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("usage: network <network>")
	}
	result, err := r.app().SwitchNetwork(r.commandContext(), apshellapp.SwitchNetworkRequest{Network: args[0]})
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutputResult(w, func() error { return r.renderSwitchNetworkResult(result) })
	}, networkProjection{OldNetwork: result.OldNetwork, Network: result.NewNetwork})
}

func (r *REPLState) cmdWrite(args []string, _ *command.Context) (command.Result, error) {
	result, err := execWrite(r, args)
	if err != nil {
		return nil, err
	}
	return r.toggleResult(result)
}

func (r *REPLState) cmdVerbose(args []string, _ *command.Context) (command.Result, error) {
	result, err := execVerbose(r, args)
	if err != nil {
		return nil, err
	}
	return r.toggleResult(result)
}

// toggleResult is a mode toggle's result: drawn by renderToggle, projected
// as its name and state.
func (r *REPLState) toggleResult(result toggleOutcome) (command.Result, error) {
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() { renderToggle(r, result) })
	}, toggleProjection(result))
}

func (r *REPLState) cmdLogLevel(args []string, _ *command.Context) (command.Result, error) {
	result, err := execLogLevel(r, args)
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() { renderLogLevel(r, result) })
	}, logLevelProjection(result))
}

func (r *REPLState) cmdConnect(args []string, _ *command.Context) (command.Result, error) {
	var result *apshellapp.ConnectResult
	var err error
	alias := ""
	if len(args) == 0 {
		result, err = executeConnectConfigured(r)
	} else if len(args) == 1 {
		alias = args[0]
		result, err = executeConnectEndpointAlias(r, alias)
	} else {
		return nil, fmt.Errorf("usage: connect [endpoint-alias]")
	}
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutputResult(w, func() error {
			if alias != "" {
				r.printf("Connecting to endpoint %s...\n", alias)
			}
			r.println("Using SSH public key authentication...")
			return r.renderConnectResult(result)
		})
	}, connectionProjection{
		Connected: true, Target: result.Target, KeyCount: result.KeyCount,
		Locked: result.Locked, AlreadyConnected: result.AlreadyConnected,
	})
}

func (r *REPLState) cmdEnroll(args []string, _ *command.Context) (command.Result, error) {
	return newTerminalCommandResult(nil), r.runEnroll(args)
}

const enrollUsage = "enroll [--endpoint <alias>] [--label <text>]"

func (r *REPLState) runEnroll(args []string) error {
	alias, label, err := parseEnrollArgs(args)
	if err != nil {
		return err
	}
	return requestEnrollment(r, alias, label)
}

// parseEnrollArgs reads enroll's options, each of which takes one value and
// may be given once.
func parseEnrollArgs(args []string) (alias, label string, err error) {
	seen := cmdspec.SeenOptions{}
	for i := 0; i < len(args); i++ {
		var name string
		var value *string
		switch args[i] {
		case "--endpoint", "-e":
			name, value = "--endpoint", &alias
		case "--label", "-l":
			name, value = "--label", &label
		default:
			return "", "", fmt.Errorf("usage: %s", enrollUsage)
		}
		if i+1 >= len(args) {
			return "", "", fmt.Errorf("usage: %s", enrollUsage)
		}
		if err := seen.Once(name); err != nil {
			return "", "", err
		}
		i++
		*value = args[i]
	}
	return alias, label, nil
}

func (r *REPLState) cmdEndpoints(args []string, _ *command.Context) (command.Result, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("usage: %s", endpointsUsage)
	}
	switch args[0] {
	case "list":
		return r.endpointsList(args)
	case "show":
		return r.endpointsShow(args)
	case "public-key":
		return r.endpointsPublicKey(args)
	case "add":
		return r.runEndpointsAdd(args[1:])
	case "create":
		return r.endpointsCreate(args)
	case "import":
		return r.endpointsImport(args)
	case "discover-cosigners":
		return r.endpointsDiscoverCosigners(args)
	case "delete":
		return r.endpointsDelete(args)
	default:
		return nil, fmt.Errorf("unknown endpoints subcommand %q", args[0])
	}
}

// endpointsList lists the endpoints.
func (r *REPLState) endpointsList(args []string) (command.Result, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("usage: endpoints list")
	}
	result, err := r.app().EndpointsList(r.commandContext())
	if err != nil {
		return nil, err
	}
	projection := make([]endpointProjection, len(result.Endpoints))
	for i, endpoint := range result.Endpoints {
		projection[i] = projectEndpointEntry(endpoint)
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() { r.renderEndpointsList(result) })
	}, projection)
}

// endpointsShow shows one endpoint.
func (r *REPLState) endpointsShow(args []string) (command.Result, error) {
	if len(args) != 2 {
		return nil, fmt.Errorf("usage: endpoints show <alias>")
	}
	result, err := r.app().EndpointShow(r.commandContext(), args[1])
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() { r.renderEndpointShow(result) })
	}, projectEndpointEntry(result.Endpoint))
}

// endpointsPublicKey prints the client's public key for an endpoint.
func (r *REPLState) endpointsPublicKey(args []string) (command.Result, error) {
	if len(args) > 2 {
		return nil, fmt.Errorf("usage: endpoints public-key [<alias>]")
	}
	alias := ""
	if len(args) == 2 {
		alias = args[1]
	}
	result, err := r.app().EndpointPublicKey(r.commandContext(), alias)
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() { r.renderEndpointPublicKey(result) })
	}, endpointPublicKeyProjection{
		Alias: result.Alias, PublicKey: result.PublicKey, Fingerprint: result.Fingerprint,
	})
}

// endpointsCreate creates a signer or cosigner endpoint from its URL.
func (r *REPLState) endpointsCreate(args []string) (command.Result, error) {
	req, err := parseEndpointCreateArgs(args[1:])
	if err != nil {
		return nil, err
	}
	result, err := r.app().EndpointCreate(r.commandContext(), req)
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			for _, line := range result.RenderLines {
				r.println(line)
			}
			if !result.DryRun {
				r.printf("Run 'enroll --endpoint %s' before using this endpoint.\n", result.Alias)
			}
		})
	}, endpointMutationProjection{
		Mode: "create", Alias: result.Alias, Role: result.Role, URL: result.URL,
		DryRun: result.DryRun, Created: result.Created, Updated: result.Updated,
	})
}

// endpointsImport imports an endpoint from an envelope.
func (r *REPLState) endpointsImport(args []string) (command.Result, error) {
	req, err := parseEndpointImportArgs(args[1:])
	if err != nil {
		return nil, err
	}
	result, err := r.app().EndpointImport(r.commandContext(), req)
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			for _, line := range result.RenderLines {
				r.println(line)
			}
			if !result.DryRun {
				r.printf("Run 'enroll --endpoint %s' before using this endpoint.\n", result.Alias)
			}
		})
	}, endpointMutationProjection{
		Mode: "import", Alias: result.Alias, Role: result.Role, URL: result.URL,
		DryRun: result.DryRun, Created: result.Created, Updated: result.Updated,
	})
}

// endpointsDiscoverCosigners asks each cosigner endpoint for its keys.
func (r *REPLState) endpointsDiscoverCosigners(args []string) (command.Result, error) {
	if len(args) != 1 {
		return nil, errors.New("usage: endpoints discover-cosigners")
	}
	result, err := r.app().EndpointDiscoverCosigners(r.commandContext(), apshellapp.EndpointDiscoverCosignersRequest{})
	if err != nil {
		return nil, err
	}
	projection := endpointDiscoveryProjection{CosignerKeyCount: result.CosignerKeyCount}
	projection.Endpoints = make([]endpointDiscoveryEntry, len(result.Endpoints))
	for i, endpoint := range result.Endpoints {
		entry := endpointDiscoveryEntry{Alias: endpoint.Alias, Skipped: endpoint.Skipped, Error: endpoint.Error}
		entry.Keys = make([]endpointDiscoveryKey, len(endpoint.Keys))
		for j, key := range endpoint.Keys {
			entry.Keys[j] = endpointDiscoveryKey{
				PublicKey: key.PublicKey, ComponentKey: key.ComponentKey, KeyType: key.KeyType,
			}
		}
		projection.Endpoints[i] = entry
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			for _, line := range result.RenderLines {
				r.println(line)
			}
		})
	}, projection)
}

// endpointsDelete deletes an endpoint.
func (r *REPLState) endpointsDelete(args []string) (command.Result, error) {
	if len(args) != 2 {
		return nil, fmt.Errorf("usage: endpoints delete <alias>")
	}
	result, err := r.app().EndpointDelete(r.commandContext(), args[1])
	if err != nil {
		return nil, err
	}
	return endpointRenderLinesResult(r, result.RenderLines, endpointMutationProjection{
		Mode: "delete", Alias: result.Alias, Deleted: true,
	})
}

func endpointRenderLinesResult(r *REPLState, lines []string, projection interface{}) (command.Result, error) {
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			for _, line := range lines {
				r.println(line)
			}
		})
	}, projection)
}

func (r *REPLState) cmdScript(args []string, _ *command.Context) (command.Result, error) {
	return newTerminalCommandResult(nil), r.runScript(args)
}

func (r *REPLState) cmdConfig(_ []string, _ *command.Context) (command.Result, error) {
	config.DisplayConfig(r.Out, r.DataDir)
	r.println("Note: Config is read-only. Edit config.yaml in the data directory manually.")
	return newTerminalCommandResult(nil), nil
}

func parseEndpointImportArgs(args []string) (apshellapp.EndpointImportRequest, error) {
	var req apshellapp.EndpointImportRequest
	const usage = "usage: endpoints import --alias <alias> --role signer|other-signer|cosigner [--dry-run] <endpoint-json>"
	for i := 0; i < len(args); i++ {
		var err error
		switch arg := args[i]; arg {
		case "--dry-run":
			err = setEndpointFlag(&req.DryRun, usage)
		case "--alias", "-a":
			req.Alias, err = endpointFlagValue(args, &i, req.Alias, usage)
		case "--role", "-r":
			req.Role, err = endpointFlagValue(args, &i, req.Role, usage)
		default:
			if strings.HasPrefix(arg, "-") {
				return req, fmt.Errorf("unknown endpoints import flag %q", arg)
			}
			if req.Path != "" {
				return req, errors.New(usage)
			}
			req.Path = arg
		}
		if err != nil {
			return req, err
		}
	}
	if req.Alias == "" || req.Role == "" || req.Path == "" {
		return req, errors.New(usage)
	}
	return req, nil
}

func parseEndpointCreateArgs(args []string) (apshellapp.EndpointCreateRequest, error) {
	var req apshellapp.EndpointCreateRequest
	const usage = "usage: endpoints create --alias <alias> --role signer|other-signer|cosigner --endpoint <url> [--dry-run]"
	for i := 0; i < len(args); i++ {
		var err error
		switch arg := args[i]; arg {
		case "--dry-run":
			err = setEndpointFlag(&req.DryRun, usage)
		case "--alias", "-a":
			req.Alias, err = endpointFlagValue(args, &i, req.Alias, usage)
		case "--role", "-r":
			req.Role, err = endpointFlagValue(args, &i, req.Role, usage)
		case "--endpoint", "--url":
			req.URL, err = endpointFlagValue(args, &i, req.URL, usage)
		default:
			if strings.HasPrefix(arg, "-") {
				return req, fmt.Errorf("unknown endpoints create flag %q", arg)
			}
			return req, errors.New(usage)
		}
		if err != nil {
			return req, err
		}
	}
	if req.Alias == "" || req.Role == "" || req.URL == "" {
		return req, errors.New(usage)
	}
	return req, nil
}

// endpointFlagValue consumes the value that follows the flag at args[*i]. A
// flag given twice, or missing its value, is a usage error.
func endpointFlagValue(args []string, i *int, current, usage string) (string, error) {
	*i++
	if current != "" || *i >= len(args) || args[*i] == "" || strings.HasPrefix(args[*i], "-") {
		return "", errors.New(usage)
	}
	return args[*i], nil
}

// setEndpointFlag sets a boolean flag, rejecting a repeated flag.
func setEndpointFlag(flag *bool, usage string) error {
	if *flag {
		return errors.New(usage)
	}
	*flag = true
	return nil
}

func (r *REPLState) renderEndpointsList(result *apshellapp.EndpointsListResult) {
	if len(result.Endpoints) == 0 {
		r.println("No endpoints configured")
		return
	}
	w := tabwriter.NewWriter(r.Out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ALIAS\tROLE\tDEFAULT\tURL")
	for _, endpoint := range result.Endpoints {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
			endpoint.Alias,
			endpoint.Role,
			yesNo(endpoint.IsDefault),
			endpoint.URL,
		)
	}
	_ = w.Flush()
}

func (r *REPLState) renderEndpointShow(result *apshellapp.EndpointShowResult) {
	endpoint := result.Endpoint
	r.printf("Alias: %s\n", endpoint.Alias)
	r.printf("Role: %s\n", endpoint.Role)
	r.printf("Default: %s\n", yesNo(endpoint.IsDefault))
	r.printf("URL: %s\n", endpoint.URL)
	r.printf("Identity file: %s\n", endpoint.IdentityFile)
	r.printf("Known hosts: %s\n", endpoint.KnownHostsPath)
}

func (r *REPLState) renderEndpointPublicKey(result *apshellapp.EndpointPublicKeyResult) {
	r.printf("Endpoint: %s\n", result.Alias)
	r.printf("Fingerprint: %s\n", result.Fingerprint)
	r.println(result.PublicKey)
}

func yesNo(ok bool) string {
	if ok {
		return "yes"
	}
	return "no"
}

// isPluginActivation reports whether a plugins subcommand changes
// plugins.yaml. The words are reserved: a plugin named enable or disable
// cannot be shown by name.
func isPluginActivation(word string) bool {
	return word == "enable" || word == "disable"
}

func (r *REPLState) cmdPlugins(args []string, _ *command.Context) (command.Result, error) {
	if len(args) > 0 && isPluginActivation(args[0]) {
		return r.cmdPluginActivation(args)
	}
	result, err := r.app().PluginsInfo(r.commandContext(), args)
	if err != nil {
		return nil, err
	}
	return newShellCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() {
			if result.Mode == "show" && result.Plugin != nil {
				r.renderPluginDetail(result.Plugin)
				return
			}
			r.renderPluginList(result)
			r.renderPluginCatalog(result.Catalog)
		})
	}, projectPluginsResult(result))
}

func (r *REPLState) renderPluginDetail(plugin *apshellapp.PluginCommandSummary) {
	r.printf("%s v%s\n", plugin.Name, plugin.Version)
	if plugin.Description != "" {
		r.printf("  %s\n", plugin.Description)
	}
	if plugin.Author != "" {
		r.printf("  Author: %s\n", plugin.Author)
	}
	if len(plugin.Networks) > 0 {
		r.printf("  Networks: %s\n", strings.Join(plugin.Networks, ", "))
	}
	r.println("  Commands:")
	for _, cmd := range plugin.Commands {
		r.printf("    %s - %s\n", cmd.Name, cmd.Description)
		if cmd.Usage != "" {
			r.printf("      Usage: %s\n", cmd.Usage)
		}
	}
}

func (r *REPLState) renderPluginList(result *apshellapp.PluginsCommandResult) {
	if len(result.Plugins) == 0 {
		r.println("No external plugins loaded")
		return
	}
	r.printf("%s:\n", result.Summary.Message)
	for _, plugin := range result.Plugins {
		var cmdNames []string
		for _, cmd := range plugin.Commands {
			cmdNames = append(cmdNames, cmd.Name)
		}
		r.printf("  %s v%s", plugin.Name, plugin.Version)
		if plugin.Description != "" {
			r.printf(" - %s", plugin.Description)
		}
		r.println()
		r.printf("    Commands: %s\n", strings.Join(cmdNames, ", "))
		if len(plugin.Networks) > 0 {
			r.printf("    Networks: %s\n", strings.Join(plugin.Networks, ", "))
		}
	}
}

func (r *REPLState) renderPluginCatalog(catalog apshellapp.PluginCatalogState) {
	if len(catalog.InstalledNotEnabled) > 0 {
		r.printf("Installed, not enabled: %s (plugins enable <name>)\n", strings.Join(catalog.InstalledNotEnabled, ", "))
	}
	if len(catalog.EnabledNotLoaded) > 0 {
		r.printf("Enabled, not loaded: %s (loads when apshell restarts; a plugin that fails its checks is skipped with a warning)\n",
			strings.Join(catalog.EnabledNotLoaded, ", "))
	}
	if len(catalog.LoadedNotEnabled) > 0 {
		r.printf("Disabled, still loaded until apshell restarts: %s\n", strings.Join(catalog.LoadedNotEnabled, ", "))
	}
}

func (r *REPLState) cmdPluginActivation(args []string) (command.Result, error) {
	if len(args) != 2 {
		return nil, fmt.Errorf("usage: plugins %s <name>", args[0])
	}
	enable := args[0] == "enable"
	var result *apshellapp.PluginActivationResult
	var err error
	if enable {
		result, err = r.app().EnablePlugin(r.commandContext(), args[1])
	} else {
		result, err = r.app().DisablePlugin(r.commandContext(), args[1])
	}
	if err != nil {
		return nil, err
	}
	return newTerminalCommandResult(func(w io.Writer) error {
		return r.withOutput(w, func() { r.renderPluginActivation(result) })
	}), nil
}

func (r *REPLState) renderPluginActivation(result *apshellapp.PluginActivationResult) {
	switch {
	case result.Enabled && result.Changed:
		r.printf("Enabled %s v%s in %s.\n", result.Name, result.Version, result.Path)
	case result.Enabled:
		r.printf("%s is already enabled.\n", result.Name)
	case result.Changed:
		r.printf("Disabled %s in %s.\n", result.Name, result.Path)
	default:
		r.printf("%s is not enabled.\n", result.Name)
	}
	switch {
	case result.Enabled && !result.Loaded:
		r.println("Restart apshell to load it.")
	case !result.Enabled && result.Loaded:
		r.println("It stays loaded until apshell restarts.")
	}
}
