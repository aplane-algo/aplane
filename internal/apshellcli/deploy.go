// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aplane-algo/aplane/internal/command"
	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

const deployUsage = "deploy edit|show|plan|apply|status|finish <file.net>"

// errDeployNotInteractive is a deploy from anything but a line a person typed at
// an interactive prompt.
var errDeployNotInteractive = errors.New("deploy runs only from a line typed at an interactive shell prompt")

// cmdDeploy builds what a network file describes on the configured nodes.
func (r *REPLState) cmdDeploy(args []string, cctx *command.Context) (command.Result, error) {
	// Deliberately layered with deploy's blocked automation policy, which keeps
	// it from MCP's and a model's execute: this keeps it from scripts and from
	// every command that dispatches another.
	if !cctx.Interactive || !r.hasInteractiveLineReader() {
		return nil, errDeployNotInteractive
	}
	if len(args) != 2 {
		return nil, fmt.Errorf("usage: %s", deployUsage)
	}
	file := args[1]
	switch args[0] {
	case "edit":
		return nil, r.deployEdit(file)
	case "show":
		return nil, r.deployShow(file)
	case "plan":
		return nil, r.deployPlan(file)
	case "apply":
		return nil, r.deployApply(file)
	case "status":
		return nil, r.deployStatus(file)
	case "finish":
		return nil, r.deployFinish(file)
	}
	return nil, fmt.Errorf("usage: %s", deployUsage)
}

func (r *REPLState) deployShow(file string) error {
	description, err := r.app().Deployer().Show(file)
	if err != nil {
		return deployError(err)
	}
	renderDescription(r.Out, description)
	return nil
}

func (r *REPLState) deployPlan(file string) error {
	plan, err := r.app().Deployer().Plan(r.commandContext(), file)
	if err != nil {
		return deployError(err)
	}
	renderPlan(r.Out, plan)
	return nil
}

func (r *REPLState) deployStatus(file string) error {
	status, err := r.app().Deployer().Status(r.commandContext(), file)
	if err != nil {
		return deployError(err)
	}
	renderDeployStatus(r.Out, status)
	return nil
}

// deployApply shows the file and its plan, asks, and carries it out. A run that
// was interrupted still says what it wrote.
func (r *REPLState) deployApply(file string) error {
	result, err := r.app().Deployer().Apply(r.commandContext(), file, func(p deployapp.Proposal) bool {
		writef(r.Out, "%s\n", termsafe.Line(filepath.Base(file)))
		for _, line := range strings.Split(strings.TrimSuffix(string(p.Text), "\n"), "\n") {
			writeln(r.Out, "  "+termsafe.Line(strings.ReplaceAll(line, "\t", "    ")))
		}
		writeln(r.Out, "")
		renderPlan(r.Out, p.Plan)
		return r.agrees("Apply this? [y/N]: ")
	})
	if errors.Is(err, deployapp.ErrNotAgreed) {
		writeln(r.Out, "Not applied: nothing was written.")
		return nil
	}
	if err == nil || result.Writes != nil {
		renderApply(r.Out, result)
	}
	if err != nil {
		return deployError(err)
	}
	return r.offerDeployAliases(result.Aliases)
}

// offerDeployAliases saves aliases for the accounts an apply made, once the
// person agrees.
func (r *REPLState) offerDeployAliases(aliases []deployapp.SuggestedAlias) error {
	if len(aliases) == 0 {
		return nil
	}
	writeln(r.Out, "\nNew names for these accounts")
	for _, alias := range aliases {
		writef(r.Out, "  %-20s  %s\n", alias.Name, alias.Address)
	}
	if !r.agrees("Save them as aliases? [y/N]: ") {
		return nil
	}
	saved, err := r.app().SaveNewAliases(r.commandContext(), aliases)
	if len(saved) > 0 {
		writef(r.Out, "Saved %s.\n", strings.Join(saved, ", "))
	} else if err == nil {
		writeln(r.Out, "None saved: each name or account has an alias by now.")
	}
	if err != nil {
		return fmt.Errorf("the deployment is as shown, but not every alias is saved: %w", err)
	}
	return nil
}

// agrees asks a [y/N] question. An answer that cannot be read is no.
func (r *REPLState) agrees(question string) bool {
	writeln(r.Out, "")
	yes, err := r.yesNo(question)
	return err == nil && yes
}

// deployError is err as a person reads it: a file's problems a line each, and
// nothing a node or the file sent acts on the terminal.
func deployError(err error) error {
	var text strings.Builder
	var network *netlang.Error
	var invalid *deployment.Error
	switch {
	case errors.As(err, &network):
		writeln(&text, "the network file is not valid:")
		writeNetworkProblems(&text, network.Problems)
		if network.Unread() {
			writeln(&text, "A statement is one of:\n"+netlang.StatementForms)
		}
	case errors.As(err, &invalid):
		writeln(&text, "the network cannot be built:")
		for _, problem := range invalid.Problems {
			writef(&text, "  %s: %s\n", termsafe.Line(problem.Path), termsafe.Line(problem.Detail))
		}
	default:
		text.WriteString(termsafe.Line(err.Error()))
	}
	return errors.New(strings.TrimSuffix(text.String(), "\n"))
}
