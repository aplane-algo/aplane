// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/clientlog"
	"github.com/aplane-algo/aplane/internal/config"

	"github.com/chzyer/readline"
)

func startBasicREPL(state *REPLState) {
	fmt.Println("Running in basic mode (no history/completion)")
	stopPolling := state.startSignerStatusPolling()
	defer stopPolling()
	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Printf("%s%s> ", state.app().ConnectionIndicator(), state.app().Network())
		if !scanner.Scan() {
			break
		}
		input := scanner.Text()

		if handled, err := state.handleShellInput(input); handled {
			if err != nil {
				fmt.Printf("Error: %v\n", err)
			}
			continue
		}

		cmd, err := parseShellCommand(input)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			continue
		}
		if cmd.Name == "" {
			continue
		}

		state.runtimeMu.Lock()
		err = state.executeCommand(cmd)
		state.runtimeMu.Unlock()
		if err != nil {
			if errors.Is(err, errQuit) {
				break
			}
			fmt.Printf("Error: %v\n", err)
		}
	}

	shutdownRuntime(state)
}

// StartREPL runs the interactive shell until the user quits.
func StartREPL(network string, config config.Config, dataDir string) {
	fmt.Println("apshell - APlane Shell")
	fmt.Println("Type 'help' for available commands or 'quit' to exit")
	fmt.Println("Features: Command history (↑/↓), Tab completion, Ctrl+C to interrupt")

	// Create REPLState with initialized runtime state and app facade.
	state, err := NewREPLState(network, &config, dataDir)
	if err != nil {
		fmt.Printf("Error: failed to initialize application state: %v\n", err)
		os.Exit(1)
	}

	state.CommandRegistry = state.initCommandRegistry() // Initialize command registry with plugin support

	if err := initPluginRuntime(state); err != nil {
		fmt.Printf("Error: failed to initialize plugins: %v\n", err)
		os.Exit(1)
	}
	printInteractiveStartupConnectionStatus(state)

	rl, err := newReadlineWithPrivateHistory(state.newReadlineConfig())
	if err != nil {
		fmt.Printf("Failed to create readline instance, falling back to basic input: %v\n", err)
		startBasicREPL(state)
		return
	}
	defer func() {
		// SetSink returns once a write to readline has finished, so no diagnostic
		// reaches readline while it closes.
		clientlog.SetSink(clientlog.WriterSink(os.Stderr))
		_ = rl.Close() // Best-effort close, errors during shutdown not critical
	}()
	// Readline redraws its prompt around what is written through it.
	clientlog.SetSink(clientlog.WriterSink(rl.Stderr()))

	state.bindInteractiveIO(rl)
	state.terminal = &shellTerminal{in: os.Stdin, out: os.Stdout, logs: rl.Stderr()}
	stopPolling := state.startSignerStatusPolling()
	defer stopPolling()

	// sigCh intercepts SIGINT during command execution so Ctrl-C
	// cancels the in-flight operation instead of killing the process.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	for {
		rl.SetPrompt(state.promptString())

		line, err := rl.Readline()
		if err == nil {
			// History holds what a person typed, but never a question
			// for a model.
			if _, ask := AskLine(line); !ask {
				_ = rl.SaveHistory(line)
			}
		}
		if err != nil {
			if errors.Is(err, readline.ErrInterrupt) {
				if len(line) == 0 {
					fmt.Println("Use 'quit' or 'exit' to exit")
				}
				continue
			}
			if errors.Is(err, io.EOF) {
				fmt.Println("\nGoodbye!")
				break
			}
			fmt.Printf("Error reading input: %v\n", err)
			continue
		}

		if handled, err := state.handleShellInput(line); handled {
			if err != nil {
				fmt.Printf("Error: %v\n", err)
			}
			continue
		}

		cmd, err := parseTypedLine(line)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			continue
		}
		if cmd.Name == "" {
			continue
		}

		err = state.executeCommandWithInterrupt(cmd, sigCh)
		if err != nil {
			if errors.Is(err, errQuit) {
				break
			}
			fmt.Printf("Error: %v\n", err)
		}
	}

	shutdownRuntime(state)
}

// RunScriptMode executes a script file and exits. It trusts a host key it has
// not seen only when hostKeys names it.
func RunScriptMode(network string, config config.Config, dataDir string, scriptPath string, hostKeys apshellapp.ScriptHostKeys) {
	// Create REPLState with initialized runtime state and app facade.
	state, err := NewREPLState(network, &config, dataDir)
	if err != nil {
		fmt.Printf("Error: failed to initialize application state: %v\n", err)
		os.Exit(1)
	}

	state.AutoConfirm = true // Non-interactive: skip confirmation prompts
	state.Script, state.ScriptHostKeys = true, hostKeys
	state.CommandRegistry = state.initCommandRegistry()

	if err := initPluginRuntime(state); err != nil {
		fmt.Printf("Error: failed to initialize plugins: %v\n", err)
		os.Exit(1)
	}
	_ = attemptStartupConnection(state)

	// Run the script
	err = state.runScript([]string{scriptPath})

	shutdownRuntime(state)

	if err != nil && !errors.Is(err, errQuit) {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
}
