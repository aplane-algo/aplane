// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/shellrepl"
	"github.com/aplane-algo/aplane/internal/theme"

	"github.com/chzyer/readline"
)

func (r *REPLState) promptString() string {
	return fmt.Sprintf(
		"\033[%sm%s%s%s>\033[0m ",
		theme.Current().PromptColor,
		r.app().ConnectionIndicator(),
		r.app().Network(),
		r.app().ModeFlags(),
	)
}

func (r *REPLState) discoverCompleter() readline.AutoCompleter {
	externalPlugins, _ := discoverExternalPlugins(r)
	deps := r.app().CompleterDeps()
	return shellrepl.CreateDynamicCompleter(
		deps.AliasCache,
		deps.ASACache,
		deps.SetCache,
		deps.SignerAddresses,
		deps.EnsureSignerCache,
		r.networkCompletions(),
		externalPlugins,
	)
}

func (r *REPLState) networkCompletions() []string {
	seen := make(map[string]struct{})
	add := func(network string) {
		if network == "" {
			return
		}
		if err := apconfig.ValidateNetworkID(network); err != nil {
			return
		}
		seen[network] = struct{}{}
	}

	add(r.app().Config.Network)
	for _, network := range r.app().Config.NetworksAllowed {
		add(network)
	}
	for network := range r.app().Config.Algod {
		add(network)
	}
	for _, network := range []string{apconfig.NetworkMainnet, apconfig.NetworkTestnet, apconfig.NetworkBetanet} {
		add(network)
	}

	out := make([]string, 0, len(seen))
	for network := range seen {
		out = append(out, network)
	}
	sort.Strings(out)
	return out
}

func (r *REPLState) newReadlineConfig() *readline.Config {
	return &readline.Config{
		Prompt:            r.promptString(),
		HistoryFile:       historyFilePath(),
		HistoryLimit:      historyLimit,
		AutoComplete:      r.lockedCompleter(r.discoverCompleter),
		InterruptPrompt:   "^C",
		EOFPrompt:         "exit",
		HistorySearchFold: true,
		// The prompt loop saves each line itself, so it can leave out ask
		// lines; a command's prompts save their answers as before.
		DisableAutoSaveHistory: true,
	}
}

func (r *REPLState) bindInteractiveIO(rl *readline.Instance) {
	r.LineReader = func() (string, error) {
		line, err := rl.Readline()
		if err == nil {
			_ = rl.SaveHistory(line)
		}
		return line, err
	}
	r.SetPrompt = func(p string) {
		rl.SetPrompt(p)
	}
}

func (r *REPLState) executeCommandWithInterrupt(cmd Command, sigCh <-chan os.Signal) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cleanupSignerCtx := r.app().BindSignerClientContext(ctx)
	defer cleanupSignerCtx()
	priorCtx := r.currentCommandCtx
	r.currentCommandCtx = ctx
	defer func() {
		r.currentCommandCtx = priorCtx
	}()

	select {
	case <-sigCh:
	default:
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			cancel()
		case <-done:
		}
	}()

	r.commandRunning.Store(true)
	r.runtimeMu.Lock()
	err := r.executeCommand(cmd)
	r.runtimeMu.Unlock()
	r.commandRunning.Store(false)
	close(done)

	if ctx.Err() == context.Canceled {
		fmt.Println("\nInterrupted")
		return nil
	}
	return err
}

// lockedAutoCompleter completes at the command prompt under runtimeMu, which
// a running command holds. A command's own prompts read through the same
// readline instance, so while a command runs Tab takes no lock, which it could
// never get, and offers what the command's own completer does, if it has one:
// most prompts ask for an answer, which there is nothing to complete of.
//
// It builds the completer for each Tab, from the shell as it is then: the
// network, its plugins and the caches a command or the signer status poller
// changed. readline reads its configured completer on its own goroutine, so
// the one installed at startup is never replaced.
type lockedAutoCompleter struct {
	mu      *sync.Mutex
	running *atomic.Bool
	prompt  *atomic.Pointer[deployEditCompleter]
	build   func() readline.AutoCompleter
}

func (c lockedAutoCompleter) Do(line []rune, pos int) ([][]rune, int) {
	if c.running != nil && c.running.Load() {
		if prompt := c.prompt.Load(); prompt != nil {
			return prompt.Do(line, pos)
		}
		return nil, 0
	}
	if c.mu != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
	}
	return c.build().Do(line, pos)
}

func (r *REPLState) lockedCompleter(build func() readline.AutoCompleter) readline.AutoCompleter {
	return lockedAutoCompleter{mu: &r.runtimeMu, running: &r.commandRunning, prompt: &r.promptCompleter, build: build}
}
