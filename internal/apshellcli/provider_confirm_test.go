// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// confirmTestPlugins is the ask test's plugins with the provider's commands
// answered in turn by results.
type confirmTestPlugins struct {
	*askTestPlugins
	results  []*jsonrpc.ExecuteResult
	commands [][]string
	contexts []jsonrpc.Context
}

func (p *confirmTestPlugins) ExecuteCommand(_ context.Context, _, command string, args []string, pluginContext jsonrpc.Context) (*jsonrpc.ExecuteResult, error) {
	p.commands = append(p.commands, append([]string{command}, args...))
	p.contexts = append(p.contexts, pluginContext)
	if len(p.commands) > len(p.results) {
		p.t.Fatalf("execute %d was not expected", len(p.commands))
	}
	return p.results[len(p.commands)-1], nil
}

func confirmPayer() *jsonrpc.ProviderPayer {
	return &jsonrpc.ProviderPayer{Network: "mainnet", Address: types.Address{1}.String(), Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000"}
}

// capConfirm asks to confirm new limits under operation id.
func capConfirm(id string) *jsonrpc.ExecuteResult {
	payer := confirmPayer()
	payer.PerAskLimit, payer.DailyLimit = "1000000", "10000000"
	return &jsonrpc.ExecuteResult{Success: true, Confirm: &jsonrpc.Confirm{OperationID: id, Settings: &jsonrpc.ProviderStatus{
		Model: "test-model", SettingsRevision: "2", RelayRequired: true, Payer: payer,
	}}}
}

func newConfirmTestState(t *testing.T, answers []string, results ...*jsonrpc.ExecuteResult) (*REPLState, *confirmTestPlugins, *strings.Builder) {
	t.Helper()
	state, ask, _ := newAskTestState(t)
	ask.status = jsonrpc.ProviderStatus{Model: "test-model", SettingsRevision: "1", RelayRequired: true, Payer: confirmPayer()}
	plugins := &confirmTestPlugins{askTestPlugins: ask, results: results}
	state.App.Plugins = plugins
	state.LineReader = askAnswers(t, answers...)
	out := &strings.Builder{}
	state.SetOutput(out)
	return state, plugins, out
}

func TestAProviderChangeIsShownAndSentAgainOnYes(t *testing.T) {
	state, plugins, out := newConfirmTestState(t, []string{"y"}, capConfirm("op-1"), &jsonrpc.ExecuteResult{Success: true, Message: "Spend caps changed"})
	if err := typed(t, state, "zs cap 1 10"); err != nil {
		t.Fatalf("zs cap = %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"Change the settings of the model provider zs:",
		"per-ask limit    0.5 USDC → 1 USDC",
		"daily limit      5 USDC → 10 USDC",
		"Spend caps changed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "  model ") || strings.Contains(text, "  TEE attestation") {
		t.Errorf("output shows settings that did not change:\n%s", text)
	}
	if len(plugins.commands) != 2 || !slices.Equal(plugins.commands[0], plugins.commands[1]) {
		t.Fatalf("commands sent = %q, want the same command twice", plugins.commands)
	}
	if plugins.contexts[0].Confirmed != nil {
		t.Fatal("the first execute carried a confirmation")
	}
	if c := plugins.contexts[1].Confirmed; c == nil || c.OperationID != "op-1" {
		t.Fatalf("the follow-up's confirmation = %+v, want op-1", c)
	}
}

func TestADeclinedProviderChangeIsNotSent(t *testing.T) {
	state, plugins, _ := newConfirmTestState(t, []string{"n"}, capConfirm("op-1"))
	err := typed(t, state, "zs cap 1 10")
	if err == nil || !strings.Contains(err.Error(), errProviderChangeCancelled.Error()) {
		t.Fatalf("zs cap = %v, want the change cancelled", err)
	}
	if len(plugins.commands) != 1 {
		t.Fatalf("%d executes, want only the first", len(plugins.commands))
	}
}

// A provider whose terms changed before the follow-up asks again, with a new
// operation, but not without end.
func TestAProviderAsksAgainAtMostThreeTimes(t *testing.T) {
	state, plugins, _ := newConfirmTestState(t, []string{"y", "y", "y"},
		capConfirm("op-1"), capConfirm("op-2"), capConfirm("op-3"), capConfirm("op-4"))
	err := typed(t, state, "zs cap 1 10")
	if err == nil || !strings.Contains(err.Error(), "asked for confirmation more than 3 times") {
		t.Fatalf("zs cap = %v, want the run stopped", err)
	}
	if len(plugins.commands) != 4 || plugins.contexts[3].Confirmed.OperationID != "op-3" {
		t.Fatalf("executes = %d, last confirmation %+v", len(plugins.commands), plugins.contexts[len(plugins.contexts)-1].Confirmed)
	}
}

func TestAProviderChangeOfThePayerIsRefusedUnasked(t *testing.T) {
	moved := capConfirm("op-1")
	moved.Confirm.Settings.Payer.Address = types.Address{2}.String()
	state, plugins, _ := newConfirmTestState(t, nil, moved)
	err := typed(t, state, "zs cap 1 10")
	if err == nil || !strings.Contains(err.Error(), "change its payer") {
		t.Fatalf("zs cap = %v, want the payer change refused", err)
	}
	if len(plugins.commands) != 1 {
		t.Fatalf("%d executes, want only the first", len(plugins.commands))
	}
}

func TestOnlyAProviderMayAskForAConfirmation(t *testing.T) {
	state, plugins, _ := newConfirmTestState(t, nil, capConfirm("op-1"))
	err := typed(t, state, "weather now")
	if err == nil || !strings.Contains(err.Error(), "only a model provider's command may") {
		t.Fatalf("weather = %v, want the confirmation refused", err)
	}
	if len(plugins.commands) != 1 {
		t.Fatalf("%d executes, want only the first", len(plugins.commands))
	}
}
