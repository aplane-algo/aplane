// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/plugin/manifest"
)

// confirmingRuntime is a provider with a status that answers every command
// with result and records how it was sent.
type confirmingRuntime struct {
	fakePluginRuntime
	status    *jsonrpc.ProviderStatus
	statusErr error
	result    *jsonrpc.ExecuteResult
	commands  []string
	args      [][]string
	contexts  []jsonrpc.Context
}

func (r *confirmingRuntime) ProviderStatus(context.Context, string) (*jsonrpc.ProviderStatus, error) {
	if r.statusErr != nil {
		return nil, r.statusErr
	}
	status := *r.status
	payer := *status.Payer
	status.Payer = &payer
	return &status, nil
}

func (r *confirmingRuntime) ExecuteCommand(_ context.Context, _, command string, args []string, pluginContext jsonrpc.Context) (*jsonrpc.ExecuteResult, error) {
	r.commands = append(r.commands, command)
	r.args = append(r.args, args)
	r.contexts = append(r.contexts, pluginContext)
	return r.result, nil
}

func meteredStatus() *jsonrpc.ProviderStatus {
	return &jsonrpc.ProviderStatus{Model: "m1", SettingsRevision: "1", RelayRequired: true, TEERequired: true, Payer: &jsonrpc.ProviderPayer{
		Network: "mainnet", Address: types.Address{1}.String(), Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000",
	}}
}

func providerExecution(proposed *jsonrpc.ProviderStatus) *PluginCommandExecution {
	return &PluginCommandExecution{
		Plugin:  &discovery.Plugin{Manifest: &manifest.Manifest{Name: "zs", ModelProvider: true}},
		Result:  &jsonrpc.ExecuteResult{Success: true, Confirm: &jsonrpc.Confirm{OperationID: "op-1", Settings: proposed}},
		Command: "zs",
		Args:    []string{"cap", "1", "10"},
	}
}

func TestCheckProviderChange(t *testing.T) {
	cases := map[string]struct {
		edit    func(*jsonrpc.ProviderStatus)
		wantErr bool
	}{
		"new limits":           {edit: func(s *jsonrpc.ProviderStatus) { s.Payer.PerAskLimit, s.Payer.DailyLimit = "1000000", "10000000" }},
		"a new model":          {edit: func(s *jsonrpc.ProviderStatus) { s.Model = "m2" }},
		"TEE off":              {edit: func(s *jsonrpc.ProviderStatus) { s.TEERequired = false }},
		"only a new revision":  {edit: func(s *jsonrpc.ProviderStatus) { s.SettingsRevision = "2" }, wantErr: true},
		"another payer":        {edit: func(s *jsonrpc.ProviderStatus) { s.Model, s.Payer.Address = "m2", types.Address{2}.String() }, wantErr: true},
		"another asset":        {edit: func(s *jsonrpc.ProviderStatus) { s.Model, s.Payer.Asset = "m2", "ALGO" }, wantErr: true},
		"another network":      {edit: func(s *jsonrpc.ProviderStatus) { s.Model, s.Payer.Network = "m2", "testnet" }, wantErr: true},
		"other decimals":       {edit: func(s *jsonrpc.ProviderStatus) { s.Model, s.Payer.Decimals = "m2", 2 }, wantErr: true},
		"no payer":             {edit: func(s *jsonrpc.ProviderStatus) { s.Model, s.Payer = "m2", nil }, wantErr: true},
		"no model":             {edit: func(s *jsonrpc.ProviderStatus) { s.Model = "" }, wantErr: true},
		"a limit not a number": {edit: func(s *jsonrpc.ProviderStatus) { s.Payer.DailyLimit = "5 USDC" }, wantErr: true},
	}
	for name, c := range cases {
		app := newEndpointTestApp(t, t.TempDir())
		app.Plugins = &confirmingRuntime{status: meteredStatus()}
		proposed := meteredStatus()
		c.edit(proposed)
		change, err := app.CheckProviderChange(context.Background(), providerExecution(proposed))
		if (err != nil) != c.wantErr {
			t.Errorf("%s: error = %v, want error %v", name, err, c.wantErr)
		}
		if err == nil && (change.Current.Model != "m1" || change.Proposed.Model != proposed.Model) {
			t.Errorf("%s: change = %+v", name, change)
		}
	}
}

func TestCheckProviderChangeNeedsTheCurrentStatus(t *testing.T) {
	app := newEndpointTestApp(t, t.TempDir())
	down := errors.New("provider down")
	app.Plugins = &confirmingRuntime{statusErr: down}
	proposed := meteredStatus()
	proposed.Model = "m2"
	if _, err := app.CheckProviderChange(context.Background(), providerExecution(proposed)); !errors.Is(err, down) {
		t.Fatalf("error = %v, want the status read's", err)
	}
}

func TestConfirmPluginCommandSendsTheCommandAgainWithTheOperation(t *testing.T) {
	app := newEndpointTestApp(t, t.TempDir())
	runtime := &confirmingRuntime{status: meteredStatus(), result: &jsonrpc.ExecuteResult{Success: true, Message: "caps changed"}}
	app.Plugins = runtime
	result, err := app.ConfirmPluginCommand(context.Background(), providerExecution(meteredStatus()))
	if err != nil || result.Message != "caps changed" {
		t.Fatalf("ConfirmPluginCommand() = %+v, %v", result, err)
	}
	sent := runtime.contexts[0]
	if runtime.commands[0] != "zs" || !slices.Equal(runtime.args[0], []string{"cap", "1", "10"}) {
		t.Fatalf("sent %s %q, want the command as first sent", runtime.commands[0], runtime.args[0])
	}
	if sent.Confirmed == nil || sent.Confirmed.OperationID != "op-1" || sent.Network != app.Network() {
		t.Fatalf("context = %+v, want the operation and the network", sent)
	}
	if sent.Accounts != nil || sent.AddressMap != nil || sent.Assets != nil || sent.Continuation != nil {
		t.Fatalf("context = %+v, want a provider's minimal context", sent)
	}
}

func TestConfirmPluginCommandChecksTheAnswer(t *testing.T) {
	app := newEndpointTestApp(t, t.TempDir())
	app.Plugins = &confirmingRuntime{status: meteredStatus(), result: &jsonrpc.ExecuteResult{
		Success: true, Transactions: []jsonrpc.TransactionIntent{{Type: "raw"}}, Confirm: &jsonrpc.Confirm{OperationID: "op-2", Settings: meteredStatus()},
	}}
	if _, err := app.ConfirmPluginCommand(context.Background(), providerExecution(meteredStatus())); err == nil {
		t.Fatal("a follow-up answering a confirmation with transactions was accepted")
	}
}

func TestContinueProviderCommand(t *testing.T) {
	deposit := &jsonrpc.Continuation{Command: "zs", Args: []string{"deposit"}, Context: map[string]any{"operation": "op-1"}}
	cases := map[string]struct {
		cont         *jsonrpc.Continuation
		continuation int
		confirmed    bool
		result       *jsonrpc.ExecuteResult
		sent         bool
		wantErr      bool
	}{
		"the one follow-up":        {cont: deposit, continuation: 1, confirmed: true, result: &jsonrpc.ExecuteResult{Success: true, Message: "deposited"}},
		"a second":                 {cont: deposit, continuation: 2, confirmed: true, wantErr: true},
		"after no confirmed group": {cont: deposit, continuation: 1, wantErr: true},
		"another command":          {cont: &jsonrpc.Continuation{Command: "other"}, continuation: 1, confirmed: true, wantErr: true},
		"a follow-up with transactions": {cont: deposit, continuation: 1, confirmed: true, result: &jsonrpc.ExecuteResult{
			Success: true, Transactions: []jsonrpc.TransactionIntent{{Type: "raw"}},
		}, wantErr: true},
		"a follow-up with a continuation": {cont: deposit, continuation: 1, confirmed: true, result: &jsonrpc.ExecuteResult{
			Success: true, Continuation: &jsonrpc.Continuation{Command: "zs"},
		}, wantErr: true},
		"a follow-up with a confirmation": {cont: deposit, continuation: 1, confirmed: true, result: confirmResult(func(*jsonrpc.ExecuteResult) {}), wantErr: true},
		"no result":                       {cont: deposit, continuation: 1, confirmed: true, sent: true, wantErr: true},
		"a failed follow-up":              {cont: deposit, continuation: 1, confirmed: true, result: &jsonrpc.ExecuteResult{Message: "no deposit"}},
	}
	for name, c := range cases {
		app := newEndpointTestApp(t, t.TempDir())
		runtime := &confirmingRuntime{status: meteredStatus(), result: c.result}
		app.Plugins = runtime
		got, err := app.ContinueProviderCommand(context.Background(), providerExecution(meteredStatus()), c.cont, c.continuation, c.confirmed)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: %+v, %v; want error %v", name, got, err, c.wantErr)
			continue
		}
		if c.result == nil && !c.sent && len(runtime.contexts) != 0 {
			t.Errorf("%s: the plugin was sent the refused step", name)
		}
		if !c.wantErr {
			sent := runtime.contexts[0]
			if !slices.Equal(runtime.args[0], []string{"deposit"}) || sent.Continuation["operation"] != "op-1" || sent.Network != app.Network() ||
				sent.Accounts != nil || sent.AddressMap != nil || sent.Confirmed != nil {
				t.Errorf("%s: sent %q with %+v", name, runtime.args[0], sent)
			}
		}
	}
}
