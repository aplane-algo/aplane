// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellcli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/apshellapp"
	"github.com/aplane-algo/aplane/internal/config"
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
	return &jsonrpc.ProviderPayer{Network: "mainnet", Address: types.Address{1}.String(), Asset: "USDC", Decimals: 6, PerAskLimit: "500000", DailyLimit: "5000000", StatusCommand: "zs status", RecoverCommand: "zs recover"}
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

// A provider's group moves the person's funds, so it is asked about even
// when the provider does not ask for approval.
func TestAProvidersGroupIsAlwaysAskedAbout(t *testing.T) {
	state, plugins, out := newConfirmTestState(t, []string{"n"}, &jsonrpc.ExecuteResult{
		Success:      true,
		Transactions: rawIntents(approvalTestPayment(1, 2, 1)),
	})
	err := typed(t, state, "zs fund 1 usdc from x")
	if err == nil || !strings.Contains(err.Error(), errPluginTransactionCancelled.Error()) {
		t.Fatalf("zs fund = %v, want the group cancelled at the prompt\n%s", err, out)
	}
	if len(plugins.commands) != 1 {
		t.Fatalf("%d executes, want 1", len(plugins.commands))
	}
}

// A provider's continuation runs only after a group confirmed live.
func TestAProviderContinuationWithoutAConfirmedGroupIsNotRun(t *testing.T) {
	state, plugins, _ := newConfirmTestState(t, nil, &jsonrpc.ExecuteResult{
		Success:      true,
		Continuation: &jsonrpc.Continuation{Command: "zs", Args: []string{"deposit"}},
	})
	err := typed(t, state, "zs fund 1 usdc from x")
	if err == nil || !strings.Contains(err.Error(), "only a group submitted live and confirmed") {
		t.Fatalf("zs fund = %v, want the continuation refused", err)
	}
	if len(plugins.commands) != 1 {
		t.Fatalf("%d executes, want 1: the follow-up must not be sent", len(plugins.commands))
	}
}

// providerGroupState is newConfirmTestState on the test network's algod,
// whose first result is a signed group asking for a follow-up step.
func providerGroupState(t *testing.T, client *algod.Client, followUp *jsonrpc.ExecuteResult) (*REPLState, *confirmTestPlugins, *strings.Builder, []string) {
	t.Helper()
	step, ids := pregroupedStep(t, "fund", map[string]any{"command": "zs", "args": []string{"deposit"}, "context": map[string]any{"operation": "op-1"}})
	raw, err := json.Marshal(step)
	if err != nil {
		t.Fatal(err)
	}
	var group jsonrpc.ExecuteResult
	if err := json.Unmarshal(raw, &group); err != nil {
		t.Fatal(err)
	}
	state, plugins, out := newConfirmTestState(t, []string{"y"}, &group, followUp)
	eng := newIsolatedTestEngine(t, pluginTestNetwork)
	eng.AlgodClient = client
	app := apshellapp.New(eng, config.DefaultConfig(), t.TempDir())
	app.Plugins = plugins
	state.App = app
	return state, plugins, out, ids
}

func TestAProviderFollowUpRunsAfterItsConfirmedGroup(t *testing.T) {
	client, sent := confirmationFailingAlgod(t, 1)
	state, plugins, out, ids := providerGroupState(t, client, &jsonrpc.ExecuteResult{Success: true, Message: "Deposited into the pool"})
	if err := typed(t, state, "zs fund 1 usdc from x"); err != nil {
		t.Fatalf("zs fund = %v\n%s", err, out)
	}
	if sent.Load() != 1 {
		t.Fatalf("%d groups sent, want 1", sent.Load())
	}
	if len(plugins.commands) != 2 || !slices.Equal(plugins.commands[1], []string{"zs", "deposit"}) {
		t.Fatalf("commands sent = %q, want the follow-up after the command", plugins.commands)
	}
	follow := plugins.contexts[1]
	if follow.Continuation["operation"] != "op-1" || follow.Network != pluginTestNetwork || follow.Accounts != nil || follow.AddressMap != nil {
		t.Fatalf("the follow-up's context = %+v, want the network and the continuation only", follow)
	}
	if text := out.String(); !strings.Contains(text, "Deposited into the pool") || !strings.Contains(text, ids[0]) {
		t.Fatalf("output lacks the follow-up's result or the group's IDs:\n%s", text)
	}
}

// A simulated group is not a confirmed one: the follow-up is not sent.
func TestAProviderFollowUpDoesNotFollowASimulation(t *testing.T) {
	client, simulated, sent := simulationFailingAlgod(t, 1)
	state, plugins, _, _ := providerGroupState(t, client, nil)
	state.App.SetSimulateMode(true)
	err := typed(t, state, "zs fund 1 usdc from x")
	if err == nil || !strings.Contains(err.Error(), "only a group submitted live and confirmed") {
		t.Fatalf("zs fund = %v, want the follow-up refused", err)
	}
	if simulated.Load() != 1 || sent.Load() != 0 || len(plugins.commands) != 1 {
		t.Fatalf("simulated %d, sent %d, %d executes; want 1, 0, 1", simulated.Load(), sent.Load(), len(plugins.commands))
	}
}

func transferConfirm(transfer jsonrpc.PayerTransfer) *jsonrpc.ExecuteResult {
	return &jsonrpc.ExecuteResult{Success: true, Confirm: &jsonrpc.Confirm{OperationID: "op-2", Transfer: &transfer}}
}

func TestAProviderTransferIsShownAndSentAgainOnYes(t *testing.T) {
	deposit := jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferDeposit, Algo: "115300", Fees: "2000"}
	state, plugins, out := newConfirmTestState(t, []string{"y"}, transferConfirm(deposit), &jsonrpc.ExecuteResult{Success: true, Message: "Deposited"})
	if err := typed(t, state, "zs recover"); err != nil {
		t.Fatalf("zs recover = %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"Deposit into the ticket pool of the payer " + confirmPayer().Address + " of the model provider zs:",
		"  ALGO             0.1153 ALGO",
		"  fees             0.002 ALGO, paid by the payer",
		"Deposited",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if len(plugins.commands) != 2 || !slices.Equal(plugins.commands[0], plugins.commands[1]) {
		t.Fatalf("commands sent = %q, want the same command twice", plugins.commands)
	}
	if c := plugins.contexts[1].Confirmed; c == nil || c.OperationID != "op-2" {
		t.Fatalf("the follow-up's confirmation = %+v, want op-2", c)
	}
}

// A provider's presentation of the transfer is shown as its own words, above
// apshell's.
func TestAProviderTransferShowsItsPresentationAboveApshells(t *testing.T) {
	refund := transferConfirm(jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferRefund, Asset: "200000", Fees: "4000", Tickets: 2})
	refund.Presentation = &jsonrpc.Presentation{Title: "ZeroSignal recovery", Summary: "Ticket A: expired unsettled"}
	state, _, out := newConfirmTestState(t, []string{"n"}, refund)
	_ = typed(t, state, "zs recover")
	text := out.String()
	label := strings.Index(text, "PLUGIN — the plugin's description of this transfer, not checked by APlane")
	summary := strings.Index(text, "Ticket A: expired unsettled")
	ours := strings.Index(text, "Refund expired tickets to the payer")
	if label < 0 || summary < label || ours < summary {
		t.Fatalf("want the labelled presentation above apshell's text:\n%s", text)
	}
}

func TestADeclinedProviderTransferIsNotSent(t *testing.T) {
	refund := jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferRefund, Asset: "200000", Fees: "4000", Tickets: 2}
	state, plugins, _ := newConfirmTestState(t, []string{"n"}, transferConfirm(refund))
	if err := typed(t, state, "zs recover"); err == nil || err.Error() != errProviderChangeCancelled.Error() {
		t.Fatalf("zs recover = %v, want cancelled", err)
	}
	if len(plugins.commands) != 1 {
		t.Fatalf("%d executes, want 1", len(plugins.commands))
	}
}

// A withdrawal goes only to an account the typed command named, which
// apshell resolved itself: anywhere else is refused before anything is asked.
func TestAWithdrawalToAnAccountNotNamedIsRefusedUnasked(t *testing.T) {
	withdraw := jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferWithdraw, To: types.Address{7}.String(), Asset: "1000000", Fees: "1000"}
	state, plugins, out := newConfirmTestState(t, nil, transferConfirm(withdraw))
	err := typed(t, state, "zs withdraw 1 usdc to "+types.Address{7}.String())
	if err == nil || !strings.Contains(err.Error(), "not an account the command named") {
		t.Fatalf("zs withdraw = %v, want the destination refused", err)
	}
	if len(plugins.commands) != 1 || strings.Contains(out.String(), "Withdraw") {
		t.Fatalf("%d executes, output:\n%s", len(plugins.commands), out)
	}
}

func TestProviderTransferText(t *testing.T) {
	payer := *confirmPayer()
	to := types.Address{9}.String()
	cases := map[string]struct {
		transfer jsonrpc.PayerTransfer
		want     []string
	}{
		"a withdrawal": {
			transfer: jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferWithdraw, To: to, Asset: "2500000", Fees: "1000"},
			want: []string{
				"",
				"Withdraw from the payer " + payer.Address + " of the model provider zs:",
				"  to               " + to,
				"  USDC             2.5 USDC",
				"  fees             0.001 ALGO, paid by the payer",
				"",
			},
		},
		"everything": {
			transfer: jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferWithdraw, To: to, Algo: "686300", Fees: "4000", CloseAll: true},
			want: []string{
				"",
				"Withdraw everything from the payer " + payer.Address + " of the model provider zs:",
				"  to               " + to,
				"  ALGO             all, now 0.6863 ALGO",
				"  USDC             all, now 0 USDC",
				"  closes           its ticket pool, its USDC holding and its account",
				"  fees             0.004 ALGO, paid by the payer",
				"",
			},
		},
		"a refund": {
			transfer: jsonrpc.PayerTransfer{Kind: jsonrpc.PayerTransferRefund, Asset: "200000", Fees: "4000", Tickets: 2},
			want: []string{
				"",
				"Refund expired tickets to the payer " + payer.Address + " of the model provider zs:",
				"  tickets          2",
				"  USDC             0.2 USDC back to the payer",
				"  fees             0.004 ALGO, paid by the payer",
				"",
			},
		},
	}
	for name, c := range cases {
		got := providerTransferText("zs", &apshellapp.ProviderTransfer{Payer: payer, Transfer: c.transfer})
		if want := strings.Join(c.want, "\n"); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
		}
	}
}

// A settings change's presentation is labelled as the plugin's description
// of a change.
func TestAProviderChangeLabelsItsPresentationAsAChange(t *testing.T) {
	result := capConfirm("op-1")
	result.Presentation = &jsonrpc.Presentation{Title: "ZeroSignal caps", Summary: "New caps"}
	state, _, out := newConfirmTestState(t, []string{"n"}, result)
	_ = typed(t, state, "zs cap 1 10")
	if text := out.String(); !strings.Contains(text, "PLUGIN — the plugin's description of this change, not checked by APlane") {
		t.Fatalf("want the presentation labelled as a change:\n%s", text)
	}
}
