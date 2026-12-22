// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	"github.com/aplane-algo/aplane/internal/cmdspec"
	"github.com/aplane-algo/aplane/internal/modelask"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// operationID is what a provider may name an operation: short, and safe to
// send back as it came.
var operationID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// checkConfirm checks a result's Confirm: only a model provider's command
// may ask, on a result that succeeded and carries nothing else to act on,
// naming its operation and one change: settings or a transfer.
func checkConfirm(result *jsonrpc.ExecuteResult, provider bool) error {
	switch confirm := result.Confirm; {
	case !provider:
		return errors.New("plugin asked for a confirmation, which only a model provider's command may")
	case !result.Success:
		return failedResultRefusal("a confirmation", result)
	case len(result.Transactions) > 0 || result.Continuation != nil:
		return errors.New("plugin asked for a confirmation with transactions or a continuation")
	case !operationID.MatchString(confirm.OperationID):
		return fmt.Errorf("plugin asked for a confirmation with operation ID %q, not 1 to 128 letters, digits, '.', '_' or '-'", confirm.OperationID)
	case confirm.Settings == nil && confirm.Transfer == nil:
		return errors.New("plugin asked for a confirmation of no change")
	case confirm.Settings != nil && confirm.Transfer != nil:
		return errors.New("plugin asked to confirm a settings change and a transfer at once")
	}
	return nil
}

// ProviderChange is a settings change a model provider proposes: its
// status as it is, and as the change would leave it.
type ProviderChange struct {
	Current, Proposed jsonrpc.ProviderStatus
}

// CheckProviderChange checks a provider's proposed settings against its
// current status, read now: they must be a status apshell could show for an
// ask, keep the payer, and change something. The payer's limits may change,
// but not which account pays, in what, or on which network.
func (a *App) CheckProviderChange(ctx context.Context, execution *PluginCommandExecution) (*ProviderChange, error) {
	current, err := modelask.PluginProvider{Host: a.Plugins, Name: execution.Plugin.Manifest.Name}.Status(ctx)
	if err != nil {
		return nil, err
	}
	proposed := *execution.Result.Confirm.Settings
	if err := modelask.CheckProviderStatus(&proposed); err != nil {
		return nil, fmt.Errorf("the provider's proposed settings: %w", err)
	}
	if !samePayer(current.Payer, proposed.Payer) {
		return nil, errors.New("the provider's proposed settings change its payer account, asset or network")
	}
	if sameSettings(current, &proposed) {
		return nil, errors.New("the provider asked to confirm a change that changes nothing")
	}
	return &ProviderChange{Current: *current, Proposed: proposed}, nil
}

// sameSettings compares what a person is shown of two statuses with the
// same payer; the revision only counts changes.
func sameSettings(a, b *jsonrpc.ProviderStatus) bool {
	if a.Model != b.Model || a.RelayRequired != b.RelayRequired || a.TEERequired != b.TEERequired {
		return false
	}
	return a.Payer == nil || a.Payer.PerAskLimit == b.Payer.PerAskLimit && a.Payer.DailyLimit == b.Payer.DailyLimit
}

func samePayer(a, b *jsonrpc.ProviderPayer) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Network == b.Network && a.Address == b.Address && a.Asset == b.Asset && a.Decimals == b.Decimals
}

// ProviderTransfer is a transfer a model provider proposes from its payer,
// checked. Payer is the payer as the provider's status says now.
type ProviderTransfer struct {
	Payer    jsonrpc.ProviderPayer
	Transfer jsonrpc.PayerTransfer
}

// CheckProviderTransfer checks a transfer a provider proposes from its
// payer against its status, read now: a kind apshell knows, with the fields
// that kind has, amounts in base units, and for a withdrawal a destination
// that is not the payer and is one of the command's address operands,
// which apshell resolved to accounts the signer signs for.
func (a *App) CheckProviderTransfer(ctx context.Context, execution *PluginCommandExecution) (*ProviderTransfer, error) {
	status, err := modelask.PluginProvider{Host: a.Plugins, Name: execution.Plugin.Manifest.Name}.Status(ctx)
	if err != nil {
		return nil, err
	}
	if status.Payer == nil {
		return nil, errors.New("the provider proposed a transfer from a payer it does not have")
	}
	transfer := *execution.Result.Confirm.Transfer
	if err := checkTransfer(transfer, status.Payer.Address, addressOperands(execution)); err != nil {
		return nil, fmt.Errorf("the provider's proposed transfer: %w", err)
	}
	return &ProviderTransfer{Payer: *status.Payer, Transfer: transfer}, nil
}

func checkTransfer(t jsonrpc.PayerTransfer, payer string, operands []string) error {
	for _, amount := range []struct{ what, value string }{{"ALGO amount", t.Algo}, {"asset amount", t.Asset}} {
		if amount.value != "" {
			if err := modelask.CheckAmount(amount.what, amount.value); err != nil {
				return err
			}
		}
	}
	if err := modelask.CheckAmount("fees", t.Fees); err != nil {
		return err
	}
	switch t.Kind {
	case jsonrpc.PayerTransferWithdraw:
		switch {
		case t.Tickets != 0:
			return errors.New("a withdrawal names tickets")
		case t.To == payer:
			return errors.New("it withdraws to the payer itself")
		case !slices.Contains(operands, t.To):
			return fmt.Errorf("it withdraws to %q, which is not an account the command named", t.To)
		case !t.CloseAll && amountOf(t.Algo) == 0 && amountOf(t.Asset) == 0:
			return errors.New("it withdraws nothing")
		}
	case jsonrpc.PayerTransferRefund:
		if t.To != "" || t.Algo != "" || t.CloseAll || t.Tickets < 1 {
			return errors.New("a refund names how many tickets it returns, and no account, ALGO or closing")
		}
	case jsonrpc.PayerTransferDeposit:
		if t.To != "" || t.Asset != "" || t.CloseAll || t.Tickets != 0 || amountOf(t.Algo) == 0 {
			return errors.New("a deposit names the ALGO it moves, and no account, asset, closing or tickets")
		}
	default:
		return fmt.Errorf("a transfer of kind %q", t.Kind)
	}
	return nil
}

// amountOf is a checked amount, or 0 for none.
func amountOf(amount string) uint64 {
	n, _ := strconv.ParseUint(amount, 10, 64)
	return n
}

// addressOperands are the command's arguments its arg_specs make
// addresses: the operands apshell resolved before sending the command.
func addressOperands(execution *PluginCommandExecution) []string {
	command := execution.Plugin.Manifest.FindCommand(execution.Command)
	if command == nil {
		return nil
	}
	var addresses []string
	for i, arg := range execution.Args {
		spec, err := cmdspec.ArgSpecAt(command.ArgSpecs, execution.Args, i)
		if err == nil && spec != nil && spec.Type == cmdspec.ArgTypeAddress {
			addresses = append(addresses, arg)
		}
	}
	return addresses
}

// ConfirmPluginCommand sends a provider's command again, as it was first
// sent, with the operation the person confirmed. The provider makes the
// change only if the terms it showed still hold; otherwise it may answer
// another Confirm.
func (a *App) ConfirmPluginCommand(ctx context.Context, execution *PluginCommandExecution) (*jsonrpc.ExecuteResult, error) {
	// The person may have taken a while to answer: the operands are checked
	// again before the command that acts on them is sent.
	if _, err := a.providerOperands(ctx, execution.Plugin, execution.Command, execution.Args); err != nil {
		return nil, err
	}
	pluginContext := jsonrpc.Context{
		Network:   a.Network(),
		Confirmed: &jsonrpc.ConfirmedOperation{OperationID: execution.Result.Confirm.OperationID},
	}
	result, err := a.Plugins.ExecuteCommand(ctx, execution.Plugin.Manifest.Name, execution.Command, execution.Args, pluginContext)
	if err != nil {
		return nil, err
	}
	if err := validatePluginResult(result, true); err != nil {
		return nil, err
	}
	return result, nil
}

// ErrProviderContinuation is a model provider's continuation apshell does
// not run.
var ErrProviderContinuation = errors.New("the provider's next step was not run")

// ContinueProviderCommand runs a model provider's one follow-up step: the
// first continuation of the command a person typed, naming that command,
// after the step that asked for it had its group reviewed, submitted live
// and confirmed (confirmedGroup), so that no simulation and no unconfirmed
// group leads to it. continuation counts the run's continuations, this one
// included. The step gets the provider's minimal context and its own
// continuation context, and returns only its result: no transactions, no
// further continuation and no confirm.
func (a *App) ContinueProviderCommand(ctx context.Context, execution *PluginCommandExecution, cont *jsonrpc.Continuation, continuation int, confirmedGroup bool) (*jsonrpc.ExecuteResult, error) {
	switch {
	case continuation != 1:
		return nil, fmt.Errorf("%w: a provider's command has at most one", ErrProviderContinuation)
	case !confirmedGroup:
		return nil, fmt.Errorf("%w: it follows only a group submitted live and confirmed", ErrProviderContinuation)
	case cont.Command != execution.Command:
		return nil, fmt.Errorf("%w: it names command %q, not %q", ErrProviderContinuation, cont.Command, execution.Command)
	}
	pluginContext := jsonrpc.Context{Network: a.Network(), Continuation: cont.Context}
	result, err := a.Plugins.ExecuteCommand(ctx, execution.Plugin.Manifest.Name, cont.Command, cont.Args, pluginContext)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, errors.New("plugin returned nil result")
	}
	if len(result.Transactions) > 0 || result.Continuation != nil || result.Confirm != nil {
		return nil, errors.New("a provider's follow-up step returned transactions, a continuation or a confirmation; it may return only its result")
	}
	return result, nil
}
