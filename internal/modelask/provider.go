// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/plugin/discovery"
	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
	"github.com/aplane-algo/aplane/internal/termsafe"
)

// maxDecimals is the most decimal places an amount may have: a uint64 has
// at most 20 digits.
const maxDecimals = 19

// PluginHost is what a host runs model provider plugins through.
type PluginHost interface {
	// ProviderStatus and Complete end when ctx does.
	ProviderStatus(ctx context.Context, pluginName string) (*jsonrpc.ProviderStatus, error)
	Complete(ctx context.Context, pluginName string, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error)
}

// PluginProvider is the model provider plugin Name, run by Host.
type PluginProvider struct {
	Host PluginHost
	Name string
}

var _ Provider = PluginProvider{}

func (p PluginProvider) Status(ctx context.Context) (*jsonrpc.ProviderStatus, error) {
	status, err := p.Host.ProviderStatus(ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := CheckProviderStatus(status); err != nil {
		return nil, fmt.Errorf("the provider's status: %w", err)
	}
	return status, nil
}

func (p PluginProvider) Complete(ctx context.Context, params jsonrpc.CompleteParams) (*jsonrpc.CompleteResult, error) {
	return p.Host.Complete(ctx, p.Name, params)
}

// ErrNoProvider is an ask with no model provider plugin enabled.
var ErrNoProvider = errors.New("no model provider plugin is enabled")

// SelectProvider is the first model provider among the enabled plugins,
// which discovery lists in plugins.yaml's order, and the names of the
// others, which the host names when it warns that it passes them over.
func SelectProvider(plugins []*discovery.Plugin) (*discovery.Plugin, []string, error) {
	var chosen *discovery.Plugin
	var others []string
	for _, plugin := range plugins {
		switch {
		case !plugin.Manifest.ModelProvider:
		case chosen == nil:
			chosen = plugin
		default:
			others = append(others, plugin.Manifest.Name)
		}
	}
	if chosen == nil {
		return nil, nil, ErrNoProvider
	}
	return chosen, others, nil
}

// PassedOverText is the warning a host gives when several model providers
// are enabled: which one it uses, and which it does not.
func PassedOverText(chosen string, others []string) string {
	return fmt.Sprintf("Several model provider plugins are enabled: using %s, the first in plugins.yaml, and not %s.", chosen, strings.Join(others, ", "))
}

// Scope is a host's account of where an ask's tools act, which a person
// agrees to with the provider's settings.
type Scope[S any] interface {
	Equal(other S) bool
}

// Consent is what a person allowed: asks in a scope, through the
// provider's settings as its status reported them.
type Consent[S Scope[S]] struct {
	Scope  S
	Status jsonrpc.ProviderStatus
}

// Covers reports whether consent was given for scope and status.
func (c Consent[S]) Covers(scope S, status *jsonrpc.ProviderStatus) bool {
	if !c.Scope.Equal(scope) {
		return false
	}
	a, b := c.Status, *status
	if (a.Payer == nil) != (b.Payer == nil) || a.Payer != nil && payerTerms(*a.Payer) != payerTerms(*b.Payer) {
		return false
	}
	a.Payer, b.Payer = nil, nil
	return a == b
}

// payerTerms is what a person agrees to of a payer: not what it holds,
// which changes with every turn.
func payerTerms(payer jsonrpc.ProviderPayer) jsonrpc.ProviderPayer {
	payer.Balance = ""
	return payer
}

// CheckProviderStatus checks what a person is shown before they allow
// asks: the model and settings revision, and a payer's address and limits.
// A payer's balance is only shown, so BalanceText checks it, and a balance
// that is not an amount is unknown.
func CheckProviderStatus(status *jsonrpc.ProviderStatus) error {
	if status == nil {
		return errors.New("none was returned")
	}
	if status.Model == "" {
		return errors.New("it names no model")
	}
	if status.SettingsRevision == "" {
		return errors.New("it has no settings revision")
	}
	payer := status.Payer
	if payer == nil {
		return nil
	}
	if payer.Network == "" {
		return errors.New("its payer has no network")
	}
	if _, err := types.DecodeAddress(payer.Address); err != nil {
		return fmt.Errorf("its payer address: %w", err)
	}
	if payer.Asset == "" {
		return errors.New("its payer has no asset")
	}
	if payer.Decimals > maxDecimals {
		return fmt.Errorf("its payer asset has %d decimals", payer.Decimals)
	}
	for _, amount := range []struct{ what, value string }{{"per-ask limit", payer.PerAskLimit}, {"daily limit", payer.DailyLimit}} {
		if err := CheckAmount(amount.what, amount.value); err != nil {
			return err
		}
	}
	for _, command := range []struct{ what, text string }{
		{"status", payer.StatusCommand},
		{"recovery", payer.RecoverCommand},
	} {
		if command.text == "" || len(command.text) > maxCommandText {
			return fmt.Errorf("its payer's %s command %q is not a command a person can type", command.what, command.text)
		}
	}
	return nil
}

// maxCommandText bounds a payer's status and recovery commands, which the
// host prints for a person to type.
const maxCommandText = 64

// CheckAmount checks an amount in base units: an unsigned base-10 integer
// that fits in 64 bits.
func CheckAmount(what, amount string) error {
	if _, err := strconv.ParseUint(amount, 10, 64); err != nil {
		return fmt.Errorf("its %s %q is not an amount in base units", what, amount)
	}
	return nil
}

// checkPaidTurn checks that a metered provider's response is usable: billed
// in the payer's asset, with a verified receipt and a settlement under way.
func checkPaidTurn(billing *jsonrpc.ProviderBilling, payer *jsonrpc.ProviderPayer) error {
	switch {
	case billing == nil:
		return errors.New("the provider reported no billing for a paid turn")
	case billing.Asset != payer.Asset || billing.Decimals != payer.Decimals:
		return fmt.Errorf("the turn was billed in %s, not the payer's %s", billing.Asset, payer.Asset)
	case billing.Receipt != jsonrpc.ReceiptVerified:
		return fmt.Errorf("the turn's receipt is %q, not verified", billing.Receipt)
	case billing.Settlement != jsonrpc.SettlementPending && billing.Settlement != jsonrpc.SettlementConfirmed:
		return fmt.Errorf("the turn's settlement is %q", billing.Settlement)
	}
	return nil
}

// BalanceText is a checked payer's balance in its asset's units, escaped,
// and false when the provider could not read it or gave no amount.
func BalanceText(payer *jsonrpc.ProviderPayer) (string, bool) {
	if CheckAmount("balance", payer.Balance) != nil {
		return "", false
	}
	return AmountText(payer.Balance, payer.Decimals) + " " + termsafe.Line(payer.Asset), true
}

// AmountText is a checked amount in base units in its asset's units, with
// decimals places and no trailing zeros: 1500000 with 6 decimals is 1.5.
func AmountText(amount string, decimals uint64) string {
	digits := strings.TrimLeft(amount, "0")
	if digits == "" {
		digits = "0"
	}
	places := int(decimals)
	if places == 0 {
		return digits
	}
	if len(digits) <= places {
		digits = strings.Repeat("0", places-len(digits)+1) + digits
	}
	whole, fraction := digits[:len(digits)-places], strings.TrimRight(digits[len(digits)-places:], "0")
	if fraction == "" {
		return whole
	}
	return whole + "." + fraction
}

// PayerText is what a chat's /balance shows of payer: its address and
// network, its balance as the provider last read it, and its caps.
func PayerText(payer *jsonrpc.ProviderPayer) string {
	if payer == nil {
		return "The provider names no payer."
	}
	asset := termsafe.Line(payer.Asset)
	return fmt.Sprintf("The payer %s on %s: balance %s. The provider lets it spend %s %s a turn and %s %s a day.",
		payer.Address, termsafe.Line(payer.Network), balanceRead(payer),
		AmountText(payer.PerAskLimit, payer.Decimals), asset, AmountText(payer.DailyLimit, payer.Decimals), asset)
}

// balanceRead is payer's balance as the provider last read it, or unknown.
func balanceRead(payer *jsonrpc.ProviderPayer) string {
	if text, ok := BalanceText(payer); ok {
		return text + ", as the provider last read it"
	}
	return "unknown: the provider could not read it"
}
