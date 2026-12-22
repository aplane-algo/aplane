// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package modelask

import (
	"context"
	"errors"
	"fmt"
	"math"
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

// payerTerms is what a person agrees to of a payer: not what it holds or
// has spent, which change with every turn.
func payerTerms(payer jsonrpc.ProviderPayer) jsonrpc.ProviderPayer {
	payer.Balance, payer.SpentToday = "", ""
	return payer
}

// CheckProviderStatus checks what a person is shown before they allow
// asks: the model and settings revision, and a payer's address and limits.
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
	if err := CheckAmount("per-ask limit", payer.PerAskLimit); err != nil {
		return err
	}
	// A turn whose cost is not known counts at the per-ask limit, which
	// must then count something.
	if strings.TrimLeft(payer.PerAskLimit, "0") == "" {
		return errors.New("its payer's per-ask limit is 0")
	}
	if err := CheckAmount("daily limit", payer.DailyLimit); err != nil {
		return err
	}
	for _, known := range []struct{ what, amount string }{{"balance", payer.Balance}, {"spend today", payer.SpentToday}} {
		if known.amount == "" {
			continue
		}
		if err := CheckAmount(known.what, known.amount); err != nil {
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

// Charge is what a model turn cost, in base units of the payer's asset.
type Charge struct {
	Amount uint64
	// Settled is a whole debit the provider saw land. Until then Amount is
	// the most the turn may still come to: the larger of what it reserved
	// and what its receipt charged. A verified receipt does not bound the
	// debit until its settle lands: the escrow can still pay the operator's
	// own claim, or an arbiter's award, up to the reserve.
	Settled bool
	// Charged is what the turn's receipt charged: its whole debit once
	// settled, and until then the debit its settle takes if it lands, or
	// the operator's charge when the provider gives no debit. Amount less
	// Charged is what is still reserved.
	Charged uint64
	// Estimated is a turn whose cost the provider did not report, which
	// failed or was cancelled before it could: Amount is the payer's
	// per-ask limit, the most a turn may cost.
	Estimated bool
}

// estimate is the charge of a turn whose cost is not known.
func estimate(payer *jsonrpc.ProviderPayer) Charge {
	// CheckProviderStatus checked the limit.
	limit, _ := strconv.ParseUint(payer.PerAskLimit, 10, 64)
	return Charge{Amount: limit, Estimated: true}
}

// Spend is what model turns cost, in base units of the payer's asset.
type Spend struct {
	// Amount counts each turn as its Charge says.
	Amount uint64
	// Charged is what the turns' receipts charged, of Amount: the rest is
	// still reserved, or estimated.
	Charged uint64
	// Unsettled reports a turn whose debit was not yet seen to land,
	// counted at the most it may come to.
	Unsettled bool
	// Estimated reports a turn whose cost the provider did not report,
	// counted at the payer's per-ask limit.
	Estimated bool
}

// Plus is s and t together. An amount past the largest uint64 stays
// there.
func (s Spend) Plus(t Spend) Spend {
	return Spend{Amount: saturatingAdd(s.Amount, t.Amount), Charged: saturatingAdd(s.Charged, t.Charged),
		Unsettled: s.Unsettled || t.Unsettled, Estimated: s.Estimated || t.Estimated}
}

// Reserved is what the spend counts beyond what was charged.
func (s Spend) Reserved() uint64 {
	return s.Amount - min(s.Charged, s.Amount)
}

func saturatingAdd(a, b uint64) uint64 {
	if sum := a + b; sum >= a {
		return sum
	}
	return math.MaxUint64
}

// chargeOf is what billing says a turn cost, which must be in the payer's
// asset, its amounts in base units. A turn without billing cost nothing.
func chargeOf(billing *jsonrpc.ProviderBilling, payer *jsonrpc.ProviderPayer) (Charge, error) {
	if billing == nil {
		return Charge{}, nil
	}
	if billing.Asset != payer.Asset || billing.Decimals != payer.Decimals {
		return Charge{}, fmt.Errorf("the turn was billed in %s, not the payer's %s", billing.Asset, payer.Asset)
	}
	var amounts [3]uint64
	for i, amount := range []struct{ what, value string }{
		{"total debit", billing.TotalDebit}, {"reserve", billing.Reserved}, {"operator charge", billing.OperatorCharge},
	} {
		if amount.value == "" {
			continue
		}
		if err := CheckAmount(amount.what, amount.value); err != nil {
			return Charge{}, err
		}
		amounts[i], _ = strconv.ParseUint(amount.value, 10, 64)
	}
	if billing.Settlement == jsonrpc.SettlementConfirmed && billing.TotalDebit != "" {
		return Charge{Amount: amounts[0], Settled: true, Charged: amounts[0]}, nil
	}
	charged := amounts[2]
	if billing.TotalDebit != "" {
		charged = amounts[0]
	}
	amount := max(amounts[1], amounts[2], charged)
	return Charge{Amount: amount, Charged: charged}, nil
}

// PayerFundsText is what a checked payer holds and has spent today, as far
// as the provider knows, in the payer's units, escaped, or empty when it
// knows neither.
func PayerFundsText(payer *jsonrpc.ProviderPayer) string {
	asset := " " + termsafe.Line(payer.Asset)
	var parts []string
	if payer.Balance != "" {
		parts = append(parts, "holds "+AmountText(payer.Balance, payer.Decimals)+asset)
	}
	if payer.SpentToday != "" {
		parts = append(parts, "today's asks count "+AmountText(payer.SpentToday, payer.Decimals)+asset+" of its daily limit")
	}
	return strings.Join(parts, ", and ")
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

// ParseAmount is text, an amount in its asset's units such as 1 or 0.25,
// in base units of an asset with decimals places.
func ParseAmount(text string, decimals uint64) (uint64, error) {
	whole, fraction, _ := strings.Cut(text, ".")
	if whole == "" && fraction == "" || strings.Trim(whole+fraction, "0123456789") != "" || uint64(len(fraction)) > decimals {
		return 0, fmt.Errorf("%q is not an amount with at most %d decimal places", text, decimals)
	}
	digits := strings.TrimLeft(whole+fraction+strings.Repeat("0", int(decimals)-len(fraction)), "0")
	if digits == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is too large an amount", text)
	}
	return n, nil
}
