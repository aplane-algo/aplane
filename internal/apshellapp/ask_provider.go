// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/plugin/jsonrpc"
)

// maxDecimals is the most decimal places an amount may have: a uint64 has
// at most 20 digits.
const maxDecimals = 19

// AskConsent is what a person allowed: asks in a scope, through the
// provider's settings as its status reported them.
type AskConsent struct {
	Scope  AskScope
	Status jsonrpc.ProviderStatus
}

// Covers reports whether consent was given for scope and status.
func (c AskConsent) Covers(scope AskScope, status *jsonrpc.ProviderStatus) bool {
	if !c.Scope.Equal(scope) {
		return false
	}
	a, b := c.Status, *status
	if (a.Payer == nil) != (b.Payer == nil) || a.Payer != nil && *a.Payer != *b.Payer {
		return false
	}
	a.Payer, b.Payer = nil, nil
	return a == b
}

// checkProviderStatus checks what a person is shown before they allow
// asks: the model and settings revision, and a payer's address and limits.
func checkProviderStatus(status *jsonrpc.ProviderStatus) error {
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
	if err := checkAmount("per-ask limit", payer.PerAskLimit); err != nil {
		return err
	}
	if err := checkAmount("daily limit", payer.DailyLimit); err != nil {
		return err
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

// checkAmount checks an amount in base units: an unsigned base-10 integer
// that fits in 64 bits.
func checkAmount(what, amount string) error {
	if _, err := strconv.ParseUint(amount, 10, 64); err != nil {
		return fmt.Errorf("its %s %q is not an amount in base units", what, amount)
	}
	return nil
}

// recordBilling records the billing a reply reports, on its response or
// its failure, after checking it.
func (r *AskResult) recordBilling(reply *jsonrpc.CompleteResult) error {
	for _, billing := range []*jsonrpc.ProviderBilling{reply.Billing, failureBilling(reply.Failure)} {
		if billing == nil {
			continue
		}
		if err := checkBilling(billing); err != nil {
			return fmt.Errorf("the provider's billing for turn %d: %w", r.Rounds, err)
		}
		r.Billing = append(r.Billing, *billing)
	}
	return nil
}

func failureBilling(failure *jsonrpc.ProviderFailure) *jsonrpc.ProviderBilling {
	if failure == nil {
		return nil
	}
	return failure.Billing
}

func checkBilling(billing *jsonrpc.ProviderBilling) error {
	if billing.Asset == "" {
		return errors.New("it names no asset")
	}
	if billing.Decimals > maxDecimals {
		return fmt.Errorf("its asset has %d decimals", billing.Decimals)
	}
	for _, amount := range []struct{ what, value string }{
		{"reservation", billing.Reserved},
		{"operator charge", billing.OperatorCharge},
		{"total debit", billing.TotalDebit},
	} {
		if amount.value == "" {
			continue
		}
		if err := checkAmount(amount.what, amount.value); err != nil {
			return err
		}
	}
	fee := billing.NetworkFee
	if fee == nil {
		return nil
	}
	if fee.Asset == "" {
		return errors.New("its network fee names no asset")
	}
	if fee.Decimals > maxDecimals {
		return fmt.Errorf("its network fee asset has %d decimals", fee.Decimals)
	}
	return checkAmount("network fee", fee.Amount)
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

// AskCharges are an ask's charges in one asset, from the provider's
// billing: what was debited where the provider knows the whole debit, and
// for the other turns, the operator's charges known so far and the most
// they could cost.
type AskCharges struct {
	Asset    string
	Decimals uint64
	// Settled turns are those with a known total debit; Debited is their sum.
	Settled int
	Debited *big.Int
	// Unsettled turns have no total debit yet. OperatorCharges and Reserved
	// sum what they reported; ReservedUnknown is an unsettled turn that
	// reported no reservation.
	Unsettled       int
	OperatorCharges *big.Int
	Reserved        *big.Int
	ReservedUnknown bool
}

// AskAmount is a sum in base units of one asset.
type AskAmount struct {
	Asset    string
	Decimals uint64
	Amount   *big.Int
}

// SumAskBilling sums an ask's billing by asset, in the order the assets
// first appear: the charges, and the network fees apart from them.
func SumAskBilling(billing []jsonrpc.ProviderBilling) ([]*AskCharges, []*AskAmount) {
	var charges []*AskCharges
	var fees []*AskAmount
	for _, b := range billing {
		c := findCharges(&charges, b.Asset, b.Decimals)
		if b.TotalDebit != "" {
			c.Settled++
			c.Debited.Add(c.Debited, baseUnits(b.TotalDebit))
		} else {
			c.Unsettled++
			if b.OperatorCharge != "" {
				c.OperatorCharges.Add(c.OperatorCharges, baseUnits(b.OperatorCharge))
			}
			if b.Reserved != "" {
				c.Reserved.Add(c.Reserved, baseUnits(b.Reserved))
			} else {
				c.ReservedUnknown = true
			}
		}
		if fee := b.NetworkFee; fee != nil {
			f := findAmount(&fees, fee.Asset, fee.Decimals)
			f.Amount.Add(f.Amount, baseUnits(fee.Amount))
		}
	}
	return charges, fees
}

func findCharges(charges *[]*AskCharges, asset string, decimals uint64) *AskCharges {
	for _, c := range *charges {
		if c.Asset == asset && c.Decimals == decimals {
			return c
		}
	}
	c := &AskCharges{Asset: asset, Decimals: decimals, Debited: new(big.Int), OperatorCharges: new(big.Int), Reserved: new(big.Int)}
	*charges = append(*charges, c)
	return c
}

func findAmount(amounts *[]*AskAmount, asset string, decimals uint64) *AskAmount {
	for _, a := range *amounts {
		if a.Asset == asset && a.Decimals == decimals {
			return a
		}
	}
	a := &AskAmount{Asset: asset, Decimals: decimals, Amount: new(big.Int)}
	*amounts = append(*amounts, a)
	return a
}

// baseUnits is a checked amount (checkAmount) as a number.
func baseUnits(amount string) *big.Int {
	n, _ := strconv.ParseUint(amount, 10, 64)
	return new(big.Int).SetUint64(n)
}
