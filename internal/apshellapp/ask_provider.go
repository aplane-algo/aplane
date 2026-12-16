// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"errors"
	"fmt"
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
