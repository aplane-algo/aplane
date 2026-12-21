// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// The labels of an account's signing contract: the review of a new account
// and the inspection of one the node holds say the same of the same account.

// Transfers names what the account may spend and its fee limits. A plain host
// has neither rule: every transaction that doesn't rekey is a spend. A bounded3
// account has two optional limits, the transfers' then the key
// registrations', in the order of its kinds; its asset opt-in is "opt-in", so
// four kinds and two limits fit the row.
func Transfers(profile *protocol.PreparedHostProfile) string {
	bounds := profile.Bounds
	if bounds == nil {
		return "Any transaction, no fee limit"
	}
	keyreg := slices.Contains(bounds.SpendEffects, hostmeta.SpendEffectKeyreg)
	optIn := "asset opt-in"
	if keyreg {
		optIn = "opt-in"
	}
	effects := make([]string, len(bounds.SpendEffects))
	for i, effect := range bounds.SpendEffects {
		effects[i] = strings.ReplaceAll(effect, hostmeta.SpendEffectAssetOptIn, optIn)
	}
	switch {
	case !keyreg:
		return fmt.Sprintf("%s, fee limit %s", strings.Join(effects, ", "), feeLimit(bounds.MaxFee))
	case bounds.MaxFee == nil && bounds.KeyregMaxFee == nil:
		return strings.Join(effects, ", ") + "; no fee limit"
	}
	return fmt.Sprintf("%s; fee limits %s/%s", strings.Join(effects, ", "), feeLimit(bounds.MaxFee), feeLimit(bounds.KeyregMaxFee))
}

// feeLimit is a fee ceiling in microAlgos, or none.
func feeLimit(fee *uint64) string {
	if fee == nil {
		return "none"
	}
	return strconv.FormatUint(*fee, 10)
}

// CosignerOnSpend reports whether the account requires its cosigner on
// spends.
func CosignerOnSpend(profile *protocol.PreparedHostProfile) bool {
	return profile.CosignerRequired && slices.Contains(profile.CosignerRequiredOn, hostmeta.PathSpend)
}

// Recipients describes who the account can pay, decided by its policy and
// never by a parameter's name: a template can call its list anything, or give
// a parameter called recipients to code the framework does not check.
// Overstating what an account can pay is the mistake to avoid, so only the
// policies with no list say "any". A policy this client does not know claims
// neither: it is named, with the details. name is the row's, and count counts
// the list in the parameter the bounds name, 0 when they name none.
func Recipients(profile *protocol.PreparedHostProfile, count int) (name, value string) {
	if profile.Bounds == nil {
		if CosignerOnSpend(profile) {
			return "Recipients", "any; the cosigner's policy decides what it signs"
		}
		return "Recipients", "any; the spending key alone decides"
	}
	policy := profile.Bounds.Layer3Policy
	switch {
	case policy == hostmeta.Layer3PolicyCustom:
		return "Policy", "Custom policy, from the template author's code"
	case policy == hostmeta.Layer3PolicyNone:
		return "Recipients", "any; only the transfer kinds and any fee limit apply"
	case !hostmeta.IsRecipientListPolicy(policy):
		return "Policy", policy + ", see details"
	}
	encoding := "inline"
	if hostmeta.IsMerkleListPolicy(policy) {
		encoding = "Merkle"
	}
	if hostmeta.IsCustomPolicy(policy) {
		encoding += ", custom policy"
	}
	if count == 0 {
		return "Recipients", fmt.Sprintf("restricted, %s; list unknown, see details", encoding)
	}
	return "Recipients", fmt.Sprintf("%d, %s", count, encoding)
}

// Rekey names who can rekey the account; targets counts its rekey-to list.
func Rekey(profile *protocol.PreparedHostProfile, targets int) string {
	setting := hostmeta.RekeySetting(profile.Rekey)
	switch {
	case profile.RekeyList && setting == hostmeta.RekeySpendingKey:
		// Plus cosigned: the listed targets, and any other the cosigner allows.
		if targets == 1 {
			return "This one, spending key alone; others need the cosigner"
		}
		return fmt.Sprintf("These %d, spending key alone; others need the cosigner", targets)
	case profile.RekeyList && targets == 1:
		return "Only this address, spending key alone"
	case profile.RekeyList:
		return fmt.Sprintf("Only these %d addresses, spending key alone", targets)
	case setting == hostmeta.RekeyRefused:
		return "None"
	case setting == hostmeta.RekeySpendingKey && profile.CosignerRequired:
		return "Spending key and cosigner"
	case setting == hostmeta.RekeySpendingKey:
		return "Spending key alone"
	}
	return "Unknown authority " + profile.Rekey
}
