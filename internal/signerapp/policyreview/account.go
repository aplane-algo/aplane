// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policyreview

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/protocol"
)

// The labels of an account's signing contract: the review of a new account
// and the inspection of one the node holds say the same of the same account.

// Transfers names what the account may spend and its fee limit. A plain host
// has neither rule: every transaction that doesn't rekey is a spend.
func Transfers(profile *protocol.PreparedHostProfile) string {
	if profile.Bounds == nil {
		return "Any transaction, no fee limit"
	}
	effects := make([]string, len(profile.Bounds.SpendEffects))
	for i, effect := range profile.Bounds.SpendEffects {
		effects[i] = strings.ReplaceAll(effect, "asset_opt_in", "asset opt-in")
	}
	return fmt.Sprintf("%s, fee limit %d", strings.Join(effects, ", "), profile.Bounds.MaxFee)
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
		return "Recipients", "any; only the fee limit and transfer kinds apply"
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
