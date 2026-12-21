// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package boundary is the family-neutral vocabulary of the plain hosts' bounds
// and overlays: the boundary file grammar, presets, and receipt. Clients use it
// to build and review requests. The provider that turns a request into a program
// lives in lsig/plainhost.
package boundary

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/hostmeta"
)

const (
	// SchemaV1 identifies the boundary file grammar.
	SchemaV1 = "aplane.boundary.v1"

	// Creation parameter names. The first three select a shape; recipients is the
	// parameter a shape's composer declares besides its authority keys.
	ParameterSpendEffects   = "spend_effects"
	ParameterRekeyAuthority = "rekey_authority"
	ParameterListEncoding   = "list_encoding"
	ParameterRecipients     = "recipients"
	// ParameterRecipientScope selects whether the account has a recipient rule.
	// Absent means listed, so leaving out a list still fails closed; "any" must be
	// asked for, and selects a limits-only account: the fee ceiling and transfer
	// kinds, with no recipient list.
	ParameterRecipientScope = "recipient_scope"
	// ParameterMaxFee is a bounded account's fee ceiling per transaction, in
	// microAlgos: on bounded3, per transaction but a key registration. Absent
	// means the key type's own default on bounded2, and no ceiling on bounded3.
	ParameterMaxFee = "max_fee"
	// ParameterKeyregMaxFee is a bounded3 account's fee ceiling per key
	// registration, in microAlgos. It needs keyreg among the transfer kinds;
	// absent means no ceiling.
	ParameterKeyregMaxFee = "keyreg_max_fee"
	// ParameterRekeyTo is a rekey-to list's addresses, required with
	// rekey_authority=only_these or plus_cosigned and refused otherwise.
	ParameterRekeyTo = hostmeta.RekeyListEntriesParameter
	// ParameterCosigner is the signer-side reference selector. It is resolved to
	// a public key before an instance is selected.
	ParameterCosigner = "cosigner"
	// ParameterCosignerScope selects which paths the cosigner guards. Absent or
	// "all" guards every path the rekey setting permits (spends, and spending-key
	// rekeys when enabled); "rekey_only" guards only spending-key rekeys, leaving
	// spends to the spending key alone.
	ParameterCosignerScope = "cosigner_scope"

	// DefaultMaxFee is the fee ceiling, in microAlgos, of a bounded Falcon-1024
	// or Ed25519 plain host account whose request names none. Each plain host
	// sets its own default; the SLH-DSA-SHA2-128s and leanSPHINCS hosts' is
	// higher, because their spends take eight to ten transactions.
	DefaultMaxFee uint64 = 10_000

	EncodingAuto   = "auto"
	EncodingInline = "inline"
	EncodingMerkle = "merkle"

	RecipientScopeListed = "listed"
	RecipientScopeAny    = "any"

	CosignerScopeAll       = "all"
	CosignerScopeRekeyOnly = "rekey_only"

	// RekeySpendingKey lets the spending key rekey the account, with the cosigner
	// on a cosigned account. RekeyOnlyThese lets the spending key alone rekey it
	// only to an address on its rekey-to list. RekeyPlusCosigned, on a cosigned
	// account, lets the spending key alone rekey it to a listed address and, with
	// the cosigner, to any other. RekeyRefused gives an account no rekey path at
	// all: its only way out is what it may spend or close.
	RekeySpendingKey  = string(hostmeta.RekeySpendingKey)
	RekeyOnlyThese    = hostmeta.RekeyOnlyThese
	RekeyPlusCosigned = hostmeta.RekeyPlusCosigned
	RekeyRefused      = string(hostmeta.RekeyRefused)
)

// ParseFeeCeiling reads the fee ceiling parameter name, max_fee or
// keyreg_max_fee. Only the plain decimal form is accepted: a leading zero or a
// sign would read differently elsewhere, as YAML reads 010 as octal. Any value
// the wire can carry is valid, zero included: an account that can't pay its
// own fees still works with another account paying them.
func ParseFeeCeiling(name, value string) (uint64, error) {
	text := strings.TrimSpace(value)
	fee, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(fee, 10) != text {
		return 0, fmt.Errorf("%s must be a whole number of microAlgos: %q", name, value)
	}
	if fee > hostmeta.MaxFeeLimit {
		return 0, fmt.Errorf("%s %d is above %d, the largest value every client reads exactly", name, fee, hostmeta.MaxFeeLimit)
	}
	return fee, nil
}
