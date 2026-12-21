// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package txeffects

import (
	"fmt"
	"slices"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/hostmeta"
)

// Path is the authorization path a declaration admits a transaction on.
type Path string

// The admitted paths use the names argument path masks and resource profiles use.
const (
	PathSpend         Path = hostmeta.PathSpend
	PathSpendingRekey Path = hostmeta.PathSpendingRekey
	PathListedRekey   Path = hostmeta.PathListedRekey
	PathRefused       Path = "refused"
)

// Rule names the rule that decided a transaction. Every decision comes from a
// named rule, so a test can prove that no effect reaches a default branch.
type Rule string

const (
	RuleFeeCeiling       Rule = "fee_ceiling"
	RuleSpendAllowed     Rule = "spend_allowed"
	RuleSpendNotDeclared Rule = "spend_not_declared"
	// RuleKeyregNonparticipation refuses a bounded3 key registration that
	// marks the account nonparticipating, which is permanent. The program
	// refuses it too, and the classifier must agree with the program (O4);
	// the signer's node invariant refuses it again for every key, so the rule
	// is deliberately layered.
	RuleKeyregNonparticipation Rule = "keyreg_nonparticipation"
	// RuleOpenSpend sends a plain host's transaction that doesn't rekey to the
	// spend path: a plain host has no host rules, and its cosigner's policy
	// restricts what gets signed.
	RuleOpenSpend Rule = "open_spend"
	// RuleRekeyAllowed sends a pure rekey to the spending-key path, with the
	// cosigner on a cosigned account. Under plus cosigned the signer moves a
	// listed target to the listed path instead: membership is checked against
	// the stored list, which a declaration doesn't carry.
	RuleRekeyAllowed Rule = "rekey_allowed"
	// RuleRekeyListed sends a pure rekey under only these to the listed path.
	// Whether the target is on the list is the signer's to check against the
	// stored list; a declaration carries only the list's root.
	RuleRekeyListed  Rule = "rekey_listed"
	RuleRekeyRefused Rule = "rekey_refused"
	RuleHybridRekey  Rule = "hybrid_rekey"
	RuleDeniedEffect Rule = "denied_effect"
	RuleDeniedType   Rule = "denied_type"
)

// Decision is what a path declaration makes of one transaction. Reason is set
// whenever Path is PathRefused.
type Decision struct {
	Classification
	Path   Path
	Rule   Rule
	Reason string
}

// ClassifyFor decides which path, if any, a declaration admits a transaction on.
// It checks the fee ceiling for the transaction's type first, then the
// transaction's shape against what the declaration allows. A bounded host
// refuses closes, clawback, hybrid rekeys, every transaction type outside its
// spend effects, and a nonparticipating key registration. A plain host takes every
// transaction that doesn't rekey as a spend, and refuses only a rekey that isn't
// pure. An invalid declaration is an error, not a refusal, so a corrupt
// declaration can't be mistaken for a policy decision.
func ClassifyFor(txn types.Transaction, declaration hostmeta.PathDeclaration) (Decision, error) {
	if err := hostmeta.ValidateRekeySetting(declaration.Rekey); err != nil {
		return Decision{}, err
	}
	contract, bounds := declaration.Contract, declaration.Bounds
	if err := hostmeta.CheckBounds(contract, bounds != nil); err != nil {
		return Decision{}, err
	}
	refuse := func(decision Decision, rule Rule, reason string) (Decision, error) {
		decision.Path, decision.Rule, decision.Reason = PathRefused, rule, reason
		return decision, nil
	}
	if bounds == nil {
		decision := Decision{Classification: Classify(boundedManifest, txn)}
		if !decision.Facts.Has(EffectRekey) {
			return classifyOpenSpend(txn, decision, refuse)
		}
		return classifyShape(txn, declaration, decision, refuse)
	}
	// A bounded2 account without a ceiling is corrupt, not unlimited.
	if err := hostmeta.ValidateFeeCeilings(contract, bounds.MaxFee, bounds.KeyregMaxFee); err != nil {
		return Decision{}, err
	}
	manifest, err := BoundedManifest(contract)
	if err != nil {
		return Decision{}, err
	}
	decision := Decision{Classification: Classify(manifest, txn)}
	if ceiling := bounds.FeeCeilingFor(txn.Type); ceiling != nil && uint64(txn.Fee) > *ceiling {
		return refuse(decision, RuleFeeCeiling, fmt.Sprintf("%s fee %d exceeds account maximum %d", contract, txn.Fee, *ceiling))
	}
	return classifyShape(txn, declaration, decision, refuse)
}

// classifyShape decides a classified transaction that is not a plain host's
// spend: every bounded transaction, and a plain host's rekey.
func classifyShape(txn types.Transaction, declaration hostmeta.PathDeclaration, decision Decision, refuse func(Decision, Rule, string) (Decision, error)) (Decision, error) {
	contract := declaration.Contract
	switch decision.Shape {
	case ShapePureSpend:
		if !declaration.AllowsSpendEffect(string(decision.SpendEffect)) {
			return refuse(decision, RuleSpendNotDeclared, fmt.Sprintf("%s account does not allow spend effect %q", contract, decision.SpendEffect))
		}
		if decision.SpendEffect == SpendEffectKeyreg && txn.Nonparticipation {
			return refuse(decision, RuleKeyregNonparticipation, fmt.Sprintf("%s refuses a nonparticipating key registration, which is permanent", contract))
		}
		decision.Path, decision.Rule = PathSpend, RuleSpendAllowed
		return decision, nil
	case ShapePureRekey:
		if declaration.Rekey == hostmeta.RekeyRefused && declaration.RekeyList {
			decision.Path, decision.Rule = PathListedRekey, RuleRekeyListed
			return decision, nil
		}
		if declaration.Rekey == hostmeta.RekeyRefused {
			return refuse(decision, RuleRekeyRefused, fmt.Sprintf("%s account permanently disables rekey", contract))
		}
		decision.Path, decision.Rule = PathSpendingRekey, RuleRekeyAllowed
		return decision, nil
	case ShapeHybrid:
		return refuse(decision, RuleHybridRekey, fmt.Sprintf("%s rejects hybrid transaction effects: %s", contract, effectNames(decision.Facts)))
	case ShapeDeniedEffect:
		return refuse(decision, RuleDeniedEffect, fmt.Sprintf("%s rejects transaction effects: %s", contract, effectNames(decision.Facts)))
	case ShapeDeniedType:
		return refuse(decision, RuleDeniedType, fmt.Sprintf("%s rejects transaction type %q", contract, txn.Type))
	default:
		return Decision{}, fmt.Errorf("unknown transaction shape %q", decision.Shape)
	}
}

// classifyOpenSpend decides a plain host's transaction that doesn't rekey. The
// manifest lists every type and effect a spend may carry, so a type or effect
// it doesn't name is refused by rule rather than passed by default.
func classifyOpenSpend(txn types.Transaction, decision Decision, refuse func(Decision, Rule, string) (Decision, error)) (Decision, error) {
	contract := plainManifest.Contract
	if !slices.Contains(plainManifest.SpendTypes, txn.Type) {
		return refuse(decision, RuleDeniedType, fmt.Sprintf("%s does not classify transaction type %q", contract, txn.Type))
	}
	for _, effect := range decision.Facts.Effects() {
		if !slices.Contains(plainManifest.SpendEffects, effect) {
			return refuse(decision, RuleDeniedEffect, fmt.Sprintf("%s does not classify transaction effect %s", contract, effect))
		}
	}
	decision.Path, decision.Rule = PathSpend, RuleOpenSpend
	return decision, nil
}

func effectNames(facts Facts) string {
	effects := facts.Effects()
	if len(effects) == 0 {
		return "none"
	}
	names := make([]string, len(effects))
	for i, effect := range effects {
		names[i] = string(effect)
	}
	return strings.Join(names, ", ")
}
