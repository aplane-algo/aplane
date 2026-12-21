// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/asaset"
)

// This file compares two decoded policy documents and describes each
// difference in operator terms, so a change can be reviewed before it is
// applied. Comparing decoded documents ignores formatting and key order.
//
// A key is governed by exactly one document, so an effective comparison is
// always between two documents: the one that governs the key now (its own,
// or the node default) and the one that will. Callers choose the pair; see
// policyreview.

// PolicyChangeEffect says whether a change makes the policy allow less or
// more.
type PolicyChangeEffect string

const (
	PolicyChangeTightened PolicyChangeEffect = "tightened"
	PolicyChangeLoosened  PolicyChangeEffect = "loosened"
	PolicyChangeNeutral   PolicyChangeEffect = "changed"
)

// PolicyChange is one difference between two policy documents. Path locates
// it, naming routes by id.
type PolicyChange struct {
	Path    string
	Effect  PolicyChangeEffect
	Summary string
}

// AssetLabel says what a node knows of an asset a document names on a
// network: its unit name and decimals, as its ASA set records them. ok is
// false for an asset the node does not know.
type AssetLabel func(network string, assetID uint64) (unitName string, decimals uint64, ok bool)

// DiffPolicyV1 describes how next differs from current. Both documents must
// decode for the same role; the key may differ, as when a key's new policy
// is compared with the default it followed. ASA amounts are in base units,
// and also in the display units label gives them, beside the base units,
// decimals, ID and network they were computed from, when label is set. An
// asset label does not know stays in base units only: no decimal count is
// guessed.
func DiffPolicyV1(current, next *PolicyV1, label AssetLabel) []PolicyChange {
	d := policyDiff{label: label}
	d.text("/description", current.Description, next.Description)
	for _, f := range []struct {
		name           string
		cur, nxt       bool
		strictWhenTrue bool
	}{
		{"reject_close_remainder", current.RejectCloseRemainder, next.RejectCloseRemainder, true},
		{"reject_asset_close", current.RejectAssetClose, next.RejectAssetClose, true},
		{"reject_clawback", current.RejectClawback, next.RejectClawback, true},
		{"reject_rekey", current.RejectRekey, next.RejectRekey, true},
		{"always_review_warnings", current.AlwaysReviewWarnings, next.AlwaysReviewWarnings, true},
		{"auto_approve_self_noop_transfer", current.AutoApproveSelfNoOpTransfer, next.AutoApproveSelfNoOpTransfer, false},
	} {
		d.boolSetting("/"+f.name, f.cur, f.nxt, f.strictWhenTrue)
	}
	d.rekeys("/rekeys", current.Rekeys, next.Rekeys)
	d.feeCap("/max_fee_microalgos", current.MaxFeeMicroAlgos, next.MaxFeeMicroAlgos)
	d.transactionTypes(current.TransactionTypes, next.TransactionTypes)
	d.limits("/limits", current.Limits, next.Limits)
	d.sets(current, next)
	d.noRoute("/transfer_policy/on_no_route", current.OnNoRoute, next.OnNoRoute)
	d.noRoute("/transfer_policy/close_on_no_route", current.CloseOnNoRoute, next.CloseOnNoRoute)
	d.noRoute("/transfer_policy/clawback_on_no_route", current.ClawbackOnNoRoute, next.ClawbackOnNoRoute)
	d.addresses("/transfer_policy/blocked_destinations", current.BlockedDestinations, next.BlockedDestinations, PolicyChangeTightened, PolicyChangeLoosened)
	d.routes(current, next)
	d.rekeyRules(current.RekeyPolicy, next.RekeyPolicy)
	d.externalChecks(current, next)
	return d.sorted()
}

type policyDiff struct {
	changes []PolicyChange
	label   AssetLabel
}

func (d *policyDiff) add(path string, effect PolicyChangeEffect, format string, args ...any) {
	d.changes = append(d.changes, PolicyChange{Path: path, Effect: effect, Summary: fmt.Sprintf(format, args...)})
}

func (d *policyDiff) sorted() []PolicyChange {
	slices.SortStableFunc(d.changes, func(a, b PolicyChange) int { return strings.Compare(a.Path, b.Path) })
	return d.changes
}

// text reports a change to a document's free text, each side quoted in
// ASCII: a description or URL is the document author's, so it cannot carry
// a line break, a lookalike letter, or the arrow that separates the sides.
func (d *policyDiff) text(path, current, next string) {
	if current != next {
		d.add(path, PolicyChangeNeutral, "%+q → %+q", current, next)
	}
}

// boolSetting reports a flag change. strictWhenTrue says whether true is the
// stricter value.
func (d *policyDiff) boolSetting(path string, current, next, strictWhenTrue bool) {
	if current == next {
		return
	}
	effect := PolicyChangeLoosened
	if next == strictWhenTrue {
		effect = PolicyChangeTightened
	}
	d.add(path, effect, "%t → %t", current, next)
}

// rekeys reports a change to the signer's rekey rejection. A cosigner document
// has none, so both sides are empty and nothing is reported.
func (d *policyDiff) rekeys(path string, current, next SignerRekeys) {
	if current == next {
		return
	}
	effect := PolicyChangeLoosened
	if rekeysStrictness(next) > rekeysStrictness(current) {
		effect = PolicyChangeTightened
	}
	d.add(path, effect, "%s → %s", current, next)
}

// feeCap reports a fee cap change. A cap of zero is enforced as no cap.
func (d *policyDiff) feeCap(path string, current, next uint64) {
	switch {
	case current == next:
	case current == 0:
		d.add(path, PolicyChangeTightened, "no cap → %s", formatAlgoAmount(next))
	case next == 0:
		d.add(path, PolicyChangeLoosened, "%s → no cap", formatAlgoAmount(current))
	default:
		d.amountChange(path, "", algoAssetRef, current, next)
	}
}

func (d *policyDiff) amountChange(path, network string, asset TransferAssetRef, current, next uint64) {
	effect := PolicyChangeTightened
	if next > current {
		effect = PolicyChangeLoosened
	}
	d.add(path, effect, "%s → %s", d.amount(network, asset, current), d.amount(network, asset, next))
}

// algoAssetRef is the ALGO asset reference.
var algoAssetRef = TransferAssetRef{Algo: true}

// amount formats an amount of asset on network: ALGO in ALGO, an ASA the
// label knows in its display units with the base units, decimals, ID and
// network beside them, any other ASA in base units.
func (d *policyDiff) amount(network string, asset TransferAssetRef, amount uint64) string {
	if asset.Algo {
		return formatAlgoAmount(amount)
	}
	if d.label != nil {
		if unit, decimals, ok := d.label(network, asset.ASAID); ok {
			display := asaset.FormatUnits(amount, decimals)
			if unit = asaset.Printable(unit); unit != "" {
				display += " " + unit
			}
			return fmt.Sprintf("%s (%d base units; %d decimals, asset %d on %s)", display, amount, decimals, asset.ASAID, network)
		}
	}
	return fmt.Sprintf("%d base units", amount)
}

// verdictStrictness ranks transaction type verdicts from loosest.
func verdictStrictness(v TransactionTypeVerdict) int {
	switch v {
	case TransactionTypeReview:
		return 1
	case TransactionTypeReject:
		return 2
	default:
		return 0
	}
}

// transactionTypes compares the effective verdict of every transaction type,
// so a change to "*" is reported on each type it reaches. The wildcard is
// also compared on its own: it governs any type the document does not name,
// including types this build does not know, so a change to it matters even
// when every known type has an entry of its own. It is compared by effective
// verdict too, so a cosigner document that omits "*" equals one that spells
// out its reject.
func (d *policyDiff) transactionTypes(current, next TransactionTypesV1) {
	if c, n := current.Verdict(TransactionTypeWildcard), next.Verdict(TransactionTypeWildcard); c != n {
		effect := PolicyChangeLoosened
		if verdictStrictness(n) > verdictStrictness(c) {
			effect = PolicyChangeTightened
		}
		d.add("/transaction_types/*", effect, "%s → %s (types without an entry of their own)", c, n)
	}
	for _, txType := range TransactionTypeNames {
		c, n := current.Verdict(txType), next.Verdict(txType)
		if c == n {
			continue
		}
		effect := PolicyChangeLoosened
		if verdictStrictness(n) > verdictStrictness(c) {
			effect = PolicyChangeTightened
		}
		d.add("/transaction_types/"+txType, effect, "%s → %s", c, n)
	}
}

// limits compares thresholds.
func (d *policyDiff) limits(prefix string, current, next LimitsV1) {
	type entry struct {
		network string
		asset   TransferAssetRef
		name    string
	}
	values := func(l LimitsV1) map[entry]uint64 {
		out := map[entry]uint64{}
		for network, assets := range l {
			for asset, t := range assets {
				if t.ReviewAbove != nil {
					out[entry{network, asset, "review_above"}] = *t.ReviewAbove
				}
				if t.RejectAbove != nil {
					out[entry{network, asset, "reject_above"}] = *t.RejectAbove
				}
			}
		}
		return out
	}
	cur, nxt := values(current), values(next)
	keys := map[entry]bool{}
	for k := range cur {
		keys[k] = true
	}
	for k := range nxt {
		keys[k] = true
	}
	for k := range keys {
		path := fmt.Sprintf("%s/%s/%s/%s", prefix, k.network, assetRefString(k.asset), k.name)
		c, hadC := cur[k]
		n, hasN := nxt[k]
		switch {
		case hadC && !hasN:
			d.add(path, PolicyChangeLoosened, "%s → none", d.amount(k.network, k.asset, c))
		case !hadC && hasN:
			d.add(path, PolicyChangeTightened, "none → %s", d.amount(k.network, k.asset, n))
		case c != n:
			d.amountChange(path, k.network, k.asset, c, n)
		}
	}
}

// noRouteStrictness ranks route-miss actions from loosest.
func noRouteStrictness(action TransferOnNoRoute) int {
	switch action {
	case TransferOnNoRouteReview:
		return 1
	case TransferOnNoRouteOperatorDefault:
		return 0
	default:
		return 2
	}
}

func (d *policyDiff) noRoute(path string, current, next TransferOnNoRoute) {
	if current == next {
		return
	}
	effect := PolicyChangeLoosened
	if noRouteStrictness(next) > noRouteStrictness(current) {
		effect = PolicyChangeTightened
	}
	d.add(path, effect, "%s → %s", current, next)
}

// addresses reports addresses added to or removed from a list, with the
// effect of adding one and of removing one.
func (d *policyDiff) addresses(path string, current, next []types.Address, added, removed PolicyChangeEffect) {
	d.members(path, addressStrings(current), addressStrings(next), added, removed)
}

func (d *policyDiff) members(path string, current, next []string, added, removed PolicyChangeEffect) {
	d.terms(path, current, next, added, removed, func(_ bool, m string) string { return m })
}

// terms reports members added to or removed from a list, each spelled by
// spell, which is told whether the member is in next.
func (d *policyDiff) terms(path string, current, next []string, added, removed PolicyChangeEffect, spell func(inNext bool, m string) string) {
	for _, m := range sortedDifference(next, current) {
		d.add(path, added, "added %s", spell(true, m))
	}
	for _, m := range sortedDifference(current, next) {
		d.add(path, removed, "removed %s", spell(false, m))
	}
}

func sortedDifference(a, b []string) []string {
	var out []string
	for _, v := range a {
		if !slices.Contains(b, v) && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

// sets compares named sets. A member added to a set some route or rekey
// rule uses loosens. A member removed tightens, unless a route that uses the
// set restricts what it matches: what the route no longer matches then
// falls to another route or the route-miss action, which can be looser.
func (d *policyDiff) sets(current, next *PolicyV1) {
	used, restricting := map[string]bool{}, map[string]bool{}
	for _, r := range slices.Concat(current.Routes, next.Routes) {
		restricts := restricts(r, next.CloseOnNoRoute)
		for _, term := range slices.Concat(r.Sources, r.Destinations, r.AssetSources, r.Assets) {
			if name, ok := strings.CutPrefix(term, "@"); ok {
				used[name] = true
				restricting[name] = restricting[name] || restricts
			}
		}
	}
	for _, rule := range slices.Concat(current.RekeyPolicy, next.RekeyPolicy) {
		for _, term := range append([]string{rule.Sender}, rule.Targets...) {
			if name, ok := strings.CutPrefix(term, "@"); ok {
				used[name] = true
			}
		}
	}
	effects := func(name string) (added, removed PolicyChangeEffect) {
		switch {
		case restricting[name]:
			return PolicyChangeLoosened, PolicyChangeLoosened
		case used[name]:
			return PolicyChangeLoosened, PolicyChangeTightened
		}
		return PolicyChangeNeutral, PolicyChangeNeutral
	}
	for _, name := range unionKeys(current.AddressSets, next.AddressSets) {
		path := "/address_sets/" + name
		c, hadC := current.AddressSets[name]
		n, hasN := next.AddressSets[name]
		// A set added or removed is compared with an empty one, so that
		// its members are listed.
		switch {
		case !hadC:
			d.add(path, PolicyChangeNeutral, "set added")
		case !hasN:
			d.add(path, PolicyChangeNeutral, "set removed")
		}
		added, removed := effects(name)
		for _, network := range addressSetNetworks(c, n) {
			p := path
			switch network {
			case "":
			case otherNetworks:
				p += "/(other networks)"
			default:
				p += "/" + network
			}
			d.addresses(p, addressSetMembers(c, network), addressSetMembers(n, network), added, removed)
		}
	}
	for _, name := range unionKeys(current.AssetSets, next.AssetSets) {
		path := "/asset_sets/" + name
		c, hadC := current.AssetSets[name]
		n, hasN := next.AssetSets[name]
		switch {
		case !hadC:
			d.add(path, PolicyChangeNeutral, "set added")
		case !hasN:
			d.add(path, PolicyChangeNeutral, "set removed")
		}
		added, removed := effects(name)
		for _, network := range unionKeys(c, n) {
			d.members(path+"/"+network, assetRefStrings(c[network]), assetRefStrings(n[network]), added, removed)
		}
	}
}

// restricts reports whether a route caps or refuses anything it matches that
// the route-miss actions could let through: it has a threshold, or it is an
// ordinary route without allow_close and closeMiss is looser than reject. A
// clawback route always allows clawback, and matches no close.
func restricts(r RouteV1, closeMiss TransferOnNoRoute) bool {
	for _, assets := range r.Limits {
		for _, t := range assets {
			if t.ReviewAbove != nil || t.RejectAbove != nil {
				return true
			}
		}
	}
	return !r.AllowClose && len(r.AssetSources) == 0 && noRouteStrictness(closeMiss) < noRouteStrictness(TransferOnNoRouteReject)
}

// otherNetworks stands for every network a per-network set does not name.
const otherNetworks = "\x00other"

// addressSetNetworks lists the networks to compare two address sets on. Two
// flat sets compare once (""). When either is per-network, each named network
// is compared, plus otherNetworks, where a flat set's members still apply.
func addressSetNetworks(a, b AddressSetV1) []string {
	if a.ByNetwork == nil && b.ByNetwork == nil {
		return []string{""}
	}
	return append(unionKeys(a.ByNetwork, b.ByNetwork), otherNetworks)
}

// addressSetMembers returns the members a set covers on network.
func addressSetMembers(set AddressSetV1, network string) []types.Address {
	if set.ByNetwork == nil {
		return set.Flat
	}
	if network == otherNetworks {
		return nil
	}
	return set.ByNetwork[network]
}

func assetRefStrings(refs []TransferAssetRef) []string {
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		out = append(out, assetRefString(ref))
	}
	return out
}

func unionKeys[V any](a, b map[string]V) []string {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	out := make([]string, 0, len(keys))
	for k := range keys {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// routes compares routes by id. A route added, or a term added to one,
// loosens. A term removed narrows what the route matches, and a route removed
// matches nothing: that tightens, unless the route restricts what it matched,
// which then falls to another route or the route-miss action. A route
// that gains or loses asset_sources, with allow_clawback, changes kind: it
// matches clawbacks only, or never, which can loosen either way.
func (d *policyDiff) routes(current, next *PolicyV1) {
	byID := func(routes []RouteV1) map[string]RouteV1 {
		out := make(map[string]RouteV1, len(routes))
		for _, r := range routes {
			out[r.ID] = r
		}
		return out
	}
	cur, nxt := byID(current.Routes), byID(next.Routes)
	for _, id := range unionKeys(cur, nxt) {
		path := "/transfer_policy/routes/" + id
		c, hadC := cur[id]
		n, hasN := nxt[id]
		narrowed := PolicyChangeTightened
		if restricts(c, next.CloseOnNoRoute) {
			narrowed = PolicyChangeLoosened
		}
		// A route added or removed is compared with an empty one, so that
		// what it allowed or will allow is listed, each line with the
		// effect of the whole route.
		whole := PolicyChangeNeutral
		switch {
		case !hadC:
			whole = PolicyChangeLoosened
			d.add(path, whole, "route added")
		case !hasN && narrowed == PolicyChangeLoosened:
			whole = narrowed
			d.add(path, whole, "route removed: what it capped or refused may now match a looser route or the route-miss action")
		case !hasN:
			whole = narrowed
			d.add(path, whole, "route removed")
		}
		start := len(d.changes)
		spell := func(sets bool) func(bool, string) string {
			return func(inNext bool, term string) string {
				if inNext {
					return spellTerm(next, sets, term)
				}
				return spellTerm(current, sets, term)
			}
		}
		d.text(path+"/description", c.Description, n.Description)
		d.terms(path+"/networks", routeNetworks(c), routeNetworks(n), PolicyChangeLoosened, narrowed, spell(false))
		d.terms(path+"/sources", c.Sources, n.Sources, PolicyChangeLoosened, narrowed, spell(false))
		d.terms(path+"/assets", c.Assets, n.Assets, PolicyChangeLoosened, narrowed, spell(true))
		d.terms(path+"/destinations", c.Destinations, n.Destinations, PolicyChangeLoosened, narrowed, spell(false))
		kind := PolicyChangeLoosened
		if c.AllowClawback == n.AllowClawback {
			kind = narrowed
		}
		d.terms(path+"/asset_sources", c.AssetSources, n.AssetSources, PolicyChangeLoosened, kind, spell(false))
		d.limits(path+"/limits", c.Limits, n.Limits)
		d.boolSetting(path+"/allow_close", c.AllowClose, n.AllowClose, false)
		if c.AllowClawback != n.AllowClawback {
			d.add(path+"/allow_clawback", PolicyChangeLoosened, "%t → %t", c.AllowClawback, n.AllowClawback)
		}
		if whole != PolicyChangeNeutral {
			for i := range d.changes[start:] {
				d.changes[start+i].Effect = whole
			}
		}
	}
}

// spellTerm is a route term with the members of the set it names in doc,
// an asset set when assets is set, so a reviewer sees what the term reaches.
func spellTerm(doc *PolicyV1, assets bool, term string) string {
	name, ok := strings.CutPrefix(term, "@")
	if !ok {
		return term
	}
	var byNetwork map[string][]string
	if assets {
		set, ok := doc.AssetSets[name]
		if !ok {
			return term
		}
		byNetwork = map[string][]string{}
		for network, refs := range set {
			byNetwork[network] = assetRefStrings(refs)
		}
	} else {
		set, ok := doc.AddressSets[name]
		if !ok {
			return term
		}
		if set.ByNetwork == nil {
			return fmt.Sprintf("%s (%s)", term, listOrNone(addressStrings(set.Flat)))
		}
		byNetwork = map[string][]string{}
		for network, members := range set.ByNetwork {
			byNetwork[network] = addressStrings(members)
		}
	}
	parts := make([]string, 0, len(byNetwork))
	for _, network := range slices.Sorted(maps.Keys(byNetwork)) {
		parts = append(parts, network+": "+listOrNone(byNetwork[network]))
	}
	return fmt.Sprintf("%s (%s)", term, strings.Join(parts, "; "))
}

func addressStrings(addresses []types.Address) []string {
	out := make([]string, len(addresses))
	for i, a := range addresses {
		out[i] = a.String()
	}
	return out
}

func listOrNone(members []string) string {
	if len(members) == 0 {
		return "none"
	}
	return strings.Join(members, ", ")
}

func routeNetworks(r RouteV1) []string {
	if r.NetworkWildcard {
		return []string{"*"}
	}
	return r.Networks
}

func (d *policyDiff) rekeyRules(current, next []RekeyRuleV1) {
	edges := func(rules []RekeyRuleV1) []string {
		var out []string
		for _, rule := range rules {
			for _, target := range rule.Targets {
				out = append(out, rule.Sender+" → "+target)
			}
		}
		return out
	}
	d.members("/rekey_policy/allowed", edges(current), edges(next), PolicyChangeLoosened, PolicyChangeTightened)
}
