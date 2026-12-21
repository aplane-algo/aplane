// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/noderole"
)

const (
	ConfigAdvisoryRejectCloseRemainderRouteOverlap = "policy_overlap:reject_close_remainder:route_close_allow"
	ConfigAdvisoryRejectAssetCloseRouteOverlap     = "policy_overlap:reject_asset_close:route_close_allow"
	ConfigAdvisoryRejectClawbackRouteOverlap       = "policy_overlap:reject_clawback:route_clawback_allow"
	// ConfigAdvisoryRejectedTypeRouted reports a route that names an asset
	// only a type the document's transaction_types rejects moves: ALGO for
	// pay, an ASA for axfer. The route can never match that asset.
	ConfigAdvisoryRejectedTypeRouted = "policy_overlap:transaction_types:route_unreachable"
	// ConfigAdvisoryCosignerNoFeeCap reports a cosigner document that lets the
	// cosigner sign, through a route or a type allowed without routing, but
	// caps no fee: a cosigner has no warning review, so a transaction it signs
	// can carry any fee.
	ConfigAdvisoryCosignerNoFeeCap = "policy_fee:cosigner_routes_without_fee_cap"
	// ConfigAdvisoryCosignerTypeWithoutRouting reports a cosigner document
	// that allows a type transfer routing doesn't govern: nothing but the type
	// verdict stands behind it.
	ConfigAdvisoryCosignerTypeWithoutRouting = "policy_scope:cosigner_type_without_routing"
	// ConfigAdvisoryRekeyPolicyAnyTarget reports a rekey rule whose targets
	// include "*".
	ConfigAdvisoryRekeyPolicyAnyTarget = "policy_scope:rekey_policy_any_target"
	// ConfigAdvisoryRouteCloseToAnyAddress reports a route that allows
	// close-out to a wildcard destination.
	ConfigAdvisoryRouteCloseToAnyAddress = "policy_scope:route_close_to_any_address"
)

// ConfigAdvisory is a non-fatal policy-model warning. It reports confusing or
// redundant stored policy shapes without changing load/evaluation behavior.
// Pointer is the JSON Pointer of the field an author would change to resolve
// it; "" means the document as a whole.
type ConfigAdvisory struct {
	RuleID  string
	Pointer string
	Message string
}

// Advisories reports policy shapes that are valid but worth a second look.
// Some can surprise because one policy layer cannot weaken another: a route
// that allows close-out or clawback does not override a reject_* setting, and
// a route for an asset that only a type the document rejects moves never
// matches. Others
// say what a wide choice means: a cosigner type with no routing behind it, a
// rekey rule open to any target, a route that closes out to any address. An
// advisory never refuses the document.
func (d *PolicyV1) Advisories() []ConfigAdvisory {
	if d == nil {
		return nil
	}
	var out []ConfigAdvisory
	add := func(ruleID, pointer, message string) {
		out = append(out, ConfigAdvisory{RuleID: ruleID, Pointer: pointer, Message: message})
	}
	allowsClose, allowsClawback := false, false
	for _, route := range d.Routes {
		allowsClose = allowsClose || route.AllowClose
		allowsClawback = allowsClawback || route.AllowClawback
	}
	if d.RejectCloseRemainder && allowsClose {
		add(ConfigAdvisoryRejectCloseRemainderRouteOverlap, "/reject_close_remainder", "reject_close_remainder still rejects ALGO close-out even when a route sets allow_close")
	}
	if d.RejectAssetClose && allowsClose {
		add(ConfigAdvisoryRejectAssetCloseRouteOverlap, "/reject_asset_close", "reject_asset_close still rejects ASA close-out even when a route sets allow_close")
	}
	if d.RejectClawback && allowsClawback {
		add(ConfigAdvisoryRejectClawbackRouteOverlap, "/reject_clawback", "reject_clawback still rejects clawback even when a route sets allow_clawback")
	}
	out = append(out, d.unreachableRouteAdvisories()...)
	if d.Role == noderole.RoleCosigner {
		// The types the document allows that transfer routing doesn't govern.
		// A "*" allow also covers any type a later release adds, which no list
		// of today's names can show.
		var unrouted []string
		for _, txType := range TransactionTypeNames {
			if !transferTransactionTypes[txType] && d.TransactionTypes.Verdict(txType) == TransactionTypeAllow {
				unrouted = append(unrouted, txType)
			}
		}
		wildcardAllows := d.TransactionTypes[TransactionTypeWildcard] == TransactionTypeAllow
		switch {
		case wildcardAllows:
			today := "none of today's types"
			if len(unrouted) > 0 {
				today = "today: " + strings.Join(unrouted, ", ")
			}
			add(ConfigAdvisoryCosignerTypeWithoutRouting, "/transaction_types", fmt.Sprintf(
				`"*" allows every type the map doesn't reject, including any type added later (%s); other than pay and axfer they have no routing behind them, and the cosigner authorizes them on type alone`, today))
		case len(unrouted) == 1:
			add(ConfigAdvisoryCosignerTypeWithoutRouting, "/transaction_types", fmt.Sprintf(
				"%s is allowed with no routing behind it; the cosigner authorizes it on type alone", unrouted[0]))
		case len(unrouted) > 1:
			add(ConfigAdvisoryCosignerTypeWithoutRouting, "/transaction_types", fmt.Sprintf(
				"%s are allowed with no routing behind them; the cosigner authorizes them on type alone", strings.Join(unrouted, ", ")))
		}
		// A cosigner has no warning review, so nothing else questions a fee.
		// It signs whenever a route permits a movement, a type is allowed
		// without routing, or a rekey rule can match.
		rekeysCanMatch := !d.RejectRekey && len(d.RekeyPolicy) > 0 && d.TransactionTypes.Verdict("pay") == TransactionTypeAllow
		if d.MaxFeeMicroAlgos == 0 && (len(d.Routes) > 0 || wildcardAllows || len(unrouted) > 0 || rekeysCanMatch) {
			add(ConfigAdvisoryCosignerNoFeeCap, "/max_fee_microalgos", "this document lets the cosigner sign, but max_fee_microalgos is 0 (no cap); a cosigner has no warning review, so a transaction it signs can carry any fee")
		}
	}
	// An advisory describes what the document does, so an open rule is only
	// reported when a rekey can reach it: reject_rekey rejects every rekey,
	// and a cosigned rekey is a payment, which transaction_types must allow.
	if !d.RejectRekey && d.TransactionTypes.Verdict("pay") == TransactionTypeAllow {
		for i, rule := range d.RekeyPolicy {
			if slices.Contains(rule.Targets, "*") {
				sender := rule.Sender
				if sender == "*" {
					sender = "any sender"
				}
				add(ConfigAdvisoryRekeyPolicyAnyTarget, fmt.Sprintf("/rekey_policy/allowed/%d/targets", i),
					fmt.Sprintf("rekey_policy lets %s rekey to any address", sender))
			}
		}
	}
	// Likewise a route's allow_close is only reported when a close-out it
	// covers can pass: reject_close_remainder stops an ALGO close-out and
	// reject_asset_close an ASA one. The overlap advisories above report a
	// route whose allow_close is overridden.
	for i, route := range d.Routes {
		if !route.AllowClose || !slices.Contains(route.Destinations, "*") {
			continue
		}
		coversAlgo, coversASA := routeAssetKinds(route.Assets)
		if (coversAlgo && !d.RejectCloseRemainder) || (coversASA && !d.RejectAssetClose) {
			add(ConfigAdvisoryRouteCloseToAnyAddress, fmt.Sprintf("/transfer_policy/routes/%d/allow_close", i),
				"this route lets any matching account be closed out to any address; a close-out moves the whole balance, and the route's limits don't bound it")
		}
	}
	return append(out, d.externalCheckAdvisories()...)
}

// routeAssetKinds reports whether a route's asset terms can cover ALGO and
// can cover an ASA. A wildcard or a set may cover either.
func routeAssetKinds(assets []string) (algo, asa bool) {
	for _, term := range assets {
		switch {
		case term == "*" || strings.HasPrefix(term, "@"):
			return true, true
		case term == "algo":
			algo = true
		default:
			asa = true
		}
	}
	return algo, asa
}

// unreachableRouteAdvisories reports the routes transaction_types keeps from
// matching. Rejecting a transfer type is how a document keeps to one kind of
// asset, so it is said of a route that names an asset only that type moves,
// or that every type it could match is rejected for: a route of "*" assets
// names none, and one type rejected only narrows it.
func (d *PolicyV1) unreachableRouteAdvisories() []ConfigAdvisory {
	payRejected := d.TransactionTypes.Verdict("pay") == TransactionTypeReject
	axferRejected := d.TransactionTypes.Verdict("axfer") == TransactionTypeReject
	type unreachable struct{ types, never string }
	var found []unreachable
	routes := map[unreachable][]string{}
	note := func(u unreachable, route string) {
		if _, seen := routes[u]; !seen {
			found = append(found, u)
		}
		routes[u] = append(routes[u], route)
	}
	for _, route := range d.Routes {
		reach := routeAssetReach(route, d.AssetSets)
		if (reach.coversAlgo || reach.coversASA) && (!reach.coversAlgo || payRejected) && (!reach.coversASA || axferRejected) {
			var types []string
			if reach.coversAlgo {
				types = append(types, "pay")
			}
			if reach.coversASA {
				types = append(types, "axfer")
			}
			note(unreachable{strings.Join(types, " and "), "match a transaction"}, route.ID)
			continue
		}
		if payRejected && reach.namesAlgo {
			note(unreachable{"pay", "move ALGO"}, route.ID)
		}
		if axferRejected && reach.namesASA {
			note(unreachable{"axfer", "move an ASA"}, route.ID)
		}
	}
	var out []ConfigAdvisory
	for _, u := range found {
		ids := routes[u]
		noun := "route"
		if len(ids) > 1 {
			noun = "routes"
		}
		out = append(out, ConfigAdvisory{RuleID: ConfigAdvisoryRejectedTypeRouted, Pointer: "/transaction_types",
			Message: fmt.Sprintf("transaction_types rejects %s, so %s %s can never %s", u.types, noun, strings.Join(ids, ", "), u.never)})
	}
	return out
}

// assetReach is what a route's asset terms can match on the networks it
// applies to: what it covers, "*" included, and what it names, by itself or
// in an asset set. A route with asset_sources matches only clawbacks, which
// move ASAs.
type assetReach struct {
	coversAlgo, coversASA bool
	namesAlgo, namesASA   bool
}

func routeAssetReach(route RouteV1, assetSets map[string]AssetSetV1) assetReach {
	var reach assetReach
	name := func(algo bool) {
		reach.namesAlgo = reach.namesAlgo || algo
		reach.namesASA = reach.namesASA || !algo
	}
	for _, term := range route.Assets {
		if term == "*" {
			reach.coversAlgo, reach.coversASA = true, true
			continue
		}
		if set, ok := strings.CutPrefix(term, "@"); ok {
			for network, members := range assetSets[set] {
				if !route.NetworkWildcard && !slices.Contains(route.Networks, network) {
					continue
				}
				for _, member := range members {
					name(member.Algo)
				}
			}
			continue
		}
		if ref, err := parseAssetRefV1("", term); err == nil {
			name(ref.Algo)
		}
	}
	reach.coversAlgo = reach.coversAlgo || reach.namesAlgo
	reach.coversASA = reach.coversASA || reach.namesASA
	if len(route.AssetSources) > 0 {
		reach.coversAlgo, reach.namesAlgo = false, false
	}
	return reach
}
