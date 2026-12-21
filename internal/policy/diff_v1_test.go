// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func renderChanges(changes []PolicyChange) string {
	var lines []string
	for _, c := range changes {
		lines = append(lines, fmt.Sprintf("%s %s: %s", c.Effect, c.Path, c.Summary))
	}
	return strings.Join(lines, "\n")
}

func assertChanges(t *testing.T, got []PolicyChange, want ...string) {
	t.Helper()
	if rendered := renderChanges(got); rendered != strings.Join(want, "\n") {
		t.Fatalf("changes:\n%s\nwant:\n%s", rendered, strings.Join(want, "\n"))
	}
}

func TestDiffPolicyIgnoresFormattingAndKeyOrder(t *testing.T) {
	a := mustSignerDoc(t, DefaultKey, `{"reject_clawback":true,"max_fee_microalgos":"2000"}`)
	b := mustSignerDoc(t, DefaultKey, "{\n  \"max_fee_microalgos\": \"2000\",\n  \"reject_clawback\": true\n}\n")
	assertChanges(t, DiffPolicyV1(a, b, nil))
}

func TestDiffPolicyComparesAcrossKeys(t *testing.T) {
	// A key's new document is compared with the default it followed; the
	// differing key is not a change.
	def := mustSignerDoc(t, DefaultKey, `{"max_fee_microalgos":"2000"}`)
	own := mustSignerDoc(t, v1Ops.String(), `{"max_fee_microalgos":"2000"}`)
	assertChanges(t, DiffPolicyV1(def, own, nil))
}

func TestDiffPolicySettingsAndLimits(t *testing.T) {
	current := mustSignerDoc(t, DefaultKey, `{"reject_clawback":true,"max_fee_microalgos":"2000",
		"limits":{"testnet":{"algo":{"reject_above":"50000000"},"asa:7":{"review_above":"10"}}}}`)
	next := mustSignerDoc(t, DefaultKey, `{"rekeys": "allow_rekeys","auto_approve_self_noop_transfer":true,
		"limits":{"testnet":{"algo":{"reject_above":"100000000","review_above":"1000000"}}}}`)
	assertChanges(t, DiffPolicyV1(current, next, nil),
		"loosened /auto_approve_self_noop_transfer: false → true",
		"loosened /limits/testnet/algo/reject_above: 50 ALGO → 100 ALGO",
		"tightened /limits/testnet/algo/review_above: none → 1 ALGO",
		"loosened /limits/testnet/asa:7/review_above: 10 base units → none",
		"loosened /max_fee_microalgos: 0.002 ALGO → no cap",
		"loosened /reject_clawback: true → false",
		"loosened /rekeys: reject_foreign_rekey → allow_rekeys",
	)
}

// A labelled diff shows an asset the node knows in its display units, with
// the base units, decimals, ID and network they came from; an asset it does
// not know, or the same ID on another network, stays in base units.
func TestDiffPolicyLabelsKnownAssets(t *testing.T) {
	current := mustSignerDoc(t, DefaultKey, `{"limits":{
		"testnet":{"asa:7":{"review_above":"150"},"asa:8":{"review_above":"5"}},
		"mainnet":{"asa:7":{"review_above":"1"}}}}`)
	next := mustSignerDoc(t, DefaultKey, `{"limits":{
		"testnet":{"asa:7":{"review_above":"2500"},"asa:8":{"review_above":"6"}},
		"mainnet":{"asa:7":{"review_above":"2"}}}}`)
	label := func(network string, assetID uint64) (string, uint64, bool) {
		if network == "testnet" && assetID == 7 {
			return "XY\x1bZ", 2, true
		}
		return "", 0, false
	}
	assertChanges(t, DiffPolicyV1(current, next, label),
		"loosened /limits/mainnet/asa:7/review_above: 1 base units → 2 base units",
		"loosened /limits/testnet/asa:7/review_above: 1.5 XY?Z (150 base units; 2 decimals, asset 7 on testnet) → 25 XY?Z (2500 base units; 2 decimals, asset 7 on testnet)",
		"loosened /limits/testnet/asa:8/review_above: 5 base units → 6 base units",
	)
}

func TestDiffPolicyTransactionTypesReportEffectiveVerdicts(t *testing.T) {
	current := mustSignerDoc(t, DefaultKey, `{"transaction_types":{"*":"allow"}}`)
	next := mustSignerDoc(t, DefaultKey, `{"transaction_types":{"*":"reject","pay":"allow","axfer":"allow","keyreg":"review"}}`)
	assertChanges(t, DiffPolicyV1(current, next, nil),
		"tightened /transaction_types/*: allow → reject (types without an entry of their own)",
		"tightened /transaction_types/acfg: allow → reject",
		"tightened /transaction_types/afrz: allow → reject",
		"tightened /transaction_types/appl: allow → reject",
		"tightened /transaction_types/hb: allow → reject",
		"tightened /transaction_types/keyreg: allow → review",
		"tightened /transaction_types/stpf: allow → reject",
	)
	assertChanges(t, DiffPolicyV1(next, current, nil),
		"loosened /transaction_types/*: reject → allow (types without an entry of their own)",
		"loosened /transaction_types/acfg: reject → allow",
		"loosened /transaction_types/afrz: reject → allow",
		"loosened /transaction_types/appl: reject → allow",
		"loosened /transaction_types/hb: reject → allow",
		"loosened /transaction_types/keyreg: review → allow",
		"loosened /transaction_types/stpf: reject → allow",
	)
}

// With every known type named, a changed wildcard reaches no known type, but
// it still decides unlisted and future types, so it is reported on its own.
func TestDiffPolicyWildcardChangeWithEveryTypeNamed(t *testing.T) {
	explicit := `"pay":"allow","axfer":"allow","acfg":"allow","afrz":"allow","appl":"allow","keyreg":"allow","stpf":"allow","hb":"allow"`
	current := mustSignerDoc(t, DefaultKey, `{"transaction_types":{"*":"reject",`+explicit+`}}`)
	next := mustSignerDoc(t, DefaultKey, `{"transaction_types":{"*":"allow",`+explicit+`}}`)
	assertChanges(t, DiffPolicyV1(current, next, nil),
		"loosened /transaction_types/*: reject → allow (types without an entry of their own)",
	)
	assertChanges(t, DiffPolicyV1(next, current, nil),
		"tightened /transaction_types/*: allow → reject (types without an entry of their own)",
	)
}

func TestDiffPolicyRoutesSetsAndRouteMiss(t *testing.T) {
	doc := func(onNoRoute, blocked, opsMembers, routes string) *PolicyV1 {
		return mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{
			"address_sets":{"ops":[%s],"unused":[%q]},
			"transfer_policy":{"on_no_route":%q,"blocked_destinations":[%s],"routes":[%s]}}`,
			opsMembers, v1Holder.String(), onNoRoute, blocked, routes))
	}
	route := func(id, dests, extra string) string {
		return fmt.Sprintf(`{"id":%q,"networks":["testnet"],"sources":["@ops"],"assets":["algo"],"destinations":[%s]%s}`, id, dests, extra)
	}
	q := func(a fmt.Stringer) string { return fmt.Sprintf("%q", a.String()) }
	current := doc("reject", q(v1Bad), q(v1Ops), route("pay", q(v1Vendor), `,"limits":{"testnet":{"algo":{"reject_above":"5"}}}`)+","+route("old", q(v1Vendor), `,"limits":{"testnet":{"algo":{"review_above":"3"}}}`))
	next := doc("review", "", q(v1Ops)+","+q(v1Other), route("pay", q(v1Vendor)+","+q(v1Other), `,"allow_close":true,"limits":{"testnet":{"algo":{"reject_above":"9"}}}`)+","+route("new", `"*"`, `,"description":"to anyone","limits":{"testnet":{"algo":{"reject_above":"7"}}}`))
	// A route added or removed is listed in full, every line with the
	// effect of the whole route: a limit on a new route is part of what
	// it allows, and what a removed route capped may fall to a looser one.
	// A set a route names is spelled with its members.
	assertChanges(t, DiffPolicyV1(current, next, nil),
		"loosened /address_sets/ops: added "+v1Other.String(),
		"loosened /transfer_policy/blocked_destinations: removed "+v1Bad.String(),
		"loosened /transfer_policy/on_no_route: reject → review",
		"loosened /transfer_policy/routes/new: route added",
		"loosened /transfer_policy/routes/new/assets: added algo",
		`loosened /transfer_policy/routes/new/description: "" → "to anyone"`,
		"loosened /transfer_policy/routes/new/destinations: added *",
		"loosened /transfer_policy/routes/new/limits/testnet/algo/reject_above: none → 0.000007 ALGO",
		"loosened /transfer_policy/routes/new/networks: added testnet",
		"loosened /transfer_policy/routes/new/sources: added @ops ("+v1Ops.String()+", "+v1Other.String()+")",
		"loosened /transfer_policy/routes/old: route removed: what it capped or refused may now match a looser route or the route-miss action",
		"loosened /transfer_policy/routes/old/assets: removed algo",
		"loosened /transfer_policy/routes/old/destinations: removed "+v1Vendor.String(),
		"loosened /transfer_policy/routes/old/limits/testnet/algo/review_above: 0.000003 ALGO → none",
		"loosened /transfer_policy/routes/old/networks: removed testnet",
		"loosened /transfer_policy/routes/old/sources: removed @ops ("+v1Ops.String()+")",
		"loosened /transfer_policy/routes/pay/allow_close: false → true",
		"loosened /transfer_policy/routes/pay/destinations: added "+v1Other.String(),
		"loosened /transfer_policy/routes/pay/limits/testnet/algo/reject_above: 0.000005 ALGO → 0.000009 ALGO",
	)
}

// A set added or removed lists its members, loosening or tightening when a
// route uses it.
func TestDiffPolicySetsAddedAndRemoved(t *testing.T) {
	doc := func(sets string) *PolicyV1 {
		return mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{%s,
			"transfer_policy":{"routes":[
			{"id":"r","networks":["testnet"],"sources":["@ops"],"assets":["@coins"],"destinations":["*"]}]}}`, sets))
	}
	ops, other := v1Ops.String(), v1Other.String()
	before := doc(fmt.Sprintf(`"address_sets":{"ops":[%q]},"asset_sets":{"coins":{"testnet":["algo"]}}`, ops))
	after := doc(fmt.Sprintf(`"address_sets":{"ops":[%q],"spare":{"testnet":[%q]}},"asset_sets":{"coins":{"testnet":["algo"]},"more":{"testnet":["asa:7"]}}`, ops, other))
	assertChanges(t, DiffPolicyV1(before, after, nil),
		"changed /address_sets/spare: set added",
		"changed /address_sets/spare/testnet: added "+other,
		"changed /asset_sets/more: set added",
		"changed /asset_sets/more/testnet: added asa:7",
	)
	assertChanges(t, DiffPolicyV1(after, before, nil),
		"changed /address_sets/spare: set removed",
		"changed /address_sets/spare/testnet: removed "+other,
		"changed /asset_sets/more: set removed",
		"changed /asset_sets/more/testnet: removed asa:7",
	)
}

// What a route stops matching, when it is removed or narrowed, falls to
// another route or the route-miss action. That tightens only where the route
// neither capped nor refused it: a threshold, or a close it refused that the
// close route-miss action would let through, may be lost.
func TestDiffPolicyNarrowingARouteTightensOnlyWhereItRestrictedNothing(t *testing.T) {
	vendor, other := v1Vendor.String(), v1Other.String()
	doc := func(closeMiss, set, routes string) *PolicyV1 {
		return mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{"address_sets":{"ops":[%s]},
			"transfer_policy":{"close_on_no_route":%q,"routes":[%s]}}`, set, closeMiss, routes))
	}
	both := fmt.Sprintf("%q,%q", vendor, other)
	wideRoute := func(extra string) string {
		return fmt.Sprintf(`{"id":"r","networks":["testnet","mainnet"],"sources":[%s],"assets":["algo","asa:7"],"destinations":[%s,"@ops"]%s}`, both, both, extra)
	}
	narrowRoute := func(extra string) string {
		return fmt.Sprintf(`{"id":"r","networks":["testnet"],"sources":[%q],"assets":["algo"],"destinations":[%q,"@ops"]%s}`, vendor, vendor, extra)
	}
	capped := `,"allow_close":true,"limits":{"testnet":{"algo":{"reject_above":"5"}}}`
	for _, c := range []struct {
		name, closeMiss, nextMiss, extra string
		effect                           PolicyChangeEffect
		also                             []string
	}{
		{"closes allowed", "operator_default", "operator_default", `,"allow_close":true`, PolicyChangeTightened, nil},
		{"closes refused either way", "reject", "reject", "", PolicyChangeTightened, nil},
		{"closes refused, then let through", "review", "review", "", PolicyChangeLoosened, nil},
		{"closes let through from now on", "reject", "review", "", PolicyChangeLoosened, []string{"loosened /transfer_policy/close_on_no_route: reject → review"}},
		{"capped", "reject", "reject", capped, PolicyChangeLoosened, nil},
		{"capped for review", "reject", "reject", `,"allow_close":true,"limits":{"testnet":{"algo":{"review_above":"5"}}}`, PolicyChangeLoosened, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			wide := doc(c.closeMiss, both, wideRoute(c.extra))
			narrow := doc(c.nextMiss, fmt.Sprintf("%q", vendor), narrowRoute(c.extra))
			e := string(c.effect) + " "
			assertChanges(t, DiffPolicyV1(wide, narrow, nil), append([]string{
				e + "/address_sets/ops: removed " + other},
				append(c.also,
					e+"/transfer_policy/routes/r/assets: removed asa:7",
					e+"/transfer_policy/routes/r/destinations: removed "+other,
					e+"/transfer_policy/routes/r/networks: removed mainnet",
					e+"/transfer_policy/routes/r/sources: removed "+other)...)...)
			removed := `loosened /transfer_policy/routes/r: route removed: what it capped or refused may now match a looser route or the route-miss action`
			if c.effect == PolicyChangeTightened {
				removed = "tightened /transfer_policy/routes/r: route removed"
			}
			gone := doc(c.nextMiss, both, `{"id":"s","networks":["testnet"],"sources":["*"],"assets":["algo"],"destinations":["@ops"],"allow_close":true}`)
			if changes := DiffPolicyV1(wide, gone, nil); !slices.ContainsFunc(changes, func(ch PolicyChange) bool {
				return string(ch.Effect)+" "+ch.Path+": "+ch.Summary == removed
			}) || slices.ContainsFunc(changes, func(ch PolicyChange) bool {
				return strings.HasPrefix(ch.Path, "/transfer_policy/routes/r/") && ch.Effect != c.effect
			}) {
				t.Fatalf("removing r: want %q, every line of r %s; got %v", removed, c.effect, changes)
			}
		})
	}
}

// A route that gains or loses asset_sources changes kind: a clawback route
// matches clawbacks only, an ordinary one never. Either way can loosen, so
// neither is shown as tightened.
func TestDiffPolicyClawbackRouteChangingKindLoosens(t *testing.T) {
	vendor := v1Vendor.String()
	doc := func(route string) *PolicyV1 {
		return mustSignerDoc(t, DefaultKey, `{"transfer_policy":{"routes":[`+route+`]}}`)
	}
	ordinary := doc(`{"id":"r","networks":["testnet"],"sources":["*"],"assets":["asa:7"],"destinations":["*"]}`)
	clawback := doc(fmt.Sprintf(`{"id":"r","networks":["testnet"],"sources":["*"],"assets":["asa:7"],"destinations":["*"],"asset_sources":[%q],"allow_clawback":true}`, vendor))
	assertChanges(t, DiffPolicyV1(clawback, ordinary, nil),
		"loosened /transfer_policy/routes/r/allow_clawback: true → false",
		"loosened /transfer_policy/routes/r/asset_sources: removed "+vendor,
	)
	assertChanges(t, DiffPolicyV1(ordinary, clawback, nil),
		"loosened /transfer_policy/routes/r/allow_clawback: false → true",
		"loosened /transfer_policy/routes/r/asset_sources: added "+vendor,
	)
	// A route added lists its settings and asset sources too.
	empty := doc("")
	assertChanges(t, DiffPolicyV1(empty, clawback, nil),
		"loosened /transfer_policy/routes/r: route added",
		"loosened /transfer_policy/routes/r/allow_clawback: false → true",
		"loosened /transfer_policy/routes/r/asset_sources: added "+vendor,
		"loosened /transfer_policy/routes/r/assets: added asa:7",
		"loosened /transfer_policy/routes/r/destinations: added *",
		"loosened /transfer_policy/routes/r/networks: added testnet",
		"loosened /transfer_policy/routes/r/sources: added *",
	)
	// A clawback route matches no close, so one without a threshold
	// tightens as it goes, whatever close_on_no_route lets through.
	reviewCloses := func(routes string) *PolicyV1 {
		return mustSignerDoc(t, DefaultKey, `{"transfer_policy":{"close_on_no_route":"review","routes":[`+routes+`]}}`)
	}
	clawRoute := fmt.Sprintf(`{"id":"r","networks":["testnet"],"sources":["*"],"assets":["asa:7"],"destinations":["*"],"asset_sources":[%q],"allow_clawback":true}`, vendor)
	if changes := DiffPolicyV1(reviewCloses(clawRoute), reviewCloses(""), nil); changes[0].Effect != PolicyChangeTightened || changes[0].Summary != "route removed" {
		t.Errorf("a clawback route removed: %v", changes)
	}
	closing := doc(`{"id":"r","networks":["testnet"],"sources":["*"],"assets":["algo"],"destinations":["*"],"allow_close":true}`)
	assertChanges(t, DiffPolicyV1(empty, closing, nil),
		"loosened /transfer_policy/routes/r: route added",
		"loosened /transfer_policy/routes/r/allow_close: false → true",
		"loosened /transfer_policy/routes/r/assets: added algo",
		"loosened /transfer_policy/routes/r/destinations: added *",
		"loosened /transfer_policy/routes/r/networks: added testnet",
		"loosened /transfer_policy/routes/r/sources: added *",
	)
}

// A set added for a route to use lists its members with the effect of adding
// them to what the route reaches, and a route term names an unchanged set's
// members.
func TestDiffPolicyUsedSetAddedAndRemoved(t *testing.T) {
	ops, other := v1Ops.String(), v1Other.String()
	before := mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{"address_sets":{"ops":[%q]},
		"transfer_policy":{"routes":[{"id":"r","networks":["testnet"],"sources":["@ops"],"assets":["algo"],"destinations":["*"],"allow_close":true}]}}`, ops))
	after := mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{"address_sets":{"ops":[%q],"spare":[%q]},"asset_sets":{"coins":{"testnet":["asa:7"]}},
		"transfer_policy":{"routes":[{"id":"r","networks":["testnet"],"sources":["@ops"],"assets":["algo"],"destinations":["*"],"allow_close":true},
		{"id":"s","networks":["testnet"],"sources":["@ops","@spare"],"assets":["@coins"],"destinations":["*"],"allow_close":true}]}}`, ops, other))
	assertChanges(t, DiffPolicyV1(before, after, nil),
		"changed /address_sets/spare: set added",
		"loosened /address_sets/spare: added "+other,
		"changed /asset_sets/coins: set added",
		"loosened /asset_sets/coins/testnet: added asa:7",
		"loosened /transfer_policy/routes/s: route added",
		"loosened /transfer_policy/routes/s/allow_close: false → true",
		"loosened /transfer_policy/routes/s/assets: added @coins (testnet: asa:7)",
		"loosened /transfer_policy/routes/s/destinations: added *",
		"loosened /transfer_policy/routes/s/networks: added testnet",
		"loosened /transfer_policy/routes/s/sources: added @ops ("+ops+")",
		"loosened /transfer_policy/routes/s/sources: added @spare ("+other+")",
	)
	assertChanges(t, DiffPolicyV1(after, before, nil),
		"changed /address_sets/spare: set removed",
		"tightened /address_sets/spare: removed "+other,
		"changed /asset_sets/coins: set removed",
		"tightened /asset_sets/coins/testnet: removed asa:7",
		"tightened /transfer_policy/routes/s: route removed",
		"tightened /transfer_policy/routes/s/allow_close: true → false",
		"tightened /transfer_policy/routes/s/assets: removed @coins (testnet: asa:7)",
		"tightened /transfer_policy/routes/s/destinations: removed *",
		"tightened /transfer_policy/routes/s/networks: removed testnet",
		"tightened /transfer_policy/routes/s/sources: removed @ops ("+ops+")",
		"tightened /transfer_policy/routes/s/sources: removed @spare ("+other+")",
	)
}

func TestDiffCosignerPolicyRekey(t *testing.T) {
	base := mustCosignerDoc(t, testWitnessKeyIDV1, "")
	withRekey := mustCosignerDoc(t, testWitnessKeyIDV1, fmt.Sprintf(`{"reject_close_remainder":true,"rekey_policy":{"allowed":[{"sender":%q,"targets":[%q]}]}}`, v1Ops.String(), v1Vendor.String()))
	assertChanges(t, DiffPolicyV1(base, withRekey, nil),
		"tightened /reject_close_remainder: false → true",
		"loosened /rekey_policy/allowed: added "+v1Ops.String()+" → "+v1Vendor.String(),
	)
	assertChanges(t, DiffPolicyV1(withRekey, base, nil),
		"loosened /reject_close_remainder: true → false",
		"tightened /rekey_policy/allowed: removed "+v1Ops.String()+" → "+v1Vendor.String(),
	)
	// A set a rekey rule uses loosens as it gains a member, and tightens as
	// it loses one.
	rule := func(members string) *PolicyV1 {
		return mustCosignerDoc(t, testWitnessKeyIDV1, fmt.Sprintf(`{"address_sets":{"exits":[%s]},"rekey_policy":{"allowed":[{"sender":"*","targets":["@exits"]}]}}`, members))
	}
	one, two := rule(fmt.Sprintf("%q", v1Ops.String())), rule(fmt.Sprintf("%q,%q", v1Ops.String(), v1Vendor.String()))
	assertChanges(t, DiffPolicyV1(one, two, nil), "loosened /address_sets/exits: added "+v1Vendor.String())
	assertChanges(t, DiffPolicyV1(two, one, nil), "tightened /address_sets/exits: removed "+v1Vendor.String())
	rejectAll := mustCosignerDoc(t, testWitnessKeyIDV1, `{"reject_rekey":true}`)
	assertChanges(t, DiffPolicyV1(base, rejectAll, nil), "tightened /reject_rekey: false → true")
}

func TestDiffAddressSetComparesCoverageAcrossForms(t *testing.T) {
	doc := func(set string) *PolicyV1 {
		return mustSignerDoc(t, DefaultKey, fmt.Sprintf(`{"address_sets":{"ops":%s},
			"transfer_policy":{"routes":[
			{"id":"r","networks":["*"],"sources":["@ops"],"assets":["algo"],"destinations":["*"]}]}}`, set))
	}
	a := v1Ops.String()
	perNetwork, flat := doc(fmt.Sprintf(`{"testnet":[%q]}`, a)), doc(fmt.Sprintf(`[%q]`, a))
	assertChanges(t, DiffPolicyV1(perNetwork, flat, nil), "loosened /address_sets/ops/(other networks): added "+a)
	assertChanges(t, DiffPolicyV1(flat, perNetwork, nil), "tightened /address_sets/ops/(other networks): removed "+a)
}

func TestDiffFeeCapTreatsZeroAsNoCap(t *testing.T) {
	capped := mustSignerDoc(t, DefaultKey, `{"max_fee_microalgos":"2000"}`)
	zero := mustSignerDoc(t, DefaultKey, `{"max_fee_microalgos":"0"}`)
	assertChanges(t, DiffPolicyV1(capped, zero, nil), "loosened /max_fee_microalgos: 0.002 ALGO → no cap")
	assertChanges(t, DiffPolicyV1(zero, capped, nil), "tightened /max_fee_microalgos: no cap → 0.002 ALGO")
}
