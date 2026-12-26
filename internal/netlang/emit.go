// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// DeploymentFile is the name of the deployment file Files gives.
const DeploymentFile = "deployment.yaml"

// Files are the network as a deployment file, DeploymentFile, and the policy
// files it names, by path relative to it.
func (n *Network) Files() map[string][]byte {
	files := map[string][]byte{}
	var d strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&d, format+"\n", args...) }
	line("schema: aplane.deployment.v1")
	line("nodes:")
	line("  %q: {endpoint: %q, role: signer}", n.node, n.Signer)
	for _, cosigner := range n.Cosigners {
		line("  %q: {endpoint: %q, role: cosigner}", n.cosignerNodes[cosigner], cosigner)
	}
	line("keys:")
	for _, a := range n.Accounts {
		switch a.Kind {
		case KindEd25519Unrestricted, KindAnchor:
			line("  %q: {key_type: native.ed25519, policy: inherit}", n.Key(a.Name))
		case KindFalconUnrestricted:
			line("  %q: {key_type: native.falcon1024, policy: inherit}", n.Key(a.Name))
		}
	}
	for _, a := range n.cosigned() {
		path := "policies/cosigner/" + a.Name + ".json"
		files[path] = n.cosignerPolicy(a)
		line("  %q: {key_type: aplane.witness-falcon1024.v1, policy: %s}", n.witness(a), path)
	}
	for _, a := range n.Accounts {
		if !a.Kind.ruled() {
			continue
		}
		label := a.signingLabel()
		path := "policies/" + label + ".json"
		files[path] = n.policy(a)
		line("  %q:", n.Key(label))
		line("    key_type: aplane.falcon1024.v1")
		line("    parameters:")
		line("      spend_effects: %q", strings.Join(a.spendEffects(), ","))
		if to, anyone := a.recipients(); anyone {
			line("      recipient_scope: any")
		} else {
			line("      recipients: %s", n.list(to))
		}
		switch {
		case a.CosignedRekeys:
			line("      rekey_authority: spending_key")
		case len(a.RekeyTo) > 0:
			line("      rekey_authority: only_these")
			line("      rekey_to: %s", n.list(a.RekeyTo))
		default:
			line("      rekey_authority: refused")
		}
		if a.Cosigner != "" {
			line("      cosigner: %q", "@"+n.witness(a))
			if !a.CosignedPayments {
				line("      cosigner_scope: rekey_only")
			}
		}
		line("      max_fee: \"%d\"", a.MaxFee)
		line("    policy: %s", path)
	}
	if cosigned := n.cosigned(); len(cosigned) > 0 {
		line("references:")
		for _, a := range cosigned {
			line("  - {node: %q, name: %q, witness: %q}", n.node, n.witnessLabel(a), "@"+n.witness(a))
		}
	}
	if assets := n.assets(); len(assets) > 0 {
		line("assets:")
		for _, network := range n.Networks {
			for _, id := range idsOn(assets, network) {
				line("  - {node: %q, network: %q, asset_id: %d}", n.node, network, id)
			}
		}
	}
	if slices.ContainsFunc(n.Accounts, func(a *Account) bool { return a.Kind == KindAnchor }) {
		line("rekeys:")
		for _, network := range n.Networks {
			for _, a := range n.Accounts {
				if a.Kind == KindAnchor {
					line("  - {network: %q, account: %q, to: %q}", network, n.ref(a.Name), n.ref(a.Guard()))
				}
			}
		}
	}
	files[DeploymentFile] = []byte(d.String())
	return files
}

// signingLabel is the label of the key whose program and policy hold the
// account's rules: its guard's, or its own.
func (a *Account) signingLabel() string {
	if guard := a.Guard(); guard != "" {
		return guard
	}
	return a.Name
}

// Key names the key labelled label in the deployment file.
func (n *Network) Key(label string) string { return n.node + "." + label }

// ref refers to that key.
func (n *Network) ref(label string) string { return "@" + n.Key(label) }

// cosigned are the accounts whose programs ask for a cosigner.
func (n *Network) cosigned() []*Account {
	var out []*Account
	for _, a := range n.Accounts {
		if a.Cosigner != "" {
			out = append(out, a)
		}
	}
	return out
}

// witness names the key a's cosigner signs for it with, in the deployment.
func (n *Network) witness(a *Account) string {
	return n.cosignerNodes[a.Cosigner] + "." + n.witnessLabel(a)
}

// party is a party as a deployment's files write it.
func (n *Network) party(p Party) string {
	if p.Account != "" {
		return n.ref(p.Account)
	}
	return p.Address
}

func (n *Network) list(parties []Party) string {
	items := n.parties(parties)
	for i, item := range items {
		items[i] = strconv.Quote(item)
	}
	return "[" + strings.Join(items, ", ") + "]"
}

// assets are the ASAs the accounts use.
func (n *Network) assets() []Asset {
	var out []Asset
	for _, a := range n.Accounts {
		out = append(out, a.OptIn...)
	}
	return out
}

// idsOn are the IDs assets have on network, each once, in order.
func idsOn(assets []Asset, network string) []uint64 {
	var ids []uint64
	for _, asset := range assets {
		if id, ok := asset.IDs[network]; ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// sends reports whether the account may send ALGO, and whether an ASA.
func (a *Account) sends() (algo, asa bool) {
	for _, send := range a.Sends {
		for _, asset := range send.Assets {
			algo, asa = algo || asset.isAlgo(), asa || !asset.isAlgo()
		}
	}
	return algo, asa
}

func (a *Account) spendEffects() []string {
	var effects []string
	algo, asa := a.sends()
	if algo {
		effects = append(effects, "pay")
	}
	if asa {
		effects = append(effects, "axfer")
	}
	if len(a.OptIn) > 0 {
		effects = append(effects, "asset_opt_in")
	}
	return effects
}

// The signer policy of a limited account, in the order its fields are read.
type policyDocument struct {
	Format                      string            `json:"format"`
	Role                        string            `json:"role"`
	Key                         string            `json:"key"`
	Rekeys                      string            `json:"rekeys"`
	RejectCloseRemainder        bool              `json:"reject_close_remainder"`
	RejectAssetClose            bool              `json:"reject_asset_close"`
	RejectClawback              bool              `json:"reject_clawback"`
	AlwaysReviewWarnings        bool              `json:"always_review_warnings"`
	AutoApproveSelfNoopTransfer bool              `json:"auto_approve_self_noop_transfer"`
	MaxFeeMicroAlgos            string            `json:"max_fee_microalgos"`
	TransactionTypes            map[string]string `json:"transaction_types"`
	TransferPolicy              transferPolicy    `json:"transfer_policy"`
}

// The cosigner's policy for the key it signs for one account with.
type cosignerDocument struct {
	Format               string                                  `json:"format"`
	Role                 string                                  `json:"role"`
	Key                  string                                  `json:"key"`
	RejectCloseRemainder bool                                    `json:"reject_close_remainder"`
	RejectAssetClose     bool                                    `json:"reject_asset_close"`
	RejectClawback       bool                                    `json:"reject_clawback"`
	RejectRekey          bool                                    `json:"reject_rekey"`
	RekeyPolicy          *rekeyPolicy                            `json:"rekey_policy,omitempty"`
	MaxFeeMicroAlgos     string                                  `json:"max_fee_microalgos"`
	TransactionTypes     map[string]string                       `json:"transaction_types"`
	Limits               map[string]map[string]map[string]string `json:"limits,omitempty"`
	TransferPolicy       transferPolicy                          `json:"transfer_policy"`
}

type rekeyPolicy struct {
	Allowed []rekeyEdge `json:"allowed"`
}

type rekeyEdge struct {
	Sender  string   `json:"sender"`
	Targets []string `json:"targets"`
}

type transferPolicy struct {
	OnNoRoute         string        `json:"on_no_route,omitempty"`
	CloseOnNoRoute    string        `json:"close_on_no_route,omitempty"`
	ClawbackOnNoRoute string        `json:"clawback_on_no_route,omitempty"`
	Routes            []policyRoute `json:"routes"`
}

type policyRoute struct {
	ID           string   `json:"id"`
	Networks     []string `json:"networks"`
	Sources      []string `json:"sources"`
	Assets       []string `json:"assets"`
	Destinations []string `json:"destinations"`
}

// policy is the account's policy document, which governs the key that signs
// for it. Its program holds the recipients, the rekeys and the fee as well; only
// the policy keeps each asset to the recipients named with it.
func (n *Network) policy(a *Account) []byte {
	routes := n.payments(a)
	rekeys := "reject_all_rekeys"
	switch {
	case a.CosignedRekeys:
		// Its cosigner decides, and most targets are no key of this signer.
		rekeys = "allow_rekeys"
	case len(a.RekeyTo) > 0:
		rekeys = "reject_foreign_rekey"
	}
	if a.CosignedRekeys || len(a.RekeyTo) > 0 {
		routes = append(routes, n.rekeyRoutes(a)...)
	}
	return document(policyDocument{
		Format: "aplane.policy.v1", Role: "signer", Key: n.ref(a.signingLabel()),
		Rekeys:               rekeys,
		RejectCloseRemainder: true, RejectAssetClose: true, RejectClawback: true,
		AlwaysReviewWarnings: true,
		MaxFeeMicroAlgos:     strconv.FormatUint(a.MaxFee, 10),
		TransactionTypes:     transactionTypes(routes),
		TransferPolicy:       transferPolicy{OnNoRoute: "reject", CloseOnNoRoute: "reject", ClawbackOnNoRoute: "reject", Routes: routes},
	})
}

// cosignerPolicy is the policy document of the key the cosigner signs for a
// with. It allows what a's program asks that signature for, and nothing else.
func (n *Network) cosignerPolicy(a *Account) []byte {
	var routes []policyRoute
	if a.CosignedPayments {
		routes = n.payments(a)
	}
	if a.CosignedRekeys {
		routes = append(routes, n.rekeyRoutes(a)...)
	}
	d := cosignerDocument{
		Format: "aplane.policy.v1", Role: "cosigner", Key: "@" + n.witness(a),
		RejectCloseRemainder: true, RejectAssetClose: true, RejectClawback: true,
		RejectRekey:      len(a.Exits) == 0,
		MaxFeeMicroAlgos: strconv.FormatUint(a.MaxFee, 10),
		TransactionTypes: transactionTypes(routes),
		TransferPolicy:   transferPolicy{Routes: routes},
	}
	if len(a.Exits) > 0 {
		d.RekeyPolicy = &rekeyPolicy{}
		for _, sender := range n.governed(a) {
			d.RekeyPolicy.Allowed = append(d.RekeyPolicy.Allowed, rekeyEdge{Sender: sender, Targets: n.parties(a.Exits)})
		}
	}
	if len(a.Caps) > 0 {
		d.Limits = map[string]map[string]map[string]string{}
		for _, limit := range a.Caps {
			for network, units := range limit.Units {
				if d.Limits[network] == nil {
					d.Limits[network] = map[string]map[string]string{}
				}
				name, _ := limit.Asset.policyName(network)
				d.Limits[network][name] = map[string]string{"reject_above": strconv.FormatUint(units, 10)}
			}
		}
	}
	return document(d)
}

// governed are the accounts a's policies are for: a, and those rekeyed to it,
// which follow its rules then.
func (n *Network) governed(a *Account) []string {
	accounts := []string{n.ref(a.Name)}
	for _, name := range a.Recovers {
		accounts = append(accounts, n.ref(name))
	}
	return accounts
}

// payments are the routes of what a may send and opt in to.
func (n *Network) payments(a *Account) []policyRoute {
	var routes []policyRoute
	for i, send := range a.Sends {
		to := []string{"*"}
		if len(send.To) > 0 {
			to = n.parties(send.To)
		}
		routes = append(routes, n.routes(a, fmt.Sprintf("send-%d", i+1), send.Networks, send.Assets, to)...)
	}
	return append(routes, n.routes(a, "opt-in", n.Networks, a.OptIn, []string{"self"})...)
}

// rekeyRoutes let a be rekeyed: a rekey is a payment of 0 ALGO from the account
// to itself.
func (n *Network) rekeyRoutes(a *Account) []policyRoute {
	return n.routes(a, "rekey", n.Networks, []Asset{{Name: "algo"}}, []string{"self"})
}

// routes let a send assets to to on networks: one route for all the networks on
// which a policy names the assets alike.
func (n *Network) routes(a *Account, id string, networks []string, assets []Asset, to []string) []policyRoute {
	var routes []policyRoute
	for _, network := range networks {
		var names []string
		for _, asset := range assets {
			if name, ok := asset.policyName(network); ok {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			continue
		}
		if i := slices.IndexFunc(routes, func(r policyRoute) bool { return slices.Equal(r.Assets, names) }); i >= 0 {
			routes[i].Networks = append(routes[i].Networks, network)
			continue
		}
		routes = append(routes, policyRoute{ID: id, Networks: []string{network}, Sources: n.governed(a), Assets: names, Destinations: to})
	}
	if len(routes) > 1 {
		for i := range routes {
			routes[i].ID += "-" + routes[i].Networks[0]
		}
	}
	return routes
}

// policyName is the asset as a policy names it on network, if it has it.
func (a Asset) policyName(network string) (string, bool) {
	if a.isAlgo() {
		return "algo", true
	}
	id, ok := a.IDs[network]
	return fmt.Sprintf("asa:%d", id), ok
}

func (n *Network) parties(parties []Party) []string {
	names := make([]string, len(parties))
	for i, party := range parties {
		names[i] = n.party(party)
	}
	return names
}

// transactionTypes allows the types that routes are for, and no other.
func transactionTypes(routes []policyRoute) map[string]string {
	types := map[string]string{"*": "reject"}
	for _, route := range routes {
		for _, asset := range route.Assets {
			if asset == "algo" {
				types["pay"] = "allow"
			} else {
				types["axfer"] = "allow"
			}
		}
	}
	return types
}

func document(d any) []byte {
	// Strings and booleans always marshal.
	data, _ := json.MarshalIndent(d, "", "  ")
	return append(data, '\n')
}
