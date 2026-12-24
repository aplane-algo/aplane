// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"cmp"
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
		for _, asset := range assets {
			line("  - {node: %q, network: %q, asset_id: %d}", n.node, n.Name, asset.ID)
		}
	}
	if slices.ContainsFunc(n.Accounts, func(a *Account) bool { return a.Kind == KindAnchor }) {
		line("rekeys:")
		for _, a := range n.Accounts {
			if a.Kind == KindAnchor {
				line("  - {network: %q, account: %q, to: %q}", n.Name, n.ref(a.Name), n.ref(a.Guard()))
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

// assets are the ASAs the accounts use, by ID.
func (n *Network) assets() []Asset {
	var out []Asset
	for _, a := range n.Accounts {
		for _, asset := range a.OptIn {
			if !slices.ContainsFunc(out, func(x Asset) bool { return x.ID == asset.ID }) {
				out = append(out, asset)
			}
		}
	}
	slices.SortFunc(out, func(x, y Asset) int { return cmp.Compare(x.ID, y.ID) })
	return out
}

// sends reports whether the account may send ALGO, and whether an ASA.
func (a *Account) sends() (algo, asa bool) {
	for _, send := range a.Sends {
		for _, asset := range send.Assets {
			algo, asa = algo || asset.ID == 0, asa || asset.ID != 0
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
		routes = append(routes, n.rekeyRoute(a))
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
		routes = append(routes, n.rekeyRoute(a))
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
		limits := map[string]map[string]string{}
		for _, limit := range a.Caps {
			limits[limit.Asset.policyName()] = map[string]string{"reject_above": strconv.FormatUint(limit.Units, 10)}
		}
		d.Limits = map[string]map[string]map[string]string{n.Name: limits}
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
		routes = append(routes, n.route(a, fmt.Sprintf("send-%d", i+1), send.Assets, to))
	}
	if len(a.OptIn) > 0 {
		routes = append(routes, n.route(a, "opt-in", a.OptIn, []string{"self"}))
	}
	return routes
}

// rekeyRoute lets a be rekeyed: a rekey is a payment of 0 ALGO from the account
// to itself.
func (n *Network) rekeyRoute(a *Account) policyRoute {
	return n.route(a, "rekey", []Asset{{Name: "algo"}}, []string{"self"})
}

func (n *Network) route(a *Account, id string, assets []Asset, to []string) policyRoute {
	names := make([]string, len(assets))
	for i, asset := range assets {
		names[i] = asset.policyName()
	}
	return policyRoute{ID: id, Networks: []string{n.Name}, Sources: n.governed(a), Assets: names, Destinations: to}
}

// policyName is the asset as a policy names it.
func (a Asset) policyName() string {
	if a.ID == 0 {
		return "algo"
	}
	return fmt.Sprintf("asa:%d", a.ID)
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
