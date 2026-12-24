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
	line("keys:")
	for _, a := range n.Accounts {
		switch a.Kind {
		case KindEd25519Unrestricted, KindAnchor:
			line("  %q: {key_type: native.ed25519, policy: inherit}", n.Key(a.Name))
		case KindFalconUnrestricted:
			line("  %q: {key_type: native.falcon1024, policy: inherit}", n.Key(a.Name))
		}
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
		if len(a.RekeyTo) == 0 {
			line("      rekey_authority: refused")
		} else {
			line("      rekey_authority: only_these")
			line("      rekey_to: %s", n.list(a.RekeyTo))
		}
		line("      max_fee: \"%d\"", a.MaxFee)
		line("    policy: %s", path)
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

// party is a party as a deployment's files write it.
func (n *Network) party(p Party) string {
	if p.Account != "" {
		return n.ref(p.Account)
	}
	return p.Address
}

func (n *Network) list(parties []Party) string {
	items := make([]string, len(parties))
	for i, party := range parties {
		items[i] = strconv.Quote(n.party(party))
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

type transferPolicy struct {
	OnNoRoute         string        `json:"on_no_route"`
	CloseOnNoRoute    string        `json:"close_on_no_route"`
	ClawbackOnNoRoute string        `json:"clawback_on_no_route"`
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
	document := policyDocument{
		Format: "aplane.policy.v1", Role: "signer", Key: n.ref(a.signingLabel()),
		Rekeys:               "reject_foreign_rekey",
		RejectCloseRemainder: true, RejectAssetClose: true, RejectClawback: true,
		AlwaysReviewWarnings: true,
		MaxFeeMicroAlgos:     strconv.FormatUint(a.MaxFee, 10),
		TransactionTypes:     map[string]string{"*": "reject"},
		TransferPolicy:       transferPolicy{OnNoRoute: "reject", CloseOnNoRoute: "reject", ClawbackOnNoRoute: "reject"},
	}
	// The policy also governs the accounts rekeyed to this one, which follow
	// its rules then.
	sources := []string{n.ref(a.Name)}
	for _, name := range a.Recovers {
		sources = append(sources, n.ref(name))
	}
	route := func(id string, assets []Asset, to []string) {
		names := make([]string, len(assets))
		for i, asset := range assets {
			names[i] = "algo"
			if asset.ID != 0 {
				names[i] = fmt.Sprintf("asa:%d", asset.ID)
			}
		}
		document.TransferPolicy.Routes = append(document.TransferPolicy.Routes, policyRoute{
			ID: id, Networks: []string{n.Name}, Sources: sources, Assets: names, Destinations: to,
		})
	}
	for i, send := range a.Sends {
		to := []string{"*"}
		if len(send.To) > 0 {
			to = to[:0]
			for _, party := range send.To {
				to = append(to, n.party(party))
			}
		}
		route(fmt.Sprintf("send-%d", i+1), send.Assets, to)
	}
	if len(a.OptIn) > 0 {
		route("opt-in", a.OptIn, []string{"self"})
		document.TransactionTypes["axfer"] = "allow"
	}
	algo, _ := a.sends()
	if len(a.RekeyTo) == 0 {
		document.Rekeys = "reject_all_rekeys"
	} else {
		// A rekey is a payment of 0 ALGO from the account to itself.
		route("rekey", []Asset{{Name: "algo"}}, []string{"self"})
	}
	if algo || len(a.RekeyTo) > 0 {
		document.TransactionTypes["pay"] = "allow"
	}
	// Strings and booleans always marshal.
	data, _ := json.MarshalIndent(document, "", "  ")
	return append(data, '\n')
}
