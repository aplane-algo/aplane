// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/asaset"
)

// Rule is one thing true of an account, and what holds it.
type Rule struct {
	Text string `json:"text"`
	// HeldBy is what enforces it, or empty for what is no limit.
	HeldBy Holder `json:"held_by,omitempty"`
}

// Holder is what enforces a rule.
type Holder string

const (
	// HeldByProgram is the account's program: every node of the network
	// enforces it, and nobody can change it.
	HeldByProgram Holder = "program"
	// HeldByPolicy is the signer's policy for the account, which its operator
	// can change.
	HeldByPolicy Holder = "policy"
)

// Description is a network in words.
type Description struct {
	Network string `json:"network"`
	Signer  string `json:"signer"`
	// Accounts are in the file's order.
	Accounts []AccountDescription `json:"accounts"`
	// Names are the apshell aliases and sets the file uses.
	Names []ResolvedName `json:"names,omitempty"`
	// Notes are what is true of the network as a whole.
	Notes []string `json:"notes,omitempty"`
}

// AccountDescription is what an account may do.
type AccountDescription struct {
	Name  string `json:"name"`
	Kind  Kind   `json:"kind"`
	Rules []Rule `json:"rules"`
}

// minFalconFee is the least a transaction by an account's Falcon program costs,
// in microAlgos.
const minFalconFee = 2_000

// Describe says what the network means, from what its programs and policies
// will hold.
func (n *Network) Describe() Description {
	d := Description{Network: n.Name, Signer: n.Signer, Names: n.Names}
	var anchors []string
	for _, a := range n.Accounts {
		d.Accounts = append(d.Accounts, AccountDescription{Name: a.Name, Kind: a.Kind, Rules: n.rules(a)})
		if a.Kind == KindAnchor {
			anchors = append(anchors, a.Name)
		}
	}
	if len(anchors) > 0 {
		d.Notes = append(d.Notes, fmt.Sprintf("The rules of %s are not in force until each is rekeyed to its guard. Until then its own key can do anything the signer's default policy lets it.", and(anchors)))
	}
	var short []string
	for _, a := range n.Accounts {
		if a.MaxFee > 0 && a.MaxFee < minFalconFee {
			short = append(short, a.Name)
		}
	}
	if len(short) > 0 {
		d.Notes = append(d.Notes, fmt.Sprintf("The fee limit of %s is too low to pay for a transaction, which costs %s ALGO or more with a Falcon key. An account under it can move only in a group that another account pays for.", and(short), asaset.FormatUnits(minFalconFee, 6)))
	}
	if slices.ContainsFunc(n.Accounts, func(a *Account) bool { return a.Kind.ruled() }) {
		d.Notes = append(d.Notes, "No amount is limited. A payment these rules allow still meets the signer's approval, as its operator set it.")
	}
	return d
}

// Since is what d says that earlier did not: accounts with their new rules, new
// names and new notes.
func (d Description) Since(earlier Description) Description {
	fresh := Description{Network: d.Network, Signer: d.Signer}
	for _, account := range d.Accounts {
		i := slices.IndexFunc(earlier.Accounts, func(a AccountDescription) bool { return a.Name == account.Name })
		if i >= 0 {
			account.Rules = slices.DeleteFunc(slices.Clone(account.Rules), func(r Rule) bool { return slices.Contains(earlier.Accounts[i].Rules, r) })
		}
		if len(account.Rules) > 0 {
			fresh.Accounts = append(fresh.Accounts, account)
		}
	}
	for _, name := range d.Names {
		if !slices.ContainsFunc(earlier.Names, func(n ResolvedName) bool { return n.Name == name.Name }) {
			fresh.Names = append(fresh.Names, name)
		}
	}
	for _, note := range d.Notes {
		if !slices.Contains(earlier.Notes, note) {
			fresh.Notes = append(fresh.Notes, note)
		}
	}
	return fresh
}

func (n *Network) rules(a *Account) []Rule {
	var rules []Rule
	if a.Kind.ruled() {
		rules = a.limits()
	} else {
		signer := n.Signer
		if signer == "" {
			signer = "the signer"
		}
		rules = []Rule{{Text: fmt.Sprintf("follows %s's default policy: each transaction is as its operator decides", signer)}}
	}
	if len(a.Recovers) > 0 {
		rules = append(rules, Rule{Text: and(a.Recovers) + " may be rekeyed to it, and then follow its rules, not their own"})
	}
	return rules
}

// limits are the rules of an account the file's own rules limit, those the file
// has so far.
func (a *Account) limits() []Rule {
	var rules []Rule
	add := func(by Holder, format string, args ...any) {
		rules = append(rules, Rule{Text: fmt.Sprintf(format, args...), HeldBy: by})
	}
	if len(a.Sends) > 0 {
		pays := "anyone"
		if to, anyone := a.recipients(); !anyone {
			pays = "only " + partyNames(to)
		}
		add(HeldByProgram, "may pay %s", pays)
	}

	alone := ""
	if len(a.Sends) == 1 {
		alone = ", and nothing else"
	}
	for _, send := range a.Sends {
		to := "anyone"
		if len(send.To) > 0 {
			to = partyNames(send.To)
		}
		add(HeldByPolicy, "sends %s to %s%s", assetNames(send.Assets), to, alone)
	}
	if len(a.Sends) > 1 {
		add(HeldByPolicy, "sends nothing else")
	}
	if len(a.OptIn) > 0 {
		add(HeldByPolicy, "may opt in to %s only", assetNames(a.OptIn))
	}

	switch {
	case len(a.RekeyTo) > 0:
		add(HeldByProgram, "may be rekeyed only to %s", partyNames(a.RekeyTo))
	case a.rekeyRule:
		add(HeldByProgram, "may never be rekeyed")
	}
	if a.MaxFee > 0 {
		add(HeldByProgram, "pays at most %s ALGO in fees on a transaction", asaset.FormatUnits(a.MaxFee, 6))
	}
	add(HeldByProgram, "makes no close-out, clawback or other type of transaction")
	return rules
}

// partyNames writes parties by account, by alias or set, or by address.
func partyNames(parties []Party) string {
	var names []string
	for _, party := range parties {
		name := party.Account + party.Name
		if name == "" {
			name = party.Address
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return and(names)
}

func assetNames(assets []Asset) string {
	names := make([]string, len(assets))
	for i, asset := range assets {
		names[i] = asset.String()
	}
	return and(names)
}

func and(names []string) string {
	if last := len(names) - 1; last > 0 {
		return strings.Join(names[:last], ", ") + " and " + names[last]
	}
	return strings.Join(names, "")
}
