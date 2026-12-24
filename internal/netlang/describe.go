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
	// HeldByCosigner is the cosigner's policy for the account, which the
	// cosigner's operator can change.
	HeldByCosigner Holder = "cosigner"
)

// Description is a network in words.
type Description struct {
	Network string `json:"network"`
	Signer  string `json:"signer"`
	// Cosigners are in the file's order.
	Cosigners []string `json:"cosigners,omitempty"`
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

const (
	// minFalconFee is the least a transaction by an account's Falcon program
	// costs, in microAlgos.
	minFalconFee = 2_000
	// cosignedFee is the most one costs alone that a cosigner signs too, and
	// cosignedRekeyFee where it signs only rekeys.
	cosignedFee      = 4_000
	cosignedRekeyFee = 3_100
)

// Describe says what the network means, from what its programs and policies
// will hold.
func (n *Network) Describe() Description {
	d := Description{Network: n.Name, Signer: n.Signer, Cosigners: n.Cosigners, Names: n.Names}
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
	var short, shortPayments, shortRekeys, capped []string
	for _, a := range n.Accounts {
		switch {
		case a.MaxFee == 0:
		case a.MaxFee < minFalconFee:
			short = append(short, a.Name)
		case a.CosignedPayments && a.MaxFee < cosignedFee:
			shortPayments = append(shortPayments, a.Name)
		case !a.CosignedPayments && a.CosignedRekeys && a.MaxFee < cosignedRekeyFee:
			shortRekeys = append(shortRekeys, a.Name)
		}
		if len(a.Caps) > 0 {
			capped = append(capped, a.Name)
		}
	}
	if len(short) > 0 {
		d.Notes = append(d.Notes, fmt.Sprintf("The fee limit of %s is too low to pay for a transaction, which costs %s ALGO or more with a Falcon key. An account under it can move only in a group that another account pays for.", and(short), asaset.FormatUnits(minFalconFee, 6)))
	}
	if len(shortPayments) > 0 {
		d.Notes = append(d.Notes, fmt.Sprintf("The fee limit of %s may be too low: a transaction that a cosigner signs too can cost %s ALGO.", and(shortPayments), asaset.FormatUnits(cosignedFee, 6)))
	}
	if len(shortRekeys) > 0 {
		d.Notes = append(d.Notes, fmt.Sprintf("The fee limit of %s may be too low for a rekey: one that a cosigner signs too can cost %s ALGO.", and(shortRekeys), asaset.FormatUnits(cosignedRekeyFee, 6)))
	}
	for _, cosigner := range n.Cosigners {
		stuck, confined := n.dependOn(cosigner)
		if len(stuck) > 0 {
			d.Notes = append(d.Notes, fmt.Sprintf("Without %s, nothing can leave %s. If its keys are lost, so is what is there: have its operator back it up before you fund the account.", cosigner, and(stuck)))
		}
		if len(confined) > 0 {
			d.Notes = append(d.Notes, fmt.Sprintf("Without %s, nobody can rekey %s. If its keys are lost, what is there can go only where these payments go: have its operator back it up before you fund the account.", cosigner, and(confined)))
		}
	}
	if slices.ContainsFunc(n.Accounts, func(a *Account) bool { return a.Kind.ruled() }) {
		amounts := "No amount is limited."
		if len(capped) > 0 {
			amounts = fmt.Sprintf("Only a payment of %s has a limit on its amount, and only of the assets named with it. Several payments can add up to more.", and(capped))
		}
		d.Notes = append(d.Notes, amounts+" A payment these rules allow still meets the signer's approval, as its operator set it.")
	}
	return d
}

// dependOn are the accounts that no key can rekey without cosigner: those that
// can move nothing at all without it, and those that can still make payments.
func (n *Network) dependOn(cosigner string) (stuck, confined []string) {
	for _, a := range n.Accounts {
		switch {
		case a.Cosigner != cosigner:
		case a.CosignedPayments && a.rekeyRule && len(a.RekeyTo) == 0:
			stuck = append(stuck, a.Name)
		case a.CosignedRekeys && !a.CosignedPayments:
			confined = append(confined, a.Name)
		}
	}
	return stuck, confined
}

// Since is what d says that earlier did not: accounts with their new rules, new
// names and new notes.
func (d Description) Since(earlier Description) Description {
	fresh := Description{Network: d.Network, Signer: d.Signer, Cosigners: d.Cosigners}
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
	if a.CosignedPayments {
		what := "every payment"
		if len(a.OptIn) > 0 {
			what = "every payment and opt-in"
		}
		add(HeldByProgram, "needs %s to sign %s too", a.Cosigner, what)
	}
	for _, limit := range a.Caps {
		add(HeldByCosigner, "%s signs no payment over %s %s", a.Cosigner, limit.Text, limit.Asset)
	}

	switch {
	case a.CosignedRekeys:
		add(HeldByProgram, "may be rekeyed to any address, if %s signs the rekey too", a.Cosigner)
		to := "no rekey"
		if len(a.Exits) > 0 {
			to = "a rekey only to " + partyNames(a.Exits)
		}
		add(HeldByCosigner, "%s signs %s", a.Cosigner, to)
	case len(a.RekeyTo) > 0:
		alone := ""
		if a.Cosigner != "" {
			alone = ", which needs no signature of " + a.Cosigner
		}
		add(HeldByProgram, "may be rekeyed only to %s%s", partyNames(a.RekeyTo), alone)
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
