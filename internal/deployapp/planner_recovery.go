// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
)

// recoveredAccount is an account that can be rekeyed for recovery to a
// declared key, whose policy then governs it.
type recoveredAccount struct {
	// name is the account as the file names it, and selector its address.
	name, selector string
	network        string
	// assets are those the routes it spends by now name on network.
	assets []uint64
}

// noteRecovered keeps, for each declared key on r's list, the accounts that
// can be rekeyed to it. recoveryKeyWarnings tries them.
func (p *planner) noteRecovered(r recoveryRekey, name, account string, networks []string) {
	for _, key := range p.bundle.Keys {
		if selector, _ := p.plannedSelector(key.ID); !slices.Contains(r.list, selector) {
			continue
		}
		for _, network := range networks {
			p.recovered[key.ID] = append(p.recovered[key.ID], recoveredAccount{
				name: name, selector: account, network: network, assets: routedAssets(r.file.Document, network, account),
			})
		}
	}
}

// routedAssets are the assets, but for ALGO, that a document's routes for
// account name one by one on network.
func routedAssets(doc *policy.PolicyV1, network, account string) []uint64 {
	var assets []uint64
	for _, route := range doc.Routes {
		if !route.NetworkWildcard && !slices.Contains(route.Networks, network) {
			continue
		}
		if !slices.ContainsFunc(route.Sources, func(term string) bool { return termNames(doc, term, network, account) }) {
			continue
		}
		for _, name := range route.Assets {
			id, isASA := strings.CutPrefix(name, "asa:")
			if asset, err := strconv.ParseUint(id, 10, 64); isASA && err == nil && !slices.Contains(assets, asset) {
				assets = append(assets, asset)
			}
		}
	}
	return assets
}

// termNames reports that an address term of doc takes in account on network.
func termNames(doc *policy.PolicyV1, term, network, account string) bool {
	name, isSet := strings.CutPrefix(term, "@")
	if !isSet {
		return term == "*" || term == account
	}
	set := doc.AddressSets[name]
	is := func(member types.Address) bool { return member.String() == account }
	return slices.ContainsFunc(set.Flat, is) || slices.ContainsFunc(set.ByNetwork[network], is)
}

// recoveryKeyWarnings warns of each declared key that accounts recover to and
// whose policy, as the file has it, refuses to send what they hold to an
// address outside the file: an account rekeyed to a key is governed by that
// key's policy, so the recovery may change who signs and free nothing.
func (p *planner) recoveryKeyWarnings() {
	for _, id := range p.bundle.Order {
		var scratch Op
		if p.recovered[id] == nil || p.nodeBlocked(&scratch, id.Node) {
			continue
		}
		file, inherits := p.plannedPolicy(id)
		governs := id.String() + "'s policy"
		if inherits {
			governs = id.Node + "'s default policy, which " + id.String() + " follows,"
		}
		for _, shut := range p.shutRecoveries(id, file) {
			detail := fmt.Sprintf("%s governs %s once rekeyed to %s for recovery, and on %s it refuses, for each: %s. What is recovered can then leave only where that policy lets it, if anywhere. It may be meant: ask the person before changing anything",
				governs, strings.Join(shut.accounts, ", "), id.Ref(), strings.Join(shut.networks, ", "), shut.refused)
			if inherits {
				detail += fmt.Sprintf(", and to open it give %s a policy of its own, never a changed default, which every key that follows it would get", id)
			}
			p.warn("gen:"+id.String(), WarningRecoveryKeyShut, detail)
		}
	}
}

// shutRecovery is what a recovery key's policy refuses, the same for every
// account on every network it lists.
type shutRecovery struct {
	refused            string
	accounts, networks []string
}

func (p *planner) shutRecoveries(id deployment.KeyID, file *policyauthor.File) []shutRecovery {
	var found []shutRecovery
	for _, account := range p.recovered[id] {
		refused := p.refusedAfterRecovery(id, file, account)
		if refused == "" {
			continue
		}
		i := slices.IndexFunc(found, func(s shutRecovery) bool { return s.refused == refused && s.networks[0] == account.network })
		if i < 0 {
			found = append(found, shutRecovery{refused: refused, accounts: []string{account.name}, networks: []string{account.network}})
		} else if !slices.Contains(found[i].accounts, account.name) {
			found[i].accounts = append(found[i].accounts, account.name)
		}
	}
	var merged []shutRecovery
	for _, s := range found {
		i := slices.IndexFunc(merged, func(m shutRecovery) bool { return m.refused == s.refused && slices.Equal(m.accounts, s.accounts) })
		if i < 0 {
			merged = append(merged, s)
		} else {
			merged[i].networks = append(merged[i].networks, s.networks...)
		}
	}
	return merged
}

// refusedAfterRecovery says what id's policy refuses an account rekeyed to id,
// or nothing when ALGO and each of its assets can be sent to an address the
// file does not name. A refused rekey back to the account's own key shuts
// nothing in by itself, so it is said only beside a payment.
func (p *planner) refusedAfterRecovery(id deployment.KeyID, file *policyauthor.File, account recoveredAccount) string {
	var refused []string
	try := func(what string, txn policyauthor.TryTxn) {
		// At the lowest fee a network takes, as tryRecovery does.
		txn.Network, txn.Sender, txn.Fee = account.network, account.selector, 1000
		result, err := tryDocument(p.views[id.Node], file, txn)
		if err == nil && result.Outcome == policyeval.Reject {
			refused = append(refused, fmt.Sprintf("%s (rule %s)", what, rulesOf(result)))
		}
	}
	// No key has this name, so the address is none the file means.
	outside := p.bundle.Placeholder(deployment.KeyID{})
	try("to pay ALGO to an address the file does not name", policyauthor.TryTxn{Receiver: outside, Amount: 1})
	for _, asset := range account.assets {
		try(fmt.Sprintf("to send asset %d to one", asset), policyauthor.TryTxn{Receiver: outside, Amount: 1, Asset: asset})
	}
	if refused == nil {
		return ""
	}
	if own, _ := p.plannedSelector(id); own == account.selector {
		return strings.Join(refused, "; ")
	}
	_, holders := p.noRekeyTarget(account.selector)
	try("to rekey back to its own key", policyauthor.TryTxn{Receiver: account.selector, RekeyTo: account.selector,
		RekeyTargetHeld: slices.Contains(holders, id.Node) || slices.Contains(p.plannedRekeyList(id), account.selector)})
	return strings.Join(refused, "; ")
}
