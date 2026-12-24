package apdeployapp

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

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
	// assets are those the policy it spends under now names on network.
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
				name: name, selector: account, network: network, assets: routedAssets(r.file.Document, network),
			})
		}
	}
}

// routedAssets are the assets, but for ALGO, that a document's routes name one
// by one on network.
func routedAssets(doc *policy.PolicyV1, network string) []uint64 {
	var assets []uint64
	for _, route := range doc.Routes {
		if !route.NetworkWildcard && !slices.Contains(route.Networks, network) {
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

// recoveryKeyWarnings warns of each declared key that accounts recover to and
// whose policy, as the file has it, keeps what they hold from leaving: an
// account rekeyed to a key is governed by that key's policy, so the recovery
// would change who signs and free nothing.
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
		for _, shut := range p.shutRecoveries(id.Node, file, p.recovered[id]) {
			detail := fmt.Sprintf("%s governs %s once rekeyed to %s for recovery, and on %s it refuses, for each: %s. What is recovered would stay shut in. It may be meant: ask the person before changing anything",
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

func (p *planner) shutRecoveries(node string, file *policyauthor.File, recovered []recoveredAccount) []shutRecovery {
	var found []shutRecovery
	for _, account := range recovered {
		refused := p.refusedAfterRecovery(node, file, account)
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

// refusedAfterRecovery says what a recovery key's policy refuses an account
// rekeyed to it, or nothing when ALGO and each of its assets can be sent to an
// address the file does not name. A refused rekey back to the account's own
// key shuts nothing in by itself, so it is said only beside a payment.
func (p *planner) refusedAfterRecovery(node string, file *policyauthor.File, account recoveredAccount) string {
	var refused []string
	try := func(what string, txn policyauthor.TryTxn) {
		// At the lowest fee a network takes, as tryRecovery does.
		txn.Network, txn.Sender, txn.Fee = account.network, account.selector, 1000
		result, err := tryDocument(p.views[node], file, txn)
		if err == nil && result.Outcome == policyeval.Reject {
			refused = append(refused, fmt.Sprintf("%s (rule %s)", what, ruleOf(result)))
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
	_, holders := p.noRekeyTarget(account.selector)
	try("to rekey back to its own key", policyauthor.TryTxn{Receiver: account.selector, RekeyTo: account.selector, RekeyTargetHeld: slices.Contains(holders, node)})
	return strings.Join(refused, "; ")
}
