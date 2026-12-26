// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/keylabel"
)

// Asset is ALGO, or an ASA, whose ID is another on each network.
type Asset struct {
	// Name is how the file names it.
	Name string
	// IDs are an ASA's IDs by network, and nil for ALGO.
	IDs map[string]uint64
}

func (a Asset) isAlgo() bool { return a.IDs == nil }

// sameOn reports whether a and other are one asset on network.
func (a Asset) sameOn(other Asset, network string) bool {
	if a.isAlgo() || other.isAlgo() {
		return a.isAlgo() && other.isAlgo()
	}
	id, ok := a.IDs[network]
	otherID, otherOK := other.IDs[network]
	return ok && otherOK && id == otherID
}

// addAsset adds the ASA asset to assets, on the networks where they lack it.
func addAsset(assets []Asset, asset Asset) []Asset {
	asset.IDs = maps.Clone(asset.IDs)
	maps.DeleteFunc(asset.IDs, func(network string, id uint64) bool {
		return slices.ContainsFunc(assets, func(x Asset) bool { return x.IDs[network] == id })
	})
	if len(asset.IDs) == 0 {
		return assets
	}
	if i := slices.IndexFunc(assets, func(x Asset) bool { return x.Name == asset.Name }); i >= 0 {
		maps.Copy(assets[i].IDs, asset.IDs)
		return assets
	}
	return append(assets, asset)
}

func (a Asset) String() string { return a.text(len(a.IDs) > 1) }

// text is the asset with its ID, or with its ID on each network it has.
func (a Asset) text(byNetwork bool) string {
	var ids []string
	for _, network := range slices.Sorted(maps.Keys(a.IDs)) {
		id := strconv.FormatUint(a.IDs[network], 10)
		if id == a.Name {
			id = ""
		}
		if byNetwork {
			id = strings.TrimSpace(id + " on " + network)
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return a.Name
	}
	return fmt.Sprintf("%s (%s)", a.Name, strings.Join(ids, ", "))
}

// Names looks up what a file names outside itself: apshell's aliases, sets,
// assets and networks.
type Names interface {
	// Networks returns every network the client uses.
	Networks() []string
	// CheckNetwork refuses a network the client does not know.
	CheckNetwork(network string) error
	// Alias returns the address alias name stands for.
	Alias(name string) (address string, ok bool)
	// Set returns the addresses in set name, which is given without its '@'.
	Set(name string) ([]string, error)
	// Asset returns the ID of an ASA by its ID, name or unit name.
	Asset(ref, network string) (uint64, error)
	// Decimals returns how many decimals an amount of ASA id has.
	Decimals(id uint64, network string) (int, error)
}

// Party is an account a rule names.
type Party struct {
	// Account is its name when the file declares it. Address is empty then:
	// its key may not exist yet.
	Account string
	Address string
	// Name is the alias or @set that gave the address, if one did.
	Name string
}

// same reports whether p and other are one account, however named.
func (p Party) same(other Party) bool {
	return p.Account == other.Account && p.Address == other.Address
}

// Send is one thing an account may send.
type Send struct {
	Assets []Asset
	// To is who receives it, in the file's order, or empty for anyone.
	To []Party
	// Networks are those it may send it on, in the file's order.
	Networks []string
}

// Cap is the most of an asset a cosigner signs for in one payment.
type Cap struct {
	Asset Asset
	// Text is the amount as the file gives it, and Units in the asset's base
	// units on each network the limit is for.
	Text  string
	Units map[string]uint64
}

// Account is a declared account and all that the file says of it.
type Account struct {
	Name string
	Kind Kind
	// The rest is for accounts the file's rules limit.
	Sends []Send
	// OptIn are the ASAs it sends or receives, which it may opt in to.
	OptIn []Asset
	// RekeyTo is who it may be rekeyed to by its own key alone. It is empty for
	// never, and for an account with CosignedRekeys.
	RekeyTo []Party
	// MaxFee is 0 until the file gives one.
	MaxFee uint64
	// Recovers are the accounts that may be rekeyed to it, by one rekey or
	// several, in the file's order. Its policy then governs them.
	Recovers []string

	// Cosigner is the node whose signature its program also asks for, or empty.
	Cosigner string
	// CosignedPayments and CosignedRekeys are what it asks that for. An account
	// with cosigned rekeys may be rekeyed anywhere.
	CosignedPayments, CosignedRekeys bool
	// Caps are what the cosigner refuses to sign more than.
	Caps []Cap
	// Exits are who the cosigner lets it be rekeyed to.
	Exits []Party

	// rekeyRule reports that the file says who it may be rekeyed to, or never.
	rekeyRule bool
}

// witnessLabel is the label of the account's own key on its cosigner, and the
// name the signer has it under. A cosigner may serve accounts of one name on
// several signers, which would each replace the others' policy for a key they
// shared: so it holds the signer's alias, or a digest of one no label can hold.
func (n *Network) witnessLabel(a *Account) string {
	signer := n.Signer
	if !keylabel.Valid(signer) {
		digest := sha256.Sum256([]byte(signer))
		signer = fmt.Sprintf("signer-%x", digest[:4])
	}
	// Two dashes tell finance and eu-treasury from finance-eu and treasury.
	return signer + "--" + a.Name
}

// Guard is the label of the key that signs for the account once it is rekeyed,
// or empty for one that is no anchor.
func (a *Account) Guard() string {
	if a.Kind == KindAnchor {
		return a.Name + guardSuffix
	}
	return ""
}

// Network is a compiled network file.
type Network struct {
	// Networks are the networks it is on, in the file's order.
	Networks []string
	// Signer is the signer's endpoint alias.
	Signer   string
	Accounts []*Account
	// Cosigners are the cosigners' endpoint aliases, in the file's order.
	Cosigners []string
	// Names are the aliases and sets the file used, with the addresses they
	// stood for, sorted.
	Names []ResolvedName

	// node and cosignerNodes are what the deployment calls the signer, and each
	// cosigner by its alias.
	node          string
	cosignerNodes map[string]string
}

// ResolvedName is an alias, or a set with its '@', and what it stood for.
type ResolvedName struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// Compile reads a network file, looking up in names what it does not declare,
// and returns every problem as an *Error.
func Compile(data []byte, names Names) (*Network, error) {
	network, ps := Check(data, names)
	if err := ps.err(); err != nil {
		return nil, err
	}
	return network, nil
}

// Check is Compile for a file still being written: it returns what the file
// says so far beside its problems, by line, or no network if a line is no
// statement.
func Check(data []byte, names Names) (*Network, Problems) {
	f, ps := parse(data)
	if len(ps) > 0 {
		return nil, ps
	}
	c := &compiler{
		file: f, names: names, resolved: map[string][]string{}, accounts: map[string]*Account{},
		network: &Network{Networks: f.networks.names, Signer: f.signer.name, cosignerNodes: map[string]string{}},
	}
	c.compile()
	slices.SortStableFunc(c.problems, func(x, y Problem) int { return cmp.Compare(x.Line, y.Line) })
	return c.network, c.problems
}

type compiler struct {
	file     *file
	names    Names
	network  *Network
	accounts map[string]*Account
	// resolved are the aliases and sets looked up so far.
	resolved map[string][]string
	problems Problems
}

func (c *compiler) fail(line int, format string, args ...any) {
	c.problems.add(line, format, args...)
}

// lacks reports what the file has yet to say, of account if it is of one.
func (c *compiler) lacks(line int, account, what, format string, args ...any) {
	c.problems = append(c.problems, Problem{Line: line, Detail: fmt.Sprintf(format, args...), Lacks: what, Account: account})
}

// wrong reports whether something the file does say is refused.
func (c *compiler) wrong() bool {
	return slices.ContainsFunc(c.problems, func(p Problem) bool { return p.Lacks == "" })
}

func (c *compiler) compile() {
	c.declare()
	for _, statement := range c.file.sends {
		c.send(statement)
	}
	rekeyLines := map[string]int{}
	for _, statement := range c.file.rekeys {
		c.rekey(statement, rekeyLines)
	}
	needLines := map[string]int{}
	for _, statement := range c.file.needs {
		for _, a := range c.subjects(statement.line, statement.accounts) {
			if c.once(statement.line, needLines, a, "a cosigner for payments") && c.cosign(statement.line, a, statement.cosigner) {
				a.CosignedPayments = true
			}
		}
	}
	for _, statement := range c.file.caps {
		c.capPayments(statement)
	}
	for _, statement := range c.file.exits {
		c.exit(statement)
	}
	feeLines := map[string]int{}
	for _, statement := range c.file.fees {
		for _, a := range c.subjects(statement.line, statement.accounts) {
			if c.once(statement.line, feeLines, a, "a fee limit") {
				a.MaxFee = statement.max
			}
		}
	}
	c.addRecovers()
	c.addOptIns()
	if !c.wrong() {
		for i, a := range c.network.Accounts {
			c.complete(c.file.accounts[i].line, a)
		}
		for i, cosigner := range c.network.Cosigners {
			if !slices.ContainsFunc(c.network.Accounts, func(a *Account) bool { return a.Cosigner == cosigner }) {
				c.lacks(c.file.cosigners[i].line, "", "an account that "+cosigner+" signs for",
					"nothing needs %s: add a line such as: NAME needs %s for payments", cosigner, cosigner)
			}
		}
	}
	c.refuseCycle()
	for name, addresses := range c.resolved {
		c.network.Names = append(c.network.Names, ResolvedName{Name: name, Addresses: addresses})
	}
	slices.SortFunc(c.network.Names, func(x, y ResolvedName) int { return strings.Compare(x.Name, y.Name) })
}

// declareNetworks checks the networks, and looks up which every one is.
func (c *compiler) declareNetworks() {
	networks := c.file.networks
	if networks.line == 0 {
		c.lacks(0, "", "the network", "the network is missing: add a line such as: network mainnet")
		return
	}
	if networks.every {
		c.network.Networks = c.names.Networks()
		if len(c.network.Networks) == 0 {
			c.fail(networks.line, "config.yaml has no network for * to stand for")
		}
		for _, a := range c.file.accounts {
			if a.kind == KindAnchor {
				c.fail(networks.line, "%s is an anchor, which takes a rekey on each network: name them in place of *", a.name)
				return
			}
		}
	}
	for _, network := range c.network.Networks {
		if err := c.names.CheckNetwork(network); err != nil {
			c.fail(networks.line, "%v", err)
		}
	}
}

// declare checks the networks and the signer, and makes every account.
func (c *compiler) declare() {
	c.declareNetworks()
	if c.file.signer.line == 0 {
		c.lacks(0, "", "the signer", "the signer is missing: add a line such as: signer NODE")
	}
	c.nameNodes()
	if len(c.file.accounts) == 0 {
		c.lacks(0, "", "an account", "the file declares no account")
	}
	for _, declared := range c.file.accounts {
		a := &Account{Name: declared.name, Kind: declared.kind}
		c.accounts[a.Name], c.network.Accounts = a, append(c.network.Accounts, a)
		if _, ok := c.names.Alias(a.Name); ok {
			c.fail(declared.line, "%s is an apshell alias too, so a line that names it would read two ways: remove or rename the alias or, if the account is not made yet, give it another name", a.Name)
		}
		if guard := a.Guard(); guard != "" {
			if !keylabel.Valid(guard) {
				c.fail(declared.line, "the guard of %s would be named %s, which is too long: %v", a.Name, guard, keylabel.ErrInvalid)
			}
			if other := c.file.byName[guard]; other != nil {
				c.fail(other.line, "%s is the name of %s's guard: give the account another name", guard, a.Name)
			}
		}
	}
}

// nameNodes gives each node its name in the deployment: the client's own where
// a key's name may hold it, which the operator then reads in both.
func (c *compiler) nameNodes() {
	taken := map[string]bool{}
	name := func(alias, otherwise string) string {
		name := alias
		if !keylabel.Valid(name) {
			name = otherwise
		}
		for i := 2; taken[name]; i++ {
			name = fmt.Sprintf("%s-%d", otherwise, i)
		}
		taken[name] = true
		return name
	}
	c.network.node = name(c.network.Signer, "signer")
	for _, cosigner := range c.file.cosigners {
		if cosigner.name == c.network.Signer {
			c.fail(cosigner.line, "%s is the signer: a cosigner is another node", cosigner.name)
		}
		c.network.Cosigners = append(c.network.Cosigners, cosigner.name)
		c.network.cosignerNodes[cosigner.name] = name(cosigner.name, "cosigner")
	}
}

// declared reports whether the file declares cosigner, and fails line if not.
func (c *compiler) declared(line int, cosigner string) bool {
	if slices.Contains(c.network.Cosigners, cosigner) {
		return true
	}
	c.fail(line, "%s is no cosigner this file declares: add a line such as: cosigner %s", cosigner, cosigner)
	return false
}

// cosign has a's program ask for cosigner's signature. A program holds one.
func (c *compiler) cosign(line int, a *Account, cosigner string) bool {
	if !c.declared(line, cosigner) {
		return false
	}
	if a.Cosigner != "" && a.Cosigner != cosigner {
		c.fail(line, "%s has the cosigner %s already, and an account's program holds one", a.Name, a.Cosigner)
		return false
	}
	if label := c.network.witnessLabel(a); a.Cosigner == "" && c.network.Signer != "" && !keylabel.Valid(label) {
		c.fail(line, "%s's key for %s would be named %s, which is too long: %v", cosigner, a.Name, label, keylabel.ErrInvalid)
	}
	a.Cosigner = cosigner
	return true
}

func (c *compiler) capPayments(statement capStatement) {
	if !c.declared(statement.line, statement.cosigner) {
		return
	}
	networks, ok := c.networksOf(statement.line, statement.networks)
	if !ok {
		return
	}
	asset, ok := c.asset(statement.line, statement.asset, networks)
	if !ok || len(c.network.Networks) == 0 {
		return // Without the network, which is said to be missing, no send has one.
	}
	for _, a := range c.subjects(statement.line, statement.accounts) {
		on := a.sendsOn(asset, networks)
		switch {
		case !a.CosignedPayments || a.Cosigner != statement.cosigner:
			c.fail(statement.line, "%s signs no payment of %s, so it can refuse none: \"%s needs %s for payments\" has it sign them", statement.cosigner, a.Name, a.Name, statement.cosigner)
		case len(on) == 0:
			c.fail(statement.line, "%s may send no %s%s", a.Name, asset, c.network.where(networks))
		case a.cappedOn(asset, on):
			c.fail(statement.line, "%s has a limit on %s already", a.Name, asset)
		default:
			limit := Cap{Asset: asset, Text: statement.amount, Units: map[string]uint64{}}
			for _, network := range on {
				var err error
				if limit.Units[network], err = c.units(statement, asset, network); err != nil {
					c.fail(statement.line, "%v", err)
					return
				}
			}
			a.Caps = append(a.Caps, limit)
		}
	}
}

// units is the amount of a limit in asset's base units on network.
func (c *compiler) units(statement capStatement, asset Asset, network string) (uint64, error) {
	decimals := algoDecimals
	if !asset.isAlgo() {
		var err error
		if decimals, err = c.names.Decimals(asset.IDs[network], network); err != nil {
			return 0, err
		}
	}
	units, err := parseAmount(statement.amount, asset.Name, decimals)
	if err == nil && units == 0 {
		// A policy reads 0 as no limit.
		err = fmt.Errorf("an amount to refuse over is more than 0: leave out what %s may send instead", strings.Join(statement.accounts, ", "))
	}
	return units, err
}

// sendsOn are those of networks on which the account may send asset.
func (a *Account) sendsOn(asset Asset, networks []string) []string {
	return slices.DeleteFunc(slices.Clone(networks), func(network string) bool {
		return !slices.ContainsFunc(a.Sends, func(s Send) bool {
			return slices.Contains(s.Networks, network) && slices.ContainsFunc(s.Assets, func(x Asset) bool { return x.sameOn(asset, network) })
		})
	})
}

// cappedOn reports whether its cosigner limits what it signs of asset on one of
// networks.
func (a *Account) cappedOn(asset Asset, networks []string) bool {
	return slices.ContainsFunc(a.Caps, func(x Cap) bool {
		return slices.ContainsFunc(networks, func(network string) bool {
			_, limited := x.Units[network]
			return limited && x.Asset.sameOn(asset, network)
		})
	})
}

func (c *compiler) exit(statement exitStatement) {
	if !c.declared(statement.line, statement.cosigner) {
		return
	}
	accounts := c.subjects(statement.line, statement.accounts)
	to := c.targets(statement.line, statement.to, accounts)
	for _, a := range accounts {
		if !a.CosignedRekeys || a.Cosigner != statement.cosigner {
			c.fail(statement.line, "%s signs no rekey of %s, so it can allow none: \"%s may be rekeyed anywhere with %s\" has it sign them", statement.cosigner, a.Name, a.Name, statement.cosigner)
			continue
		}
		for _, party := range to {
			if !slices.ContainsFunc(a.Exits, party.same) {
				a.Exits = append(a.Exits, party)
			}
		}
	}
}

// subjects are the accounts a rule is about, each declared and one that the
// file's rules limit.
func (c *compiler) subjects(line int, names []string) []*Account {
	var out []*Account
	for _, name := range names {
		switch a := c.accounts[name]; {
		case a == nil:
			c.fail(line, "%s is no account this file declares, so no rule here can limit it", name)
		case !a.Kind.ruled():
			c.fail(line, "%s is unrestricted, so it takes no rules: its signer's default policy governs it", name)
		case slices.Contains(out, a):
			c.fail(line, "%s is named twice", name)
		default:
			out = append(out, a)
		}
	}
	return out
}

// once reports whether a has no such rule yet, and notes this one.
func (c *compiler) once(line int, lines map[string]int, a *Account, rule string) bool {
	if earlier := lines[a.Name]; earlier != 0 {
		c.fail(line, "line %d already gives %s %s", earlier, a.Name, rule)
		return false
	}
	lines[a.Name] = line
	return true
}

func (c *compiler) send(statement sendStatement) {
	networks, ok := c.networksOf(statement.line, statement.networks)
	if !ok {
		return
	}
	assets := c.assets(statement, networks)
	from := c.subjects(statement.line, statement.from)
	var to []Party
	switch {
	case statement.eachOne:
		if len(statement.from) < 2 {
			c.fail(statement.line, "each other needs two accounts or more")
			return
		}
		for _, a := range from {
			to = append(to, Party{Account: a.Name})
		}
	case !statement.toAnyone:
		if to = c.parties(statement.line, statement.to); len(to) == 0 {
			return
		}
	}
	for _, a := range from {
		// An account named among its own recipients is there for the others.
		others := slices.DeleteFunc(slices.Clone(to), func(p Party) bool { return p.Account == a.Name })
		if len(to) > 0 && len(others) == 0 {
			c.fail(statement.line, "%s may send only to itself", a.Name)
			continue
		}
		a.Sends = append(a.Sends, Send{Assets: assets, To: others, Networks: networks})
	}
}

// networksOf are the networks a line is for: those it names, or else the file's.
func (c *compiler) networksOf(line int, named []string) ([]string, bool) {
	all := c.network.Networks
	if len(named) == 0 {
		return all, true
	}
	for _, network := range named {
		if len(all) > 0 && !slices.Contains(all, network) {
			c.fail(line, "%s is no network of this file, whose network line says %s", network, and(all))
			return nil, false
		}
	}
	return named, true
}

func (c *compiler) assets(statement sendStatement, networks []string) []Asset {
	var out []Asset
	for _, ref := range statement.assets {
		asset, ok := c.asset(statement.line, ref, networks)
		if !ok {
			continue
		}
		if slices.ContainsFunc(networks, func(network string) bool {
			return slices.ContainsFunc(out, func(x Asset) bool { return x.sameOn(asset, network) })
		}) {
			c.fail(statement.line, "asset %s is named twice", asset)
			continue
		}
		out = append(out, asset)
	}
	return out
}

// asset looks up the asset a line calls ref, which each of the line's networks
// must have: a limit that left one out would be none there.
func (c *compiler) asset(line int, ref string, networks []string) (Asset, bool) {
	if strings.EqualFold(ref, "algo") {
		return Asset{Name: "algo"}, true
	}
	if len(networks) == 0 {
		c.fail(line, "asset %s can't be looked up without the network: add that line first", ref)
		return Asset{}, false
	}
	asset := Asset{Name: ref, IDs: map[string]uint64{}}
	var known []string
	var unknown error
	for _, network := range networks {
		id, err := c.names.Asset(ref, network)
		if err == nil && id == 0 {
			err = errors.New("an asset ID is not 0: ALGO is written algo")
		}
		if err == nil {
			asset.IDs[network], known = id, append(known, network)
		} else if unknown == nil {
			unknown = err
		}
	}
	switch _, notID := strconv.ParseUint(ref, 10, 64); {
	case unknown != nil && len(known) > 0:
		c.fail(line, "%v. To leave such networks out, end the line with: on %s", unknown, strings.Join(known, ", "))
	case unknown != nil:
		c.fail(line, "%v", unknown)
	case notID == nil && len(networks) > 1:
		c.fail(line, "%s is another asset on each network: end the line with the one it is for, such as: on %s", ref, networks[0])
	default:
		return asset, true
	}
	return Asset{}, false
}

// targets are the parties accounts may be rekeyed to.
func (c *compiler) targets(line int, names []string, accounts []*Account) []Party {
	to := c.parties(line, names)
	for _, party := range to {
		target := c.accounts[party.Account]
		if target != nil && target.Kind == KindAnchor {
			c.fail(line, "%s is an anchor: an account rekeyed to it would answer to its plain key, which nothing limits, and not to its guard", target.Name)
		}
		if target != nil && slices.Contains(accounts, target) {
			c.fail(line, "%s would be rekeyed to itself", target.Name)
		}
	}
	return to
}

func (c *compiler) rekey(statement rekeyStatement, lines map[string]int) {
	accounts := c.subjects(statement.line, statement.accounts)
	to := c.targets(statement.line, statement.to, accounts)
	if len(to) > maxRekeyTargets {
		c.fail(statement.line, "that is %d addresses, and an account's program holds at most %d to be rekeyed to", len(to), maxRekeyTargets)
	}
	for _, a := range accounts {
		if !c.once(statement.line, lines, a, "a rule on rekeying") {
			continue
		}
		a.RekeyTo, a.rekeyRule = to, true
		if statement.cosigner != "" {
			a.CosignedRekeys = c.cosign(statement.line, a, statement.cosigner)
		}
	}
}

// parties are the accounts names stand for, each address once, in order.
func (c *compiler) parties(line int, names []string) []Party {
	var out []Party
	add := func(party Party) {
		if !slices.ContainsFunc(out, party.same) {
			out = append(out, party)
		}
	}
	for _, name := range names {
		if set, ok := strings.CutPrefix(name, "@"); ok {
			addresses, err := c.names.Set(set)
			if err == nil && len(addresses) == 0 {
				err = fmt.Errorf("the set %s is empty", name)
			}
			if err != nil {
				c.fail(line, "%v", err)
				continue
			}
			for _, text := range addresses {
				if address := c.address(line, name, text); address != "" {
					add(Party{Address: address, Name: name})
				}
			}
			c.resolved[name] = addresses
			continue
		}
		if slices.Contains(reserved, name) {
			c.fail(line, "%s is a word of the language, so it can't be one of a list: write an alias of that name as its address", name)
			continue
		}
		if c.accounts[name] != nil {
			add(Party{Account: name})
			continue
		}
		if _, err := types.DecodeAddress(name); err == nil {
			if address := c.address(line, name, name); address != "" {
				add(Party{Address: address})
			}
			continue
		}
		text, ok := c.names.Alias(name)
		if !ok {
			c.fail(line, "%s is no account this file declares, no apshell alias and no address", name)
			continue
		}
		if address := c.address(line, name, text); address != "" {
			add(Party{Address: address, Name: name})
			c.resolved[name] = []string{address}
		}
	}
	return out
}

// address checks what name stands for: an address that is not zero.
func (c *compiler) address(line int, name, text string) string {
	address, err := types.DecodeAddress(text)
	if err != nil || address.IsZero() {
		c.fail(line, "%s stands for %q, which is no account's address", name, text)
		return ""
	}
	return text
}

// complete refuses an account that lacks a rule, since nothing is guessed.
func (c *compiler) complete(line int, a *Account) {
	if !a.Kind.ruled() {
		return
	}
	if len(a.Sends) == 0 {
		c.lacks(line, a.Name, "what it may send", "nothing says what %s may send: add a line such as: %s may send algo to WHO", a.Name, a.Name)
	}
	if !a.rekeyRule {
		c.lacks(line, a.Name, "whether it may be rekeyed", "nothing says whether %s may be rekeyed: add \"%s may be rekeyed only to WHO\" or \"%s may never be rekeyed\"", a.Name, a.Name, a.Name)
	}
	if a.MaxFee == 0 {
		c.lacks(line, a.Name, "a fee limit", "%s has no fee limit: add a line such as: %s fee at most 0.01 algo", a.Name, a.Name)
	}
}

// addRecovers follows each account to all it may come to answer to.
func (c *compiler) addRecovers() {
	for _, a := range c.network.Accounts {
		reach := []*Account{a}
		for i := 0; i < len(reach); i++ {
			for _, party := range slices.Concat(reach[i].RekeyTo, reach[i].Exits) {
				if to := c.accounts[party.Account]; to != nil && !slices.Contains(reach, to) {
					reach = append(reach, to)
				}
			}
		}
		for _, to := range reach[1:] {
			to.Recovers = append(to.Recovers, a.Name)
		}
	}
}

// addOptIns gives each limited account the ASAs it sends, and those another
// account here may send it.
func (c *compiler) addOptIns() {
	add := func(a *Account, assets []Asset) {
		for _, asset := range assets {
			if a.Kind.ruled() && !asset.isAlgo() {
				a.OptIn = addAsset(a.OptIn, asset)
			}
		}
	}
	for _, a := range c.network.Accounts {
		for _, send := range a.Sends {
			add(a, send.Assets)
			for _, party := range send.To {
				if to := c.accounts[party.Account]; to != nil {
					add(to, send.Assets)
				}
			}
		}
	}
}

// refuseCycle refuses bounded accounts whose programs would name each other:
// a program's address comes from its contents. An anchor's address does not,
// so a line through one is no cycle.
func (c *compiler) refuseCycle() {
	state := map[*Account]int{}
	var visit func(a *Account, path []string) bool
	visit = func(a *Account, path []string) bool {
		path = append(path, a.Name)
		if state[a] == 1 {
			path = path[slices.Index(path, a.Name):]
			c.fail(c.file.byName[a.Name].line, "%s name each other in their programs, whose addresses come from what they name: declare them \"%s\"",
				strings.Join(path, " → "), KindAnchor)
			return false
		}
		if a.Kind != KindFalconBounded || state[a] == 2 {
			return true
		}
		state[a] = 1
		for _, party := range a.programNames() {
			// A rekey to itself is refused by its own line.
			if to := c.accounts[party.Account]; to != nil && to != a && !visit(to, path) {
				return false
			}
		}
		state[a] = 2
		return true
	}
	for _, a := range c.network.Accounts {
		if !visit(a, nil) {
			return
		}
	}
}

// recipients are who the account's program lets it pay, each once in order, or
// anyone.
func (a *Account) recipients() (to []Party, anyone bool) {
	for _, send := range a.Sends {
		if len(send.To) == 0 {
			return nil, true
		}
		for _, party := range send.To {
			if !slices.ContainsFunc(to, party.same) {
				to = append(to, party)
			}
		}
	}
	return to, false
}

// programNames are the parties the account's program names.
func (a *Account) programNames() []Party {
	to, _ := a.recipients()
	return append(to, a.RekeyTo...)
}
