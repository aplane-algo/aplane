// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"fmt"
	"slices"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/keylabel"
)

// Asset is an asset a file names: ALGO, with ID 0, or an ASA.
type Asset struct {
	ID uint64
	// Name is how the file names it.
	Name string
}

func (a Asset) String() string {
	if a.ID == 0 || a.Name == fmt.Sprint(a.ID) {
		return a.Name
	}
	return fmt.Sprintf("%s (%d)", a.Name, a.ID)
}

// Names looks up what a file names outside itself: apshell's aliases, sets,
// assets and networks.
type Names interface {
	// CheckNetwork refuses a network the client does not know.
	CheckNetwork(network string) error
	// Alias returns the address alias name stands for.
	Alias(name string) (address string, ok bool)
	// Set returns the addresses in set name, which is given without its '@'.
	Set(name string) ([]string, error)
	// Asset returns the ID of an ASA by its ID, name or unit name.
	Asset(ref, network string) (uint64, error)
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

// Send is one thing an account may send.
type Send struct {
	Assets []Asset
	// To is who receives it, in the file's order, or empty for anyone.
	To []Party
}

// Account is a declared account and all that the file says of it.
type Account struct {
	Name string
	Kind Kind
	// The rest is for accounts the file's rules limit.
	Sends []Send
	// OptIn are the ASAs it sends or receives, which it may opt in to.
	OptIn []Asset
	// RekeyTo is who it may be rekeyed to, or empty for never.
	RekeyTo []Party
	// MaxFee is 0 until the file gives one.
	MaxFee uint64
	// Recovers are the accounts that may be rekeyed to it, by one rekey or
	// several, in the file's order. Its policy then governs them.
	Recovers []string

	// rekeyRule reports that the file says who it may be rekeyed to, or never.
	rekeyRule bool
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
	Name string
	// Signer is the signer's endpoint alias.
	Signer   string
	Accounts []*Account
	// Names are the aliases and sets the file used, with the addresses they
	// stood for, sorted.
	Names []ResolvedName

	node string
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
// says so far beside its problems, or no network if a line is no statement.
func Check(data []byte, names Names) (*Network, Problems) {
	f, ps := parse(data)
	if len(ps) > 0 {
		return nil, ps
	}
	c := &compiler{
		file: f, names: names, resolved: map[string][]string{}, accounts: map[string]*Account{},
		network: &Network{Name: f.network.name, Signer: f.signer.name},
	}
	c.compile()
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
	}
	c.refuseCycle()
	for name, addresses := range c.resolved {
		c.network.Names = append(c.network.Names, ResolvedName{Name: name, Addresses: addresses})
	}
	slices.SortFunc(c.network.Names, func(x, y ResolvedName) int { return strings.Compare(x.Name, y.Name) })
}

// declare checks the network and the signer, and makes every account.
func (c *compiler) declare() {
	if network := c.file.network; network.line == 0 {
		c.lacks(0, "", "the network", "the network is missing: add a line such as: network mainnet")
	} else if err := c.names.CheckNetwork(network.name); err != nil {
		c.fail(network.line, "%v", err)
	}
	if c.file.signer.line == 0 {
		c.lacks(0, "", "the signer", "the signer is missing: add a line such as: signer NODE")
	}
	// The deployment names the node as the client does where a key's name may
	// hold that name, which the operator then reads in both.
	if c.network.node = c.network.Signer; !keylabel.Valid(c.network.node) {
		c.network.node = "signer"
	}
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
	assets := c.assets(statement)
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
		a.Sends = append(a.Sends, Send{Assets: assets, To: others})
	}
}

func (c *compiler) assets(statement sendStatement) []Asset {
	var out []Asset
	for _, ref := range statement.assets {
		asset := Asset{Name: "algo"}
		if !strings.EqualFold(ref, asset.Name) {
			if c.network.Name == "" {
				c.fail(statement.line, "asset %s can't be looked up without the network: add that line first", ref)
				continue
			}
			id, err := c.names.Asset(ref, c.network.Name)
			switch {
			case err != nil:
				c.fail(statement.line, "%v", err)
				continue
			case id == 0:
				c.fail(statement.line, "an asset ID is not 0: ALGO is written algo")
				continue
			}
			asset = Asset{ID: id, Name: ref}
		}
		if slices.ContainsFunc(out, func(a Asset) bool { return a.ID == asset.ID }) {
			c.fail(statement.line, "asset %s is named twice", asset)
			continue
		}
		out = append(out, asset)
	}
	return out
}

func (c *compiler) rekey(statement rekeyStatement, lines map[string]int) {
	to := c.parties(statement.line, statement.to)
	if len(to) > maxRekeyTargets {
		c.fail(statement.line, "that is %d addresses, and an account's program holds at most %d to be rekeyed to", len(to), maxRekeyTargets)
	}
	for _, party := range to {
		target := c.accounts[party.Account]
		if target != nil && target.Kind == KindAnchor {
			c.fail(statement.line, "%s is an anchor: an account rekeyed to it would answer to its plain key, which nothing limits, and not to its guard", target.Name)
		}
	}
	for _, a := range c.subjects(statement.line, statement.accounts) {
		if !c.once(statement.line, lines, a, "a rule on rekeying") {
			continue
		}
		a.RekeyTo, a.rekeyRule = to, true
		for _, party := range to {
			if c.accounts[party.Account] == a {
				c.fail(statement.line, "%s would be rekeyed to itself", a.Name)
			}
		}
	}
}

// parties are the accounts names stand for, each address once, in order.
func (c *compiler) parties(line int, names []string) []Party {
	var out []Party
	add := func(party Party) {
		same := func(p Party) bool { return p.Account == party.Account && p.Address == party.Address }
		if !slices.ContainsFunc(out, same) {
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
			for _, party := range reach[i].RekeyTo {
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
			if a.Kind.ruled() && asset.ID != 0 && !slices.ContainsFunc(a.OptIn, func(x Asset) bool { return x.ID == asset.ID }) {
				a.OptIn = append(a.OptIn, asset)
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
			if !slices.ContainsFunc(to, func(p Party) bool { return p.Account == party.Account && p.Address == party.Address }) {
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
