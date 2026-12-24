// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"slices"
	"strings"
)

// Vocabulary is a Names that can list what it knows.
type Vocabulary interface {
	Names
	Networks() []string
	// Signers are the nodes that may be the signer.
	Signers() []string
	Cosigners() []string
	Aliases() []string
	// Sets are named without their '@'.
	Sets() []string
	// Assets are names that Asset takes on network.
	Assets(network string) []string
}

// Complete returns what may come next on a new line of the network file data
// of which typed is there so far, and the end of typed that each option starts
// with. An option may be several words. There is none where a new name goes.
func Complete(data []byte, typed string, v Vocabulary) (options []string, partial string) {
	if strings.Contains(typed, "#") {
		return nil, ""
	}
	cut := strings.LastIndexAny(typed, " \t,:") + 1
	words, err := split(typed[:cut])
	if err != nil {
		return nil, ""
	}
	c := &completion{vocabulary: v, words: append(words, typed[cut:])}
	if c.network, _ = Check(data, v); c.network == nil {
		c.network = &Network{}
	}
	options, partial = c.next()
	return slices.DeleteFunc(options, func(option string) bool {
		return !strings.HasPrefix(option, partial)
	}), partial
}

// completion is a line being typed: its words, the last of them unfinished and
// empty after a space, a comma or a colon.
type completion struct {
	vocabulary Vocabulary
	network    *Network
	words      []string
}

// next returns every option at the cursor, and what is typed of one.
func (c *completion) next() ([]string, string) {
	if len(c.words) == 1 {
		return c.starts(), c.words[0]
	}
	switch c.words[0] {
	case "network", "signer":
		names := c.vocabulary.Networks
		if c.words[0] == "signer" {
			names = c.vocabulary.Signers
		}
		if len(c.words) > 2 {
			return nil, ""
		}
		return names(), c.words[1]
	case "cosigner":
		if len(c.words) > 2 {
			return nil, ""
		}
		return without(c.vocabulary.Cosigners(), append(c.network.Cosigners, c.network.Signer)), c.words[1]
	case "account":
		return c.account(c.words[1:])
	}
	subjects, rest := listed(c.words)
	if rest == nil {
		return without(c.ruled(), subjects), c.words[len(c.words)-1]
	}
	cosigner := len(subjects) == 1 && slices.Contains(c.network.Cosigners, subjects[0])
	switch done := rest[:len(rest)-1]; {
	case cosigner && starts(done, "refuses", "over"):
		return c.refuses(subjects[0], rest[2:])
	case cosigner && starts(done, "allows"):
		return c.allows(subjects[0], rest[1:])
	case starts(done, "may", "send"):
		return c.send(subjects, rest[2:])
	case starts(done, "may", "be", "rekeyed", "only", "to"):
		return c.targets(subjects, rest[5:])
	case starts(done, "fee", "at", "most"):
		if len(rest) == 5 {
			return []string{"algo"}, rest[4]
		}
		return []string{"0.01 algo"}, phrase(rest[3:])
	}
	var options []string
	if cosigner {
		options = c.cosignerRules(subjects[0])
	}
	// An account may have a cosigner's name.
	if !cosigner || slices.Contains(c.ruled(), subjects[0]) {
		options = append(options, c.rules(subjects)...)
	}
	return options, phrase(rest)
}

// starts are the first words of the statements the file can still take.
func (c *completion) starts() []string {
	var out []string
	if c.network.Name == "" {
		out = append(out, "network")
	}
	if c.network.Signer == "" {
		out = append(out, "signer")
	}
	out = slices.Concat(out, []string{"cosigner", "account"}, c.ruled())
	for _, cosigner := range c.network.Cosigners {
		if len(c.cosignerRules(cosigner)) > 0 && !slices.Contains(out, cosigner) {
			out = append(out, cosigner)
		}
	}
	return out
}

// refuses is what may follow "COSIGNER refuses over", in words.
func (c *completion) refuses(name string, words []string) ([]string, string) {
	partial := words[len(words)-1]
	payments, _ := c.cosigned(name)
	switch len(words) {
	case 1:
		return nil, "" // The amount is the person's to give.
	case 2:
		var assets []string
		for _, a := range payments {
			for _, send := range a.Sends {
				for _, asset := range send.Assets {
					if !a.capped(asset) && !slices.Contains(assets, asset.Name) {
						assets = append(assets, asset.Name)
					}
				}
			}
		}
		return assets, partial
	case 3:
		return []string{"from"}, partial
	}
	accounts, after := listed(words[3:])
	if after != nil {
		return nil, ""
	}
	asset := Asset{Name: "algo"}
	if !strings.EqualFold(words[1], asset.Name) {
		var err error
		if asset.ID, err = c.vocabulary.Asset(words[1], c.network.Name); err != nil {
			return nil, ""
		}
	}
	payments = slices.DeleteFunc(payments, func(a *Account) bool { return !a.maySend(asset) || a.capped(asset) })
	return without(accountNames(payments), accounts), partial
}

// allows is what may follow "COSIGNER allows", in words.
func (c *completion) allows(name string, words []string) ([]string, string) {
	_, rekeys := c.cosigned(name)
	accounts, after := listed(words)
	switch {
	case after == nil:
		return without(accountNames(rekeys), accounts), words[len(words)-1]
	case starts(after[:len(after)-1], "to", "be", "rekeyed", "to"):
		return c.targets(accounts, after[4:])
	}
	return []string{"to be rekeyed to"}, phrase(after)
}

// cosignerRules are the statements that can still be made of cosigner name.
func (c *completion) cosignerRules(name string) []string {
	var options []string
	if assets, _ := c.refuses(name, []string{"1", ""}); len(assets) > 0 {
		options = append(options, "refuses over")
	}
	if _, rekeys := c.cosigned(name); len(rekeys) > 0 {
		options = append(options, "allows")
	}
	return options
}

// cosigned are the accounts whose payments, and whose rekeys, name signs.
func (c *completion) cosigned(name string) (payments, rekeys []*Account) {
	for _, a := range c.network.Accounts {
		if a.Cosigner == name && a.CosignedPayments {
			payments = append(payments, a)
		}
		if a.Cosigner == name && a.CosignedRekeys {
			rekeys = append(rekeys, a)
		}
	}
	return payments, rekeys
}

func accountNames(accounts []*Account) []string {
	names := make([]string, len(accounts))
	for i, a := range accounts {
		names[i] = a.Name
	}
	return names
}

// targets are who accounts may be rekeyed to, in a list that words starts.
func (c *completion) targets(accounts, words []string) ([]string, string) {
	to, after := listed(words)
	if after != nil {
		return nil, ""
	}
	var names []string
	for _, a := range c.network.Accounts {
		if a.Kind != KindAnchor {
			names = append(names, a.Name)
		}
	}
	return without(append(names, c.known()...), append(to, accounts...)), words[len(words)-1]
}

func (c *completion) account(words []string) ([]string, string) {
	_, rest := listed(words)
	switch {
	case rest == nil:
		return nil, ""
	case len(rest) == 1:
		return []string{":"}, rest[0]
	}
	options := make([]string, len(kinds))
	for i, kind := range kinds {
		options[i] = string(kind)
	}
	return options, phrase(rest[1:])
}

// rules are the statements that can still be made of every one of subjects.
func (c *completion) rules(subjects []string) []string {
	rekeyed, fee, cosigned := false, false, false
	// A program holds one cosigner, so one that has it takes no other.
	cosigners := slices.Clone(c.network.Cosigners)
	for _, a := range c.network.Accounts {
		if slices.Contains(subjects, a.Name) {
			rekeyed, fee, cosigned = rekeyed || a.rekeyRule, fee || a.MaxFee > 0, cosigned || a.CosignedPayments
			cosigners = slices.DeleteFunc(cosigners, func(name string) bool { return a.Cosigner != "" && a.Cosigner != name })
		}
	}
	options := []string{"may send"}
	if !rekeyed {
		options = append(options, "may be rekeyed only to", "may never be rekeyed")
		for _, cosigner := range cosigners {
			options = append(options, "may be rekeyed anywhere with "+cosigner)
		}
	}
	if !cosigned {
		for _, cosigner := range cosigners {
			options = append(options, "needs "+cosigner+" for payments")
		}
	}
	if !fee {
		options = append(options, "fee at most")
	}
	return options
}

func (c *completion) send(subjects, words []string) ([]string, string) {
	partial := words[len(words)-1]
	assets, rest := listed(words)
	if rest == nil {
		return without(append([]string{"algo"}, oneWord(c.vocabulary.Assets(c.network.Name))...), assets), partial
	}
	if len(rest) == 1 {
		return []string{"to"}, partial
	}
	to, after := listed(rest[1:])
	if rest[0] != "to" || after != nil {
		if len(to) == 1 && to[0] == "each" {
			return []string{"each other"}, phrase(rest[1:])
		}
		return nil, ""
	}
	var options []string
	if len(to) == 0 {
		if len(subjects) > 1 {
			options = append(options, "each other")
		}
		options = append(options, "anyone")
	}
	for _, a := range c.network.Accounts {
		if len(subjects) > 1 || subjects[0] != a.Name {
			options = append(options, a.Name)
		}
	}
	return without(append(options, c.known()...), to), partial
}

// ruled are the accounts a rule can be about.
func (c *completion) ruled() []string {
	var out []string
	for _, a := range c.network.Accounts {
		if a.Kind.ruled() {
			out = append(out, a.Name)
		}
	}
	return out
}

// known are apshell's names for addresses, each as a line can hold it.
func (c *completion) known() []string {
	names := oneWord(c.vocabulary.Aliases())
	for _, set := range oneWord(c.vocabulary.Sets()) {
		names = append(names, "@"+set)
	}
	return names
}

// oneWord are the names that are one word, and none of the language's.
func oneWord(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		words, err := split(name)
		return err != nil || !slices.Equal(words, []string{name}) || slices.Contains(reserved, name)
	})
}

// listed reads the comma-separated names that words, the last of them
// unfinished, start with. rest is what follows the names, or nil while the
// cursor is still at one of them.
func listed(words []string) (names, rest []string) {
	for i := 0; i < len(words)-1; i += 2 {
		names = append(names, words[i])
		if words[i+1] != "," {
			return names, words[i+1:]
		}
	}
	return names, nil
}

// phrase writes words as an option of several has them.
func phrase(words []string) string { return strings.ReplaceAll(strings.Join(words, " "), " ,", ",") }

func without(names, taken []string) []string {
	return slices.DeleteFunc(names, func(name string) bool { return slices.Contains(taken, name) })
}
