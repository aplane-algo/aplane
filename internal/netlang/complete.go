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
		return len(option) < len(partial) || !strings.EqualFold(option[:len(partial)], partial)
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
	case "account":
		return c.account(c.words[1:])
	}
	subjects, rest := listed(c.words)
	if rest == nil {
		return without(c.ruled(), subjects), c.words[len(c.words)-1]
	}
	switch done := rest[:len(rest)-1]; {
	case starts(done, "may", "send"):
		return c.send(subjects, rest[2:])
	case starts(done, "may", "be", "rekeyed", "only", "to"):
		to, after := listed(rest[5:])
		if after != nil {
			return nil, ""
		}
		var accounts []string
		for _, a := range c.network.Accounts {
			if a.Kind != KindAnchor {
				accounts = append(accounts, a.Name)
			}
		}
		return without(append(accounts, c.known()...), append(to, subjects...)), rest[len(rest)-1]
	case starts(done, "fee", "at", "most"):
		if len(rest) == 5 {
			return []string{"algo"}, rest[4]
		}
		return []string{"0.01 algo"}, phrase(rest[3:])
	}
	return c.rules(subjects), phrase(rest)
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
	return append(append(out, "account"), c.ruled()...)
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
	rekeyed, fee := false, false
	for _, a := range c.network.Accounts {
		if slices.Contains(subjects, a.Name) {
			rekeyed, fee = rekeyed || a.rekeyRule, fee || a.MaxFee > 0
		}
	}
	options := []string{"may send"}
	if !rekeyed {
		options = append(options, "may be rekeyed only to", "may never be rekeyed")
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
