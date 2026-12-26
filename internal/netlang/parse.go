// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package netlang is the network language: a file of one-line statements that
// describe a network's accounts and what each may do, and its compiler to an
// aplane.deployment.v1 file and the policy files it names. The same file and
// the same names give the same bytes. The package is pure: text and a Names
// come in, and values go out.
package netlang

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	apconfig "github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/keylabel"
)

const (
	// Extension ends a network file's name.
	Extension = ".net"
	// MaxFileBytes bounds a network file.
	MaxFileBytes = 64 << 10
	// Header is the first statement, the language's version.
	Header = "aplane network v1"
	// guardSuffix makes an anchor's name its guard's.
	guardSuffix  = "-guard"
	algoDecimals = 6
	// maxRekeyTargets is the most addresses a program's rekey-to list holds.
	maxRekeyTargets = 16
)

// ErrInvalid refuses a network file: an *Error, which lists every problem.
var ErrInvalid = errors.New("invalid network file")

// Problem is one thing a network file's compilation refuses. Line is the
// statement's, or 0 for what the file lacks.
type Problem struct {
	Line   int    `json:"line,omitempty"`
	Detail string `json:"detail"`
	// Lacks names what the file has yet to say, of Account if it is of one. It
	// is empty for a problem with what the file does say.
	Lacks   string `json:"-"`
	Account string `json:"-"`
	// Unread marks a line that is no statement: StatementForms has them all.
	Unread bool `json:"-"`
}

// Error is every problem found in a network file, by line.
type Error struct{ Problems []Problem }

func (e *Error) Error() string {
	lines := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		lines[i] = p.Detail
		if p.Line > 0 {
			lines[i] = fmt.Sprintf("line %d: %s", p.Line, p.Detail)
		}
	}
	if e.Unread() {
		lines = append(lines, "a statement is one of:\n"+StatementForms)
	}
	return fmt.Sprintf("%v: %s", ErrInvalid, strings.Join(lines, "; "))
}

// Unread reports whether a line is no statement at all.
func (e *Error) Unread() bool {
	return slices.ContainsFunc(e.Problems, func(p Problem) bool { return p.Unread })
}

func (e *Error) Is(target error) bool { return target == ErrInvalid }

// Problems are what is wrong with a network file, or missing from it.
type Problems []Problem

func (ps *Problems) add(line int, format string, args ...any) {
	*ps = append(*ps, Problem{Line: line, Detail: fmt.Sprintf(format, args...)})
}

func (ps Problems) err() error {
	if len(ps) == 0 {
		return nil
	}
	return &Error{Problems: ps}
}

// Kind is what an account is made of.
type Kind string

const (
	KindEd25519Unrestricted Kind = "ed25519, unrestricted"
	KindFalconUnrestricted  Kind = "falcon, unrestricted"
	KindFalconBounded       Kind = "falcon, bounded"
	KindAnchor              Kind = "ed25519 anchor, guarded by falcon"
)

var kinds = []Kind{KindEd25519Unrestricted, KindFalconUnrestricted, KindFalconBounded, KindAnchor}

// ruled reports that the file's own rules limit the account.
func (k Kind) ruled() bool { return k == KindFalconBounded || k == KindAnchor }

// file is a parsed network file: its statements, checked one by one and not
// yet together.
type file struct {
	networks  networksStatement
	signer    named
	cosigners []named
	accounts  []*account
	byName    map[string]*account
	sends     []sendStatement
	rekeys    []rekeyStatement
	fees      []feeStatement
	needs     []needStatement
	caps      []capStatement
	exits     []exitStatement
}

// networksStatement says which networks the file is for.
type networksStatement struct {
	line  int
	names []string
	// every is set for every network the client uses, which names leaves out.
	every bool
}

// named is a name and the line that gives it.
type named struct {
	name string
	line int
}

type account struct {
	named
	kind Kind
}

type sendStatement struct {
	line     int
	from     []string
	assets   []string
	to       []string
	eachOne  bool // to each other
	toAnyone bool
	// networks are those it is for, or empty for every one of the file's.
	networks []string
}

type rekeyStatement struct {
	line     int
	accounts []string
	// to is empty for accounts that may never be rekeyed, and for those that may
	// be rekeyed anywhere with cosigner.
	to       []string
	cosigner string
}

type feeStatement struct {
	line     int
	accounts []string
	max      uint64
}

// needStatement says whose signature every payment of accounts needs too.
type needStatement struct {
	line     int
	accounts []string
	cosigner string
}

// capStatement is the most a cosigner signs for in one payment.
type capStatement struct {
	line     int
	cosigner string
	amount   string
	asset    string
	accounts []string
	// networks are those it is for, or empty for every one of the file's.
	networks []string
}

// exitStatement says where a cosigner lets accounts be rekeyed.
type exitStatement struct {
	line     int
	cosigner string
	accounts []string
	to       []string
}

// reserved are the words that name no account and no alias here, so that no line
// reads two ways.
var reserved = []string{"account", "algo", "anyone", "aplane", "cosigner", "each", "network", "signer"}

// StatementForms are the language's statements, a line each.
const StatementForms = `  network NAMES | *
  signer NODE
  cosigner NODE
  account NAMES : ed25519, unrestricted | falcon, unrestricted | falcon, bounded | ed25519 anchor, guarded by falcon
  NAMES may send ASSETS to NAMES | each other | anyone [on NETWORKS]
  NAMES may be rekeyed only to NAMES
  NAMES may never be rekeyed
  NAMES may be rekeyed anywhere with COSIGNER
  NAMES fee at most N algo
  NAMES needs COSIGNER for payments
  COSIGNER refuses over N ASSET from NAMES [on NETWORKS]
  COSIGNER allows NAMES to be rekeyed to NAMES`

// parse reads a network file's statements.
func parse(data []byte) (*file, Problems) {
	var ps Problems
	if len(data) > MaxFileBytes {
		ps.add(0, "the file is %d bytes, more than %d", len(data), MaxFileBytes)
		return nil, ps
	}
	f := &file{byName: map[string]*account{}}
	started := false
	for i, text := range strings.Split(string(data), "\n") {
		line := i + 1
		words, err := split(text)
		if err != nil {
			ps.add(line, "%v", err)
			continue
		}
		if len(words) == 0 {
			continue
		}
		if !started {
			if strings.Join(words, " ") != Header {
				ps.add(line, "the first statement is %q", Header)
				return nil, ps
			}
			started = true
			continue
		}
		s := &statement{file: f, line: line, words: words, problems: &ps}
		if !s.read() {
			ps = append(ps, Problem{Line: line, Detail: "not a statement of the language", Unread: true})
		}
	}
	if !started {
		ps.add(0, "the file is empty: its first statement is %q", Header)
	}
	return f, ps
}

// split returns a line's words, a comma and a colon each one of its own, and
// drops its comment. A comment may hold any text but what could make a terminal
// show the line as another.
func split(line string) ([]string, error) {
	line, comment, _ := strings.Cut(strings.TrimSuffix(line, "\r"), "#")
	for _, r := range comment {
		if r != '\t' && unicode.In(r, unicode.Cc, unicode.Cf) {
			return nil, fmt.Errorf("%+q in the comment can change how the line is shown", r)
		}
	}
	for _, r := range line {
		if (r < ' ' || r > '~') && r != '\t' {
			return nil, fmt.Errorf("%+q is not a plain ASCII character", r)
		}
	}
	return strings.Fields(strings.NewReplacer(",", " , ", ":", " : ").Replace(line)), nil
}

// statement reads one line into its file.
type statement struct {
	file     *file
	line     int
	words    []string
	problems *Problems
}

func (s *statement) fail(format string, args ...any) { s.problems.add(s.line, format, args...) }

// read reports false for a line that is no statement at all. One that is, but
// says something the language refuses, is reported by itself.
func (s *statement) read() bool {
	switch s.words[0] {
	case "network":
		return s.networks()
	case "signer":
		return s.only(&s.file.signer, apconfig.ValidateClientEndpointAlias)
	case "cosigner":
		return s.cosigner()
	case "account":
		return s.account()
	}
	names, rest, ok := list(s.words)
	if !ok {
		return false
	}
	switch {
	case starts(rest, "may", "send"):
		return s.send(names, rest[2:])
	case starts(rest, "may", "be", "rekeyed", "only", "to"):
		to, rest, ok := list(rest[5:])
		if !ok || len(rest) > 0 {
			return false
		}
		s.file.rekeys = append(s.file.rekeys, rekeyStatement{line: s.line, accounts: names, to: to})
	case starts(rest, "may", "be", "rekeyed", "anywhere", "with") && len(rest) == 6:
		s.file.rekeys = append(s.file.rekeys, rekeyStatement{line: s.line, accounts: names, cosigner: rest[5]})
	case starts(rest, "needs") && len(rest) == 4 && starts(rest[2:], "for", "payments"):
		s.file.needs = append(s.file.needs, needStatement{line: s.line, accounts: names, cosigner: rest[1]})
	case starts(rest, "refuses", "over") && len(names) == 1:
		return s.refuses(names[0], rest[2:])
	case starts(rest, "allows") && len(names) == 1:
		return s.allows(names[0], rest[1:])
	case starts(rest, "may", "never", "be", "rekeyed") && len(rest) == 4:
		s.file.rekeys = append(s.file.rekeys, rekeyStatement{line: s.line, accounts: names})
	case starts(rest, "fee", "at", "most") && len(rest) == 5 && rest[4] == "algo":
		fee, err := parseAmount(rest[3], "algo", algoDecimals)
		if err != nil {
			s.fail("%v", err)
			return true
		}
		if fee == 0 {
			// A policy reads 0 as no limit, and a program as no fee at all.
			s.fail("a fee limit is more than 0")
			return true
		}
		s.file.fees = append(s.file.fees, feeStatement{line: s.line, accounts: names, max: fee})
	default:
		return false
	}
	return true
}

// only reads a statement the file has one of.
func (s *statement) only(into *named, check func(string) error) bool {
	if len(s.words) != 2 {
		return false
	}
	if err := check(s.words[1]); err != nil {
		s.fail("%v", err)
		return true
	}
	if into.line != 0 {
		s.fail("line %d already says %s %s", into.line, s.words[0], into.name)
		return true
	}
	*into = named{name: s.words[1], line: s.line}
	return true
}

// networks reads the file's networks: their names, or * for every one.
func (s *statement) networks() bool {
	names, rest, ok := list(s.words[1:])
	if !ok || len(rest) > 0 {
		return false
	}
	read := networksStatement{line: s.line, names: names}
	if slices.Equal(names, []string{"*"}) {
		read.names, read.every = nil, true
	}
	if !s.networkNames(read.names) {
		return true
	}
	if earlier := s.file.networks.line; earlier != 0 {
		s.fail("line %d already says the network: name several in one line, with commas between them", earlier)
		return true
	}
	s.file.networks = read
	return true
}

// on reads the end of a line that may be for some networks only: nothing, or on
// NETWORKS.
func on(words []string) ([]string, bool) {
	if len(words) == 0 {
		return nil, true
	}
	if !starts(words, "on") {
		return nil, false
	}
	networks, rest, ok := list(words[1:])
	return networks, ok && len(rest) == 0
}

// networkNames reports whether names can name networks, each once.
func (s *statement) networkNames(names []string) bool {
	for i, name := range names {
		if err := apconfig.ValidateNetworkID(name); err != nil {
			s.fail("%v", err)
			return false
		}
		if slices.Contains(names[:i], name) {
			s.fail("network %s is named twice", name)
			return false
		}
	}
	return true
}

// cosigner reads a cosigner's line, which a file may have several of.
func (s *statement) cosigner() bool {
	var node named
	if !s.only(&node, apconfig.ValidateClientEndpointAlias) {
		return false
	}
	if node.line == 0 {
		return true // Refused already.
	}
	if slices.Contains(reserved, node.name) {
		s.fail("a cosigner can't be called %q, a word of the language: rename its endpoint", node.name)
		return true
	}
	if i := slices.IndexFunc(s.file.cosigners, func(c named) bool { return c.name == node.name }); i >= 0 {
		s.fail("line %d already says cosigner %s", s.file.cosigners[i].line, node.name)
		return true
	}
	s.file.cosigners = append(s.file.cosigners, node)
	return true
}

// refuses reads N ASSET from NAMES, for some networks or all.
func (s *statement) refuses(cosigner string, rest []string) bool {
	if len(rest) < 4 || rest[2] != "from" {
		return false
	}
	accounts, after, ok := list(rest[3:])
	if !ok {
		return false
	}
	networks, ok := on(after)
	if !ok {
		return false
	}
	if s.networkNames(networks) {
		s.file.caps = append(s.file.caps, capStatement{line: s.line, cosigner: cosigner, amount: rest[0], asset: rest[1], accounts: accounts, networks: networks})
	}
	return true
}

// allows reads NAMES to be rekeyed to NAMES.
func (s *statement) allows(cosigner string, rest []string) bool {
	accounts, rest, ok := list(rest)
	if !ok || !starts(rest, "to", "be", "rekeyed", "to") {
		return false
	}
	to, after, ok := list(rest[4:])
	if !ok || len(after) > 0 {
		return false
	}
	s.file.exits = append(s.file.exits, exitStatement{line: s.line, cosigner: cosigner, accounts: accounts, to: to})
	return true
}

func (s *statement) account() bool {
	names, rest, ok := list(s.words[1:])
	if !ok || !starts(rest, ":") {
		return false
	}
	kind := Kind(strings.ReplaceAll(strings.Join(rest[1:], " "), " ,", ","))
	if !slices.Contains(kinds, kind) {
		return false
	}
	for _, name := range names {
		switch declared := s.file.byName[name]; {
		case !keylabel.Valid(name):
			s.fail("account name %q: %v", name, keylabel.ErrInvalid)
		case slices.Contains(reserved, name):
			s.fail("an account can't be named %q, a word of the language", name)
		case declared != nil:
			s.fail("line %d already declares the account %s", declared.line, name)
		default:
			a := &account{named: named{name: name, line: s.line}, kind: kind}
			s.file.byName[name], s.file.accounts = a, append(s.file.accounts, a)
		}
	}
	return true
}

func (s *statement) send(from, rest []string) bool {
	assets, rest, ok := list(rest)
	if !ok || !starts(rest, "to") {
		return false
	}
	statement := sendStatement{line: s.line, from: from, assets: assets}
	if starts(rest, "to", "each", "other") {
		statement.eachOne, rest = true, rest[3:]
	} else if statement.to, rest, ok = list(rest[1:]); !ok {
		return false
	} else if slices.Equal(statement.to, []string{"anyone"}) {
		statement.toAnyone = true
	}
	if statement.networks, ok = on(rest); !ok {
		return false
	}
	if s.networkNames(statement.networks) {
		s.file.sends = append(s.file.sends, statement)
	}
	return true
}

// list reads the comma-separated names words starts with, and returns the rest.
func list(words []string) (names, rest []string, ok bool) {
	for {
		if len(words) == 0 || words[0] == "," || words[0] == ":" {
			return nil, nil, false
		}
		names, words = append(names, words[0]), words[1:]
		if len(words) == 0 || words[0] != "," {
			return names, words, true
		}
		words = words[1:]
	}
}

func starts(words []string, prefix ...string) bool {
	return len(words) >= len(prefix) && slices.Equal(words[:len(prefix)], prefix)
}

// parseAmount reads an amount of asset, which has decimals, in its base units.
func parseAmount(text, asset string, decimals int) (uint64, error) {
	whole, fraction, dotted := strings.Cut(text, ".")
	digits := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	if !digits(whole) || (dotted && (!digits(fraction) || len(fraction) > decimals)) || (len(whole) > 1 && whole[0] == '0') {
		return 0, fmt.Errorf("%q is not an amount of %s: write digits, with at most %d after a point", text, asset, decimals)
	}
	amount, err := strconv.ParseUint(whole+fraction+strings.Repeat("0", decimals-len(fraction)), 10, 64)
	if err != nil || (asset == "algo" && amount > maxSupply) {
		return 0, fmt.Errorf("%s is more %s than there is", text, asset)
	}
	return amount, nil
}

// maxSupply is every microAlgo there is.
const maxSupply = 10_000_000_000 * 1_000_000
