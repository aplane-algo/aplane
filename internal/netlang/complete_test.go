// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"slices"
	"strings"
	"testing"
)

// words is a vocabulary over the tests' names.
type words struct{ Names }

func (words) Networks() []string  { return []string{"mainnet", "testnet"} }
func (words) Signers() []string   { return []string{"vault", "vault-2"} }
func (words) Cosigners() []string { return []string{"guard", "vault"} }
func (words) Aliases() []string   { return []string{"cold", "signer", "two words"} }
func (words) Sets() []string      { return []string{"suppliers"} }
func (words) Assets(network string) []string {
	if network != "mainnet" {
		return nil
	}
	return []string{"usdc"}
}

const unfinished = `aplane network v1
network mainnet
account a, b : ed25519 anchor, guarded by falcon
account d : falcon, unrestricted
account till : falcon, bounded
a may be rekeyed only to d
b fee at most 0.01 algo
`

func TestComplete(t *testing.T) {
	const everyone = "a|b|d|till|cold|@suppliers"
	for typed, want := range map[string]string{
		"":  "signer|cosigner|account|a|b|till",
		"s": "signer",
		// The language's words are in lower case.
		"S":                              "",
		"network ":                       "mainnet|testnet",
		"network mainnet ":               "",
		"signer v":                       "vault|vault-2",
		"account ":                       "",
		"account x":                      "",
		"account x, ":                    "",
		"account x ":                     ":",
		"account x : ":                   "ed25519, unrestricted|falcon, unrestricted|falcon, bounded|ed25519 anchor, guarded by falcon",
		"account x:falcon,":              "falcon, unrestricted|falcon, bounded",
		"account x : ed25519  anchor, g": "ed25519 anchor, guarded by falcon",
		"a, ":                            "b|till",
		"a,b,t":                          "till",
		"till ":                          "may send|may be rekeyed only to|may never be rekeyed|fee at most",
		"a ":                             "may send|fee at most",
		"till, b ":                       "may send|may be rekeyed only to|may never be rekeyed",
		"a, b ":                          "may send",
		"till may be re":                 "may be rekeyed only to",
		"till may send":                  "may send",
		"till may send ":                 "algo|usdc",
		"till may send algo, ":           "usdc",
		"till may send algo ":            "to",
		"till may send algo to ":         "anyone|a|b|d|cold|@suppliers",
		"a, till may send algo to ":      "each other|anyone|" + everyone,
		"a, till may send algo to each ": "each other",
		"a, till may send algo to a, @":  "@suppliers",
		"a, till may send algo to a, ":   "b|d|till|cold|@suppliers",
		"a, till may send algo to a ":    "",
		"a, till may send algo from ":    "",
		// Never to an anchor, whose own key nothing limits.
		"b may be rekeyed only to ":       "d|till|cold|@suppliers",
		"till may be rekeyed only to d, ": "cold|@suppliers",
		"till may be rekeyed only to d ":  "",
		"till may never be rekeyed ":      "",
		"till fee at most ":               "0.01 algo",
		"till fee at most 2 ":             "algo",
		"till fee at most 2 algo ":        "",
		"# a":                             "",
		"a mäy ":                          "",
	} {
		options, partial := Complete([]byte(unfinished), typed, words{testNames{}})
		if got := strings.Join(options, "|"); got != want {
			t.Errorf("Complete(%q) = %q, want %q", typed, got, want)
		}
		for _, option := range options {
			if !strings.HasPrefix(option, partial) {
				t.Errorf("Complete(%q) offers %q for %q", typed, option, partial)
			}
		}
	}
	if options, _ := Complete([]byte("aplane network v1\nsigner vault"), "", words{testNames{}}); !slices.Equal(options, []string{"network", "cosigner", "account"}) {
		t.Errorf("a file with a signer offers %v", options)
	}
	if options, _ := Complete([]byte("nonsense"), "", words{testNames{}}); !slices.Equal(options, []string{"network", "signer", "cosigner", "account"}) {
		t.Errorf("a file that can't be read offers %v", options)
	}
}

const unfinishedCosigned = unfinished + `signer vault
cosigner c1
cosigner c2
cosigner c3
till needs c1 for payments
b may be rekeyed anywhere with c2
a, till may send algo, gold to d
c1 refuses over 5 gold from till
`

func TestCompleteCosigners(t *testing.T) {
	for typed, want := range map[string]string{
		"":                                  "cosigner|account|a|b|till|c1|c2",
		"cosigner ":                         "guard",
		"cosigner guard ":                   "",
		"till ":                             "may send|may be rekeyed only to|may never be rekeyed|may be rekeyed anywhere with c1|fee at most",
		"b ":                                "may send|needs c2 for payments",
		"a ":                                "may send|needs c1 for payments|needs c2 for payments|needs c3 for payments|fee at most",
		"a, b n":                            "needs c2 for payments",
		"b, till ":                          "may send",
		"a needs c1 f":                      "needs c1 for payments",
		"c1 ":                               "refuses over",
		"c1 refuses o":                      "refuses over",
		"c1 refuses over ":                  "",
		"c1 refuses over 1 ":                "algo",
		"c1 refuses over 1 algo ":           "from",
		"c1 refuses over 1 algo from ":      "till",
		"c1 refuses over 1 algo from till":  "till",
		"c1 refuses over 1 algo from till ": "",
		"c2 refuses over 1 algo from ":      "",
		"c2 ":                               "allows",
		"c1 refuses over 1 gold from ":      "",
		"c1 refuses over 1 usdc from ":      "",
		"c1 refuses over 1 silver from ":    "",
		"c2 allows ":                        "b",
		"c2 allows b ":                      "to be rekeyed to",
		"c2 allows b to be ":                "to be rekeyed to",
		"c2 allows b to be rekeyed to ":     "d|till|cold|@suppliers",
		"c2 allows b to be rekeyed to d, ":  "till|cold|@suppliers",
		"c2 allows b to be rekeyed to d ":   "",
	} {
		options, _ := Complete([]byte(unfinishedCosigned), typed, words{testNames{}})
		if got := strings.Join(options, "|"); got != want {
			t.Errorf("Complete(%q) = %q, want %q", typed, got, want)
		}
	}
}

// An account that has a cosigner's name is offered both one's lines, and a
// cosigner that limits all it signs is offered no more limits.
func TestCompleteSharedAndSpentNames(t *testing.T) {
	const text = "aplane network v1\nnetwork mainnet\nsigner s\ncosigner c1\naccount c1 : falcon, bounded\nc1 needs c1 for payments\nc1 may send algo to cold\nc1 fee at most 1 algo\n"
	for limit, want := range map[string]string{
		"":                                 "refuses over|may send|may be rekeyed only to|may never be rekeyed|may be rekeyed anywhere with c1",
		"c1 refuses over 1 algo from c1\n": "may send|may be rekeyed only to|may never be rekeyed|may be rekeyed anywhere with c1",
	} {
		if options, _ := Complete([]byte(text+limit), "c1 ", words{testNames{}}); strings.Join(options, "|") != want {
			t.Errorf("with %q offers %q, want %q", limit, options, want)
		}
		if options, _ := Complete([]byte(text+limit), "c", words{testNames{}}); !slices.Equal(options, []string{"cosigner", "c1"}) {
			t.Errorf("with %q starts with %q", limit, options)
		}
	}
}

// Whatever is made of the options alone is a statement, whether or not it is
// then right.
func TestOptionsMakeStatements(t *testing.T) {
	lines := 0
	var follow func(line string)
	follow = func(line string) {
		options, partial := Complete([]byte(unfinishedCosigned), line, words{testNames{}})
		if len(options) == 0 {
			lines++
			if _, problems := Check([]byte(unfinishedCosigned+line), words{testNames{}}); slices.ContainsFunc(problems, func(p Problem) bool { return p.Unread }) {
				t.Errorf("the options lead to %q, which is no statement", line)
			}
			return
		}
		for _, option := range options {
			switch option {
			case "account": // Its names are the person's to give, as an amount is.
			case "refuses over":
				follow(line + option[len(partial):] + " 1 ")
			default:
				follow(line + option[len(partial):] + " ")
			}
		}
	}
	follow("")
	follow("account x ")
	follow("a, till ")
	if lines < 60 {
		t.Errorf("only %d statements were made", lines)
	}
}

func TestCheckTellsWhatIsMissing(t *testing.T) {
	network, problems := Check([]byte(unfinished), testNames{})
	var lacks []string
	for _, problem := range problems {
		lacks = append(lacks, problem.Account+":"+problem.Lacks)
	}
	want := []string{":the signer", "a:what it may send", "a:a fee limit", "b:what it may send", "b:whether it may be rekeyed",
		"till:what it may send", "till:whether it may be rekeyed", "till:a fee limit"}
	if !slices.Equal(lacks, want) {
		t.Fatalf("lacks %q, want %q", lacks, want)
	}
	for _, note := range network.Describe().Notes {
		if strings.Contains(note, "too low") {
			t.Errorf("a fee limit not given yet is called too low: %s", note)
		}
	}
	var said []string
	for _, account := range network.Describe().Accounts {
		for _, rule := range account.Rules {
			said = append(said, account.Name+" "+rule.Text)
		}
	}
	// Nothing is said of what the file leaves open.
	want = []string{"a may be rekeyed only to d", "a makes no close-out, clawback or other type of transaction",
		"b pays at most 0.01 ALGO in fees on a transaction", "b makes no close-out, clawback or other type of transaction",
		"d follows the signer's default policy: each transaction is as its operator decides", "d a may be rekeyed to it, and then follow its rules, not their own",
		"till makes no close-out, clawback or other type of transaction"}
	if !slices.Equal(said, want) {
		t.Fatalf("says %q, want %q", said, want)
	}
	for text, want := range map[string]string{
		// The line that closes a circle is refused, before the rest is there.
		"account e : falcon, bounded\ntill may send algo to e\ne may send algo to till": "name each other in their programs",
		// And whatever else is wrong.
		"a may be rekeyed only to d\naccount e : falcon, bounded\ntill may send algo to e\ne may send algo to till": "name each other in their programs",
	} {
		if _, problems := Check([]byte(unfinished+text), testNames{}); !slices.ContainsFunc(problems, func(p Problem) bool { return p.Lacks == "" && strings.Contains(p.Detail, want) }) {
			t.Errorf("%q gives %+v", text, problems)
		}
	}
	if _, problems := Check([]byte("aplane network v1\naccount t : falcon, bounded\nt may send usdc to anyone"), testNames{}); !slices.ContainsFunc(problems, func(p Problem) bool { return strings.Contains(p.Detail, "without the network") }) {
		t.Errorf("an asset before the network gives %+v", problems)
	}
}

func TestCheckTellsWhatACosignerLacks(t *testing.T) {
	const text = "aplane network v1\nnetwork mainnet\nsigner s\ncosigner c\naccount p : falcon, unrestricted\naccount x : falcon, bounded\nx may send algo to p\nx fee at most 1 algo\n"
	network, problems := Check([]byte(text), testNames{})
	if len(problems) != 2 || problems[0].Account != "x" || problems[1].Lacks != "an account that c signs for" || problems[1].Line != 4 {
		t.Fatalf("problems = %+v", problems)
	}
	before := network.Describe()
	network, problems = Check([]byte(text+"x may be rekeyed anywhere with c\n"), testNames{})
	if len(problems) != 0 {
		t.Fatalf("problems = %+v", problems)
	}
	closed := network.Describe()
	if fresh := closed.Since(before); len(fresh.Accounts) != 1 || len(fresh.Accounts[0].Rules) != 2 {
		t.Fatalf("Since() = %+v", fresh)
	}
	network, _ = Check([]byte(text+"x may be rekeyed anywhere with c\nc allows x to be rekeyed to p\n"), testNames{})
	fresh := network.Describe().Since(closed)
	if len(fresh.Accounts) != 2 || fresh.Accounts[1].Rules[0] != (Rule{Text: "c signs a rekey only to p", HeldBy: HeldByCosigner}) {
		t.Fatalf("Since() = %+v", fresh)
	}
}

// A line that is wrong is the only problem: what it would have said is not
// called missing.
func TestCheckTellsWrongFromMissing(t *testing.T) {
	_, problems := Check([]byte("aplane network v1\nnetwork mainnet\naccount t : falcon, bounded\nt may send algo to stranger\nt may never be rekeyed\nt fee at most 1 algo\nsigner s"), testNames{})
	if len(problems) != 1 || problems[0].Lacks != "" || problems[0].Line != 4 {
		t.Fatalf("problems = %+v", problems)
	}
}

// An account rekeyed to itself is told so once, and not as a circle too.
func TestCheckSaysOneThingOnce(t *testing.T) {
	_, problems := Check([]byte(unfinished+"till may be rekeyed only to till"), testNames{})
	problems = slices.DeleteFunc(problems, func(p Problem) bool { return p.Lacks != "" })
	if len(problems) != 1 || !strings.Contains(problems[0].Detail, "rekeyed to itself") {
		t.Fatalf("problems = %+v", problems)
	}
}

func TestSince(t *testing.T) {
	describe := func(text string) Description {
		network, _ := Check([]byte(text), testNames{})
		return network.Describe()
	}
	before := describe(unfinished)
	fresh := describe(unfinished + "a, till may send usdc to cold\n").Since(before)
	if len(fresh.Accounts) != 2 || fresh.Accounts[0].Name != "a" || len(fresh.Accounts[0].Rules) != 3 || len(fresh.Names) != 1 || fresh.Names[0].Name != "cold" || len(fresh.Notes) != 0 {
		t.Fatalf("Since() = %+v", fresh)
	}
	if same := before.Since(before); len(same.Accounts)+len(same.Names)+len(same.Notes) != 0 {
		t.Fatalf("nothing changed, and Since() = %+v", same)
	}
}
