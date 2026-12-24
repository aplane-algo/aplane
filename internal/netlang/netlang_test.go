// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package netlang

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata")

func addressOf(b byte) string { return types.Address{b}.String() }

// crooked is a second spelling of an address: its last character has bits that
// mean nothing.
var crooked = strings.TrimSuffix(addressOf(1), "E") + "F"

// testNames are apshell's names in these tests.
type testNames struct{}

func (testNames) CheckNetwork(network string) error {
	if network != "mainnet" {
		return fmt.Errorf("no network %s", network)
	}
	return nil
}

func (testNames) Alias(name string) (string, bool) {
	address, ok := map[string]string{"cold": addressOf(1), "shop": addressOf(2), "taken": addressOf(3), "nobody": types.ZeroAddress.String(), "crooked": crooked, "anyone": addressOf(5)}[name]
	return address, ok
}

func (testNames) Set(name string) ([]string, error) {
	addresses, ok := map[string][]string{"suppliers": {addressOf(4), addressOf(2)}, "none": {}}[name]
	if !ok {
		return nil, fmt.Errorf("set %s does not exist", name)
	}
	return addresses, nil
}

func (testNames) Asset(ref, _ string) (uint64, error) {
	id, ok := map[string]uint64{"usdc": 31566704, "gold": 246516580, "31566704": 31566704, "0": 0}[ref]
	if !ok {
		return 0, fmt.Errorf("no asset %s", ref)
	}
	return id, nil
}

const mesh = `# Three accounts that pay each other, and one they recover to.
aplane network v1

network mainnet
signer  ap5

account a, b, c : ed25519 anchor, guarded by falcon
account d       : falcon, unrestricted

a, b, c may send algo, usdc to each other
a, b, c may be rekeyed only to d
a, b, c fee at most 0.01 algo
`

// Everything the language says but anchors: names from apshell, assets apart by
// recipient, and an account of a node whose name is no label.
const shop = `aplane network v1
fees fee at most 1 algo
account till, fees:falcon,bounded
account staff: ed25519, unrestricted
till may send usdc, gold to @suppliers, shop
till may send algo to fees, till
till may never be rekeyed
till fee at most 0.02 algo
fees may send algo to anyone
fees may be rekeyed only to cold, ` + "Z" + `
network mainnet
signer Main.1
`

func shopFile() string { return strings.Replace(shop, "cold, Z", "cold, "+addressOf(9), 1) }

func compile(t *testing.T, text string) *Network {
	t.Helper()
	network, err := Compile([]byte(text), testNames{})
	if err != nil {
		t.Fatal(err)
	}
	return network
}

// The same file gives the same deployment and policies, byte for byte, and they
// pass the checks a hand-written deployment gets.
func TestFilesAreGolden(t *testing.T) {
	for name, text := range map[string]string{"mesh": mesh, "shop": shopFile()} {
		t.Run(name, func(t *testing.T) {
			files := compile(t, text).Files()
			if again := compile(t, text).Files(); !maps.EqualFunc(files, again, bytes.Equal) {
				t.Fatal("two compilations differ")
			}
			dir := filepath.Join("testdata", name)
			for path, data := range files {
				golden := filepath.Join(dir, path)
				if *updateGolden {
					if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(golden, data, 0o644); err != nil {
						t.Fatal(err)
					}
				}
				if want, err := os.ReadFile(golden); err != nil || !bytes.Equal(data, want) {
					t.Errorf("%s differs from its golden (run with -update-golden), %v:\n%s", path, err, data)
				}
			}
			d, err := deployment.Parse(files[DeploymentFile])
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := deployment.Bind(d, files)
			if err != nil || len(bundle.Warnings) != 0 {
				t.Fatalf("Bind() = %v, warnings %+v", err, bundle.Warnings)
			}
			if got := len(bundle.PolicyFiles()); got != len(files)-1 {
				t.Errorf("the deployment names %d policy files of %d", got, len(files)-1)
			}
		})
	}
}

// Order, spacing and comments mean nothing.
func TestOrderMeansNothing(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(mesh), "\n")
	statements := lines[2:]
	slices.Reverse(statements)
	text := "aplane network v1\r\n" + strings.ReplaceAll(strings.Join(statements, "   # é\r\n"), ", ", " ,")
	a, b := compile(t, mesh).Files(), compile(t, text).Files()
	for path := range a {
		if path != DeploymentFile && !bytes.Equal(a[path], b[path]) {
			t.Errorf("%s differs:\n%s\n%s", path, a[path], b[path])
		}
	}
	// Its accounts are in the file's order, which the deployment sorts.
	x, errX := deployment.Parse(a[DeploymentFile])
	y, errY := deployment.Parse(b[DeploymentFile])
	if errX != nil || errY != nil || len(x.Keys) != 7 || len(y.Keys) != 7 {
		t.Fatalf("%v, %v", errX, errY)
	}
	for i := range x.Keys {
		if fmt.Sprintf("%+v", *x.Keys[i]) != fmt.Sprintf("%+v", *y.Keys[i]) {
			t.Errorf("key %+v is %+v", *x.Keys[i], *y.Keys[i])
		}
	}
}

func TestNamesAreGivenWithTheirAddresses(t *testing.T) {
	want := []ResolvedName{{"@suppliers", []string{addressOf(4), addressOf(2)}}, {"cold", []string{addressOf(1)}}, {"shop", []string{addressOf(2)}}}
	if got := compile(t, shopFile()).Names; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Names = %v, want %v", got, want)
	}
}

// A line the language refuses is reported by its number, and says why.
func TestRefusals(t *testing.T) {
	const start = "aplane network v1\nnetwork mainnet\nsigner ap5\n"
	const bounded = start + "account x : falcon, bounded\naccount y : falcon, bounded\naccount p : falcon, unrestricted\naccount h : ed25519 anchor, guarded by falcon\n"
	const rest = "x may send algo to p\ny may send algo to p\nh may send algo to p\nx, y, h may never be rekeyed\nx, y, h fee at most 1 algo\n"
	var targets []string
	for i := range maxRekeyTargets + 1 {
		targets = append(targets, addressOf(byte(i+10)))
	}
	if _, err := Compile([]byte(bounded+rest), testNames{}); err != nil {
		t.Fatalf("the file the cases change: %v", err)
	}
	if _, err := Compile([]byte(strings.Replace(bounded+rest, "x, y, h may never be rekeyed", "x may be rekeyed only to "+strings.Join(targets[1:], ", ")+"\ny, h may never be rekeyed", 1)), testNames{}); err != nil {
		t.Fatalf("%d rekey targets: %v", maxRekeyTargets, err)
	}
	for name, tt := range map[string]struct{ text, want string }{
		"empty":                {"# nothing\n", `the file is empty`},
		"no header":            {"network mainnet\n", `line 1: the first statement is "aplane network v1"`},
		"another version":      {"aplane network v2\n", "line 1: the first statement"},
		"too large":            {strings.Repeat("#", MaxFileBytes+1), "more than"},
		"no network":           {"aplane network v1\nsigner s\naccount p : falcon, unrestricted\n", "the network is missing"},
		"no signer":            {"aplane network v1\nnetwork mainnet\naccount p : falcon, unrestricted\n", "the signer is missing"},
		"no account":           {start, "declares no account"},
		"unknown network":      {"aplane network v1\nnetwork testnet\nsigner s\naccount p : falcon, unrestricted\n", "line 2: no network testnet"},
		"two networks":         {start + "network mainnet\n", "line 4: line 2 already says network mainnet"},
		"two signers":          {start + "signer other\n", "line 4: line 3 already says signer ap5"},
		"bad signer":           {start + "signer a/b\n", "line 4: alias"},
		"bad network name":     {start + "network MAIN\n", "line 4: invalid network id"},
		"no statement":         {start + "x can send algo to y\n", "line 4: not a statement of the language; a statement is one of:"},
		"trailing words":       {bounded + rest + "x may never be rekeyed again\n", "line 13: not a statement"},
		"empty list entry":     {bounded + rest + "x, , y may send algo to p\n", "line 13: not a statement"},
		"unknown kind":         {start + "account x : rsa, bounded\n", "line 4: not a statement"},
		"hidden character":     {start + "account x\u202e : falcon, bounded\n", `line 4: '\u202e' is not a plain ASCII character`},
		"bad account name":     {start + "account Xy : falcon, bounded\n", `line 4: account name "Xy"`},
		"reserved name":        {start + "account each : falcon, bounded\n", `line 4: an account can't be named "each"`},
		"declared twice":       {bounded + "account x : falcon, bounded\n", "line 8: line 4 already declares the account x"},
		"an alias's name":      {start + "account taken : falcon, unrestricted\n", "line 4: taken is an apshell alias too"},
		"a guard's name":       {bounded + "account h-guard : falcon, unrestricted\n", "line 8: h-guard is the name of h's guard"},
		"a long guard":         {start + "account " + strings.Repeat("a", 60) + " : ed25519 anchor, guarded by falcon\n", "too long"},
		"no send":              {bounded + strings.Replace(rest, "x may send algo to p\n", "", 1), "line 4: nothing says what x may send"},
		"no rekey rule":        {bounded + strings.Replace(rest, "x, y, h may", "y, h may", 1), "line 4: nothing says whether x may be rekeyed"},
		"no fee limit":         {bounded + strings.Replace(rest, "x, y, h fee", "x, h fee", 1), "line 5: y has no fee limit"},
		"a rule for nobody":    {bounded + rest + "z may send algo to p\n", "line 13: z is no account this file declares"},
		"a rule for an alias":  {bounded + rest + "cold may never be rekeyed\n", "line 13: cold is no account this file declares"},
		"unrestricted ruled":   {bounded + rest + "p fee at most 1 algo\n", "line 13: p is unrestricted"},
		"a subject twice":      {bounded + rest + "x, x may send algo to p\n", "line 13: x is named twice"},
		"two rekey rules":      {bounded + rest + "x may be rekeyed only to p\n", "line 13: line 11 already gives x a rule on rekeying"},
		"two fee limits":       {bounded + rest + "x fee at most 1 algo\n", "line 13: line 12 already gives x a fee limit"},
		"fee of 0":             {bounded + rest + "x fee at most 0 algo\n", "line 13: a fee limit is more than 0"},
		"fee of 7 decimals":    {bounded + rest + "x fee at most 0.0000001 algo\n", "line 13: \"0.0000001\" is not an amount"},
		"fee of 01":            {bounded + rest + "x fee at most 01 algo\n", "is not an amount"},
		"fee with a sign":      {bounded + rest + "x fee at most -1 algo\n", "is not an amount"},
		"fee without a digit":  {bounded + rest + "x fee at most .5 algo\n", "is not an amount"},
		"fee over the supply":  {bounded + rest + "x fee at most 10000000001 algo\n", "more ALGO than there is"},
		"fee in another asset": {bounded + rest + "x fee at most 1 usdc\n", "line 13: not a statement"},
		"unknown asset":        {bounded + rest + "x may send silver to p\n", "line 13: no asset silver"},
		"asset 0":              {bounded + rest + "x may send 0 to p\n", "line 13: an asset ID is not 0"},
		"an asset twice":       {bounded + rest + "x may send usdc, 31566704 to p\n", "line 13: asset 31566704 is named twice"},
		"unknown recipient":    {bounded + rest + "x may send algo to who\n", "line 13: who is no account this file declares, no apshell alias and no address"},
		"unknown set":          {bounded + rest + "x may send algo to @who\n", "line 13: set who does not exist"},
		"empty set":            {bounded + rest + "x may send algo to @none\n", "line 13: the set @none is empty"},
		"the zero address":     {bounded + rest + "x may send algo to nobody\n", "line 13: nobody stands for"},
		"a second spelling":    {bounded + rest + "x may send algo to crooked\n", "line 13: crooked stands for"},
		"an address misspelt":  {bounded + rest + "x may send algo to " + crooked + "\n", "no apshell alias and no address"},
		"a word as a name":     {bounded + rest + "x may send algo to anyone, p\n", "line 13: anyone is a word of the language"},
		"a word to rekey to":   {bounded + strings.Replace(rest, "x, y, h may never be rekeyed", "x may be rekeyed only to anyone\ny, h may never be rekeyed", 1), "line 11: anyone is a word"},
		"a comment that hides": {bounded + rest + "x may send algo to anyone #\rx may send algo to p\n", `line 13: '\r' in the comment`},
		"a comment reversed":   {start + "account x : falcon, bounded # \u202e\n", `line 4: '\u202e' in the comment`},
		"only itself":          {bounded + rest + "x may send algo to x\n", "line 13: x may send only to itself"},
		"each other, alone":    {bounded + rest + "x may send algo to each other\n", "line 13: each other needs two accounts"},
		"rekeyed to itself":    {bounded + strings.Replace(rest, "x, y, h may never be rekeyed", "x may be rekeyed only to x\ny, h may never be rekeyed", 1), "line 11: x would be rekeyed to itself"},
		"rekeyed to an anchor": {bounded + strings.Replace(rest, "x, y, h may never be rekeyed", "x may be rekeyed only to h\ny, h may never be rekeyed", 1), "line 11: h is an anchor"},
		"too many rekey targets": {bounded + strings.Replace(rest, "x, y, h may never be rekeyed", "x may be rekeyed only to "+strings.Join(targets, ", ")+"\ny, h may never be rekeyed", 1),
			"line 11: that is 17 addresses"},
		"a cycle":              {bounded + rest + "x, y may send algo to each other\n", "line 4: x → y → x name each other in their programs"},
		"a cycle by recovery":  {bounded + strings.Replace(rest, "x, y, h may never be rekeyed", "x may be rekeyed only to y\ny may be rekeyed only to x\nh may never be rekeyed", 1), "x → y → x name each other"},
		"a cycle of another's": {bounded + "account u : falcon, bounded\nu may send algo to x\nu may never be rekeyed\nu fee at most 1 algo\n" + rest + "x, y may send algo to each other\n", "x → y → x name each other"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Compile([]byte(tt.text), testNames{})
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Compile() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// An account opts in to what it is sent, though it never sends it, and each of
// several declared recipients is one.
func TestReceivedAssetsAreOptedInTo(t *testing.T) {
	network := compile(t, `aplane network v1
network mainnet
signer ap5
account x, y, z : falcon, bounded
account p, q : falcon, unrestricted
x may send usdc to y, z, p
y, z may send algo to p, q
x, y, z may never be rekeyed
x, y, z fee at most 1 algo
`)
	usdc := []Asset{{ID: 31566704, Name: "usdc"}}
	for i, want := range [][]string{{"y", "z", "p"}, {"p", "q"}, {"p", "q"}} {
		a := network.Accounts[i]
		var to []string
		for _, party := range a.Sends[0].To {
			to = append(to, party.Account)
		}
		if !slices.Equal(a.OptIn, usdc) || !slices.Equal(to, want) {
			t.Errorf("%s opts in to %v and pays %v, want %v and %v", a.Name, a.OptIn, to, usdc, want)
		}
	}
	if x, y := network.Accounts[0].spendEffects(), network.Accounts[1].spendEffects(); !slices.Equal(x, []string{"axfer", "asset_opt_in"}) || !slices.Equal(y, []string{"pay", "asset_opt_in"}) {
		t.Errorf("spend effects %v and %v", x, y)
	}
}

// An account that others recover to governs them too, however many rekeys away
// they are.
func TestRecoveredAccountsFollowTheRulesOfTheOneTheyReach(t *testing.T) {
	network := compile(t, `aplane network v1
network mainnet
signer ap5
account a : ed25519 anchor, guarded by falcon
account x, r, s : falcon, bounded
a may send algo to x
x, r, s may send algo to anyone
a, x may be rekeyed only to r
r may be rekeyed only to s
s may never be rekeyed
a, x, r, s fee at most 0.0019 algo
`)
	for i, want := range [][]string{nil, nil, {"a", "x"}, {"a", "x", "r"}} {
		if a := network.Accounts[i]; !slices.Equal(a.Recovers, want) {
			t.Errorf("%s recovers %v, want %v", a.Name, a.Recovers, want)
		}
	}
	if notes := strings.Join(network.Describe().Notes, "\n"); !strings.Contains(notes, "The fee limit of a, x, r and s is too low") {
		t.Errorf("notes = %s", notes)
	}
}

// The least a transaction costs is what the program's own maker says it is.
func TestMinFalconFeeIsTheHosts(t *testing.T) {
	host, err := plainhost.Wrap(falcon1024v1.NewProvider(), plainhost.Base{OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling, DefaultMaxFee: boundary.DefaultMaxFee})
	if err != nil {
		t.Fatal(err)
	}
	for _, fee := range []uint64{minFalconFee - 1, minFalconFee} {
		warnings, err := host.CreationWarnings(map[string]string{
			boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipients: addressOf(1),
			boundary.ParameterRekeyAuthority: boundary.RekeyRefused, boundary.ParameterMaxFee: strconv.FormatUint(fee, 10),
		})
		if err != nil || (len(warnings) > 0) != (fee < minFalconFee) {
			t.Errorf("the host warns of a fee limit of %d: %q, %v", fee, warnings, err)
		}
	}
}

// Every problem is reported at once, by line, and the statements' forms once.
func TestEveryProblemIsReported(t *testing.T) {
	_, err := Compile([]byte("aplane network v1\nwhat is this\nnetwork mainnet\nsigner a/b\nand this\n"), testNames{})
	var invalid *Error
	if !errors.As(err, &invalid) || len(invalid.Problems) != 3 || strings.Count(err.Error(), "a statement is one of") != 1 {
		t.Fatalf("Compile() error = %v", err)
	}
	for i, line := range []int{2, 4, 5} {
		if invalid.Problems[i].Line != line {
			t.Errorf("problem %d is of line %d, want %d", i, invalid.Problems[i].Line, line)
		}
	}
}

func TestDescribe(t *testing.T) {
	for name, text := range map[string]string{"mesh": mesh, "shop": shopFile()} {
		var got strings.Builder
		d := compile(t, text).Describe()
		fmt.Fprintf(&got, "%s %s\n", d.Network, d.Signer)
		for _, account := range d.Accounts {
			fmt.Fprintf(&got, "%s: %s\n", account.Name, account.Kind)
			for _, rule := range account.Rules {
				fmt.Fprintf(&got, "  %s [%s]\n", rule.Text, rule.HeldBy)
			}
		}
		got.WriteString(strings.Join(d.Notes, "\n") + "\n")
		golden := filepath.Join("testdata", name, "description.txt")
		if *updateGolden {
			if err := os.WriteFile(golden, []byte(got.String()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want, err := os.ReadFile(golden); err != nil || got.String() != string(want) {
			t.Errorf("%s differs (run with -update-golden), %v:\n%s", golden, err, got.String())
		}
	}
}
