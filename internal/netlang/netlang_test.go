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
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/hostmeta"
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

func (testNames) Networks() []string { return []string{"localnet", "mainnet", "testnet"} }

func (testNames) CheckNetwork(network string) error {
	if !slices.Contains(testNames{}.Networks(), network) {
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

// LocalNet has no asset, and testnet one of the name usdc.
func (testNames) Asset(ref, network string) (uint64, error) {
	if id, err := strconv.ParseUint(ref, 10, 64); err == nil {
		return id, nil
	}
	id, ok := map[string]uint64{"usdc mainnet": 31566704, "gold mainnet": 246516580, "usdc testnet": 10458941}[ref+" "+network]
	if !ok {
		return 0, fmt.Errorf("no asset %s on %s", ref, network)
	}
	return id, nil
}

func (testNames) Decimals(id uint64, _ string) (int, error) {
	decimals, ok := map[uint64]int{31566704: 6, 246516580: 0, 10458941: 2}[id]
	if !ok {
		return 0, fmt.Errorf("asset %d is not known", id)
	}
	return decimals, nil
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

// Every way a cosigner signs: for payments, for rekeys, and for both. The first
// two are the walkthroughs of docs/USER_DEPLOY.md.
const cosigned = `aplane network v1
network mainnet
signer vault
cosigner finance-cosigner
cosigner Control.2
account hot : ed25519, unrestricted
account treasury, pool, reserve : falcon, bounded
account a, b : ed25519 anchor, guarded by falcon
account till : falcon, bounded

till may send algo to hot
till may never be rekeyed
till fee at most 0.003 algo
treasury may send algo to hot
treasury needs finance-cosigner for payments
finance-cosigner refuses over 0.5 algo from treasury
treasury may never be rekeyed

a, b may send algo to each other
a, b may be rekeyed anywhere with finance-cosigner
finance-cosigner allows a to be rekeyed to cold, @suppliers

pool may send algo, usdc to a, hot
pool needs Control.2 for payments
Control.2 refuses over 2.5 usdc from pool
Control.2 refuses over 1 algo from pool
pool may be rekeyed only to reserve
reserve may send algo to anyone
reserve needs Control.2 for payments
reserve may be rekeyed anywhere with Control.2
Control.2 allows reserve to be rekeyed to hot
treasury, a, reserve fee at most 0.02 algo
b fee at most 0.003 algo
pool fee at most 0.003 algo
`

// Several networks: assets that all, some or one of them have, by another ID on
// each, limits in units and amounts that differ, and rekeys on each.
const networks = `aplane network v1
network mainnet, testnet, localnet
signer vault
cosigner control
account a, b : ed25519 anchor, guarded by falcon
account pool, till : falcon, bounded
account cash : falcon, unrestricted

a, b may send algo to each other
a may send usdc to b on testnet, mainnet
a, b may be rekeyed only to cash
pool may send algo, usdc to cash on mainnet, testnet
pool may send 7 to cash on localnet
pool needs control for payments
control refuses over 2.5 usdc from pool on mainnet, testnet
control refuses over 1 algo from pool on mainnet
control refuses over 50 algo from pool on testnet
pool may be rekeyed anywhere with control
till may send algo to anyone
till may send gold to anyone on mainnet
till needs control for payments
control refuses over 1 algo from till
till may never be rekeyed
a, b, pool, till fee at most 0.02 algo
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
	for name, text := range map[string]string{"mesh": mesh, "shop": shopFile(), "cosigned": cosigned, "networks": networks} {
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
		"unknown network":      {"aplane network v1\nnetwork betanet\nsigner s\naccount p : falcon, unrestricted\n", "line 2: no network betanet"},
		"two networks":         {start + "network mainnet\n", "line 4: line 2 already says the network"},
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
		"fee over the supply":  {bounded + rest + "x fee at most 10000000001 algo\n", "more algo than there is"},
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

// What a file says of its networks is refused by its line when it is wrong.
func TestNetworkRefusals(t *testing.T) {
	const rest = "signer ap5\naccount x : falcon, bounded\naccount p : falcon, unrestricted\nx may send algo to p\nx may never be rekeyed\nx fee at most 1 algo\n"
	const several = "aplane network v1\nnetwork mainnet, testnet, localnet\n" + rest
	const every = "aplane network v1\nnetwork *\n" + rest
	const limited = "cosigner c\nx needs c for payments\nx may send usdc to p on mainnet, testnet\n"
	for _, text := range []string{several, every, several + "x may send usdc to p on mainnet, testnet\n", every + "x may send 5 to anyone on localnet\n",
		several + "cosigner c\nx needs c for payments\nc refuses over 1 algo from x on mainnet\nc refuses over 2 algo from x on testnet, localnet\n"} {
		compile(t, text)
	}
	for name, tt := range map[string]struct{ text, want string }{
		"named twice":        {"aplane network v1\nnetwork mainnet, testnet, mainnet\n" + rest, "line 2: network mainnet is named twice"},
		"one unknown":        {"aplane network v1\nnetwork mainnet, betanet\n" + rest, "line 2: no network betanet"},
		"every one and one":  {"aplane network v1\nnetwork *, mainnet\n" + rest, "line 2: invalid network id"},
		"without a comma":    {"aplane network v1\nnetwork mainnet testnet\n" + rest, "line 2: not a statement"},
		"two lines":          {several + "network *\n", "line 9: line 2 already says the network"},
		"an anchor on every": {every + "account h : ed25519 anchor, guarded by falcon\nh may send algo to p\nh may never be rekeyed\nh fee at most 1 algo\n", "line 2: h is an anchor, which takes a rekey on each network"},
		"an asset one lacks": {several + "x may send usdc to p\n", "line 9: no asset usdc on localnet. To leave such networks out, end the line with: on mainnet, testnet"},
		"an asset * lacks":   {every + "x may send gold to p\n", "line 9: no asset gold on localnet. To leave such networks out, end the line with: on mainnet"},
		"an asset all lack":  {several + "x may send silver to p\n", "line 9: no asset silver on mainnet"},
		"an ID on several":   {several + "x may send 7 to p on mainnet, testnet\n", "line 9: 7 is another asset on each network: end the line with the one it is for, such as: on mainnet"},
		"on no network":      {several + "x may send algo to p on\n", "line 9: not a statement"},
		"on another network": {"aplane network v1\nnetwork mainnet, testnet\n" + rest + "x may send algo to p on localnet\n", "line 9: localnet is no network of this file, whose network line says mainnet and testnet"},
		"on one twice":       {several + "x may send algo to p on mainnet, mainnet\n", "line 9: network mainnet is named twice"},
		"after each other":   {several + "x may send algo to each other mainnet\n", "line 9: not a statement"},
		// What x sends on localnet by its ID would have no limit.
		"a limit one lacks":       {several + limited + "x may send 5 to p on localnet\nc refuses over 1 usdc from x\n", "line 13: no asset usdc on localnet. To leave such networks out, end the line with: on mainnet, testnet"},
		"a limit by ID":           {several + limited + "c refuses over 1 31566704 from x\n", "line 12: 31566704 is another asset on each network"},
		"a limit where it can't":  {several + limited + "c refuses over 1 gold from x on mainnet\n", "line 12: x may send no gold (246516580) on mainnet"},
		"a limit elsewhere":       {several + limited + "c refuses over 1 algo from x on betanet\n", "line 12: betanet is no network of this file"},
		"a limit where none goes": {strings.Replace(several, "algo to p", "algo to p on testnet", 1) + limited + "c refuses over 1 algo from x on mainnet\n", "line 12: x may send no algo on mainnet"},
		"two limits on one":       {several + limited + "c refuses over 1 algo from x on mainnet, testnet\nc refuses over 2 algo from x on localnet, testnet\n", "line 13: x has a limit on algo already"},
		"two limits by two names": {several + limited + "c refuses over 1 usdc from x on mainnet\nc refuses over 2 31566704 from x on mainnet\n", "line 13: x has a limit on 31566704 already"},
		"units one lacks":         {several + limited + "c refuses over 1.555 usdc from x on mainnet, testnet\n", `line 12: "1.555" is not an amount of usdc: write digits, with at most 2`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Compile([]byte(tt.text), testNames{})
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Compile() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// Naming a network more changes no key: the accounts stay the ones they are.
func TestNetworksAreInNoProgram(t *testing.T) {
	keys := func(text string) []*deployment.Key {
		d, err := deployment.Parse(compile(t, text).Files()[DeploymentFile])
		if err != nil {
			t.Fatal(err)
		}
		return d.Keys
	}
	one, two := keys(strings.Replace(cosigned, "usdc to a, hot", "usdc to a, hot on mainnet", 1)), keys(strings.NewReplacer("network mainnet", "network mainnet, testnet", "usdc to a, hot", "usdc to a, hot on mainnet").Replace(cosigned))
	if len(one) == 0 || !reflect.DeepEqual(one, two) {
		t.Fatalf("the keys are %+v and %+v", one, two)
	}
}

// Until the network is said, nothing else is wrong for want of it.
func TestRulesBeforeTheNetwork(t *testing.T) {
	text := strings.Replace(cosigned, "network mainnet\n", "", 1) + "treasury may send usdc to hot on mainnet\nfinance-cosigner refuses over 1 usdc from treasury on mainnet\n"
	_, problems := Check([]byte(text), testNames{})
	for _, problem := range problems {
		if problem.Lacks == "" && !strings.Contains(problem.Detail, "can't be looked up without the network") {
			t.Errorf("problem %+v", problem)
		}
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
	usdc := []Asset{{Name: "usdc", IDs: map[string]uint64{"mainnet": 31566704}}}
	for i, want := range [][]string{{"y", "z", "p"}, {"p", "q"}, {"p", "q"}} {
		a := network.Accounts[i]
		var to []string
		for _, party := range a.Sends[0].To {
			to = append(to, party.Account)
		}
		if !reflect.DeepEqual(a.OptIn, usdc) || !slices.Equal(to, want) {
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

// What a transaction costs is what the program's own maker says it is.
func TestFeesAreTheHosts(t *testing.T) {
	host, err := plainhost.Wrap(falcon1024v1.NewProvider(), plainhost.Base{OpcodeCeiling: lsigresource.SingleTransactionOpcodeCeiling, DefaultMaxFee: boundary.DefaultMaxFee})
	if err != nil {
		t.Fatal(err)
	}
	keySize, _, _ := hostmeta.CosignerSizes(hostmeta.DefaultCosignerComponentKeyType)
	var many []string
	for i := range 300 {
		many = append(many, types.Address{byte(i), byte(i>>8) + 1}.String())
	}
	short := func(fee uint64, recipients int, scope string) bool {
		params := map[string]string{
			boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipients: strings.Join(many[:recipients], ","),
			boundary.ParameterRekeyAuthority: boundary.RekeyRefused, boundary.ParameterMaxFee: strconv.FormatUint(fee, 10),
		}
		if scope != "" {
			params[boundary.ParameterRekeyAuthority], params[boundary.ParameterCosignerScope] = boundary.RekeySpendingKey, scope
			params[hostmeta.CosignerPublicKeyParameter] = strings.Repeat("ab", keySize)
		}
		warnings, err := host.CreationWarnings(params)
		if err != nil {
			t.Fatal(err)
		}
		return len(warnings) > 0
	}
	if !short(minFalconFee-1, 1, "") || short(minFalconFee, 1, "") {
		t.Errorf("a transaction does not cost %d", minFalconFee)
	}
	if !short(cosignedFee-1, len(many), boundary.CosignerScopeAll) || short(cosignedFee, len(many), boundary.CosignerScopeAll) || short(cosignedFee, 1, boundary.CosignerScopeAll) {
		t.Errorf("a cosigned transaction does not cost up to %d", cosignedFee)
	}
	if !short(cosignedRekeyFee-100, 1, boundary.CosignerScopeRekeyOnly) || short(cosignedRekeyFee, 1, boundary.CosignerScopeRekeyOnly) || short(cosignedRekeyFee, 17, boundary.CosignerScopeRekeyOnly) || short(cosignedRekeyFee, len(many), boundary.CosignerScopeRekeyOnly) {
		t.Errorf("a cosigned rekey does not cost up to %d", cosignedRekeyFee)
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

// A line about a cosigner is refused by its number, and says why.
func TestCosignerRefusals(t *testing.T) {
	const base = "aplane network v1\nnetwork mainnet\nsigner ap5\ncosigner c1\ncosigner c2\naccount x, y : falcon, bounded\naccount p : falcon, unrestricted\nx may send algo to p\ny may send gold to p\nx, y fee at most 1 algo\n"
	const rest = "x needs c1 for payments\nx may never be rekeyed\ny may be rekeyed anywhere with c2\n"
	if _, err := Compile([]byte(base+rest), testNames{}); err != nil {
		t.Fatalf("the file the cases change: %v", err)
	}
	for name, tt := range map[string]struct{ text, want string }{
		"declared twice":        {base + rest + "cosigner c1\n", "line 14: line 4 already says cosigner c1"},
		"the signer":            {base + rest + "cosigner ap5\n", "line 14: ap5 is the signer"},
		"a word":                {base + rest + "cosigner network\n", `line 14: a cosigner can't be called "network"`},
		"no endpoint name":      {base + rest + "cosigner a/b\n", "line 14: alias"},
		"not needed":            {base + strings.Replace(rest, "anywhere with c2", "only to p", 1), "line 5: nothing needs c2"},
		"not declared":          {base + rest + "y needs c3 for payments\n", "line 14: c3 is no cosigner this file declares"},
		"no exit's cosigner":    {base + strings.Replace(rest, "with c2", "with c3", 1), "line 13: c3 is no cosigner"},
		"two for one account":   {base + rest + "y needs c1 for payments\n", "line 14: y has the cosigner c2 already"},
		"needed twice":          {base + rest + "x needs c1 for payments\n", "line 14: line 11 already gives x a cosigner for payments"},
		"an unrestricted one":   {base + rest + "p needs c1 for payments\n", "line 14: p is unrestricted"},
		"needed for everything": {base + rest + "y needs c2 for everything\n", "line 14: not a statement"},
		"two rekey rules":       {base + rest + "x may be rekeyed anywhere with c1\n", "line 14: line 12 already gives x a rule on rekeying"},
		"anywhere, alone":       {base + rest + "x may be rekeyed anywhere\n", "line 14: not a statement"},
		"a limit it can't hold": {base + rest + "c2 refuses over 1 gold from y\n", "line 14: c2 signs no payment of y"},
		"another's limit":       {base + rest + "c2 refuses over 1 algo from x\n", "line 14: c2 signs no payment of x"},
		"a limit on nothing":    {base + rest + "c1 refuses over 1 gold from x\n", "line 14: x may send no gold (246516580)"},
		"two limits":            {base + rest + "c1 refuses over 1 algo from x\nc1 refuses over 2 algo from x\n", "line 15: x has a limit on algo already"},
		"a limit of 0":          {base + rest + "c1 refuses over 0.0 algo from x\n", "line 14: an amount to refuse over is more than 0"},
		"too many decimals":     {base + rest + "c1 refuses over 1.0000001 algo from x\n", `line 14: "1.0000001" is not an amount of algo`},
		"decimals it has not":   {base + rest + "x may send gold to p\nc1 refuses over 1.5 gold from x\n", `line 15: "1.5" is not an amount of gold`},
		"more than a policy's":  {base + rest + "x may send gold to p\nc1 refuses over 18446744073709551616 gold from x\n", "line 15: 18446744073709551616 is more gold than there is"},
		"an unknown asset":      {base + rest + "c1 refuses over 1 silver from x\n", "line 14: no asset silver"},
		"an exit it can't open": {base + rest + "c1 allows x to be rekeyed to p\n", "line 14: c1 signs no rekey of x"},
		"another's exit":        {base + rest + "c1 allows y to be rekeyed to p\n", "line 14: c1 signs no rekey of y"},
		"an exit to nobody":     {base + rest + "c2 allows y to be rekeyed to who\n", "line 14: who is no account"},
		"an exit to itself":     {base + rest + "c2 allows y to be rekeyed to y\n", "line 14: y would be rekeyed to itself"},
		"an exit to an anchor":  {base + rest + "account h : ed25519 anchor, guarded by falcon\nh may send algo to p\nh may never be rekeyed\nh fee at most 1 algo\nc2 allows y to be rekeyed to h\n", "line 18: h is an anchor"},
		"a long key name":       {base + rest + "account " + strings.Repeat("a", 60) + " : falcon, bounded\n" + strings.Repeat("a", 60) + " needs c1 for payments\n", "line 15: c1's key for"},
		"a limit with no node":  {base + rest + "c9 refuses over 1 algo from x\n", "line 14: c9 is no cosigner this file declares"},
		"an exit with no node":  {base + rest + "c9 allows y to be rekeyed to p\n", "line 14: c9 is no cosigner this file declares"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Compile([]byte(tt.text), testNames{})
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Compile() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// Accounts of one name on several signers have cosigner keys of their own,
// whatever the signers are called.
func TestCosignerKeysAreApart(t *testing.T) {
	seen := map[string]string{}
	for _, names := range [][2]string{{"eu", "treasury"}, {"us", "treasury"}, {"signer", "treasury"}, {"signer.eu", "treasury"}, {"signer.us", "treasury"}, {"finance", "eu-treasury"}, {"finance-eu", "treasury"}} {
		network := compile(t, fmt.Sprintf("aplane network v1\nnetwork mainnet\nsigner %s\ncosigner c1\naccount %[2]s : falcon, bounded\n%[2]s may send algo to cold\n%[2]s needs c1 for payments\n%[2]s may never be rekeyed\n%[2]s fee at most 1 algo\n", names[0], names[1]))
		label := network.witnessLabel(network.Accounts[0])
		if other, taken := seen[label]; taken {
			t.Errorf("%s's %s and %s share the key %s", names[0], names[1], other, label)
		}
		seen[label] = names[0] + "'s " + names[1]
		if _, err := deployment.Parse(network.Files()[DeploymentFile]); err != nil {
			t.Errorf("signer %s: %v", names[0], err)
		}
	}
}

// Only a cosigner's own key for an account can have too long a name, and not
// before the signer in it is known.
func TestLongNamesWithoutACosigner(t *testing.T) {
	long := strings.Repeat("a", 58)
	compile(t, strings.Replace(cosigned, "network mainnet", "network mainnet\naccount "+long+" : falcon, bounded\n"+long+" may send algo to hot\n"+long+" may never be rekeyed\n"+long+" fee at most 1 algo", 1))
	_, problems := Check([]byte("aplane network v1\ncosigner c1\naccount "+long+" : falcon, bounded\n"+long+" needs c1 for payments\n"), testNames{})
	if slices.ContainsFunc(problems, func(p Problem) bool { return p.Lacks == "" }) {
		t.Errorf("problems = %+v", problems)
	}
}

// The deployment's names for the nodes are apart, whatever the endpoints are
// called.
func TestNodesHaveNamesOfTheirOwn(t *testing.T) {
	network := compile(t, strings.NewReplacer("vault", "Main.1", "finance-cosigner", "cosigner-2", "Control.2", "signer.b").Replace(cosigned)+
		"cosigner Other\naccount z : falcon, bounded\nz may send algo to hot\nz may never be rekeyed\nz fee at most 1 algo\nz needs Other for payments\n")
	want := map[string]string{"cosigner-2": "cosigner-2", "signer.b": "cosigner", "Other": "cosigner-3"}
	if network.node != "signer" || !maps.Equal(network.cosignerNodes, want) {
		t.Fatalf("nodes %s and %v, want signer and %v", network.node, network.cosignerNodes, want)
	}
	if _, err := deployment.Parse(network.Files()[DeploymentFile]); err != nil {
		t.Fatal(err)
	}
}

func TestDescribe(t *testing.T) {
	for name, text := range map[string]string{"mesh": mesh, "shop": shopFile(), "cosigned": cosigned, "networks": networks} {
		var got strings.Builder
		d := compile(t, text).Describe()
		fmt.Fprintf(&got, "%s %s %v\n", strings.Join(d.Networks, ", "), d.Signer, d.Cosigners)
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
