// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/deployment"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/signerapp/policyauthor"
	"github.com/aplane-algo/aplane/internal/signerapp/policyeval"
)

const meshNetwork = `aplane network v1
network mainnet
signer vault
account a, b, c : ed25519 anchor, guarded by falcon
account d : falcon, unrestricted
account till : falcon, bounded
a, b, c may send algo, usdc to each other
a, b, c may be rekeyed only to d
a, b, c fee at most 0.01 algo
till may send usdc to @suppliers
till may send algo to cold
till may never be rekeyed
till fee at most 0.02 algo
`

// networkFile is a Deployer of a client data directory with aliases and sets,
// and a file, mesh.net, that holds text.
func networkFile(t *testing.T, text string) (d *Deployer, file string) {
	t.Helper()
	d = New(t.TempDir())
	store := cache.NewStore(d.dataDir)
	aliases := cache.LoadAliasCacheFromStore(store)
	aliases.Aliases = map[string]string{"cold": addressOf(1)}
	if err := aliases.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	sets := cache.LoadSetCacheFromStore(store)
	sets.Sets = map[string][]string{"suppliers": {addressOf(2), addressOf(3)}}
	if err := sets.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(t.TempDir(), "mesh.net")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return d, file
}

// trial is a transaction on mainnet to try against a policy a network file
// makes: each address is one, a reference to a key of the file, or self for
// the sender.
type trial struct {
	from, to, amount  string
	asset             uint64
	fee               *uint64
	closeTo, clawback string
	rekeyTo           string
	rekeyHeld         bool
}

// policyTrier returns what tells whether the policy at a path, made from the
// network file text, lets a trial through, with a placeholder for each key.
func policyTrier(t *testing.T, text string) func(path string, try trial) bool {
	t.Helper()
	d, file := networkFile(t, text)
	_, network, err := d.compile(file)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := bind(network)
	if err != nil {
		t.Fatal(err)
	}
	var builtin *policyauthor.NodeContext
	networks, err := builtin.Networks(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	address := func(text string) string {
		if ref, ok := deployment.ParseRef(text); ok {
			return bundle.Placeholder(ref)
		}
		return text
	}
	return func(path string, try trial) bool {
		t.Helper()
		data, _, err := bundle.Policy(path, func(deployment.KeyID) (string, bool) { return "", false })
		if err != nil {
			t.Fatal(err)
		}
		if try.to == "self" {
			try.to = try.from
		}
		txn := policyauthor.TryTxn{
			Network: "mainnet", Asset: try.asset, Fee: 1000, Sender: address(try.from), Receiver: address(try.to),
			CloseTo: address(try.closeTo), ClawbackFrom: address(try.clawback), RekeyTo: address(try.rekeyTo), RekeyTargetHeld: try.rekeyHeld,
		}
		if try.fee != nil {
			txn.Fee = *try.fee
		}
		if txn.Amount, err = strconv.ParseUint(try.amount, 10, 64); err != nil {
			t.Fatal(err)
		}
		result, err := policyauthor.Try(policyauthor.ParseBytes(path, data), txn, networks)
		if err != nil {
			t.Fatalf("%s, %+v: %v", path, try, err)
		}
		return result.Outcome != policyeval.Reject
	}
}

// What the policies allow is what the file says, and nothing else: tried with
// every sender, recipient and asset, and each other kind of transaction.
func TestNetworkPoliciesAllowWhatTheFileSays(t *testing.T) {
	allows := policyTrier(t, meshNetwork)
	const usdc, other = 31566704, 246516580
	mesh := []string{"a", "b", "c"}
	try := func(sender, to string, asset uint64, change func(*trial)) bool {
		t.Helper()
		label := sender
		if sender != "till" {
			label += "-guard"
		}
		txn := trial{from: "@vault." + sender, to: to, amount: "1000000", asset: asset}
		if change != nil {
			change(&txn)
		}
		return allows("policies/"+label+".json", txn)
	}
	require := func(want, allowed bool, format string, about ...any) {
		t.Helper()
		if allowed != want {
			t.Errorf(format+": allowed %t, want %t", append(about, allowed, want)...)
		}
	}

	places := map[string]string{"a": "@vault.a", "b": "@vault.b", "c": "@vault.c", "d": "@vault.d", "till": "@vault.till",
		"a-guard": "@vault.a-guard", "cold": addressOf(1), "supplier 1": addressOf(2), "supplier 2": addressOf(3), "a stranger": addressOf(4)}
	for _, sender := range append([]string{"till"}, mesh...) {
		for name, to := range places {
			for _, asset := range []uint64{0, usdc, other} {
				var allowed bool
				if sender == "till" {
					allowed = asset == 0 && name == "cold" || asset == usdc && strings.HasPrefix(name, "supplier")
				} else {
					allowed = asset != other && name != sender && slices.Contains(mesh, name)
				}
				if name == sender {
					continue // To itself is below: a rekey's payment, or an opt-in.
				}
				require(allowed, try(sender, to, asset, nil), "%s sends %d to %s", sender, asset, name)
			}
		}
		optIn := func(p *trial) { p.amount = "0" }
		require(true, try(sender, "self", usdc, optIn), "%s opts in to USDC", sender)
		require(false, try(sender, "self", other, optIn), "%s opts in to another asset", sender)

		rekeys := sender != "till"
		rekeyTo := func(to string) bool {
			return try(sender, "self", 0, func(p *trial) { p.amount, p.rekeyTo, p.rekeyHeld = "0", to, true })
		}
		require(rekeys, rekeyTo("@vault.d"), "%s is rekeyed to d", sender)

		peer, asset := "@vault.b", uint64(0)
		switch sender {
		case "b":
			peer = "@vault.a"
		case "till":
			peer = addressOf(1)
		}
		limit := uint64(10_000)
		if sender == "till" {
			limit = 20_000
		}
		over := limit + 1
		require(true, try(sender, peer, asset, func(p *trial) { p.fee = &limit }), "%s pays its highest fee", sender)
		require(false, try(sender, peer, asset, func(p *trial) { p.fee = &over }), "%s pays more than its highest fee", sender)
		require(false, try(sender, peer, asset, func(p *trial) { p.closeTo = peer }), "%s closes to a peer", sender)
		require(false, try(sender, peer, usdc, func(p *trial) { p.closeTo = peer }), "%s closes its USDC to a peer", sender)
		require(false, try(sender, peer, usdc, func(p *trial) { p.clawback = addressOf(4) }), "%s claws USDC back", sender)
	}
	// A rekey elsewhere, to a key the signer does not hold.
	require(false, try("a", "self", 0, func(p *trial) { p.amount, p.rekeyTo = "0", addressOf(4) }), "a is rekeyed to a stranger")
	require(false, try("till", "self", 0, func(p *trial) { p.amount, p.rekeyTo = "0", addressOf(4) }), "till is rekeyed to a stranger")
}

// An account rekeyed to a bounded one may do what that one may, and no more.
// The cosigner signs what the file has it sign and nothing else, and the
// signer lets through what the cosigner is to decide.
func TestCosignerPoliciesAllowWhatTheFileSays(t *testing.T) {
	allows := policyTrier(t, `aplane network v1
network mainnet
signer vault
cosigner control
account hot : falcon, unrestricted
account treasury, reserve : falcon, bounded
account a, b : ed25519 anchor, guarded by falcon
treasury may send algo, usdc to hot
treasury needs control for payments
treasury may be rekeyed only to reserve
control refuses over 0.5 algo from treasury
control refuses over 2 usdc from treasury
reserve may send algo to anyone
reserve needs control for payments
reserve may be rekeyed anywhere with control
control allows reserve to be rekeyed to cold
a, b may send algo to each other
a, b may be rekeyed anywhere with control
control allows a to be rekeyed to cold, hot
treasury, reserve, a, b fee at most 0.02 algo
`)
	const usdc = 31566704
	cold, stranger := addressOf(1), addressOf(4)
	for _, tt := range []struct {
		from, to, amount string
		asset            uint64
		rekeyTo          string
		// signer and cosigner are whether each document allows it. The program
		// asks the cosigner for less than its document is tried with here.
		signer, cosigner bool
	}{
		{"treasury", "@vault.hot", "500000", 0, "", true, true},
		{"treasury", "@vault.hot", "500001", 0, "", true, false},
		{"treasury", "@vault.hot", "2000000", usdc, "", true, true},
		{"treasury", "@vault.hot", "2000001", usdc, "", true, false},
		{"treasury", "self", "0", usdc, "", true, true},
		{"treasury", "self", "0", 246516580, "", false, false},
		{"treasury", stranger, "1", 0, "", false, false},
		{"treasury", "self", "0", 0, "@vault.reserve", true, false},
		{"treasury", "self", "0", 0, stranger, false, false},
		{"reserve", stranger, "900000000", 0, "", true, true},
		{"reserve", stranger, "1", usdc, "", false, false},
		{"reserve", "self", "0", 0, cold, true, true},
		{"reserve", "self", "0", 0, stranger, true, false},
		{"a", "@vault.b", "1", 0, "", true, false},
		{"a", "self", "0", 0, cold, true, true},
		{"a", "self", "0", 0, "@vault.hot", true, true},
		{"a", "self", "0", 0, stranger, true, false},
		{"a", "self", "0", 0, "@vault.b", true, false},
		{"b", "self", "0", 0, cold, true, false},
	} {
		guard := map[bool]string{true: "-guard"}[len(tt.from) == 1]
		for path, want := range map[string]bool{"policies/" + tt.from + guard + ".json": tt.signer, "policies/cosigner/" + tt.from + ".json": tt.cosigner} {
			txn := trial{from: "@vault." + tt.from, to: tt.to, amount: tt.amount, asset: tt.asset, rekeyTo: tt.rekeyTo, rekeyHeld: strings.HasPrefix(tt.rekeyTo, "@")}
			if got := allows(path, txn); got != want {
				t.Errorf("%s: %+v allowed %t, want %t", path, tt, got, want)
			}
		}
	}
	// A treasury rekeyed to the reserve pays, and leaves, as the reserve does.
	if !allows("policies/cosigner/reserve.json", trial{from: "@vault.treasury", to: stranger, amount: "900000000"}) {
		t.Error("the reserve's cosigner policy refuses a recovered treasury")
	}
}

func TestDecimalsComeFromApshell(t *testing.T) {
	d, _ := networkFile(t, "")
	store := cache.NewStore(d.dataDir)
	assets := cache.LoadASACacheFromStore(store, "mainnet")
	assets.Assets[77] = cache.ASAInfo{Name: "Loot", UnitName: "loot", Decimals: 2}
	if err := assets.SaveCache("mainnet"); err != nil {
		t.Fatal(err)
	}
	names, err := d.clientNames()
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uint64]int{77: 2, 386192725: 8} {
		if got, err := names.Decimals(id, "mainnet"); err != nil || got != want {
			t.Errorf("Decimals(%d) = %d, %v, want %d", id, got, err, want)
		}
	}
	if _, err := names.Decimals(78, "mainnet"); err == nil || !strings.Contains(err.Error(), `"info 78"`) {
		t.Errorf("an asset apshell has not seen: %v", err)
	}
}

func TestRecoveredAccountsPayUnderTheirNewPolicy(t *testing.T) {
	allows := policyTrier(t, `aplane network v1
network mainnet
signer vault
account a : ed25519 anchor, guarded by falcon
account r : falcon, bounded
account p : falcon, unrestricted
a may send usdc to r
a may be rekeyed only to r
r may send algo to cold
r may be rekeyed only to p
a, r fee at most 0.01 algo
`)
	for _, from := range []string{"@vault.r", "@vault.a"} {
		for _, tt := range []struct {
			name     string
			to       string
			rekeyTo  string
			rejected bool
		}{
			{"a payment r may make", addressOf(1), "", false},
			{"one r may not", addressOf(2), "", true},
			{"the rekey r may make", "self", "@vault.p", false},
		} {
			if allows("policies/r.json", trial{from: from, to: tt.to, amount: "0", rekeyTo: tt.rekeyTo, rekeyHeld: tt.rekeyTo != ""}) == tt.rejected {
				t.Errorf("%s from %s: allowed %t", tt.name, from, tt.rejected)
			}
		}
	}
}

// A policy no node takes is refused before a key is made for it.
func TestNetworkPolicyIsBounded(t *testing.T) {
	d, file := networkFile(t, "aplane network v1\nnetwork mainnet\nsigner vault\naccount x : falcon, bounded\nx may send algo to anyone\nx may never be rekeyed\nx fee at most 1 algo\n"+
		strings.Repeat("x may send usdc to @many\n", 5))
	sets := cache.LoadSetCacheFromStore(cache.NewStore(d.dataDir))
	for i := range 4000 {
		sets.Sets["many"] = append(sets.Sets["many"], types.Address{byte(i), byte(i >> 8), 1}.String())
	}
	if err := sets.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	addEndpoint(t, d, "vault", signerAt(closedPortURL(t)))
	if _, err := d.Plan(t.Context(), file); !errors.Is(err, deployment.ErrInvalid) || !strings.Contains(err.Error(), "policies/x.json, made from it, is ") {
		t.Errorf("Plan() error = %v", err)
	}
}

// A plan and a status say the names the file uses and what each stood for.
func TestPlanSaysTheNamesItUsed(t *testing.T) {
	d, file := networkFile(t, meshNetwork)
	addEndpoint(t, d, "vault", signerAt(closedPortURL(t)))
	plan, err := d.Plan(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Names) != 2 || plan.Names[0].Name != "@suppliers" || !slices.Equal(plan.Names[1].Addresses, []string{addressOf(1)}) {
		t.Fatalf("Names = %+v", plan.Names)
	}
	status, err := d.Status(t.Context(), file)
	if err != nil || len(status.Plan.Names) != 2 {
		t.Fatalf("status = %+v, %v", status.Plan.Names, err)
	}
}

// A file is known by its name, and one that is not there is said to be missing.
func TestNetworkFilesAreNamedSo(t *testing.T) {
	d := New(t.TempDir())
	if _, err := d.Show("mesh.yaml"); !errors.Is(err, ErrNotNetworkFile) {
		t.Errorf("Show() of another kind of file: %v", err)
	}
	if _, err := d.Show(filepath.Join(t.TempDir(), "mesh.net")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Show() of no file: %v", err)
	}
}

// A name only apshell's data can settle is refused by the line that uses it.
func TestNetworkNamesComeFromApshell(t *testing.T) {
	for name, tt := range map[string]struct{ old, new, want string }{
		"a network it has not":  {"network mainnet", "network elsewhere", "line 2: there is no network elsewhere"},
		"one it may not use":    {"network mainnet", "network testnet", "line 2: network testnet is not in networks_allowed"},
		"a set that changes":    {"@suppliers", "@signers", "line 10: @signers changes as keys are made"},
		"a set it has not":      {"@suppliers", "@friends", "line 10: "},
		"an alias it has not":   {"to cold", "to warm", "line 11: warm is no account this file declares"},
		"an asset it has not":   {"till may send usdc", "till may send nonesuch", "line 10: "},
		"an account's own name": {"till", "cold", "line 6: cold is an apshell alias too"},
	} {
		t.Run(name, func(t *testing.T) {
			d, file := networkFile(t, strings.ReplaceAll(meshNetwork, tt.old, tt.new))
			if err := os.WriteFile(filepath.Join(d.dataDir, "config.yaml"), []byte("network: mainnet\nnetworks_allowed: [mainnet, elsewhere]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Show(file); !errors.Is(err, netlang.ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Show() error = %v, want %q", err, tt.want)
			}
		})
	}
	// * is what networks_allowed lists, or without it what is configured.
	const configured = "networks:\n  localnet: {algod: {server: \"http://127.0.0.1:4001\"}}\n  mainnet: {algod: {server: \"https://mainnet.example\"}}\n"
	for text, want := range map[string][]string{
		"network: mainnet\n" + configured:                                       {"localnet", "mainnet"},
		"network: mainnet\nnetworks_allowed: [testnet, mainnet]\n" + configured: {"mainnet", "testnet"},
	} {
		d, file := networkFile(t, "aplane network v1\nnetwork *\nsigner vault\naccount x : falcon, unrestricted\n")
		if err := os.WriteFile(filepath.Join(d.dataDir, "config.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if shown, err := d.Show(file); err != nil || !slices.Equal(shown.Networks, want) {
			t.Fatalf("Show() of * with %q = %+v, %v", text, shown, err)
		}
	}
	d, file := networkFile(t, strings.NewReplacer("network mainnet", "network private", "usdc", "31566704").Replace(meshNetwork))
	if err := os.WriteFile(filepath.Join(d.dataDir, "config.yaml"), []byte("network: private\nnetworks:\n  private: {algod: {server: \"http://127.0.0.1:4001\"}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if shown, err := d.Show(file); err != nil || !slices.Equal(shown.Networks, []string{"private"}) {
		t.Fatalf("Show() on a configured network = %+v, %v", shown, err)
	}
}
