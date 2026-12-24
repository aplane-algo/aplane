// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/netlang"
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

// networkAgent is an agent whose client data has apshell's aliases and sets,
// and a workspace that holds text as mesh.net.
func networkAgent(t *testing.T, text string) (agent *Agent, file string) {
	t.Helper()
	agent, _ = initAgent(t)
	store := cache.NewStore(agent.clientData)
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
	return agent, file
}

// What the policies allow is what the file says, and nothing else: tried with
// every sender, recipient and asset, and each other kind of transaction.
func TestNetworkPoliciesAllowWhatTheFileSays(t *testing.T) {
	agent, file := networkAgent(t, meshNetwork)
	dir := filepath.Join(filepath.Dir(file), "out")
	if _, err := agent.Export(file, dir); err != nil {
		t.Fatal(err)
	}
	const usdc, other = 31566704, 246516580
	mesh := []string{"a", "b", "c"}
	try := func(sender, to string, asset uint64, change func(*TryPolicyParams)) string {
		t.Helper()
		label := sender
		if sender != "till" {
			label += "-guard"
		}
		params := TryPolicyParams{Path: "policies/" + label + ".json", Deployment: "deployment.yaml", Network: "mainnet",
			From: "@vault." + sender, To: to, Amount: "1000000", AssetID: asset}
		if change != nil {
			change(&params)
		}
		report, err := TryPolicy(dir, params)
		if err != nil {
			t.Fatal(err)
		}
		return report.Outcome
	}
	require := func(allowed bool, outcome, format string, about ...any) {
		t.Helper()
		if (outcome != "reject") != allowed {
			t.Errorf(format+": %s, want allowed %t", append(about, outcome, allowed)...)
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
		optIn := func(p *TryPolicyParams) { p.Amount = "0" }
		require(true, try(sender, "self", usdc, optIn), "%s opts in to USDC", sender)
		require(false, try(sender, "self", other, optIn), "%s opts in to another asset", sender)

		rekeys := sender != "till"
		rekeyTo := func(to string) string {
			return try(sender, "self", 0, func(p *TryPolicyParams) { p.Amount, p.RekeyTo, p.RekeyHeld = "0", to, true })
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
		require(true, try(sender, peer, asset, func(p *TryPolicyParams) { p.Fee = &limit }), "%s pays its highest fee", sender)
		require(false, try(sender, peer, asset, func(p *TryPolicyParams) { p.Fee = &over }), "%s pays more than its highest fee", sender)
		require(false, try(sender, peer, asset, func(p *TryPolicyParams) { p.CloseTo = peer }), "%s closes to a peer", sender)
		require(false, try(sender, peer, usdc, func(p *TryPolicyParams) { p.CloseTo = peer }), "%s closes its USDC to a peer", sender)
		require(false, try(sender, peer, usdc, func(p *TryPolicyParams) { p.ClawbackFrom = addressOf(4) }), "%s claws USDC back", sender)
	}
	// A rekey elsewhere, to a key the signer does not hold.
	require(false, try("a", "self", 0, func(p *TryPolicyParams) { p.Amount, p.RekeyTo = "0", addressOf(4) }), "a is rekeyed to a stranger")
	require(false, try("till", "self", 0, func(p *TryPolicyParams) { p.Amount, p.RekeyTo = "0", addressOf(4) }), "till is rekeyed to a stranger")
}

// An account rekeyed to a bounded one may do what that one may, and no more.
// The cosigner signs what the file has it sign and nothing else, and the
// signer lets through what the cosigner is to decide.
func TestCosignerPoliciesAllowWhatTheFileSays(t *testing.T) {
	agent, file := networkAgent(t, `aplane network v1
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
	dir := filepath.Join(filepath.Dir(file), "out")
	if _, err := agent.Export(file, dir); err != nil {
		t.Fatal(err)
	}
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
			report, err := TryPolicy(dir, TryPolicyParams{Path: path, Deployment: "deployment.yaml", Network: "mainnet",
				From: "@vault." + tt.from, To: tt.to, Amount: tt.amount, AssetID: tt.asset, RekeyTo: tt.rekeyTo, RekeyHeld: strings.HasPrefix(tt.rekeyTo, "@")})
			if err != nil {
				t.Fatalf("%s, %+v: %v", path, tt, err)
			}
			if got := report.Outcome != "reject"; got != want {
				t.Errorf("%s gives %+v %s, want allowed %t", path, tt, report.Outcome, want)
			}
		}
	}
	// A treasury rekeyed to the reserve pays, and leaves, as the reserve does.
	report, err := TryPolicy(dir, TryPolicyParams{Path: "policies/cosigner/reserve.json", Deployment: "deployment.yaml", Network: "mainnet", From: "@vault.treasury", To: stranger, Amount: "900000000"})
	if err != nil || report.Outcome == "reject" {
		t.Errorf("the reserve's cosigner policy gives a recovered treasury %s, %v", report.Outcome, err)
	}
}

func TestDecimalsComeFromApshell(t *testing.T) {
	agent, _ := networkAgent(t, "")
	store := cache.NewStore(agent.clientData)
	assets := cache.LoadASACacheFromStore(store, "mainnet")
	assets.Assets[77] = cache.ASAInfo{Name: "Loot", UnitName: "loot", Decimals: 2}
	if err := assets.SaveCache("mainnet"); err != nil {
		t.Fatal(err)
	}
	names, err := agent.clientNames()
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
	agent, file := networkAgent(t, `aplane network v1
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
	dir := filepath.Join(filepath.Dir(file), "out")
	if _, err := agent.Export(file, dir); err != nil {
		t.Fatal(err)
	}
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
			params := TryPolicyParams{Path: "policies/r.json", Deployment: "deployment.yaml", Network: "mainnet", From: from, To: tt.to, Amount: "0", RekeyTo: tt.rekeyTo, RekeyHeld: tt.rekeyTo != ""}
			report, err := TryPolicy(dir, params)
			if err != nil || (report.Outcome == "reject") != tt.rejected {
				t.Errorf("%s from %s: %s, %v", tt.name, from, report.Outcome, err)
			}
		}
	}
}

// A policy no node takes is refused before a key is made for it.
func TestNetworkPolicyIsBounded(t *testing.T) {
	agent, file := networkAgent(t, "aplane network v1\nnetwork mainnet\nsigner vault\naccount x : falcon, bounded\nx may send algo to anyone\nx may never be rekeyed\nx fee at most 1 algo\n"+
		strings.Repeat("x may send usdc to @many\n", 5))
	sets := cache.LoadSetCacheFromStore(cache.NewStore(agent.clientData))
	for i := range 4000 {
		sets.Sets["many"] = append(sets.Sets["many"], types.Address{byte(i), byte(i >> 8), 1}.String())
	}
	if err := sets.SaveCacheLocked(); err != nil {
		t.Fatal(err)
	}
	addEndpoint(t, agent, "vault", closedPortURL(t))
	for name, run := range map[string]func() error{
		"plan":  func() error { _, err := agent.Plan(t.Context(), PlanRequest{File: file}); return err },
		"apply": func() error { _, err := agent.Apply(t.Context(), ApplyRequest{File: file}); return err },
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "policies/x.json, made from the network file, is ") {
			t.Errorf("%s = %v", name, err)
		}
	}
}

// A plan of a network file is that of the deployment it exports, with the names
// it used.
func TestPlanReadsANetworkFile(t *testing.T) {
	agent, file := networkAgent(t, meshNetwork)
	addEndpoint(t, agent, "vault", closedPortURL(t))
	plan, err := agent.Plan(t.Context(), PlanRequest{File: file})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(file), "out")
	if _, err := agent.Export(file, dir); err != nil {
		t.Fatal(err)
	}
	exported, err := agent.Plan(t.Context(), PlanRequest{File: filepath.Join(dir, netlang.DeploymentFile)})
	if err != nil {
		t.Fatal(err)
	}
	if len(exported.Names) != 0 || opSummary(plan) != opSummary(exported) || len(plan.Ops) == 0 {
		t.Fatalf("the network's plan:\n%s\nits deployment's:\n%s", opSummary(plan), opSummary(exported))
	}
	if len(plan.Names) != 2 || plan.Names[0].Name != "@suppliers" || !slices.Equal(plan.Names[1].Addresses, []string{addressOf(1)}) {
		t.Fatalf("Names = %+v", plan.Names)
	}
	status, err := agent.DeploymentStatus(t.Context(), DeploymentStatusRequest{File: file})
	if err != nil || len(status.Plan.Names) != 2 {
		t.Fatalf("status = %+v, %v", status.Plan.Names, err)
	}
	if _, err := agent.DeploymentStatus(t.Context(), DeploymentStatusRequest{File: file, WriteResolved: filepath.Join(filepath.Dir(file), "mesh.resolved.yaml")}); err == nil || !strings.Contains(err.Error(), "apdeploy export") {
		t.Fatalf("a network's resolved manifest: %v", err)
	}
	if _, err := TryPolicy(filepath.Dir(file), TryPolicyParams{Path: "x.json", Deployment: "mesh.net", Network: "mainnet"}); err == nil || !strings.Contains(err.Error(), "apdeploy export") {
		t.Fatalf("a policy of a network file: %v", err)
	}
}

func TestExportReplacesNothing(t *testing.T) {
	agent, file := networkAgent(t, meshNetwork)
	dir := t.TempDir()
	taken := filepath.Join(dir, "policies", "till.json")
	if err := os.MkdirAll(filepath.Dir(taken), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(taken, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Export(file, dir); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("Export() error = %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if data, _ := os.ReadFile(taken); string(data) != "mine" || len(entries) != 1 {
		t.Fatalf("Export() left %q and %v", data, entries)
	}
}

// A name only apshell's data can settle is refused by the line that uses it.
func TestNetworkNamesComeFromApshell(t *testing.T) {
	for name, tt := range map[string]struct{ old, new, want string }{
		"a network it has not":  {"network mainnet", "network elsewhere", "line 2: apshell knows no network elsewhere"},
		"one it may not use":    {"network mainnet", "network testnet", "line 2: network testnet is not in networks_allowed"},
		"a set that changes":    {"@suppliers", "@signers", "line 10: @signers changes as keys are made"},
		"a set it has not":      {"@suppliers", "@friends", "line 10: "},
		"an alias it has not":   {"to cold", "to warm", "line 11: warm is no account this file declares"},
		"an asset it has not":   {"till may send usdc", "till may send nonesuch", "line 10: "},
		"an account's own name": {"till", "cold", "line 6: cold is an apshell alias too"},
	} {
		t.Run(name, func(t *testing.T) {
			agent, file := networkAgent(t, strings.ReplaceAll(meshNetwork, tt.old, tt.new))
			if err := os.WriteFile(filepath.Join(agent.clientData, "config.yaml"), []byte("network: mainnet\nnetworks_allowed: [mainnet, elsewhere]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := agent.Show(file); !errors.Is(err, netlang.ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Show() error = %v, want %q", err, tt.want)
			}
		})
	}
	agent, file := networkAgent(t, strings.NewReplacer("network mainnet", "network private", "usdc", "31566704").Replace(meshNetwork))
	if err := os.WriteFile(filepath.Join(agent.clientData, "config.yaml"), []byte("network: private\nnetworks:\n  private: {algod: {server: \"http://127.0.0.1:4001\"}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := agent.Show(file); err != nil || d.Network != "private" {
		t.Fatalf("Show() on a configured network = %+v, %v", d, err)
	}
}
