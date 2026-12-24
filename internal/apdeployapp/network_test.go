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
	if _, err := agent.DeploymentStatus(t.Context(), DeploymentStatusRequest{File: file, WriteResolved: "mesh.resolved.yaml"}); err == nil || !strings.Contains(err.Error(), "apdeploy export") {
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
	agent, file := networkAgent(t, strings.ReplaceAll(meshNetwork, "network mainnet", "network private"))
	if err := os.WriteFile(filepath.Join(agent.clientData, "config.yaml"), []byte("network: private\nnetworks:\n  private: {algod_server: http://127.0.0.1, algod_port: 4001}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Show(file); err == nil || strings.Contains(err.Error(), "network private") {
		t.Fatalf("a configured network: %v, want only its asset refused", err)
	}
}
