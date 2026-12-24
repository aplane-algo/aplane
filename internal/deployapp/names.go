// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/asa/registry"
	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/config"
	"github.com/aplane-algo/aplane/internal/refname"
)

// clientNames looks up a network file's names in apshell's client data: its
// configured networks, and its caches of aliases, sets and assets.
type clientNames struct {
	config  config.Config
	store   *cache.Store
	aliases cache.AliasCache
	sets    cache.SetCache
	// assets are what Asset has loaded, by network.
	assets map[string]cache.ASACache
}

func (d *Deployer) clientNames() (*clientNames, error) {
	cfg, err := config.LoadConfig(d.dataDir)
	if err != nil {
		return nil, err
	}
	store := cache.NewStore(d.dataDir)
	return &clientNames{
		config: cfg, store: store,
		aliases: cache.LoadAliasCacheFromStore(store), sets: cache.LoadSetCacheFromStore(store),
		assets: map[string]cache.ASACache{},
	}, nil
}

func (n *clientNames) CheckNetwork(network string) error {
	_, configured := n.config.Networks[network]
	if !configured && !config.IsReservedNetworkID(network) {
		known := slices.Sorted(maps.Keys(n.config.Networks))
		return fmt.Errorf("there is no network %s: add it to config.yaml, which has %s, besides the public networks", network, orNone(known))
	}
	if !n.config.IsNetworkAllowed(network) {
		return fmt.Errorf("network %s is not in networks_allowed in config.yaml", network)
	}
	return nil
}

func orNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func (n *clientNames) Alias(name string) (string, bool) {
	address, ok := n.aliases.Aliases[refname.NormalizeAlias(name)]
	return address, ok
}

func (n *clientNames) Set(name string) ([]string, error) {
	if refname.IsDynamicSetName(name) {
		return nil, fmt.Errorf("@%s changes as keys are made, and a program can't: name a set of your own, or the accounts", name)
	}
	return n.sets.GetSet(name)
}

func (n *clientNames) Asset(ref, network string) (uint64, error) {
	assets := n.networkAssets(network)
	return assets.ResolveASAReference(ref, network)
}

func (n *clientNames) Decimals(id uint64, network string) (int, error) {
	if asset, ok := registry.BuiltinMetadata(network, id); ok {
		return int(asset.Decimals), nil
	}
	if asset, ok := n.networkAssets(network).Assets[id]; ok {
		return int(asset.Decimals), nil
	}
	return 0, fmt.Errorf("how many decimals asset %d has on %s is not known here: \"info %d\" on that network looks it up", id, network, id)
}

func (n *clientNames) networkAssets(network string) cache.ASACache {
	assets, loaded := n.assets[network]
	if !loaded {
		assets = cache.LoadASACacheFromStore(n.store, network)
		n.assets[network] = assets
	}
	return assets
}

// vocabulary lists what a network file may name: apshell's names, and nodes.
type vocabulary struct {
	*clientNames
	nodes map[string]Node
}

func (v vocabulary) Networks() []string {
	networks := slices.Collect(maps.Keys(v.config.Networks))
	networks = append(networks, config.NetworkMainnet, config.NetworkTestnet, config.NetworkBetanet)
	slices.Sort(networks)
	return slices.DeleteFunc(slices.Compact(networks), func(network string) bool { return v.CheckNetwork(network) != nil })
}

func (v vocabulary) Signers() []string {
	return v.endpoints(func(role string) bool { return role != config.ClientEndpointRoleCosigner })
}

func (v vocabulary) Cosigners() []string {
	return v.endpoints(func(role string) bool { return role == config.ClientEndpointRoleCosigner })
}

func (v vocabulary) endpoints(is func(role string) bool) []string {
	var out []string
	for alias, node := range v.nodes {
		if is(node.role) {
			out = append(out, alias)
		}
	}
	slices.Sort(out)
	return out
}

func (v vocabulary) Aliases() []string { return slices.Sorted(maps.Keys(v.aliases.Aliases)) }

func (v vocabulary) Sets() []string { return slices.Sorted(maps.Keys(v.sets.Sets)) }

// Assets are the unit names that stand for one asset on network.
func (v vocabulary) Assets(network string) []string {
	var out []string
	add := func(unit string) {
		unit = strings.ToLower(strings.TrimSpace(unit))
		if _, err := v.Asset(unit, network); err == nil {
			out = append(out, unit)
		}
	}
	for _, asset := range v.networkAssets(network).Assets {
		add(asset.UnitName)
	}
	for _, asset := range registry.AllBuiltinMetadata(network) {
		add(asset.UnitName)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
