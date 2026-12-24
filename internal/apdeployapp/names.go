// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"fmt"
	"maps"
	"slices"
	"strings"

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
}

func (a *Agent) clientNames() (*clientNames, error) {
	cfg, err := config.LoadConfig(a.clientData)
	if err != nil {
		return nil, err
	}
	store := cache.NewStore(a.clientData)
	return &clientNames{
		config: cfg, store: store,
		aliases: cache.LoadAliasCacheFromStore(store), sets: cache.LoadSetCacheFromStore(store),
	}, nil
}

func (n *clientNames) CheckNetwork(network string) error {
	_, configured := n.config.Networks[network]
	if !configured && !config.IsReservedNetworkID(network) {
		known := slices.Sorted(maps.Keys(n.config.Networks))
		return fmt.Errorf("apshell knows no network %s: add it to its config.yaml, which has %s, besides the public networks", network, orNone(known))
	}
	if !n.config.IsNetworkAllowed(network) {
		return fmt.Errorf("network %s is not in networks_allowed in apshell's config.yaml", network)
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
	assets := cache.LoadASACacheFromStore(n.store, network)
	return assets.ResolveASAReference(ref, network)
}
