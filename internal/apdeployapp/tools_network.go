// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"context"

	"github.com/aplane-algo/aplane/internal/netlang"
)

// NamesResult is what of apshell's a network file may name.
type NamesResult struct {
	Networks []NetworkNames `json:"networks"`
	// Names are the aliases, and the sets, each with its '@'.
	Names []netlang.ResolvedName `json:"names"`
}

// NetworkNames is a network and the unit names of the assets known on it.
type NetworkNames struct {
	Network string   `json:"network"`
	Assets  []string `json:"assets"`
}

// names lists apshell's names from its client data. It reads no node.
func (t *Toolset) names(context.Context, noParams) (any, error) {
	names, err := t.agent.clientNames()
	if err != nil {
		return nil, err
	}
	v := vocabulary{clientNames: names}
	result := NamesResult{Networks: []NetworkNames{}, Names: []netlang.ResolvedName{}}
	for _, network := range v.Networks() {
		result.Networks = append(result.Networks, NetworkNames{Network: network, Assets: append([]string{}, v.Assets(network)...)})
	}
	for _, alias := range v.Aliases() {
		result.Names = append(result.Names, netlang.ResolvedName{Name: alias, Addresses: []string{v.aliases.Aliases[alias]}})
	}
	for _, set := range v.Sets() {
		result.Names = append(result.Names, netlang.ResolvedName{Name: "@" + set, Addresses: append([]string{}, v.sets.Sets[set]...)})
	}
	return result, nil
}

type networkFileParams struct {
	File string `json:"file" doc:"the network file's name in the workspace, such as network.net"`
}

// explainNetwork is Show in the toolset's workspace.
func (t *Toolset) explainNetwork(_ context.Context, p networkFileParams) (any, error) {
	if !IsNetworkFile(p.File) {
		return nil, notNetworkFile(p.File)
	}
	network, err := t.agent.compileNetwork(t.workspace.forTool(), p.File)
	if err != nil {
		return nil, err
	}
	return network.Describe(), nil
}
