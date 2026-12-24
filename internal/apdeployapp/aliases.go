// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apdeployapp

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/clientdata"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/refname"
)

// SuggestedAlias is a name for a network's account in apshell.
type SuggestedAlias struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// names are the names a network file used, if job is of one.
func (job *deploymentJob) names() []netlang.ResolvedName {
	if job.network == nil {
		return nil
	}
	return job.network.Names
}

// suggestAliases names each account of a network whose key exists and that
// apshell has no alias for: after the file and the account, as mesh-a is a of
// mesh.net. A name apshell or the network uses for something else is not one.
func (a *Agent) suggestAliases(file string, network *netlang.Network, plan Plan) []SuggestedAlias {
	if network == nil {
		return nil
	}
	made := map[string]string{}
	for _, op := range plan.Ops {
		if op.Kind == OpGenerate && op.Status == StatusMatched {
			made[op.ID] = op.Selector
		}
	}
	var out []SuggestedAlias
	base := strings.TrimSuffix(file, filepath.Ext(file))
	for _, account := range network.Accounts {
		alias := SuggestedAlias{Name: refname.NormalizeAlias(base + "-" + account.Name), Address: made["gen:"+network.Key(account.Name)]}
		inFile := slices.ContainsFunc(network.Accounts, func(other *netlang.Account) bool { return other.Name == alias.Name })
		if alias.Address != "" && !inFile && refname.ValidateAlias(alias.Name) == nil {
			out = append(out, alias)
		}
	}
	return unsaved(cache.LoadAliasCacheFromStore(cache.NewStore(a.clientData)), out)
}

// unsaved are the suggestions that neither rename an account that has an alias
// nor take an alias from another.
func unsaved(aliases cache.AliasCache, suggested []SuggestedAlias) []SuggestedAlias {
	return slices.DeleteFunc(slices.Clone(suggested), func(s SuggestedAlias) bool {
		return aliases.HasAlias(s.Name) || aliases.GetAliasForAddress(s.Address) != ""
	})
}

// SaveAliases saves aliases for apshell to use, and returns those it saved. It
// replaces none: one that was made since it was suggested stays as it is.
func (a *Agent) SaveAliases(suggested []SuggestedAlias) ([]SuggestedAlias, error) {
	var saved []SuggestedAlias
	err := clientdata.WithExclusiveLock(a.clientData, func() error {
		aliases := cache.LoadAliasCacheFromStore(cache.NewStore(a.clientData))
		saved = unsaved(aliases, suggested)
		if len(saved) == 0 {
			return nil
		}
		if aliases.Aliases == nil {
			aliases.Aliases = map[string]string{}
		}
		for _, alias := range saved {
			aliases.Aliases[alias.Name] = alias.Address
		}
		return aliases.SaveCacheLocked()
	})
	if err != nil {
		return nil, err
	}
	return saved, nil
}
