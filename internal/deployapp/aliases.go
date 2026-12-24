// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package deployapp

import (
	"slices"

	"github.com/aplane-algo/aplane/internal/cache"
	"github.com/aplane-algo/aplane/internal/netlang"
	"github.com/aplane-algo/aplane/internal/refname"
)

// SuggestedAlias is a name for a network's account in apshell.
type SuggestedAlias struct {
	Name    string
	Address string
}

// suggestAliases names each account of the network whose key exists and that
// apshell has no alias for: after the file and the account, as mesh-a is a of
// mesh.net. A name apshell or the network uses for something else is not one,
// nor one that renames an account.
func (d *Deployer) suggestAliases(j *job, plan Plan) []SuggestedAlias {
	made := map[string]string{}
	for _, op := range plan.Ops {
		if op.Status == StatusMatched {
			made[op.ID] = op.Selector
		}
	}
	aliases := cache.LoadAliasCacheFromStore(cache.NewStore(d.dataDir))
	var out []SuggestedAlias
	for _, account := range j.network.Accounts {
		alias := SuggestedAlias{Name: refname.NormalizeAlias(j.base + "-" + account.Name), Address: made["gen:"+j.network.Key(account.Name)]}
		inFile := slices.ContainsFunc(j.network.Accounts, func(other *netlang.Account) bool { return other.Name == alias.Name })
		if alias.Address != "" && !inFile && refname.ValidateAlias(alias.Name) == nil &&
			!aliases.HasAlias(alias.Name) && aliases.GetAliasForAddress(alias.Address) == "" {
			out = append(out, alias)
		}
	}
	return out
}
