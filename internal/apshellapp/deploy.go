// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"context"
	"slices"

	"github.com/aplane-algo/aplane/internal/deployapp"
	"github.com/aplane-algo/aplane/internal/engine"
)

// Deployer works on network files with this client's endpoints, keys and names.
// It dials each node for itself: the connection apshell has is not used.
func (a *App) Deployer() *deployapp.Deployer { return deployapp.New(a.DataDir) }

// SaveNewAliases saves the aliases whose name and account have none yet, and
// returns the names it saved, those before an error included.
func (a *App) SaveNewAliases(ctx context.Context, aliases []deployapp.SuggestedAlias) ([]string, error) {
	var saved []string
	for _, alias := range aliases {
		if slices.ContainsFunc(a.eng.ListAliases().Aliases, func(known engine.AliasInfo) bool {
			return known.Name == alias.Name || known.Address == alias.Address
		}) {
			continue
		}
		if _, err := a.eng.AddAliasWithContext(ctx, alias.Name, alias.Address); err != nil {
			return saved, err
		}
		saved = append(saved, alias.Name)
	}
	return saved, nil
}
