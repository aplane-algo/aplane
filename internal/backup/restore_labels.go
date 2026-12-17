// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backup

import (
	"cmp"
	"slices"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// LabelConflict is a label a restore would leave on more than one aplane
// key: Selectors are its holders once the restore is written, sorted.
type LabelConflict struct {
	Label     string
	Selectors []string
}

// RestoreLabelConflicts finds the labels the pending credentials would share
// with another aplane key once written. A restore is one of the writers that
// keep labels unique, so the caller refuses it on any conflict; it runs under
// the mutation lock, against the destination generation itself
// (keys.LabelHolders), which holds every key even while the runtime's view is
// in recovery. A destination key a pending credential replaces is left out.
func RestoreLabelConflicts(active storepaths.GenPaths, kr *crypto.Keyring, pending []CredentialEntry) ([]LabelConflict, error) {
	replaced := make(map[string]bool, len(pending))
	restored := make(map[string][]string)
	for i := range pending {
		replaced[pending[i].Selector()] = true
		if label := pending[i].Label(); label != "" {
			restored[label] = append(restored[label], pending[i].Selector())
		}
	}
	if len(restored) == 0 {
		return nil, nil
	}
	held, err := keys.LabelHolders(active, kr, replaced)
	if err != nil {
		return nil, err
	}
	var conflicts []LabelConflict
	for label, selectors := range restored {
		selectors = append(selectors, held[label]...)
		if len(selectors) > 1 {
			slices.Sort(selectors)
			conflicts = append(conflicts, LabelConflict{Label: label, Selectors: selectors})
		}
	}
	slices.SortFunc(conflicts, func(a, b LabelConflict) int { return cmp.Compare(a.Label, b.Label) })
	return conflicts, nil
}
