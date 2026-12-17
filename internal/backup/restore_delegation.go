// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package backup

import (
	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// Delegation is a credential a restore writes that gives an agent enrolled
// on the node management of its key: the agent's SSH key fingerprint.
type Delegation struct {
	Selector    string
	Fingerprint string
}

// DelegatedAgent is the one rule for whether writing a credential of
// selector and category, which records generatedBy, gives an agent its key:
// it returns the agent's fingerprint when generatedBy is an agent enrolled
// here (agents holds the enrolled agents' fingerprints) and the destination
// has no credential for the selector that reads and records the same
// principal, and "" otherwise. An identical credential records the same
// principal, so a credential a restore leaves as it is gives nothing; one
// that cannot be read is not known to name the agent, so replacing it does.
func DelegatedAgent(active storepaths.GenPaths, kr *crypto.Keyring, selector, category, generatedBy string, agents map[string]bool) string {
	role, fingerprint, ok := auth.EnrolledKeyPrincipal(generatedBy)
	if !ok || role != auth.RoleAgent || !agents[fingerprint] {
		return ""
	}
	path, exists, err := keys.ManagedCredentialDestinationActive(active, selector, category)
	if err != nil || !exists {
		return fingerprint
	}
	payload, err := openDestinationPayload(path, selector, category, kr)
	if err != nil {
		return fingerprint
	}
	current := payload.GeneratedBy
	payload.ZeroSecrets()
	if current == generatedBy {
		return ""
	}
	return fingerprint
}

// RestoreDelegations lists the pending credentials that give an enrolled
// agent management of their key, in the order given.
func RestoreDelegations(active storepaths.GenPaths, kr *crypto.Keyring, pending []CredentialEntry, agents map[string]bool) []Delegation {
	var delegations []Delegation
	for i := range pending {
		entry := &pending[i]
		if fingerprint := DelegatedAgent(active, kr, entry.Selector(), entry.Category(), entry.GeneratedBy(), agents); fingerprint != "" {
			delegations = append(delegations, Delegation{Selector: entry.Selector(), Fingerprint: fingerprint})
		}
	}
	return delegations
}

// MarkDelegations sets DelegatesTo on each previewed key that restoring
// would give to an enrolled agent, by the rule the restore applies. The
// restore decides again under the store mutation lock, against the agents
// enrolled then.
func (p *RestorePreview) MarkDelegations(active storepaths.GenPaths, kr *crypto.Keyring, agents map[string]bool) {
	for i := range p.Keys {
		key := &p.Keys[i]
		key.DelegatesTo = DelegatedAgent(active, kr, key.Address, key.category, key.generatedBy, agents)
	}
}
