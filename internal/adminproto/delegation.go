// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package adminproto

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
)

// Delegation is a key an operation gives to an agent: the credential records
// the agent, by its SSH key fingerprint, as the key's generator. A restore or
// a rollback gives one by writing the credential, and an enrollment approval
// by enrolling the agent a credential on the node already records.
type Delegation struct {
	Selector    string
	Fingerprint string
}

// delegationVersion names the encoding DelegationDigest hashes; a change to
// it is a new version.
const delegationVersion = "aplane.delegation.v1"

// DelegationDigest is what an operator confirms for an operation that gives
// keys to agents: SHA-256 over the keys, each with its agent's fingerprint,
// in selector order, and the node's agent_changes mode, which decides what
// the agents may then do with the keys' policy. An operation that gives no
// key has no digest, whatever the mode. Restore, rollback and enrollment
// approval compute it here, on the side that shows it and on the side that
// checks it, so they agree.
func DelegationDigest(agentChanges string, delegations []Delegation) string {
	if len(delegations) == 0 {
		return ""
	}
	sorted := slices.Clone(delegations)
	slices.SortFunc(sorted, func(a, b Delegation) int {
		return cmp.Or(cmp.Compare(a.Selector, b.Selector), cmp.Compare(a.Fingerprint, b.Fingerprint))
	})
	pairs := make([][2]string, len(sorted))
	for i, delegation := range sorted {
		pairs[i] = [2]string{delegation.Selector, delegation.Fingerprint}
	}
	encoded, err := json.Marshal(struct {
		Version      string      `json:"version"`
		AgentChanges string      `json:"agent_changes"`
		Delegations  [][2]string `json:"delegations"`
	}{delegationVersion, agentChanges, pairs})
	if err != nil {
		// Strings and arrays of strings always encode.
		panic(err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}
