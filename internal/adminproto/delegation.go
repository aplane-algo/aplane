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

// delegationVersion names the encoding the delegation digests hash; a
// change to it is a new version.
const delegationVersion = "aplane.delegation.v1"

// DelegationDigest is what an operator confirms for a restore or a rollback
// that gives keys to agents: the ModeAndKeysDigest of the keys, each with
// its agent's fingerprint, and the node's agent_changes mode. A restore or
// rollback that gives no key gives no agent anything, so it has no digest,
// whatever the mode.
func DelegationDigest(agentChanges string, delegations []Delegation) string {
	if len(delegations) == 0 {
		return ""
	}
	return ModeAndKeysDigest(agentChanges, delegations)
}

// ModeAndKeysDigest is SHA-256 over an agent_changes mode and the keys
// given with it, each paired with the fingerprint of the agent it is given
// to, in selector order, an empty list included. The mode decides what an
// agent may then do with the keys' policy and whether its changes wait for
// review. An agent's enrollment approval is confirmed with it whatever keys
// it gives, none included, since it enrolls the agent under the mode; a
// restore or rollback through DelegationDigest. Both compute their digests
// here, on the side that shows them and on the side that checks them, so
// they agree.
func ModeAndKeysDigest(agentChanges string, delegations []Delegation) string {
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
