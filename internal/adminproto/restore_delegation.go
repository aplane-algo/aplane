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

// RestoreDelegation is a key a restore gives to an agent enrolled on the
// node: the credential it writes records the agent as the key's generator.
type RestoreDelegation struct {
	Selector    string
	Fingerprint string
}

// restoreDelegationVersion names the encoding RestoreDelegationDigest
// hashes; a change to it is a new version.
const restoreDelegationVersion = "aplane.restore-delegation.v1"

// RestoreDelegationDigest is what an operator confirms for a restore that
// gives keys to enrolled agents: SHA-256 over the keys, each with its
// agent's fingerprint, in selector order, and the node's agent_changes
// mode, which decides what the agents may then do with the keys' policy.
// A restore that gives no key to an agent has no digest, whatever the mode.
// The preview's side and the restore's compute it here, so they agree.
func RestoreDelegationDigest(agentChanges string, delegations []RestoreDelegation) string {
	if len(delegations) == 0 {
		return ""
	}
	sorted := slices.Clone(delegations)
	slices.SortFunc(sorted, func(a, b RestoreDelegation) int {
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
	}{restoreDelegationVersion, agentChanges, pairs})
	if err != nil {
		// Strings and arrays of strings always encode.
		panic(err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}
