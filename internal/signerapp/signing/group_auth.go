// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// groupRole is a slot's part in a group-signing key's one signature per group
// per account (internal/groupauth).
type groupRole uint8

const (
	groupRoleNone groupRole = iota
	// groupLeader is the account's first transaction in the group. It carries
	// the signature of the group message.
	groupLeader
	// groupFollower is a later transaction from the account. Its program
	// rests on the leader's signature; its base signature slots stay empty,
	// and it carries only the proofs of its own checks.
	groupFollower
)

// planGroupAuthorization assigns the group-signing roles and enforces the
// same-sender rule (docs/PROPOSAL_GROUP_SIGNATURE_HASH_HOSTS.md, section 7.6).
//
// A leader's signature authorizes every transaction its sender sends in the
// group: LogicSigs sit outside every transaction ID and the group ID, so once
// the group leaves the signer anyone can attach the public program to any
// transaction from that sender as a follower. So every such transaction must be
// a slot this request signs with the same key, where policy, review and
// approval see it: none may be foreign, passed through, or another key's.
//
// A transaction from the sender before its last may not rekey or close the
// account out. The program refuses the transactions after one; this layered
// check refuses the group before a slow hash signature is made for it.
func planGroupAuthorization(snapshot PlannerRuntimeSnapshot, requests []signerapi.SignRequest, txns []types.Transaction, passthrough, foreign map[int]bool) (map[int]groupRole, *ServiceError) {
	keys := make(map[types.Address]string)
	for i, request := range requests {
		if passthrough[i] || foreign[i] || !lsigprovider.AuthorizesGroups(snapshot.KeyTypes[request.AuthAddress]) {
			continue
		}
		// A sender with two group-signing keys gets one here; the loop below
		// refuses the slots that name the other.
		keys[txns[i].Sender] = request.AuthAddress
	}
	if len(keys) == 0 {
		return nil, nil
	}

	roles := make(map[int]groupRole)
	last := make(map[types.Address]int)
	for i, request := range requests {
		sender := txns[i].Sender
		key, groupSigned := keys[sender]
		if !groupSigned {
			continue
		}
		switch {
		case passthrough[i] || foreign[i]:
			return nil, badRequest(fmt.Sprintf("transaction %d is from %s, whose group-signing key %s signs for the whole group: sign every transaction from it here", i+1, sender, key))
		case request.AuthAddress != key:
			return nil, badRequest(fmt.Sprintf("transaction %d is from %s but names authorizer %s; its group-signing key %s signs for every transaction from it in the group", i+1, sender, request.AuthAddress, key))
		case len(request.LsigArgs) > 0:
			return nil, badRequest(fmt.Sprintf("transaction %d: lsig_args were given for %s, whose group-signing key takes no LogicSig arguments", i+1, key))
		}
		if _, seen := last[sender]; seen {
			roles[i] = groupFollower
		} else {
			roles[i] = groupLeader
		}
		last[sender] = i
	}
	for i := range requests {
		sender := txns[i].Sender
		if _, groupSigned := keys[sender]; !groupSigned || last[sender] == i {
			continue
		}
		if !txns[i].RekeyTo.IsZero() || !txns[i].CloseRemainderTo.IsZero() {
			return nil, badRequest(fmt.Sprintf("transaction %d rekeys or closes %s before its last transaction in the group, which its group-signing key would then refuse", i+1, sender))
		}
	}
	return roles, nil
}
