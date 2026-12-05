// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"fmt"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/pkg/signerapi"
)

// groupRole is a slot's part in its account's group, for an account whose first
// transaction authorizes its later ones (leadsGroups).
type groupRole uint8

const (
	groupRoleNone groupRole = iota
	// groupLeader is the account's first transaction in the group. It carries
	// what the account's later transactions rest on: a group-signing key's
	// signature of the group message, and a cosigned account's cosigner
	// signature.
	groupLeader
	// groupFollower is a later transaction from the account. Its program
	// rests on the leader for those, which it leaves empty, and carries the
	// rest of its own arguments, such as the proofs of its own checks and,
	// on a cosigned account over a base that signs each transaction, its
	// base signature.
	groupFollower
)

// leadsGroups reports whether an account's first transaction in a group
// authorizes its later ones: a key that signs once per group
// (internal/groupauth), or a cosigned account, whose cosigner signs once per
// group (internal/cosigner/message).
func leadsGroups(keyType string, host *hostmeta.Metadata) bool {
	return lsigprovider.AuthorizesGroups(keyType) || (host != nil && host.Cosigner != nil)
}

// planGroupAuthorization assigns the group roles and enforces the same-sender
// rule (docs/PROPOSAL_GROUP_SIGNATURE_HASH_HOSTS.md, sections 7.6 and 10.2).
//
// What a leader carries authorizes every transaction its sender sends in the
// group: LogicSigs sit outside every transaction ID and the group ID, so once
// the group leaves the signer anyone can attach the public program to any
// transaction from that sender as a follower. So every such transaction must be
// a slot this request signs with the same key, where policy, review and
// approval see it: none may be foreign, passed through, or another key's.
//
// A transaction from the sender before its last may not rekey or close the
// account out. The program refuses the transactions after one; this layered
// check refuses the group before a slow hash signature is made for it. Nor may
// a follower need the cosigner when spends don't: its leader, a spend, then
// carries no cosigner signature, and the program refuses it. hostItems are the
// slots' classified paths.
func planGroupAuthorization(snapshot PlannerRuntimeSnapshot, requests []signerapi.SignRequest, txns []types.Transaction, hostItems []*hostPlanItem, passthrough, foreign map[int]bool) (map[int]groupRole, *ServiceError) {
	keys := make(map[types.Address]string)
	for i, request := range requests {
		if passthrough[i] || foreign[i] || !leadsGroups(snapshot.KeyTypes[request.AuthAddress], snapshot.KeyMetadata[request.AuthAddress].Host) {
			continue
		}
		// A sender with two such keys gets one here; the loop below refuses
		// the slots that name the other.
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
			return nil, badRequest(fmt.Sprintf("transaction %d is from %s, whose key %s authorizes the whole group through its first transaction: sign every transaction from it here", i+1, sender, key))
		case request.AuthAddress != key:
			return nil, badRequest(fmt.Sprintf("transaction %d is from %s but names authorizer %s; its key %s authorizes every transaction from it in the group", i+1, sender, request.AuthAddress, key))
		// A cosigned host's runtime arguments are per transaction, checked
		// against its declared slots (validateHostRuntimeArgs); a
		// group-signing key's program takes none.
		case len(request.LsigArgs) > 0 && lsigprovider.AuthorizesGroups(snapshot.KeyTypes[key]):
			return nil, badRequest(fmt.Sprintf("transaction %d: lsig_args were given for %s, which authorizes its group through its first transaction and takes no LogicSig arguments", i+1, key))
		}
		if _, seen := last[sender]; seen {
			roles[i] = groupFollower
			if item := hostItemAt(hostItems, i); item != nil && hostPathNeedsCosigner(item.Metadata, item.Path) && !item.Metadata.Cosigner.RequiresPath(hostmeta.PathSpend) {
				return nil, badRequest(fmt.Sprintf("transaction %d needs the cosigner after another of %s's transactions in the group; its cosigner signs only rekeys, so a cosigned rekey must be the account's only transaction in the group", i+1, sender))
			}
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
			return nil, badRequest(fmt.Sprintf("transaction %d rekeys or closes %s before its last transaction in the group, which its program would then refuse", i+1, sender))
		}
	}
	return roles, nil
}

// requireGroupIDs refuses, while the group is planned, a slot whose key signs
// once per group when its transaction has no group ID: the leader signs the
// group ID (groupauth.Message), and the program refuses an ungrouped
// transaction. A cosigned account's cosigner binds the transaction ID when it
// is ungrouped, so only keys that sign once per group are checked. txns is the
// final group, its IDs assigned.
func requireGroupIDs(snapshot PlannerRuntimeSnapshot, requests []signerapi.SignRequest, txns []types.Transaction, roles map[int]groupRole) *ServiceError {
	for i, request := range requests {
		if roles[i] == groupRoleNone || !lsigprovider.AuthorizesGroups(snapshot.KeyTypes[request.AuthAddress]) {
			continue
		}
		if txns[i].Group == (types.Digest{}) {
			return badRequest(fmt.Sprintf("transaction %d has no group ID, but its key %s signs once per group, over the group ID", i+1, request.AuthAddress))
		}
	}
	return nil
}

func hostItemAt(items []*hostPlanItem, i int) *hostPlanItem {
	if i < len(items) {
		return items[i]
	}
	return nil
}
