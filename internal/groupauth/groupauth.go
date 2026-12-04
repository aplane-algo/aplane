// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package groupauth is the group authorization binding of the hash-based plain
// hosts' v2 key types: one spending signature per group per account, where v1
// signs every transaction ID.
//
// The leader, the account's first transaction in the group, verifies a
// signature over Message. A follower, any later transaction from the account,
// needs none. It checks that no earlier transaction from the account rekeys it
// or closes it out, so the account's authorizer is the same across the group,
// and the first of them ran this program as the leader. The design record is
// section 7 of docs/PROPOSAL_GROUP_SIGNATURE_HASH_HOSTS.md.
package groupauth

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// DomainTagV1 starts every message a group-signing key signs, which keeps them
// apart from transaction IDs ("TX"), group IDs ("TG") and aplane's other
// signed messages.
const DomainTagV1 = "APLANE_GROUP_AUTH_V1"

// ErrUngrouped refuses a transaction outside a group. Its group ID is 32 zero
// bytes, and a signature over that would authorize every ungrouped
// transaction from the account.
var ErrUngrouped = errors.New("group authorization needs a transaction group")

// Message returns SHA512/256("APLANE_GROUP_AUTH_V1" || groupID || sender), what
// the leader's signature signs.
func Message(groupID, sender [32]byte) ([32]byte, error) {
	if groupID == ([32]byte{}) {
		return [32]byte{}, ErrUngrouped
	}
	input := make([]byte, 0, len(DomainTagV1)+len(groupID)+len(sender))
	input = append(input, DomainTagV1...)
	input = append(input, groupID[:]...)
	input = append(input, sender[:]...)
	return sha512.Sum512_256(input), nil
}

// The fragment's own opcode costs, the verifier's excluded. Each loop
// iteration costs 12, and 26 when the earlier transaction is the account's;
// a group holds at most 15 earlier transactions.
const (
	// LeaderOpcodeCost is the leader's worst case: 15 earlier transactions,
	// the group-ID check, and the message (sha512_256 costs 45).
	LeaderOpcodeCost = 2 + 12*15 + 4 + 2 + 4 + 50 + 1
	// FollowerOpcodeCost is a follower's worst case: 15 earlier transactions,
	// all the account's.
	FollowerOpcodeCost = 2 + 26*15 + 4 + 2 + 1
)

// VerifyTEAL renders the leader and follower checks around construction's
// verifier for publicKey, the signature from argument 0. Like the verifier, it
// leaves one boolean. A follower pushes 1 without reading an argument, so in a
// composed program its per-transaction rules still run after the assert.
func VerifyTEAL(construction sigconstruction.Construction, publicKey []byte) (string, error) {
	message := fmt.Sprintf("pushbytes 0x%s\nglobal GroupID\nconcat\ntxn Sender\nconcat\nsha512_256",
		hex.EncodeToString([]byte(DomainTagV1)))
	verify, err := construction.VerifyTEAL(publicKey, message, 0)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(verify, "\n") {
		verify += "\n"
	}
	return `// === Group authorization ===
// One signature per group per account. A follower, a later transaction from
// this sender, needs none: no earlier one from the sender may rekey or close
// the account, so its first transaction ran this program as the leader.
// Stack: found, index.
pushint 0
pushint 0
group_auth_loop:
dup
txn GroupIndex
<
bz group_auth_scanned
dup
gtxns Sender
txn Sender
==
bz group_auth_next
dup
gtxns RekeyTo
global ZeroAddress
==
assert
dup
gtxns CloseRemainderTo
global ZeroAddress
==
assert
swap
pop
pushint 1
swap
group_auth_next:
pushint 1
+
b group_auth_loop
group_auth_scanned:
pop
bnz group_auth_follower
// The leader: a group ID of zero bytes means no group.
global GroupID
global ZeroAddress
!=
assert
` + verify + `b group_auth_done
group_auth_follower:
pushint 1
group_auth_done:
`, nil
}
