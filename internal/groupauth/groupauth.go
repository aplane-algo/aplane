// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package groupauth is the group authorization binding, the specification's
// perSenderGroup scheme, used by the hash-based plain hosts' v2 key types: one
// spending signature per group per account, where per-transaction signing
// signs every transaction ID.
//
// The leader, the account's first transaction in the group, verifies a
// signature over Message, which binds its transaction ID and the positions of
// the account's later transactions. A follower, any later transaction from the
// account, needs none. It checks that no earlier transaction from the account
// rekeys it or closes it out, so the account's authorizer is the same across
// the group, and the first of them ran this program as the leader. The design
// record is section 3 of docs/DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md.
package groupauth

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// DomainTagV1 starts every message a group-signing key signs, which keeps them
// apart from transaction IDs ("TX"), group IDs ("TG") and aplane's other
// signed messages.
const DomainTagV1 = "APLANE_GROUP_AUTH_V1"

// Message returns SHA512/256("APLANE_GROUP_AUTH_V1" || txID ||
// uint64_be(followerMask)), what the leader's signature signs. When the
// transaction is in a group, its TxID commits to its Group field (every
// transaction in the group, in order) and to its Sender; when it is
// ungrouped, its TxID commits to that single transaction.
//
// followerMask has bit i set for each later position i the account sends: the
// followers that rely on the signature. The leader computes it from the group
// on chain, so a signature whose mask leaves out a follower fails there. The
// signer builds it from the positions its gates judged, never from the group's
// transactions, which makes the chain refuse a signature over a group in
// which a coverage fault left a follower unjudged.
func Message(txID [32]byte, followerMask uint64) [32]byte {
	input := make([]byte, 0, len(DomainTagV1)+len(txID)+8)
	input = append(input, DomainTagV1...)
	input = append(input, txID[:]...)
	input = binary.BigEndian.AppendUint64(input, followerMask)
	return sha512.Sum512_256(input)
}

// MaxGroupSize is the largest group a leader accepts. The program enforces it
// rather than leaving it to consensus: the mask has one bit a position in a
// uint64, which shifts out a follower at position 64 or later without failing,
// and the costs below are for at most 15 other transactions. A larger group is
// refused even if consensus allows it, so neither depends on the signer's own
// refusal (checkFollowerMask) or on MaxTxGroupSize staying 16.
const MaxGroupSize = 16

// The fragment's own opcode costs, the verifier's excluded. The scan of the
// transactions before this one costs 12 an iteration, 26 when the earlier
// transaction is the account's. The leader's mask loop over the transactions
// after it costs 15 an iteration, 20 when the later transaction is the
// account's. A leader refuses a group of more than MaxGroupSize, so a leader
// with k before it and m after it, k + m <= 15, costs 78 + 12k + 20m.
const (
	// LeaderOpcodeCost is the leader's worst case, m = 15: the scan's set-up,
	// exit and branch (2 + 4 + 2), the callsub, the message's start (pushbytes,
	// txn TxID, concat, pushint 0, global GroupSize = 5), the group-size check
	// (dup, pushint, <=, assert = 4), 15 later transactions all the account's,
	// the loop's exit (6), the mask's end and the hash (pop, txn GroupIndex,
	// pushint 1, +, shl, itob, concat, retsub = 8, and sha512_256 = 45), and
	// the jump past the follower.
	LeaderOpcodeCost = 2 + 4 + 2 + 1 + 5 + 4 + 20*15 + 6 + 53 + 1
	// FollowerOpcodeCost is a follower's worst case: 15 earlier transactions,
	// all the account's. A follower never computes the mask.
	FollowerOpcodeCost = 2 + 26*15 + 4 + 2 + 1
)

// VerifyTEAL renders the leader and follower checks around construction's
// verifier for publicKey, the signature from argument 0. Like the verifier, it
// leaves one boolean. A follower pushes 1 without reading an argument, so in a
// composed program its per-transaction rules still run after the assert. Its
// labels take the group_auth_ prefix outside the composer's reserved
// __aplane_ space: a group-signing base is never a template composition base,
// so only TEAL aplane renders shares the program.
func VerifyTEAL(construction sigconstruction.Construction, publicKey []byte) (string, error) {
	verify, err := construction.VerifyTEAL(publicKey, "callsub group_auth_msg", 0)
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
// The leader signs Message: its own transaction ID and its follower mask
// under the group-auth domain tag.
` + verify + `b group_auth_done
// Message on chain. A group of more than ` + strconv.Itoa(MaxGroupSize) + ` is refused, so the mask
// fits a uint64. The mask loop walks down from the last position to the one
// after the leader, shifting the mask left and adding a bit for each
// transaction from the sender, then shifts it to the positions.
// Stack: prefix, mask, index.
group_auth_msg:
pushbytes 0x` + hex.EncodeToString([]byte(DomainTagV1)) + `
txn TxID
concat
pushint 0
global GroupSize
dup
pushint ` + strconv.Itoa(MaxGroupSize) + `
<=
assert
group_auth_mask_loop:
pushint 1
-
dup
txn GroupIndex
>
bz group_auth_mask_done
swap
pushint 1
shl
swap
dup
gtxns Sender
txn Sender
==
bz group_auth_mask_loop
swap
pushint 1
+
swap
b group_auth_mask_loop
group_auth_mask_done:
pop
txn GroupIndex
pushint 1
+
shl
itob
concat
sha512_256
retsub
group_auth_follower:
pushint 1
group_auth_done:
`, nil
}
