// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package groupauth

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"testing"

	algocrypto "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

func address(b byte) types.Address {
	var a types.Address
	a[0] = b
	return a
}

func txIDOf(txn types.Transaction) [32]byte {
	var id [32]byte
	copy(id[:], algocrypto.TransactionID(txn))
	return id
}

func TestMessage(t *testing.T) {
	txID := [32]byte{7}
	got := Message(txID, 0x0104)
	input := append([]byte("APLANE_GROUP_AUTH_V1"), txID[:]...)
	input = append(input, 0, 0, 0, 0, 0, 0, 0x01, 0x04)
	if want := sha512.Sum512_256(input); got != want {
		t.Fatalf("Message = %x, want %x", got, want)
	}
	if other := Message([32]byte{8}, 0x0104); other == got {
		t.Fatal("the message doesn't bind the transaction ID")
	}
	if other := Message(txID, 0x0004); other == got {
		t.Fatal("the message doesn't bind the follower mask")
	}
	if got == txID {
		t.Fatal("the message is not domain-separated from the raw transaction ID")
	}
}

// followerMask is the mask the program computes for the leader at index: bit
// i for each later position i from its sender.
func followerMask(txns []types.Transaction, index int) uint64 {
	var mask uint64
	for i := index + 1; i < len(txns); i++ {
		if txns[i].Sender == txns[index].Sender {
			mask |= 1 << i
		}
	}
	return mask
}

// member is one transaction of a test group.
type member struct {
	sender   byte
	rekeyTo  byte
	closeTo  byte
	note     byte
	unsigned bool // run with no arguments
}

// The program around a stand-in signature: Ed25519's verifier, whose opcode
// the interpreter hands to a hook that accepts sha256(key || message).
var testKey = bytes.Repeat([]byte{0x5a}, 32)

func stubSignature(message []byte) []byte {
	sum := sha256.Sum256(append(append([]byte(nil), testKey...), message...))
	return append(sum[:], sum[:]...)
}

// buildGroup materializes members into real Algorand transactions with real
// TxIDs (and a computed GroupID when grouped is true).
func buildGroup(t *testing.T, members []member, grouped bool) ([]types.Transaction, types.Digest) {
	t.Helper()
	txns := make([]types.Transaction, len(members))
	for i, m := range members {
		note := m.note
		if note == 0 {
			note = byte(i + 1)
		}
		txns[i] = types.Transaction{
			Type: types.PaymentTx,
			Header: types.Header{
				Sender:      address(m.sender),
				Fee:         1_000,
				FirstValid:  1,
				LastValid:   10,
				GenesisHash: types.Digest{9},
				Note:        []byte{note},
			},
		}
		if m.rekeyTo != 0 {
			txns[i].RekeyTo = address(m.rekeyTo)
		}
		if m.closeTo != 0 {
			txns[i].CloseRemainderTo = address(m.closeTo)
		}
	}
	var groupID types.Digest
	if grouped {
		var err error
		groupID, err = algocrypto.ComputeGroupID(txns)
		if err != nil {
			t.Fatal(err)
		}
		for i := range txns {
			txns[i].Group = groupID
		}
	}
	return txns, groupID
}

func runTxns(t *testing.T, txns []types.Transaction, groupID types.Digest, index int, unsigned bool, signed [32]byte) bool {
	t.Helper()
	teal, err := VerifyTEAL(sigconstruction.Ed25519(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := avmsim.Assemble("#pragma version 13\n" + teal)
	if err != nil {
		t.Fatal(err)
	}
	simTxns := make([]avmsim.Txn, len(txns))
	for i, txn := range txns {
		txID := txIDOf(txn)
		simTxns[i] = avmsim.Txn{
			"TxID":             avmsim.B(txID[:]),
			"Sender":           avmsim.B(txn.Sender[:]),
			"RekeyTo":          avmsim.B(txn.RekeyTo[:]),
			"CloseRemainderTo": avmsim.B(txn.CloseRemainderTo[:]),
		}
	}
	var args [][]byte
	if !unsigned {
		args = [][]byte{stubSignature(signed[:])}
	}
	hooks := avmsim.Hooks{Ed25519: func(data, sig, key []byte) bool {
		return bytes.Equal(key, testKey) && bytes.Equal(sig, stubSignature(data))
	}}
	ok, err := prog.RunGroup(avmsim.Group{Txns: simTxns, Index: index, ID: groupID[:]}, args, hooks)
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		t.Fatalf("the program reached something the interpreter cannot run: %v", err)
	}
	return ok
}

// TestLeaderAndFollowers runs the fragment as each kind of transaction, and as
// every mutation the design record lists, each of which must fail.
func TestLeaderAndFollowers(t *testing.T) {
	const account, other = byte(1), byte(2)
	plain := []member{{sender: account}, {sender: other, unsigned: true}, {sender: account, unsigned: true}}

	accept := []struct {
		name    string
		members []member
		grouped bool
		index   int
	}{
		{"a lone ungrouped transaction", []member{{sender: account}}, false, 0},
		{"a grouped leader", []member{{sender: account}, {sender: other}}, true, 0},
		{"a leader after another account's transactions", []member{{sender: other}, {sender: other}, {sender: account}}, true, 2},
		{"a follower, with no arguments", plain, true, 2},
		{"a follower after a rekey of another account", []member{{sender: account}, {sender: other, rekeyTo: 3}, {sender: account, unsigned: true}}, true, 2},
		{"a leader that rekeys the account", []member{{sender: account, rekeyTo: 3}}, true, 0},
		{"a follower that closes the account", []member{{sender: account}, {sender: account, closeTo: 3, unsigned: true}}, true, 1},
	}
	for _, tc := range accept {
		txns, groupID := buildGroup(t, tc.members, tc.grouped)
		signed := Message(txIDOf(txns[tc.index]), followerMask(txns, tc.index))
		if !runTxns(t, txns, groupID, tc.index, tc.members[tc.index].unsigned, signed) {
			t.Errorf("%s: refused", tc.name)
		}
	}

	// Signature over a lone transaction fails on another lone transaction or on
	// the same transaction placed into a group.
	loneA, loneAGID := buildGroup(t, []member{{sender: account, note: 10}}, false)
	loneB, loneBGID := buildGroup(t, []member{{sender: account, note: 11}}, false)
	loneMsg := Message(txIDOf(loneA[0]), 0)
	if runTxns(t, loneB, loneBGID, 0, false, loneMsg) {
		t.Error("a lone signature was accepted on another lone transaction")
	}
	groupedFromLone, groupedFromLoneGID := buildGroup(t, []member{{sender: account, note: 10}, {sender: other, note: 20}}, true)
	if runTxns(t, groupedFromLone, groupedFromLoneGID, 0, false, loneMsg) {
		t.Error("a lone signature was accepted when the transaction was placed into a group")
	}

	// Signature over a leader in one group fails when moved into another group
	// or run ungrouped.
	group1, group1GID := buildGroup(t, []member{{sender: account, note: 10}, {sender: other, note: 20}}, true)
	group2, group2GID := buildGroup(t, []member{{sender: account, note: 10}, {sender: other, note: 21}}, true)
	group1Msg := Message(txIDOf(group1[0]), 0)
	if runTxns(t, group2, group2GID, 0, false, group1Msg) {
		t.Error("a leader signature was accepted in another group")
	}
	if runTxns(t, loneA, loneAGID, 0, false, group1Msg) {
		t.Error("a grouped leader signature was accepted on an ungrouped transaction")
	}

	// Two accounts authorized by the same key in one group have distinct leader
	// transaction IDs, so each needs its own signature.
	twoAccounts, twoAccountsGID := buildGroup(t, []member{{sender: account}, {sender: other}}, true)
	firstAccountMsg := Message(txIDOf(twoAccounts[0]), 0)
	if !runTxns(t, twoAccounts, twoAccountsGID, 0, false, firstAccountMsg) {
		t.Error("first account's leader was refused")
	}
	if runTxns(t, twoAccounts, twoAccountsGID, 1, false, firstAccountMsg) {
		t.Error("second account's leader accepted first account's signature")
	}
	if !runTxns(t, twoAccounts, twoAccountsGID, 1, false, Message(txIDOf(twoAccounts[1]), 0)) {
		t.Error("second account's leader was refused with its own signature")
	}

	// A raw v1-style signature over the transaction ID, and a hash without the
	// domain tag, are both refused.
	rawTxID := txIDOf(group1[0])
	noDomain := sha512.Sum512_256(rawTxID[:])
	if runTxns(t, group1, group1GID, 0, false, rawTxID) {
		t.Error("a raw v1-style signature over the transaction ID was accepted")
	}
	if runTxns(t, group1, group1GID, 0, false, noDomain) {
		t.Error("a signature without the domain tag was accepted")
	}

	// Follower rules: missing leader, or an earlier rekey/close-out.
	refuseFollowers := []struct {
		name    string
		members []member
		index   int
	}{
		{"a follower with no leader", []member{{sender: other}, {sender: account, unsigned: true}}, 1},
		{"a follower after the account's rekey", []member{{sender: account, rekeyTo: 3}, {sender: account, unsigned: true}}, 1},
		{"a follower after the account's close-out", []member{{sender: account, closeTo: 3}, {sender: account, unsigned: true}}, 1},
		{"a follower after the account's rekey, past another follower", []member{{sender: account}, {sender: account, rekeyTo: 3, unsigned: true}, {sender: account, unsigned: true}}, 2},
	}
	for _, tc := range refuseFollowers {
		txns, groupID := buildGroup(t, tc.members, true)
		if runTxns(t, txns, groupID, tc.index, true, [32]byte{}) {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

// TestFollowerMask runs leaders whose account sends later transactions at
// different positions. The leader's signature passes only over the mask of
// exactly those positions: a bit left out, an extra bit, a bit at the leader
// or before it, or the mask shifted by one, each fails.
func TestFollowerMask(t *testing.T) {
	const account, other = byte(1), byte(2)
	members := func(senders ...byte) []member {
		out := make([]member, len(senders))
		for i, sender := range senders {
			out[i] = member{sender: sender}
		}
		return out
	}
	sixteen := func(sender func(i int) byte) []member {
		senders := make([]byte, 16)
		for i := range senders {
			senders[i] = sender(i)
		}
		return members(senders...)
	}
	cases := []struct {
		name    string
		members []member
		leader  int
		want    uint64
	}{
		{"no followers", members(account, other, other), 0, 0},
		{"one follower", members(account, other, account), 0, 0b100},
		{"a leader in the middle", members(other, account, other, account, account), 1, 0b11000},
		{"a leader at the last position", sixteen(func(i int) byte {
			if i == 15 {
				return account
			}
			return other
		}), 15, 0},
		{"fifteen followers", sixteen(func(int) byte { return account }), 0, 0xfffe},
		{"the first of two accounts on one key", members(account, other, account, other), 0, 0b100},
		{"the second of two accounts on one key", members(account, other, account, other), 1, 0b1000},
	}
	for _, tc := range cases {
		txns, groupID := buildGroup(t, tc.members, true)
		mask := followerMask(txns, tc.leader)
		if mask != tc.want {
			t.Fatalf("%s: the test's mask is %#x, want %#x", tc.name, mask, tc.want)
		}
		leaderID := txIDOf(txns[tc.leader])
		if !runTxns(t, txns, groupID, tc.leader, false, Message(leaderID, mask)) {
			t.Errorf("%s: refused over the mask %#x", tc.name, mask)
		}
		wrong := map[string]uint64{
			"the leader's own bit":     mask | 1<<tc.leader,
			"shifted left":             mask << 1,
			"shifted right":            mask >> 1,
			"every bit":                0xffff,
			"the next position's bit":  mask ^ 1<<(tc.leader+1),
			"the previous position's":  mask | 1<<max(tc.leader-1, 0),
			"no followers but present": 0,
		}
		for i := tc.leader + 1; i < len(txns); i++ {
			if mask&(1<<i) != 0 {
				wrong[fmt.Sprintf("without follower %d", i)] = mask &^ (1 << i)
			}
		}
		for name, bad := range wrong {
			if bad == mask {
				continue
			}
			if runTxns(t, txns, groupID, tc.leader, false, Message(leaderID, bad)) {
				t.Errorf("%s: accepted the wrong mask %#x (%s), want %#x", tc.name, bad, name, mask)
			}
		}
	}
}

// TestGroupSizeLimit runs leaders in groups past MaxGroupSize, which today's
// consensus refuses but a later one might not. Each leader is signed over the
// mask the program would compute without its group-size check, and each is
// refused, so the check, not consensus, bounds the mask. The SDK computes no
// group ID past 16, so these groups carry a stand-in one: the program reads
// only the group's size and transactions.
func TestGroupSizeLimit(t *testing.T) {
	const account, other = byte(1), byte(2)
	sized := func(size int, sender func(i int) byte) []member {
		members := make([]member, size)
		for i := range members {
			members[i] = member{sender: sender(i)}
		}
		return members
	}
	full, fullID := buildGroup(t, sized(MaxGroupSize, func(int) byte { return account }), true)
	if !runTxns(t, full, fullID, 0, false, Message(txIDOf(full[0]), followerMask(full, 0))) {
		t.Fatalf("a leader in a group of %d was refused", MaxGroupSize)
	}
	cases := []struct {
		name    string
		members []member
	}{
		{"one past the limit, every transaction the account's", sized(MaxGroupSize+1, func(int) byte { return account })},
		// Without the check, the follower at 64 shifts out of the uint64 mask,
		// so the leader's mask would be 0 and leave it out.
		{"a follower at position 64", sized(65, func(i int) byte {
			if i == 0 || i == 64 {
				return account
			}
			return other
		})},
	}
	for _, tc := range cases {
		txns, _ := buildGroup(t, tc.members, false)
		if runTxns(t, txns, types.Digest{1}, 0, false, Message(txIDOf(txns[0]), followerMask(txns, 0))) {
			t.Errorf("%s: a leader in a group of %d was accepted", tc.name, len(txns))
		}
	}
}
