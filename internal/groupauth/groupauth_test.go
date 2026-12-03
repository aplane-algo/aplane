// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package groupauth

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

func address(b byte) [32]byte {
	var a [32]byte
	a[0] = b
	return a
}

func TestMessage(t *testing.T) {
	group, sender := address(7), address(1)
	got, err := Message(group, sender)
	if err != nil {
		t.Fatal(err)
	}
	want := sha512.Sum512_256(append(append([]byte("APLANE_GROUP_AUTH_V1"), group[:]...), sender[:]...))
	if got != want {
		t.Fatalf("Message = %x, want %x", got, want)
	}
	if other, _ := Message(group, address(2)); other == got {
		t.Fatal("the message doesn't bind the sender")
	}
	if other, _ := Message(address(8), sender); other == got {
		t.Fatal("the message doesn't bind the group")
	}
	if _, err := Message([32]byte{}, sender); !errors.Is(err, ErrUngrouped) {
		t.Fatalf("zero group ID: error = %v, want ErrUngrouped", err)
	}
}

// member is one transaction of a test group.
type member struct {
	sender   byte
	rekeyTo  byte
	closeTo  byte
	unsigned bool // run with no arguments
}

// The program around a stand-in signature: Ed25519's verifier, whose opcode
// the interpreter hands to a hook that accepts sha256(key || message).
var testKey = bytes.Repeat([]byte{0x5a}, 32)

func stubSignature(message []byte) []byte {
	sum := sha256.Sum256(append(append([]byte(nil), testKey...), message...))
	return append(sum[:], sum[:]...)
}

func run(t *testing.T, members []member, index int, groupID [32]byte, signed [32]byte) bool {
	t.Helper()
	teal, err := VerifyTEAL(sigconstruction.Ed25519(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := avmsim.Assemble("#pragma version 13\n" + teal)
	if err != nil {
		t.Fatal(err)
	}
	txns := make([]avmsim.Txn, len(members))
	for i, m := range members {
		sender, rekey, closeTo := address(m.sender), [32]byte{}, [32]byte{}
		if m.rekeyTo != 0 {
			rekey = address(m.rekeyTo)
		}
		if m.closeTo != 0 {
			closeTo = address(m.closeTo)
		}
		txns[i] = avmsim.Txn{"Sender": avmsim.B(sender[:]), "RekeyTo": avmsim.B(rekey[:]), "CloseRemainderTo": avmsim.B(closeTo[:])}
	}
	var args [][]byte
	if !members[index].unsigned {
		args = [][]byte{stubSignature(signed[:])}
	}
	hooks := avmsim.Hooks{Ed25519: func(data, sig, key []byte) bool {
		return bytes.Equal(key, testKey) && bytes.Equal(sig, stubSignature(data))
	}}
	ok, err := prog.RunGroup(avmsim.Group{Txns: txns, Index: index, ID: groupID[:]}, args, hooks)
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		t.Fatalf("the program reached something the interpreter cannot run: %v", err)
	}
	return ok
}

// TestLeaderAndFollowers runs the fragment as each kind of transaction, and as
// every mutation the design record lists, each of which must fail.
func TestLeaderAndFollowers(t *testing.T) {
	groupID, account, other := address(9), byte(1), byte(2)
	message, err := Message(groupID, address(account))
	if err != nil {
		t.Fatal(err)
	}
	otherSender, _ := Message(groupID, address(other))
	accountAddress := address(account)
	noDomain := sha512.Sum512_256(append(append([]byte(nil), groupID[:]...), accountAddress[:]...))
	plain := []member{{sender: account}, {sender: other, unsigned: true}, {sender: account, unsigned: true}}

	accept := []struct {
		name    string
		members []member
		index   int
	}{
		{"a lone leader", []member{{sender: account}, {sender: other}}, 0},
		{"a leader after another account's transactions", []member{{sender: other}, {sender: other}, {sender: account}}, 2},
		{"a follower, with no arguments", plain, 2},
		{"a follower after a rekey of another account", []member{{sender: account}, {sender: other, rekeyTo: 3}, {sender: account, unsigned: true}}, 2},
		{"a leader that rekeys the account", []member{{sender: account, rekeyTo: 3}}, 0},
		{"a follower that closes the account", []member{{sender: account}, {sender: account, closeTo: 3, unsigned: true}}, 1},
	}
	for _, tc := range accept {
		if !run(t, tc.members, tc.index, groupID, message) {
			t.Errorf("%s: refused", tc.name)
		}
	}

	refuse := []struct {
		name    string
		members []member
		index   int
		groupID [32]byte
		signed  [32]byte
	}{
		{"a signature for another sender", []member{{sender: account}}, 0, groupID, otherSender},
		{"a message without the domain", []member{{sender: account}}, 0, groupID, noDomain},
		{"a signature over a transaction ID", []member{{sender: account}}, 0, groupID, sha256.Sum256([]byte("TX"))},
		{"a signature for another group", []member{{sender: account}}, 0, address(10), message},
		{"a follower with no leader", []member{{sender: other}, {sender: account, unsigned: true}}, 1, groupID, message},
		{"a follower after the account's rekey", []member{{sender: account, rekeyTo: 3}, {sender: account, unsigned: true}}, 1, groupID, message},
		{"a follower after the account's close-out", []member{{sender: account, closeTo: 3}, {sender: account, unsigned: true}}, 1, groupID, message},
		{"a follower after the account's rekey, past another follower", []member{{sender: account}, {sender: account, rekeyTo: 3, unsigned: true}, {sender: account, unsigned: true}}, 2, groupID, message},
	}
	for _, tc := range refuse {
		if run(t, tc.members, tc.index, tc.groupID, tc.signed) {
			t.Errorf("%s: accepted", tc.name)
		}
	}

	// No group: the zero group ID is refused even with a signature over the
	// message it would give.
	zero := sha512.Sum512_256(append(append([]byte(DomainTagV1), make([]byte, 32)...), accountAddress[:]...))
	if run(t, []member{{sender: account}}, 0, [32]byte{}, zero) {
		t.Error("an ungrouped transaction was accepted")
	}
}
