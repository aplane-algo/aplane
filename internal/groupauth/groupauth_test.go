// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package groupauth

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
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
	got := Message(txID)
	want := sha512.Sum512_256(append([]byte("APLANE_GROUP_AUTH_V1"), txID[:]...))
	if got != want {
		t.Fatalf("Message = %x, want %x", got, want)
	}
	if other := Message([32]byte{8}); other == got {
		t.Fatal("the message doesn't bind the transaction ID")
	}
	if got == txID {
		t.Fatal("the message is not domain-separated from the raw transaction ID")
	}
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
		signed := Message(txIDOf(txns[tc.index]))
		if !runTxns(t, txns, groupID, tc.index, tc.members[tc.index].unsigned, signed) {
			t.Errorf("%s: refused", tc.name)
		}
	}

	// Signature over a lone transaction fails on another lone transaction or on
	// the same transaction placed into a group.
	loneA, loneAGID := buildGroup(t, []member{{sender: account, note: 10}}, false)
	loneB, loneBGID := buildGroup(t, []member{{sender: account, note: 11}}, false)
	loneMsg := Message(txIDOf(loneA[0]))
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
	group1Msg := Message(txIDOf(group1[0]))
	if runTxns(t, group2, group2GID, 0, false, group1Msg) {
		t.Error("a leader signature was accepted in another group")
	}
	if runTxns(t, loneA, loneAGID, 0, false, group1Msg) {
		t.Error("a grouped leader signature was accepted on an ungrouped transaction")
	}

	// Two accounts authorized by the same key in one group have distinct leader
	// transaction IDs, so each needs its own signature.
	twoAccounts, twoAccountsGID := buildGroup(t, []member{{sender: account}, {sender: other}}, true)
	firstAccountMsg := Message(txIDOf(twoAccounts[0]))
	if !runTxns(t, twoAccounts, twoAccountsGID, 0, false, firstAccountMsg) {
		t.Error("first account's leader was refused")
	}
	if runTxns(t, twoAccounts, twoAccountsGID, 1, false, firstAccountMsg) {
		t.Error("second account's leader accepted first account's signature")
	}
	if !runTxns(t, twoAccounts, twoAccountsGID, 1, false, Message(txIDOf(twoAccounts[1]))) {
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
