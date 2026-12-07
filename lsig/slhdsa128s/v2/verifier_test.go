// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/groupauth"
)

// The plain program, as the provider renders it for algod, verifies one
// signature of the leader's domain-tagged transaction ID on the account's
// first transaction and none on its later ones. internal/groupauth tests every
// rule of the fragment; this pins that the SLH-DSA-SHA2-128s verifier is what
// it wraps, fed the group message.
func TestPlainProgramSignsTheGroup(t *testing.T) {
	var skSeed, skPrf, pkSeed [slhdsa.N]byte
	for i := range skSeed {
		skSeed[i], skPrf[i], pkSeed[i] = 0x6b+byte(i), 0x6b^byte(3*i), 0x6b+byte(5*i)
	}
	sk := slhdsa.SHA2128s.KeyGenFromSeeds(&skSeed, &skPrf, &pkSeed)
	teal, err := NewProvider().GenerateTEAL(sk.Public.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	groupMessage := "callsub group_auth_msg\n"
	messageBody := "\ngroup_auth_msg:\npushbytes 0x" + hex.EncodeToString([]byte(groupauth.DomainTagV1)) + "\ntxn TxID\nconcat\n"
	messageAt, formAt := strings.Index(teal, groupMessage), strings.Index(teal, "pushbytes 0x0000\nswap\nconcat\n")
	if strings.Contains(teal, "global GroupID") || strings.Count(teal, "txn TxID") != 1 || strings.Count(teal, groupMessage) != 1 || strings.Count(teal, messageBody) != 1 || formAt < 0 || messageAt > formAt {
		t.Fatalf("the plain program does not verify the group message once:\n%s", teal)
	}
	prog, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}

	var account, other, groupID [32]byte
	account[0], other[0], groupID[0] = 1, 2, 9
	leaderTxID := sha256.Sum256([]byte("leader tx"))
	otherTxID := sha256.Sum256([]byte("other tx"))
	followerTxID := sha256.Sum256([]byte("follower tx"))
	// The leader's follower is at position 2.
	message := groupauth.Message(leaderTxID, 0b100)
	sign := func(m []byte) [][]byte {
		t.Helper()
		optRand := [slhdsa.N]byte{9}
		sig, err := slhdsa.SHA2128s.Sign(sk, m, nil, &optRand)
		if err != nil {
			t.Fatal(err)
		}
		args, err := NewOps().BuildSignatureArgs(sig)
		if err != nil {
			t.Fatal(err)
		}
		return args
	}
	zero := make([]byte, 32)
	txn := func(sender, txid [32]byte) avmsim.Txn {
		return avmsim.Txn{"TxID": avmsim.B(txid[:]), "Sender": avmsim.B(sender[:]), "RekeyTo": avmsim.B(zero), "CloseRemainderTo": avmsim.B(zero)}
	}
	group := []avmsim.Txn{txn(account, leaderTxID), txn(other, otherTxID), txn(account, followerTxID)}
	run := func(txns []avmsim.Txn, gid []byte, index int, args [][]byte) bool {
		t.Helper()
		ok, err := prog.RunGroup(avmsim.Group{Txns: txns, Index: index, ID: gid}, args, avmsim.Hooks{})
		var unsupported *avmsim.UnsupportedError
		if errors.As(err, &unsupported) {
			t.Fatalf("the program reached something the interpreter cannot run: %v", err)
		}
		return ok
	}
	if !run(group, groupID[:], 0, sign(message[:])) {
		t.Fatal("the leader's signature of the group message was refused")
	}
	if run(group, groupID[:], 0, sign(leaderTxID[:])) {
		t.Fatal("a raw signature of the transaction ID was accepted")
	}
	otherMessage := groupauth.Message(otherTxID, 0b100)
	if run(group, groupID[:], 0, sign(otherMessage[:])) {
		t.Fatal("a signature of another transaction's group message was accepted")
	}
	noFollower := groupauth.Message(leaderTxID, 0)
	if run(group, groupID[:], 0, sign(noFollower[:])) {
		t.Fatal("a signature whose mask leaves out the follower was accepted")
	}
	if !run(group, groupID[:], 2, nil) {
		t.Fatal("the follower was refused")
	}
	if !run([]avmsim.Txn{txn(account, leaderTxID)}, zero, 0, sign(noFollower[:])) {
		t.Fatal("a lone ungrouped transaction was refused")
	}
}
