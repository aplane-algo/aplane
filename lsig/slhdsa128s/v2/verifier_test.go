// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/groupauth"
)

// The plain program, as the provider renders it for algod, verifies one
// signature of the group message on the account's first transaction and none
// on its later ones. internal/groupauth tests every rule of the fragment; this
// pins that the SLH-DSA-SHA2-128s verifier is what it wraps, fed the group
// message.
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
	const groupMessage = "global GroupID\nconcat\ntxn Sender\nconcat\nsha512_256\n"
	messageAt, formAt := strings.Index(teal, groupMessage), strings.Index(teal, "pushbytes 0x0000\nswap\nconcat\n")
	if strings.Contains(teal, "txn TxID") || strings.Count(teal, groupMessage) != 1 || formAt < 0 || messageAt > formAt {
		t.Fatalf("the plain program does not verify the group message once:\n%s", teal)
	}
	prog, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}

	var account, other, groupID [32]byte
	account[0], other[0], groupID[0] = 1, 2, 9
	message, err := groupauth.Message(groupID, account)
	if err != nil {
		t.Fatal(err)
	}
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
	txn := func(sender [32]byte) avmsim.Txn {
		return avmsim.Txn{"Sender": avmsim.B(sender[:]), "RekeyTo": avmsim.B(zero), "CloseRemainderTo": avmsim.B(zero)}
	}
	group := []avmsim.Txn{txn(account), txn(other), txn(account)}
	run := func(index int, args [][]byte) bool {
		t.Helper()
		ok, err := prog.RunGroup(avmsim.Group{Txns: group, Index: index, ID: groupID[:]}, args, avmsim.Hooks{})
		var unsupported *avmsim.UnsupportedError
		if errors.As(err, &unsupported) {
			t.Fatalf("the program reached something the interpreter cannot run: %v", err)
		}
		return ok
	}
	if !run(0, sign(message[:])) {
		t.Fatal("the leader's signature of the group message was refused")
	}
	txid := sha256.Sum256([]byte("a transaction ID"))
	if run(0, sign(txid[:])) {
		t.Fatal("a signature of a transaction ID was accepted")
	}
	if !run(2, nil) {
		t.Fatal("the follower was refused")
	}
}
