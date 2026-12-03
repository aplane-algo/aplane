// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
)

// The plain program, as the provider renders it for algod, verifies a
// signature of the transaction's own ID: the core in
// internal/sigconstruction is checked against the primitive there, so this
// pins what the plain program feeds it.
func TestPlainProgramVerifiesTheTxID(t *testing.T) {
	sk, err := leansphincs.NewSigningKey(bytes.Repeat([]byte{0x6b}, leansphincs.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Zero()
	teal, err := NewProvider().GenerateTEAL(sk.Public.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	txidAt, storeAt := strings.Index(teal, "txn TxID\n"), strings.Index(teal, "\nstore 2\n")
	if strings.Count(teal, "txn TxID\n") != 1 || storeAt < 0 || txidAt > storeAt {
		t.Fatalf("the plain program does not verify the TxID once:\n%s", teal)
	}
	prog, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatal(err)
	}
	txid := sha256.Sum256([]byte("leansphincs plain program"))
	optRand := [leansphincs.N]byte{9}
	sig, err := leansphincs.Sign(sk, txid[:], &optRand)
	if err != nil {
		t.Fatal(err)
	}
	args, err := NewOps().BuildSignatureArgs(sig)
	if err != nil {
		t.Fatal(err)
	}
	run := func(id [32]byte) bool {
		t.Helper()
		ok, err := prog.Run(avmsim.Txn{"TxID": avmsim.B(id[:])}, args, avmsim.Hooks{})
		var unsupported *avmsim.UnsupportedError
		if errors.As(err, &unsupported) {
			t.Fatalf("the program reached something the interpreter cannot run: %v", err)
		}
		return ok
	}
	if !run(txid) {
		t.Fatal("a signature of the TxID was refused")
	}
	if run(sha256.Sum256([]byte("another transaction"))) {
		t.Fatal("a signature of another transaction was accepted")
	}
}
