// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sigconstruction

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
)

// The catalog restates the parameter set's sizes so clients need not link the
// implementation; they must agree with it.
func TestSLHDSASizesMatchTheImplementation(t *testing.T) {
	p := &slhdsa.SHA2128s
	construction := SLHDSASHA2128s()
	sizes := construction.Layout().MaxSizes()
	want := []int{slhdsa.N + slhdsa.ForsSignatureSize, 4 * p.XmssSignatureSize, 3 * p.XmssSignatureSize}
	if !slices.Equal(sizes, want) {
		t.Fatalf("slots = %v, want %v", sizes, want)
	}
	total := 0
	for _, size := range sizes {
		total += size
		if size > 4096 {
			t.Fatalf("a %d-byte slot passes the AVM's value limit", size)
		}
	}
	if total != p.SignatureSize || SLHDSASHA2128sSignatureSize != p.SignatureSize {
		t.Fatalf("slots total %d, constant %d, signature %d", total, SLHDSASHA2128sSignatureSize, p.SignatureSize)
	}
	if construction.PublicKeySize() != slhdsa.PublicKeySize || slhdsaN != slhdsa.N {
		t.Fatalf("public key %d bytes", construction.PublicKeySize())
	}
	if !construction.PostQuantum() {
		t.Fatal("SLH-DSA is not marked post-quantum")
	}
	if c, ok := ForBaseKeyType("aplane.slhdsa128s.v1"); !ok || c.ID() != "slhdsa-sha2-128s" {
		t.Fatalf("ForBaseKeyType() = %q, %v", c.ID(), ok)
	}
	if _, ok := ForWitnessKeyType("aplane.slhdsa128s.v1"); ok {
		t.Fatal("the spending base resolved as a witness key type")
	}
}

func TestSLHDSAPackSignatureTakesTheExactLength(t *testing.T) {
	signature := make([]byte, SLHDSASHA2128sSignatureSize)
	for i := range signature {
		signature[i] = byte(i)
	}
	args, err := SLHDSASHA2128s().PackSignature(signature)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.Join(args, nil), signature) || len(args) != 3 || len(args[0]) != 2928 || len(args[1]) != 2816 || len(args[2]) != 2112 {
		t.Fatalf("packed into %d arguments", len(args))
	}
	for _, n := range []int{0, SLHDSASHA2128sSignatureSize - 1, SLHDSASHA2128sSignatureSize + 1} {
		if _, err := SLHDSASHA2128s().PackSignature(make([]byte, n)); err == nil {
			t.Fatalf("a %d-byte signature was packed", n)
		}
	}
}

// The verifier reads its three arguments from the first slot it is given and
// embeds the key's two halves; nothing is left unsubstituted.
func TestSLHDSAVerifyTEALPlacesTheKeyAndArguments(t *testing.T) {
	key := append(bytes.Repeat([]byte{0xab}, slhdsaN), bytes.Repeat([]byte{0xcd}, slhdsaN)...)
	teal, err := SLHDSASHA2128s().VerifyTEAL(key, "txn TxID", 3)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(teal, "txn TxID\n") || strings.Contains(teal, "@") {
		t.Fatalf("rendered verifier:\n%s", teal)
	}
	for _, want := range []string{"pushbytes 0x" + strings.Repeat("ab", slhdsaN) + "\nstore 0\n", "pushbytes 0x" + strings.Repeat("cd", slhdsaN) + "\nstore 1\n"} {
		if strings.Count(teal, want) != 1 {
			t.Fatalf("the key half %q is not pushed once", want)
		}
	}
	for _, line := range strings.Split(teal, "\n") {
		if arg, ok := strings.CutPrefix(line, "arg "); ok && arg != "3" && arg != "4" && arg != "5" {
			t.Fatalf("reads argument %s, outside slots 3..5", arg)
		}
	}
	if !strings.HasSuffix(teal, "load 7\nload 1\n==\n") || strings.Contains(teal, "return") || strings.Contains(teal, "callsub") {
		t.Fatal("the verifier does not end by leaving the root comparison on the stack")
	}
}
