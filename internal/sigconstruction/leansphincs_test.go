// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package sigconstruction

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/crypto/leansphincs"
)

// The catalog restates the parameter set's sizes so clients need not link the
// implementation; they must agree with it.
func TestLeanSPHINCSSizesMatchTheImplementation(t *testing.T) {
	construction := LeanSPHINCSKeccakBeta1()
	sizes := construction.Layout().MaxSizes()
	layer := leansphincs.CounterSize + leansphincs.V*leansphincs.N
	half := leansphincs.ForsSignatureSize / 2
	want := []int{leansphincs.N + half, half, 3*layer + leansphincs.H*leansphincs.N}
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
	if total != leansphincs.SignatureSize || LeanSPHINCSSignatureSize != leansphincs.SignatureSize {
		t.Fatalf("slots total %d, constant %d, signature %d", total, LeanSPHINCSSignatureSize, leansphincs.SignatureSize)
	}
	if construction.PublicKeySize() != leansphincs.PublicKeySize || hashN != leansphincs.N {
		t.Fatalf("public key %d bytes", construction.PublicKeySize())
	}
	if !construction.PostQuantum() {
		t.Fatal("leanSPHINCS is not marked post-quantum")
	}
	if c, ok := ForBaseKeyType("aplane.leansphincs-beta.v1"); !ok || c.ID() != "leansphincs-keccak-beta1" {
		t.Fatalf("ForBaseKeyType() = %q, %v", c.ID(), ok)
	}
	if _, ok := ForWitnessKeyType("aplane.leansphincs-beta.v1"); ok {
		t.Fatal("the spending base resolved as a witness key type")
	}
}

func TestLeanSPHINCSPackSignatureTakesTheExactLength(t *testing.T) {
	signature := make([]byte, LeanSPHINCSSignatureSize)
	for i := range signature {
		signature[i] = byte(i)
	}
	args, err := LeanSPHINCSKeccakBeta1().PackSignature(signature)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.Join(args, nil), signature) || len(args) != 3 || len(args[0]) != 2128 || len(args[1]) != 2112 || len(args[2]) != 3500 {
		t.Fatalf("packed into %d arguments", len(args))
	}
	for _, n := range []int{0, LeanSPHINCSSignatureSize - 1, LeanSPHINCSSignatureSize + 1} {
		if _, err := LeanSPHINCSKeccakBeta1().PackSignature(make([]byte, n)); err == nil {
			t.Fatalf("a %d-byte signature was packed", n)
		}
	}
}

// The verifier reads its three arguments from the first slot it is given and
// embeds the key's two halves; nothing is left unsubstituted.
func TestLeanSPHINCSVerifyTEALPlacesTheKeyAndArguments(t *testing.T) {
	key := append(bytes.Repeat([]byte{0xab}, hashN), bytes.Repeat([]byte{0xcd}, hashN)...)
	teal, err := LeanSPHINCSKeccakBeta1().VerifyTEAL(key, "txn TxID", 3)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(teal, "txn TxID\n") || strings.Contains(teal, "@") {
		t.Fatalf("rendered verifier:\n%s", teal)
	}
	for _, want := range []string{"pushbytes 0x" + strings.Repeat("ab", hashN) + "\nstore 0\n", "pushbytes 0x" + strings.Repeat("cd", hashN) + "\nstore 1\n"} {
		if strings.Count(teal, want) != 1 {
			t.Fatalf("the key half %q is not pushed once", want)
		}
	}
	for _, line := range strings.Split(teal, "\n") {
		if arg, ok := strings.CutPrefix(line, "arg "); ok && arg != "3" && arg != "4" && arg != "5" {
			t.Fatalf("reads argument %s, outside slots 3..5", arg)
		}
	}
	if !strings.HasSuffix(teal, "load 7\nload 1\n==\nload 24\n&&\n") || strings.Contains(teal, "return") || strings.Contains(teal, "callsub") {
		t.Fatal("the verifier does not end by leaving the root comparison and the digit sums on the stack")
	}
}

// leanRig runs the rendered core over a message in the interpreter.
type leanRig struct {
	t    *testing.T
	pk   *leansphincs.PublicKey
	prog *avmsim.Program
}

func newLeanRig(t *testing.T, pk *leansphincs.PublicKey) *leanRig {
	t.Helper()
	teal, err := LeanSPHINCSKeccakBeta1().VerifyTEAL(pk.Bytes(), "txn TxID", 0)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := avmsim.Assemble(teal)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	return &leanRig{t: t, pk: pk, prog: prog}
}

// check requires the TEAL to accept exactly what leansphincs.Verify accepts.
// A signature of the wrong length keeps its surplus or shortfall in the last
// argument.
func (r *leanRig) check(name string, msg, sig []byte) bool {
	r.t.Helper()
	var args [][]byte
	rest := sig
	for i, n := range leanSPHINCSSlots {
		if i == len(leanSPHINCSSlots)-1 {
			args = append(args, bytes.Clone(rest))
			break
		}
		n := min(n.maxSize, len(rest))
		args = append(args, bytes.Clone(rest[:n]))
		rest = rest[n:]
	}
	got, err := r.prog.Run(avmsim.Txn{"TxID": avmsim.B(msg)}, args, avmsim.Hooks{})
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		// An interpreter limit is not a rejection: reading it as one would let
		// every negative case pass on a path the interpreter cannot run.
		r.t.Fatalf("%s: the verifier reached something the interpreter cannot run: %v", name, err)
	}
	want := leansphincs.Verify(r.pk, msg, sig) == nil
	if got != want {
		r.t.Fatalf("%s: leansphincs.Verify = %v, TEAL verifier = %v (%v)", name, want, got, err)
	}
	return got
}

func leanMessage(n int) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("leansphincs verifier"), uint64(n)))
	return h[:]
}

// The TEAL core accepts exactly what the Go verifier accepts: hedged
// signatures under several keys, and the first one with a bit flipped in every
// value, a counter, and the lengths around the exact one.
func TestLeanSPHINCSTEALMatchesThePrimitive(t *testing.T) {
	for k := range 3 {
		sk, err := leansphincs.NewSigningKey(bytes.Repeat([]byte{byte(11 * (k + 1))}, leansphincs.SeedSize))
		if err != nil {
			t.Fatal(err)
		}
		rig := newLeanRig(t, &sk.Public)
		for m := range 2 {
			msg := leanMessage(10*k + m)
			optRand := [leansphincs.N]byte{byte(k), byte(m), 1}
			sig, err := leansphincs.Sign(sk, msg, &optRand)
			if err != nil {
				t.Fatal(err)
			}
			if !rig.check("valid", msg, sig) {
				t.Fatalf("key %d message %d: a valid signature was refused", k, m)
			}
			rig.check("another message", leanMessage(99), sig)
			if k > 0 || m > 0 {
				continue
			}
			for at := 0; at < len(sig); at += leansphincs.N {
				bad := bytes.Clone(sig)
				bad[at] ^= 1
				if rig.check("tampered", msg, bad) {
					t.Fatalf("byte %d flipped was accepted", at)
				}
			}
			for _, layerAt := range []int{leansphincs.N + leansphincs.ForsSignatureSize, leansphincs.N + leansphincs.ForsSignatureSize + 1156, leansphincs.N + leansphincs.ForsSignatureSize + 2312} {
				for i := range leansphincs.CounterSize {
					bad := bytes.Clone(sig)
					bad[layerAt+i] ^= 0x80
					if rig.check("counter", msg, bad) {
						t.Fatalf("counter byte %d flipped was accepted", layerAt+i)
					}
				}
			}
			for _, n := range []int{len(sig) - 1, len(sig) + 1} {
				resized := make([]byte, n)
				copy(resized, sig)
				if rig.check("resized", msg, resized) {
					t.Fatalf("a %d-byte signature was accepted", n)
				}
			}
		}
	}
}

// The TEAL core gives EthLib's verdict on every verification case that has
// lengths the AVM can carry.
func TestLeanSPHINCSTEALMatchesEthlib(t *testing.T) {
	dir := filepath.Join("..", "crypto", "leansphincs", "testdata", "ethlib", "verify")
	cases, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, c := range cases {
		if !c.IsDir() {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, c.Name(), "data.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		input := map[string][]byte{}
		var output string
		for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
			if field, ok := strings.CutPrefix(line, "  "); ok {
				key, value, _ := strings.Cut(field, ": ")
				b, err := hex.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, "'0x"), "'"))
				if err != nil {
					t.Fatalf("%s: %v", c.Name(), err)
				}
				input[key] = b
			} else if value, ok := strings.CutPrefix(line, "output: "); ok {
				output = value
			}
		}
		pk, err := leansphincs.ParsePublicKey(input["public_key"])
		if err != nil || len(input["message"]) != leansphincs.MessageSize {
			continue
		}
		got := newLeanRig(t, pk).check(c.Name(), input["message"], input["signature"])
		if (output == "true") != got {
			t.Fatalf("%s: TEAL verifier = %v, EthLib = %s", c.Name(), got, output)
		}
		ran++
	}
	if ran < 20 {
		t.Fatalf("ran %d EthLib cases", ran)
	}
}
