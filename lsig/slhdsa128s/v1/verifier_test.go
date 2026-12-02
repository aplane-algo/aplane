// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/crypto/slhdsa"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// The plain program pushes the TxID, and the verifier core forms
// M' = 0x00 || 0x00 || message from what is on the stack.
const (
	pushTxID = "txn TxID\n"
	formM    = "pushbytes 0x0000\nswap\nconcat\n"
)

// rig runs the real plain program, as the provider renders it for algod, in
// the interpreter.
type rig struct {
	t    *testing.T
	sk   *slhdsa.SigningKey
	prog *avmsim.Program
	// lastEqual is the operand pair of the most recent == the program ran.
	lastEqual [2]avmsim.Value
}

func testKey(tag byte) *slhdsa.SigningKey {
	var skSeed, skPrf, pkSeed [slhdsa.N]byte
	for i := range skSeed {
		skSeed[i], skPrf[i], pkSeed[i] = tag+byte(i), tag^byte(3*i), tag+byte(5*i)
	}
	return slhdsa.SHA2128s.KeyGenFromSeeds(&skSeed, &skPrf, &pkSeed)
}

func plainTEAL(t *testing.T, publicKey []byte) string {
	t.Helper()
	teal, err := NewProvider().GenerateTEAL(publicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	txid, mPrime := strings.Index(teal, pushTxID), strings.Index(teal, formM)
	if strings.Count(teal, pushTxID) != 1 || strings.Count(teal, formM) != 1 || txid > mPrime {
		t.Fatalf("the plain program does not form M' from the TxID exactly once:\n%s", teal)
	}
	return teal
}

func newRig(t *testing.T, tag byte) *rig {
	t.Helper()
	sk := testKey(tag)
	prog, err := avmsim.Assemble(plainTEAL(t, sk.Public.Bytes()))
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	return &rig{t: t, sk: sk, prog: prog}
}

func (r *rig) run(txid []byte, args [][]byte) bool {
	r.t.Helper()
	ok, err := r.prog.Run(avmsim.Txn{"TxID": avmsim.B(txid)}, args, avmsim.Hooks{
		Equal: func(a, b avmsim.Value) { r.lastEqual = [2]avmsim.Value{a, b} },
	})
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		// An interpreter limit is not a rejection: reading it as one would let
		// every negative case pass on a path the interpreter cannot run.
		r.t.Fatalf("the verifier reached something the interpreter cannot run: %v", err)
	}
	return ok
}

// split cuts a signature into the three arguments. A signature of the wrong
// length keeps its surplus or shortfall in the last one.
func split(sig []byte) [][]byte {
	sizes := sigconstruction.SLHDSASHA2128s().Layout().MaxSizes()
	var args [][]byte
	for i, n := range sizes {
		if i == len(sizes)-1 {
			args = append(args, bytes.Clone(sig))
			break
		}
		n = min(n, len(sig))
		args = append(args, bytes.Clone(sig[:n]))
		sig = sig[n:]
	}
	return args
}

func (r *rig) check(name string, txid, sig []byte) bool {
	r.t.Helper()
	want := slhdsa.SHA2128s.Verify(&r.sk.Public, txid, sig, nil) == nil
	got := r.run(txid, split(sig))
	if want != got {
		r.t.Fatalf("%s: slhdsa.Verify = %v, TEAL verifier = %v", name, want, got)
	}
	return got
}

func testTxID(n int) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("slhdsa128s verifier"), uint64(n)))
	return h[:]
}

// TestPlainProgramMatchesPrimitive runs the plain program's TEAL in the
// interpreter and requires it to accept exactly what slhdsa.Verify accepts:
// valid signatures, and the first one with one bit flipped at the start of
// every 16-byte node, which both must reject.
func TestPlainProgramMatchesPrimitive(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-SHA2-128s signs slowly")
	}
	r := newRig(t, 0x5a)
	var first, firstID []byte
	for i := range 3 {
		txid := testTxID(i)
		var optRand [slhdsa.N]byte
		optRand[0] = byte(i)
		sig, err := slhdsa.SHA2128s.Sign(r.sk, txid, nil, &optRand)
		if err != nil {
			t.Fatal(err)
		}
		if !r.check("valid signature", txid, sig) {
			t.Fatalf("message %d: a valid signature was rejected", i)
		}
		if i == 0 {
			first, firstID = sig, txid
		}
	}

	// The program ends by comparing the rebuilt hypertree root with the key's
	// root. Random tampering cannot tell a full-width comparison from a
	// truncated one, so pin the operands of the last comparison directly.
	r.run(firstID, split(first))
	if got, want := r.lastEqual[0].Bytes(), r.lastEqual[1].Bytes(); len(got) != slhdsa.N || !bytes.Equal(got, want) || !bytes.Equal(want, r.sk.Public.Root[:]) {
		t.Fatalf("final comparison operands = %x, %x; want the full %d-byte root %x", got, want, slhdsa.N, r.sk.Public.Root)
	}

	for off := 0; off < len(first); off += slhdsa.N {
		bad := bytes.Clone(first)
		bad[off] ^= 1 << (uint(off/slhdsa.N) % 8)
		if r.check("tampered signature", firstID, bad) {
			t.Fatalf("a signature with byte %d flipped was accepted", off)
		}
	}

	bad := bytes.Clone(first)
	bad[len(bad)-1] ^= 0x80
	if r.check("last byte", firstID, bad) {
		t.Fatal("last-byte tamper accepted")
	}
	if r.check("other message", testTxID(1000), first) {
		t.Fatal("signature accepted for another message")
	}
	other := newRig(t, 0x5b)
	if other.check("other key", firstID, first) {
		t.Fatal("signature accepted under another key")
	}

	good := split(first)
	short := slices.Clone(good)
	short[2] = short[2][:len(short[2])-1]
	long := slices.Clone(good)
	long[0] = append(bytes.Clone(long[0]), 0)
	moved := slices.Clone(good)
	moved[1], moved[2] = append(bytes.Clone(good[1]), good[2][:slhdsa.N]...), good[2][slhdsa.N:]
	for name, args := range map[string][][]byte{
		"short": short, "long": long, "one argument": good[:1], "two arguments": good[:2], "moved boundary": moved,
	} {
		if r.run(firstID, args) {
			t.Fatalf("%s: wrong argument layout accepted", name)
		}
	}

	// Two hypertree layers exchanged, within one argument and across the
	// argument boundary: sizes are right, content is not.
	layer := slhdsa.SHA2128s.XmssSignatureSize
	base := slhdsa.N + slhdsa.ForsSignatureSize
	for _, pair := range [][2]int{{0, 1}, {3, 4}, {5, 6}} {
		swapped := bytes.Clone(first)
		a, b := base+pair[0]*layer, base+pair[1]*layer
		copy(swapped[a:a+layer], first[b:b+layer])
		copy(swapped[b:b+layer], first[a:a+layer])
		if r.check("swapped layers", firstID, swapped) {
			t.Fatalf("hypertree layers %v exchanged were accepted", pair)
		}
	}
}

type acvpSigVer struct {
	TcID       int    `json:"tcId"`
	Interface  string `json:"interface"`
	TestPassed bool   `json:"testPassed"`
	Reason     string `json:"reason"`
	PK         string `json:"pk"`
	Message    string `json:"message"`
	Context    string `json:"context"`
	Signature  string `json:"signature"`
}

// TestPlainProgramACVPSigVer runs the NIST ACVP sigVer cases through the plain
// program's verifier with M' supplied as an argument in place of the TxID and
// the 0x0000 prefix the core puts before it. The cases whose R || PK.seed || PK.root || M'
// would pass the AVM's 4,096-byte value limit cannot run on the AVM at all; the
// primitive's own test covers them, and production messages are 34 bytes.
func TestPlainProgramACVPSigVer(t *testing.T) {
	data, err := os.ReadFile("../../../internal/crypto/slhdsa/testdata/acvp_sha2_128s.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		SigVer []acvpSigVer `json:"sigVer"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	ran, passed := 0, 0
	reasons := map[string]bool{}
	for _, tc := range vectors.SigVer {
		pk, msg, sig := unhex(t, tc.PK), unhex(t, tc.Message), unhex(t, tc.Signature)
		mPrime := msg
		if tc.Interface == "external" {
			ctx := unhex(t, tc.Context)
			mPrime = append(append([]byte{0, byte(len(ctx))}, ctx...), msg...)
		}
		if 3*slhdsa.N+len(mPrime) > 4096 {
			continue
		}
		teal := strings.Replace(plainTEAL(t, pk), pushTxID, "arg 3\n", 1)
		teal = strings.Replace(teal, formM, "", 1)
		prog, err := avmsim.Assemble(teal)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := prog.Run(avmsim.Txn{}, append(split(sig), mPrime), avmsim.Hooks{})
		var unsupported *avmsim.UnsupportedError
		if errors.As(err, &unsupported) {
			t.Fatalf("tc %d: %v", tc.TcID, err)
		}
		if ok != tc.TestPassed {
			t.Errorf("tc %d (%s, %s): TEAL verdict %v, want %v", tc.TcID, tc.Interface, tc.Reason, ok, tc.TestPassed)
		}
		ran++
		if ok {
			passed++
		}
		reasons[tc.Reason] = true
	}
	if ran != 14 || passed != 2 {
		t.Fatalf("ran %d cases with %d valid, want 14 with 2", ran, passed)
	}
	for _, reason := range []string{
		"modified signature - R", "modified signature - SIGHT", "modified signature - SIGFORS",
		"modified message", "invalid signature - too large", "invalid signature - too small",
	} {
		if !reasons[reason] {
			t.Errorf("no runnable case for %q", reason)
		}
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
