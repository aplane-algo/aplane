// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package groupauth

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// leanChainMask transcribes chainMaskU64 and maskLoopU64 from
// docs/formal/lean/GroupAuth/Mask.lean, the mask the Lean proof's v2 program
// computes. The loop walks from the last position down to the one after the
// leader, shifting the accumulator left and adding 1 for each position from the
// leader's sender, in wrapping uint64 arithmetic; the result is shifted left by
// l + 1. It is defined only while that shift is below 64.
func leanChainMask(senders []byte, l int) (uint64, bool) {
	if l+1 >= 64 {
		return 0, false
	}
	var acc uint64
	for k := len(senders) - 1; l < k; k-- {
		var bit uint64
		if senders[k] == senders[l] {
			bit = 1
		}
		acc = acc<<1 + bit
	}
	return acc << (l + 1), true
}

// maskRunner runs the rendered VerifyTEAL, assembled once, at the positions
// of one group.
type maskRunner struct {
	t       *testing.T
	prog    *avmsim.Program
	txns    []types.Transaction
	simTxns []avmsim.Txn
	groupID types.Digest
}

func newMaskRunner(t *testing.T) *maskRunner {
	t.Helper()
	teal, err := VerifyTEAL(sigconstruction.Ed25519(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := avmsim.Assemble("#pragma version 13\n" + teal)
	if err != nil {
		t.Fatal(err)
	}
	return &maskRunner{t: t, prog: prog}
}

func (r *maskRunner) load(senders []byte) {
	r.t.Helper()
	members := make([]member, len(senders))
	for i, sender := range senders {
		members[i] = member{sender: sender}
	}
	r.loadMembers(members)
}

// loadMembers sets the group the runner runs at, each member with its own
// RekeyTo and CloseRemainderTo.
func (r *maskRunner) loadMembers(members []member) {
	r.t.Helper()
	r.txns, r.groupID = buildGroup(r.t, members, true)
	r.simTxns = make([]avmsim.Txn, len(r.txns))
	for i, txn := range r.txns {
		txID := txIDOf(txn)
		r.simTxns[i] = avmsim.Txn{
			"TxID":             avmsim.B(txID[:]),
			"Sender":           avmsim.B(txn.Sender[:]),
			"RekeyTo":          avmsim.B(txn.RekeyTo[:]),
			"CloseRemainderTo": avmsim.B(txn.CloseRemainderTo[:]),
		}
	}
}

// leads reports whether the leader at l is accepted over mask.
func (r *maskRunner) leads(l int, mask uint64) bool {
	r.t.Helper()
	message := Message(txIDOf(r.txns[l]), mask)
	return r.run(l, [][]byte{stubSignature(message[:])})
}

// run reports whether the program accepts position i with args.
func (r *maskRunner) run(i int, args [][]byte) bool {
	r.t.Helper()
	hooks := avmsim.Hooks{Ed25519: func(data, sig, key []byte) bool {
		return bytes.Equal(key, testKey) && bytes.Equal(sig, stubSignature(data))
	}}
	ok, err := r.prog.RunGroup(avmsim.Group{Txns: r.simTxns, Index: i, ID: r.groupID[:]}, args, hooks)
	var unsupported *avmsim.UnsupportedError
	if errors.As(err, &unsupported) {
		r.t.Fatalf("the program reached something the interpreter cannot run: %v", err)
	}
	return ok
}

// check runs every leader of senders: the Lean transcription must equal the
// specification's mask, the program must accept the leader over it, and it
// must refuse the leader over the mask with any one bit below the group's size
// flipped.
func (r *maskRunner) check(senders []byte) {
	r.t.Helper()
	r.load(senders)
	for l := range senders {
		if firstFrom(senders, l) != l {
			continue
		}
		mask, ok := leanChainMask(senders, l)
		if !ok {
			r.t.Fatalf("%v: the Lean mask is undefined at leader %d", senders, l)
		}
		if want := followerMask(r.txns, l); mask != want {
			r.t.Fatalf("%v: the Lean mask at leader %d is %#x, the specification's %#x", senders, l, mask, want)
		}
		if !r.leads(l, mask) {
			r.t.Errorf("%v: leader %d refused over the Lean mask %#x", senders, l, mask)
		}
		for j := range senders {
			if bad := mask ^ 1<<j; r.leads(l, bad) {
				r.t.Errorf("%v: leader %d accepted over %#x, bit %d flipped", senders, l, bad, j)
			}
		}
	}
}

// firstFrom returns the first position from the sender at i.
func firstFrom(senders []byte, i int) int {
	for j := range i {
		if senders[j] == senders[i] {
			return j
		}
	}
	return i
}

// TestMaskMatchesLean ties the Lean proof's mask, chainMaskU64 in
// docs/formal/lean/GroupAuth/Mask.lean, to the TEAL VerifyTEAL renders: for
// every pattern of senders over up to seven positions, and a sample of
// patterns over sixteen, the program accepts each leader over exactly the
// Lean mask.
func TestMaskMatchesLean(t *testing.T) {
	r := newMaskRunner(t)
	// Every pattern up to renaming: sender i is at most one more than the
	// largest before it.
	var walk func(senders []byte, top byte)
	walk = func(senders []byte, top byte) {
		if len(senders) > 0 {
			r.check(senders)
		}
		if len(senders) == 7 {
			return
		}
		for s := byte(1); s <= top+1; s++ {
			walk(append(senders, s), max(top, s))
		}
	}
	walk(nil, 0)

	// Sixteen positions over three senders, from a fixed hash chain.
	seed := sha256.Sum256([]byte("groupauth mask sample"))
	for range 32 {
		senders := make([]byte, MaxGroupSize)
		for i := range senders {
			senders[i] = seed[i]%3 + 1
		}
		r.check(senders)
		seed = sha256.Sum256(seed[:])
	}

	// The Lean control size_guard_needed: in a group of 65 from one account,
	// the leader's mask holds bits 1 to 63 and leaves out the follower at 64.
	senders := bytes.Repeat([]byte{1}, 65)
	if mask, ok := leanChainMask(senders, 0); !ok || mask != 0xFFFFFFFFFFFFFFFE {
		t.Errorf("the Lean mask in a group of 65 is %#x, %v; want 0xfffffffffffffffe, true", mask, ok)
	}
}

// TestMaxGroupSizeMatchesLean holds MaxGroupSize to maxGroupV2 in
// docs/formal/lean/GroupAuth/Chain.lean, the bound the proof's v2 program
// checks.
func TestMaxGroupSizeMatchesLean(t *testing.T) {
	if MaxGroupSize != 16 {
		t.Fatalf("MaxGroupSize is %d; the Lean proof's maxGroupV2 is 16, change both together", MaxGroupSize)
	}
}
