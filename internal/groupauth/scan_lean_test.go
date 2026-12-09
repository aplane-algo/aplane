// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package groupauth

import (
	"crypto/sha256"
	"testing"
)

// leanScan transcribes scan and scanLoop from
// docs/formal/lean/GroupAuth/Scan.lean, the loop that opens the Lean proof's
// v2 program. It walks positions 0 to i-1. At each from position i's sender it
// faults on a RekeyTo, then on a CloseRemainderTo, and otherwise sets the
// flag. ok is false on a fault.
func leanScan(members []member, i int) (found, ok bool) {
	for k := 0; k < i; k++ {
		if members[k].sender != members[i].sender {
			continue
		}
		if members[k].rekeyTo != 0 {
			return false, false
		}
		if members[k].closeTo != 0 {
			return false, false
		}
		found = true
	}
	return found, true
}

// checkScan runs the program at every position of members, twice: with a
// signature over the leader's message under the Lean mask, and with a wrong
// one. Where the Lean scan faults, the program refuses both; where it found an
// earlier transaction from the sender, the follower accepts both; otherwise
// the leader accepts only the signature over its message.
func (r *maskRunner) checkScan(members []member) {
	r.t.Helper()
	r.loadMembers(members)
	senders := make([]byte, len(members))
	for i, m := range members {
		senders[i] = m.sender
	}
	wrong := [][]byte{stubSignature([]byte("not the message"))}
	for i := range members {
		found, ok := leanScan(members, i)
		mask, defined := leanChainMask(senders, i)
		if !defined {
			r.t.Fatalf("%+v: the Lean mask is undefined at %d", members, i)
		}
		wantSigned, wantWrong := true, false
		switch {
		case !ok:
			wantSigned = false
		case found:
			wantWrong = true
		}
		if signed := r.leads(i, mask); signed != wantSigned {
			r.t.Errorf("%+v: position %d with its leader's signature: accepted %v, Lean scan (found %v, ok %v) wants %v", members, i, signed, found, ok, wantSigned)
		}
		if accepted := r.run(i, wrong); accepted != wantWrong {
			r.t.Errorf("%+v: position %d with a wrong signature: accepted %v, Lean scan (found %v, ok %v) wants %v", members, i, accepted, found, ok, wantWrong)
		}
	}
}

// scanFlags are the four ways a position can leave its sender: neither, a
// rekey, a close-out, or both.
var scanFlags = [4]member{{}, {rekeyTo: 0x77}, {closeTo: 0x78}, {rekeyTo: 0x77, closeTo: 0x78}}

// TestScanMatchesLean ties the Lean proof's scan loop, scan in
// docs/formal/lean/GroupAuth/Scan.lean, to the TEAL VerifyTEAL renders: for
// every pattern of senders over up to four positions, with every combination
// of rekeys and close-outs, and a sample of patterns over sixteen, the program
// faults, follows or leads at each position exactly where the Lean scan does.
func TestScanMatchesLean(t *testing.T) {
	r := newMaskRunner(t)
	// Every pattern up to renaming, as in TestMaskMatchesLean, each with every
	// flag at every position.
	var walk func(senders []byte, top byte)
	walk = func(senders []byte, top byte) {
		if n := len(senders); n > 0 {
			members := make([]member, n)
			for code := range 1 << (2 * n) {
				for i, sender := range senders {
					flag := scanFlags[code>>(2*i)&3]
					members[i] = member{sender: sender, rekeyTo: flag.rekeyTo, closeTo: flag.closeTo}
				}
				r.checkScan(members)
			}
		}
		if len(senders) == 4 {
			return
		}
		for s := byte(1); s <= top+1; s++ {
			walk(append(senders, s), max(top, s))
		}
	}
	walk(nil, 0)

	// Sixteen positions over three senders, from a fixed hash chain, with a
	// rekey or a close-out at about one position in four.
	seed := sha256.Sum256([]byte("groupauth scan sample"))
	for range 32 {
		members := make([]member, MaxGroupSize)
		for i := range members {
			members[i] = member{sender: seed[i]%3 + 1}
			switch seed[16+i] % 8 {
			case 0:
				members[i].rekeyTo = 0x77
			case 1:
				members[i].closeTo = 0x78
			}
		}
		r.checkScan(members)
		seed = sha256.Sum256(seed[:])
	}
}
