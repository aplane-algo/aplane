// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package message

import (
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

func sequence(start byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

// The vector pins the message every cosigned program checks, role byte
// included: a change to it changes on-chain behaviour. It was computed apart
// from this package, over the 51-byte input.
func TestMessageKnownVector(t *testing.T) {
	got := Message(sequence(0))
	if want := "a442e4d10b5b24edde559ff674d99aa331b0aa69aca4466d8ff24e80106e1c2a"; hex.EncodeToString(got[:]) != want {
		t.Fatalf("Message() = %s, want %s", hex.EncodeToString(got[:]), want)
	}
}

// The message differs per leader transaction ID, from the retired message
// over one transaction ID under role 0x02, and from the ID itself.
func TestMessageSeparatesLeadersAndTheRetiredMessage(t *testing.T) {
	leader := sequence(0)
	base := Message(leader)
	if Message(sequence(1)) == base {
		t.Fatal("the message does not bind the leader's transaction ID")
	}
	retired := sha512.Sum512_256(append(append([]byte(DomainTagV1), 0x02), leader[:]...))
	if retired == base || base == leader {
		t.Fatal("the message equals the retired message or the transaction ID")
	}
}
