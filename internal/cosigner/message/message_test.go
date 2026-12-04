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
// included: a change to it changes on-chain behaviour.
func TestMessageKnownVector(t *testing.T) {
	got := Message(sequence(0), sequence(0x40))
	if want := "e235a9f1afa922b79436abaf64913faa76ddf817e868976c9940f68bc0c3d087"; hex.EncodeToString(got[:]) != want {
		t.Fatalf("Message() = %s, want %s", hex.EncodeToString(got[:]), want)
	}
}

// The message binds both the group and the sender, and differs from the
// retired message over one transaction ID under role 0x02.
func TestMessageSeparatesGroupsSendersAndTheRetiredMessage(t *testing.T) {
	group, sender := sequence(0), sequence(0x40)
	base := Message(group, sender)
	if Message(sequence(1), sender) == base || Message(group, sequence(0x41)) == base {
		t.Fatal("the message does not bind both the group and the sender")
	}
	retired := sha512.Sum512_256(append(append([]byte(DomainTagV1), 0x02), group[:]...))
	if retired == base || base == group {
		t.Fatal("the message equals the retired message or the binding")
	}
}

// An ungrouped transaction binds its own ID; a grouped one its group's.
func TestBindingFallsBackToTheTransactionID(t *testing.T) {
	txid := sequence(9)
	if Binding([32]byte{}, txid) != txid || Binding(sequence(1), txid) != sequence(1) {
		t.Fatal("Binding chose the wrong value")
	}
}
