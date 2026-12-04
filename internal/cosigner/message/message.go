// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package message constructs the message a cosigner key signs.
package message

import "crypto/sha512"

const DomainTagV1 = "APLANE_COSIGNER_V1"

// RoleCosigner is the role byte every cosigned program compiles into the
// cosigner's message. 0x01 named the retired user role and 0x02 the retired
// message over one transaction ID (contract cosigner1); neither is reused.
const RoleCosigner byte = 0x03

// Binding is what the cosigner's message binds a transaction to: its group's
// ID, or its own transaction ID when it is ungrouped. A canonical group of
// one carries no group ID.
func Binding(groupID, txid [32]byte) [32]byte {
	if groupID == [32]byte{} {
		return txid
	}
	return groupID
}

// Message returns SHA512/256("APLANE_COSIGNER_V1" || RoleCosigner || binding ||
// sender): the cosigner's approval of every transaction sender sends in the
// group binding names. The account's first transaction in the group checks it
// (docs/PROPOSAL_GROUP_SIGNATURE_HASH_HOSTS.md, section 10).
func Message(binding, sender [32]byte) [32]byte {
	input := make([]byte, 0, len(DomainTagV1)+1+len(binding)+len(sender))
	input = append(input, DomainTagV1...)
	input = append(input, RoleCosigner)
	input = append(input, binding[:]...)
	input = append(input, sender[:]...)
	return sha512.Sum512_256(input)
}
