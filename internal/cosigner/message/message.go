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

// Message returns SHA512/256("APLANE_COSIGNER_V1" || RoleCosigner ||
// leaderTxID): the cosigner's approval of every transaction the leader's
// sender sends in the leader's group. The leader is the sender's first
// transaction in the group, or an ungrouped transaction itself, and is the
// one that checks it; its transaction ID covers the group and the sender
// (docs/DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md, section 5).
func Message(leaderTxID [32]byte) [32]byte {
	input := make([]byte, 0, len(DomainTagV1)+1+len(leaderTxID))
	input = append(input, DomainTagV1...)
	input = append(input, RoleCosigner)
	input = append(input, leaderTxID[:]...)
	return sha512.Sum512_256(input)
}
