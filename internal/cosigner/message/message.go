// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package message constructs the message a cosigner key signs.
package message

import (
	"crypto/sha512"
	"encoding/binary"
)

const DomainTagV1 = "APLANE_COSIGNER_V1"

// RoleCosigner is the role byte every cosigned program compiles into the
// cosigner's message. 0x01 named the retired user role and 0x02 the retired
// message over one transaction ID (contract cosigner1); neither is reused.
const RoleCosigner byte = 0x03

// Message returns SHA512/256("APLANE_COSIGNER_V1" || RoleCosigner ||
// leaderTxID || uint64_be(followerMask)): the cosigner's approval of every
// transaction the leader's sender sends in the leader's group. The leader is
// the sender's first transaction in the group, or an ungrouped transaction
// itself, and is the one that checks it; its transaction ID covers the group
// and the sender (docs/DESIGN_GROUP_SIGNATURE_HASH_HOSTS.md, section 5).
//
// followerMask has bit i set for each later position i the sender sends. The
// leader computes it from the group on chain; the cosigner builds it from the
// positions its gates judged, so a later transaction its gates left out makes
// the signature fail there.
func Message(leaderTxID [32]byte, followerMask uint64) [32]byte {
	input := make([]byte, 0, len(DomainTagV1)+1+len(leaderTxID)+8)
	input = append(input, DomainTagV1...)
	input = append(input, RoleCosigner)
	input = append(input, leaderTxID[:]...)
	input = binary.BigEndian.AppendUint64(input, followerMask)
	return sha512.Sum512_256(input)
}
