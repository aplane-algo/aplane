// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"github.com/aplane-algo/aplane/internal/groupauth"
	v1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
)

// The verifier is v1's, and the signer holds every signature to v1's step cap
// (v1.MaxSignedSteps). The group authorization around it costs what
// internal/groupauth declares, at most 15 earlier transactions. The program,
// like v1's, ends without return, so a salt's "intcblock" runs on both paths.
// The leader and seven followers still fit the eight transactions a signature's
// argument bytes take. The LocalNet test pins the constants to node traces.
const (
	// baseOpcodeCost is v1's fixed cost without its "txn TxID".
	baseOpcodeCost = v1.BaseOpcodeCost - 1

	// MaxOpcodeCost is the leader's ceiling, salted or not.
	MaxOpcodeCost = uint64(baseOpcodeCost + groupauth.LeaderOpcodeCost + v1.SaltOpcodeCost + v1.StepOpcodeCost*v1.MaxSignedSteps)

	// FollowerOpcodeCost is a follower's ceiling, salted or not.
	FollowerOpcodeCost = uint64(groupauth.FollowerOpcodeCost + v1.SaltOpcodeCost)
)
