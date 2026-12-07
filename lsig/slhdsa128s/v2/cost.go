// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/signing"
	v1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
)

// The verifier is v1's, whose cost grows with the signature's chain steps; the
// signer holds every v2 signature to MaxSignedSteps (signerops.NewV2). The
// group authorization around it costs what internal/groupauth declares, at
// most a leader's scan and follower mask over the 15 other transactions of a
// full group. The plain program, like v1's, ends without return,
// so a salt's "intcblock" runs on both its paths; the overlay and bounded
// programs end in return, so theirs never runs. The LocalNet test pins the
// constants to node traces.
const (
	// baseOpcodeCost is a leader's fixed cost: v1's without its "txn TxID",
	// and the group authorization.
	baseOpcodeCost = v1.BaseOpcodeCost - 1 + groupauth.LeaderOpcodeCost

	// eightTransactionPool is the opcode budget of a signature's eight
	// transactions with seven dummies, as on v1.
	eightTransactionPool = 8*lsigresource.SingleTransactionOpcodeCeiling - 7*signing.DummyOpcodeCost

	// MaxSignedSteps is the v2 step cap: an overlay or bounded leader, with
	// v1's overlay allowance, still fits the eight transactions a lone spend
	// takes. It is a few steps below v1's for the group authorization.
	MaxSignedSteps = int((eightTransactionPool - baseOpcodeCost - v1.OverlayAllowance) / v1.StepOpcodeCost)

	// MaxOpcodeCost is the plain program's leader ceiling, salted or not.
	MaxOpcodeCost = uint64(baseOpcodeCost + v1.SaltOpcodeCost + v1.StepOpcodeCost*MaxSignedSteps)

	// FollowerOpcodeCost is the plain program's follower ceiling, salted or
	// not.
	FollowerOpcodeCost = uint64(groupauth.FollowerOpcodeCost + v1.SaltOpcodeCost)

	// HostOpcodeCeiling is every overlay and bounded program's leader ceiling
	// on every path.
	HostOpcodeCeiling = uint64(baseOpcodeCost + v1.StepOpcodeCost*MaxSignedSteps + v1.OverlayAllowance)

	// HostFollowerOpcodeCeiling is their follower ceiling: the group
	// authorization and the follower's own checks, without the verifier.
	HostFollowerOpcodeCeiling = uint64(groupauth.FollowerOpcodeCost + v1.OverlayAllowance)
)
