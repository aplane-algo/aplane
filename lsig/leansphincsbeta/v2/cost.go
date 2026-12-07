// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"github.com/aplane-algo/aplane/internal/groupauth"
	v1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
)

// The verifier is v1's, which costs the same for every signature it accepts.
// The group authorization around it costs what internal/groupauth declares, at
// most a leader's scan and follower mask over the 15 other transactions of a
// full group. The plain program, like v1's, ends without
// return, so a salt's "intcblock" runs on both its paths; the overlay and
// bounded programs end in return, so theirs never runs. The LocalNet test pins
// the constants to node traces.
const (
	// verifierOpcodeCost is v1's verifier without its "txn TxID".
	verifierOpcodeCost = v1.VerifierOpcodeCost - 1

	// MaxOpcodeCost is the plain program's leader ceiling, salted or not.
	MaxOpcodeCost = uint64(verifierOpcodeCost + groupauth.LeaderOpcodeCost + v1.SaltOpcodeCost)

	// FollowerOpcodeCost is the plain program's follower ceiling, salted or
	// not.
	FollowerOpcodeCost = uint64(groupauth.FollowerOpcodeCost + v1.SaltOpcodeCost)

	// HostOpcodeCeiling is every overlay and bounded program's leader ceiling
	// on every path: the verifier, the group authorization and v1's overlay
	// allowance.
	HostOpcodeCeiling = uint64(verifierOpcodeCost + groupauth.LeaderOpcodeCost + v1.OverlayAllowance)

	// HostFollowerOpcodeCeiling is their follower ceiling: the group
	// authorization and the follower's own checks, without the verifier.
	HostFollowerOpcodeCeiling = uint64(groupauth.FollowerOpcodeCost + v1.OverlayAllowance)
)
