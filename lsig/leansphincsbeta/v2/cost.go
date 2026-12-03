// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"github.com/aplane-algo/aplane/internal/groupauth"
	v1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
)

// The verifier is v1's, which costs the same for every signature. The group
// authorization around it costs what internal/groupauth declares, at most 15
// earlier transactions. The program, like v1's, ends without return, so a
// salt's "intcblock" runs on both paths. The LocalNet test pins the constants
// to node traces.
const (
	// verifierOpcodeCost is v1's verifier without its "txn TxID".
	verifierOpcodeCost = v1.VerifierOpcodeCost - 1

	// MaxOpcodeCost is the leader's ceiling, salted or not.
	MaxOpcodeCost = uint64(verifierOpcodeCost + groupauth.LeaderOpcodeCost + v1.SaltOpcodeCost)

	// FollowerOpcodeCost is a follower's ceiling, salted or not.
	FollowerOpcodeCost = uint64(groupauth.FollowerOpcodeCost + v1.SaltOpcodeCost)
)
