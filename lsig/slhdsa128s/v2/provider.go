// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
)

const (
	displayName = "LogicSig SLH-DSA-SHA2-128s, group signing"
	description = "SLH-DSA-SHA2-128s (FIPS 205) signature scheme verified inside a LogicSig, one signature for all of an account's transactions in a group"
)

// NewProvider returns the plain program: the group authorization around the
// SLH-DSA-SHA2-128s check, and nothing else.
func NewProvider() plainhost.Plain {
	return composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       family.KeyTypeV2,
		BaseKeyType:   family.KeyTypeV2,
		FamilyName:    family.Name,
		Version:       2,
		DisplayName:   displayName,
		Description:   description,
		Ops:           NewOps(),
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.OpcodeProfile{Default: MaxOpcodeCost, Follower: FollowerOpcodeCost},
	})
}
