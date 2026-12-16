// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v2

import (
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

const (
	displayName = "LogicSig leanSPHINCS (beta), group signing"
	description = "leanSPHINCS over Keccak-256 (beta: the parameters of leanVM daa95928, not a standard and not yet definitive) verified inside a LogicSig, one signature for all of an account's transactions in a group"
)

// NewProvider returns the plain program: the group authorization around the
// leanSPHINCS check, and nothing else.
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
