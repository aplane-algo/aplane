// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
)

const (
	displayName = "LogicSig SLH-DSA-SHA2-128s"
	description = "SLH-DSA-SHA2-128s (FIPS 205) signature scheme verified inside a LogicSig"
)

// NewProvider returns the plain program: the SLH-DSA-SHA2-128s check of the
// transaction ID and nothing else.
func NewProvider() plainhost.Plain {
	return composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       family.KeyTypeV1,
		BaseKeyType:   family.KeyTypeV1,
		FamilyName:    family.Name,
		Version:       1,
		DisplayName:   displayName,
		Description:   description,
		Ops:           NewOps(),
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.DefaultOpcodeProfile(MaxOpcodeCost),
	})
}
