// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

const (
	displayName = "LogicSig leanSPHINCS (beta)"
	description = "leanSPHINCS over Keccak-256 (beta: the parameters of leanVM daa95928, not a standard and not yet definitive) verified inside a LogicSig"
)

// NewProvider returns the plain program: the leanSPHINCS check of the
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
