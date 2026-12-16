// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/ed25519lsig/family"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

// NewProvider returns the plain program: the Ed25519 check of the
// transaction ID and nothing else.
func NewProvider() plainhost.Plain {
	return composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       family.KeyTypeV1,
		BaseKeyType:   family.KeyTypeV1,
		FamilyName:    family.Name,
		Version:       1,
		DisplayName:   "LogicSig Ed25519",
		Description:   "Ed25519 signature scheme verified inside a LogicSig",
		Ops:           NewOps(),
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling),
	})
}
