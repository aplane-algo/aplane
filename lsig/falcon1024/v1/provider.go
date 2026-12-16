// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package v1

import (
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/plainhost"
)

// NewProvider returns the plain Falcon-1024 v1 program. The configured algod
// compiler owns TEAL v13 auto-salting, so the compiler's bytecode is the
// address-bearing artifact. The generated source is:
//
//	#pragma version 13
//
//	// === Falcon-1024 Signature Verification ===
//	txn TxID
//	arg 0
//	pushbytes 0x<pubkey>
//	falcon_verify
func NewProvider() plainhost.Plain {
	return composeddsa.NewComposedDSA(composeddsa.Config{
		KeyType:       family.KeyTypeV1,
		BaseKeyType:   family.KeyTypeV1,
		FamilyName:    family.Name,
		Version:       1,
		DisplayName:   "LogicSig Falcon-1024",
		Description:   "Falcon-1024 signature scheme",
		Ops:           NewOps(),
		SaltStyle:     lsigsalt.StyleAlgodAutoSalt,
		OpcodeProfile: lsigresource.DefaultOpcodeProfile(lsigresource.SingleTransactionOpcodeCeiling),
	})
}
