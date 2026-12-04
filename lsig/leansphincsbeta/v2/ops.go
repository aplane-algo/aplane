// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package v2 is the leanSPHINCS (beta) group-signing plain program: v1's
// parameters and signature, but one signature per group per account
// (internal/groupauth) where v1 signs every transaction ID.
package v2

import (
	"github.com/aplane-algo/aplane/internal/groupauth"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	v1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
)

// Ops are v1's, except that the verification is the group authorization
// around the leanSPHINCS verifier.
type Ops struct {
	v1.Ops
}

func NewOps() *Ops {
	return &Ops{}
}

func (o *Ops) BuildVerifyTEAL(publicKey []byte) (string, error) {
	return groupauth.VerifyTEAL(sigconstruction.LeanSPHINCSKeccakBeta1(), publicKey)
}

var _ composeddsa.HostCapableDSAOps = (*Ops)(nil)
