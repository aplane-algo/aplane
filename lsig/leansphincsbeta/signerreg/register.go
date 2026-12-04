// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package signerreg registers the leanSPHINCS (beta) signer-side providers.
package signerreg

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/signing"
	dsafamilyreg "github.com/aplane-algo/aplane/lsig/dsafamily/signerreg"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/family"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta/signerops"
)

var registerSignerOnce sync.Once

func RegisterSigner() {
	registerSignerOnce.Do(func() {
		ops := signerops.New()
		dsafamilyreg.RegisterSigner(dsafamilyreg.SignerRegistration{
			RegisterClient: leansphincsbeta.RegisterClient,
			SigningProvider: signing.NewLogicSigProvider(leansphincsbeta.FamilyName, map[string]signing.LogicSigSignerOps{
				leansphincsbeta.FamilyName: ops,
				leansphincsbeta.KeyTypeV1:  ops,
				leansphincsbeta.KeyTypeV2:  ops,
			}),
			Generators: []dsafamilyreg.GeneratorSpec{{
				Family: leansphincsbeta.FamilyName,
				Ops: map[string]dsafamilyreg.LogicSigKeygenOps{
					leansphincsbeta.FamilyName: ops,
				},
				RawSeedSize: family.SeedSize,
			}},
		})
	})
}
