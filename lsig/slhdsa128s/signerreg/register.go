// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package signerreg registers the SLH-DSA-SHA2-128s signer-side providers.
package signerreg

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/signing"
	dsafamilyreg "github.com/aplane-algo/aplane/lsig/dsafamily/signerreg"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/family"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s/signerops"
)

var registerSignerOnce sync.Once

func RegisterSigner() {
	registerSignerOnce.Do(func() {
		ops := signerops.New()
		opsV2 := signerops.NewV2()
		dsafamilyreg.RegisterSigner(dsafamilyreg.SignerRegistration{
			RegisterClient: slhdsa128s.RegisterClient,
			SigningProvider: signing.NewLogicSigProvider(slhdsa128s.FamilyName, map[string]signing.LogicSigSignerOps{
				slhdsa128s.FamilyName: ops,
				slhdsa128s.KeyTypeV1:  ops,
				slhdsa128s.KeyTypeV2:  opsV2,
			}),
			Generators: []dsafamilyreg.GeneratorSpec{{
				Family: slhdsa128s.FamilyName,
				Ops: map[string]dsafamilyreg.LogicSigKeygenOps{
					slhdsa128s.FamilyName: ops,
				},
				RawSeedSize: family.SeedSize,
			}},
		})
	})
}
