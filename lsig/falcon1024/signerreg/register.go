// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package signerreg registers Falcon-1024 signer-side providers.
package signerreg

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/mnemonic/bip39impl"
	"github.com/aplane-algo/aplane/internal/signing"
	dsafamilyreg "github.com/aplane-algo/aplane/lsig/dsafamily/signerreg"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	"github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
)

var registerSignerOnce sync.Once

// RegisterSigner registers all Falcon-1024 signer-side components.
// This is idempotent and safe to call multiple times.
func RegisterSigner() {
	registerSignerOnce.Do(func() {
		signingOps := signerops.New()
		keygenOps := signerops.New()
		dsafamilyreg.RegisterSigner(dsafamilyreg.SignerRegistration{
			RegisterClient: falcon1024.RegisterClient,
			SigningProvider: signing.NewLogicSigProvider(falcon1024.FamilyName, map[string]signing.LogicSigSignerOps{
				falcon1024.FamilyName: signingOps,
				falcon1024.KeyTypeV1:  signingOps,
			}),
			Generators: []dsafamilyreg.GeneratorSpec{{
				Family: falcon1024.FamilyName,
				Ops: map[string]dsafamilyreg.LogicSigKeygenOps{
					falcon1024.FamilyName: keygenOps,
				},
				Mnemonic: bip39impl.NewHandler(falcon1024.FamilyName),
			}},
		})
	})
}
