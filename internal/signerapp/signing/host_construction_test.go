// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
	"github.com/aplane-algo/aplane/internal/txeffects"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	ed25519v1 "github.com/aplane-algo/aplane/lsig/ed25519/v1"
	falcon1024family "github.com/aplane-algo/aplane/lsig/falcon1024/family"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	leanv1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
)

// The plain LogicSig bases a bounded account can be composed over.
const (
	plainFalcon1024LsigKeyType  = "aplane.falcon1024.v1"
	plainEd25519LsigKeyType     = "aplane.ed25519.v1"
	plainSLHDSA128sLsigKeyType  = "aplane.slhdsa128s.v1"
	plainLeanSPHINCSLsigKeyType = "aplane.leansphincs-beta.v1"
)

func TestHostSpendingConstructionResolvesFromTheDurableBase(t *testing.T) {
	for _, workflow := range []hostSigningWorkflow{hostWorkflowCosigner} {
		// A bounded host is cosigned on any of the bases (account overlays
		// phase 6.5, and the SLH-DSA-SHA2-128s and leanSPHINCS hosts), under
		// either contract.
		for keyType, want := range map[string]sigconstruction.ConstructionID{
			plainFalcon1024LsigKeyType:  sigconstruction.Falcon1024().ID(),
			plainEd25519LsigKeyType:     sigconstruction.Ed25519().ID(),
			plainSLHDSA128sLsigKeyType:  sigconstruction.SLHDSASHA2128s().ID(),
			plainLeanSPHINCSLsigKeyType: sigconstruction.LeanSPHINCSKeccakBeta1().ID(),
		} {
			for _, contract := range []string{hostmeta.Bounded2Contract, hostmeta.Bounded3Contract} {
				construction, ok := hostSpendingConstruction(contract, keyType, workflow)
				if !ok || construction.ID() != want {
					t.Fatalf("workflow %d on %s %s = %q, %v", workflow, contract, keyType, construction.ID(), ok)
				}
			}
		}
		for name, refused := range map[string][2]string{
			"no base":           {hostmeta.Bounded2Contract, ""},
			"witness as a base": {hostmeta.Bounded2Contract, witness.Falcon1024V1},
			"unknown contract":  {"bounded-unknown", plainFalcon1024LsigKeyType},
		} {
			if _, ok := hostSpendingConstruction(refused[0], refused[1], workflow); ok {
				t.Fatalf("workflow %d accepted %s", workflow, name)
			}
		}
	}
	if _, ok := hostSpendingConstruction(hostmeta.Bounded2Contract, plainFalcon1024LsigKeyType, 0); ok {
		t.Fatal("an unnamed workflow has a construction")
	}
	// The plain host's cosigned flow completes each of its bases.
	for keyType, want := range map[string]sigconstruction.ConstructionID{
		plainFalcon1024LsigKeyType:  sigconstruction.Falcon1024().ID(),
		plainEd25519LsigKeyType:     sigconstruction.Ed25519().ID(),
		plainSLHDSA128sLsigKeyType:  sigconstruction.SLHDSASHA2128s().ID(),
		plainLeanSPHINCSLsigKeyType: sigconstruction.LeanSPHINCSKeccakBeta1().ID(),
	} {
		construction, ok := hostSpendingConstruction(hostmeta.PlainContract, keyType, hostWorkflowCosigner)
		if !ok || construction.ID() != want {
			t.Fatalf("plain host on %s = %q, %v", keyType, construction.ID(), ok)
		}
	}
}

// Generation admission must stay within what signing completes, or it would create
// accounts the signer then refuses to finish, which is the gap #202 closed. Each
// catalog base is composed directly, without the provider registry, under every
// bounded workflow profile. Wherever generation admits one, the signer must have a
// construction for each workflow the profile uses.
func TestBoundedGenerationAdmitsOnlySignableWorkflows(t *testing.T) {
	bases := []struct {
		keyType, family string
		ops             composeddsa.DSAOps
		publicKeySize   int
	}{
		{plainFalcon1024LsigKeyType, "aplane.falcon1024", falcon1024v1.NewOps(), falcon1024family.PublicKeySize},
		{plainEd25519LsigKeyType, "aplane.ed25519", ed25519v1.NewOps(), ed25519.PublicKeySize},
		{plainSLHDSA128sLsigKeyType, "aplane.slhdsa128s", slhv1.NewOps(), sigconstruction.SLHDSASHA2128sPublicKeySize},
		{plainLeanSPHINCSLsigKeyType, "aplane.leansphincs-beta", leanv1.NewOps(), sigconstruction.LeanSPHINCSPublicKeySize},
	}
	cosigner := &hostmeta.CosignerAuthorization{
		Contract: hostmeta.CosignerContractV2, ComponentKeyType: hostmeta.DefaultCosignerComponentKeyType,
		SignatureMaxSize: hostmeta.DefaultCosignerSignatureMaxSize, RequiredOn: []string{hostmeta.PathSpend},
	}
	profiles := []struct {
		name      string
		contract  string
		rekey     hostmeta.RekeySetting
		cosigner  *hostmeta.CosignerAuthorization
		workflows []hostSigningWorkflow
	}{
		{"cosigner", hostmeta.Bounded2Contract, hostmeta.RekeyRefused, cosigner, []hostSigningWorkflow{hostWorkflowCosigner}},
		{"bounded3 cosigner", hostmeta.Bounded3Contract, hostmeta.RekeyRefused, cosigner, []hostSigningWorkflow{hostWorkflowCosigner}},
		{"plain host", hostmeta.PlainContract, hostmeta.RekeyRefused, cosigner, []hostSigningWorkflow{hostWorkflowCosigner}},
	}

	for _, base := range bases {
		for _, profile := range profiles {
			t.Run(base.keyType+"/"+profile.name, func(t *testing.T) {
				var profileCosigner *hostmeta.CosignerAuthorization
				if profile.cosigner != nil {
					copied := *profile.cosigner
					profileCosigner = &copied
				}
				config := composeddsa.Config{
					KeyType: "test.admission-cross-check.v1", BaseKeyType: base.keyType, FamilyName: base.family,
					Version: 1, Ops: base.ops, SaltStyle: lsigsalt.StyleAlgodAutoSalt, TemplateMode: "generated", TEALSuffix: "int 1\nassert",
					Host: &composeddsa.HostProfile{
						Contract: profile.contract,
						Bounds:   &composeddsa.ProfileBounds{SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay}, MaxFee: new(uint64(10_000))},
						Rekey:    profile.rekey,
						Cosigner: profileCosigner,
					},
				}
				switch profile.contract {
				case hostmeta.PlainContract:
					config.TEALSuffix = ""
					config.Host.Bounds = nil
					config.Layer3 = &composeddsa.Layer3Policy{Policy: hostmeta.Layer3PolicyNone}
				case hostmeta.Bounded3Contract:
					// bounded3 is a plain host's alone: no author TEAL, and keyreg
					// among its spend effects.
					config.TEALSuffix = ""
					config.Host.Bounds = &composeddsa.ProfileBounds{SpendEffects: []txeffects.SpendEffect{txeffects.SpendEffectPay, txeffects.SpendEffectKeyreg}}
					config.Layer3 = &composeddsa.Layer3Policy{Policy: hostmeta.Layer3PolicyNone}
				}
				composer := composeddsa.NewComposedDSA(config)
				// A profile takes only the keys its authorities declare.
				params := map[string]string{}
				if profile.cosigner != nil {
					params[hostmeta.CosignerPublicKeyParameter] = hex.EncodeToString(bytes.Repeat([]byte{0x44}, hostmeta.DefaultCosignerPublicKeySize))
				}
				spendingKey := bytes.Repeat([]byte{0x22}, base.publicKeySize)
				_, err := composer.GenerateTEAL(spendingKey, params)
				// Falcon is admitted for every profile, and the plain host on both
				// bases, so a refusal there means the fixture is broken and the
				// check below would prove nothing.
				if (base.keyType == plainFalcon1024LsigKeyType || profile.contract != hostmeta.Bounded2Contract) && err != nil {
					t.Fatalf("GenerateTEAL() on %s error = %v", base.keyType, err)
				}
				if err != nil {
					t.Logf("generation refuses it: %v", err)
					return
				}
				for _, workflow := range profile.workflows {
					if _, ok := hostSpendingConstruction(profile.contract, base.keyType, workflow); !ok {
						t.Errorf("generation admits %s on %s, but signing has no construction for workflow %d", profile.name, base.keyType, workflow)
					}
				}
			})
		}
	}
}
