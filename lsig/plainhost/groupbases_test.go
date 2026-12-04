// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package plainhost_test

import (
	"bytes"
	"testing"

	"github.com/aplane-algo/aplane/internal/avmsim"
	"github.com/aplane-algo/aplane/internal/boundary"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigsalt"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta"
	leanv1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	leanv2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	"github.com/aplane-algo/aplane/lsig/plainhost"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s"
)

// The group-signing bases as registered: every overlay and bounded program,
// with a cosigner or without, builds and assembles, and each stores the
// follower ceiling.
func TestGroupSigningBasesBuildEveryProgram(t *testing.T) {
	leansphincsbeta.RegisterClient()
	slhdsa128s.RegisterClient()
	publicKey, privateKey := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x77}, 64)
	for _, keyType := range []string{leansphincsbeta.KeyTypeV2, slhdsa128s.KeyTypeV2} {
		provider, ok := lsigprovider.Get(keyType).(*plainhost.Provider)
		if !ok {
			t.Fatalf("%s is not a plain host", keyType)
		}
		if !provider.AuthorizesGroups() || provider.HostLogicSigOpcodeProfile().Follower == 0 {
			t.Fatalf("%s: signs per group %v, follower ceiling %d", keyType, provider.AuthorizesGroups(), provider.HostLogicSigOpcodeProfile().Follower)
		}
		requests := map[string]map[string]string{}
		for _, arrangement := range plainhost.Arrangements() {
			requests[descriptorForTest(arrangement)] = requestFor(arrangement)
		}
		for _, shape := range plainhost.Shapes() {
			requests[shape.Descriptor()] = shapeRequest(shape, testRecipients(3))
		}
		for name, request := range requests {
			instance, err := provider.ResolveInstance(request)
			if err != nil {
				t.Errorf("%s %s: %v", keyType, name, err)
				continue
			}
			params, err := provider.PrepareRekeyList(privateKey, instance.Values)
			if err != nil {
				t.Errorf("%s %s: prepare the rekey list: %v", keyType, name, err)
				continue
			}
			teal, err := provider.GenerateTEAL(publicKey, params)
			if err != nil {
				t.Errorf("%s %s: %v", keyType, name, err)
				continue
			}
			if _, err := avmsim.Assemble(teal); err != nil {
				t.Errorf("%s %s: assemble: %v", keyType, name, err)
			}
		}
	}
}

// A group-signing base's follower ceiling is part of every program's
// fingerprint, as its path ceiling is: changing what accounts store moves it.
func TestFollowerCeilingIsFingerprinted(t *testing.T) {
	wrap := func(follower uint64) *plainhost.Provider {
		t.Helper()
		provider, err := plainhost.Wrap(leanv2.NewProvider(), plainhost.Base{
			Ops: leanv2.NewOps(), SaltStyle: lsigsalt.StyleAlgodAutoSalt, OpcodeCeiling: leanv2.HostOpcodeCeiling,
			DefaultMaxFee: leanv1.DefaultMaxFee, FollowerOpcodeCeiling: follower,
		})
		if err != nil {
			t.Fatal(err)
		}
		return provider
	}
	// An arrangement and a bounded shape, which composes through a template
	// spec: the ceiling moves both fingerprints.
	for name, request := range map[string]map[string]string{
		"arrangement": requestFor(plainhost.Arrangement{Rekey: boundary.RekeyRefused}),
		"bounded shape": {
			boundary.ParameterSpendEffects: "pay", boundary.ParameterRecipientScope: boundary.RecipientScopeAny,
			boundary.ParameterRekeyAuthority: boundary.RekeyRefused,
		},
	} {
		fingerprints := map[string]bool{}
		for _, follower := range []uint64{leanv2.HostFollowerOpcodeCeiling, leanv2.HostFollowerOpcodeCeiling + 1} {
			provider := wrap(follower)
			instance, err := provider.ResolveInstance(request)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			fingerprints[instance.Fingerprint] = true
		}
		if len(fingerprints) != 2 {
			t.Errorf("%s: the follower ceiling does not move the program's fingerprint", name)
		}
	}
}
