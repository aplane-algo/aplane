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

// The group-signing bases as registered: every overlay and bounded program
// without a cosigner builds and assembles, and every one with a cosigner is
// refused until the signer completes a cosigned group. Each stores the
// follower ceiling.
func TestGroupSigningBasesBuildEveryProgramWithoutACosigner(t *testing.T) {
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
		cosigned := map[string]bool{}
		for _, arrangement := range plainhost.Arrangements() {
			name := descriptorForTest(arrangement)
			requests[name], cosigned[name] = requestFor(arrangement), arrangement.Cosigner != ""
		}
		for _, shape := range plainhost.Shapes() {
			name := shape.Descriptor()
			requests[name], cosigned[name] = shapeRequest(shape, testRecipients(3)), shape.Cosigner != ""
		}
		for name, request := range requests {
			instance, err := provider.ResolveInstance(request)
			if cosigned[name] {
				if err == nil {
					t.Errorf("%s %s: a cosigner was accepted", keyType, name)
				}
				continue
			}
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
	request := requestFor(plainhost.Arrangement{Rekey: boundary.RekeyRefused})
	fingerprints := map[string]bool{}
	for _, follower := range []uint64{leanv2.HostFollowerOpcodeCeiling, leanv2.HostFollowerOpcodeCeiling + 1} {
		instance, err := wrap(follower).ResolveInstance(request)
		if err != nil {
			t.Fatal(err)
		}
		fingerprints[instance.Fingerprint] = true
	}
	if len(fingerprints) != 2 {
		t.Fatal("the follower ceiling does not move the program's fingerprint")
	}
}
