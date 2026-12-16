// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package registry_test

import (
	"bytes"
	"testing"

	"github.com/aplane-algo/aplane/internal/logicsigdsa"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	ed25519v1 "github.com/aplane-algo/aplane/lsig/ed25519lsig/v1"
	falcon1024v1 "github.com/aplane-algo/aplane/lsig/falcon1024/v1"
	leanv1 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v1"
	leanv2 "github.com/aplane-algo/aplane/lsig/leansphincsbeta/v2"
	slhv1 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v1"
	slhv2 "github.com/aplane-algo/aplane/lsig/slhdsa128s/v2"
)

// TestPlainHostsAndBasesAgreeWithTheirPlainPrograms checks each registered
// plain host, and each YAML template base, against its version's plain
// program: the one place the version's operations, salt style, family and
// version are written. Falcon-1024 and Ed25519 are template bases; the
// hash-based families are not.
func TestPlainHostsAndBasesAgreeWithTheirPlainPrograms(t *testing.T) {
	registerAll()

	for _, v := range []struct {
		plain *composeddsa.ComposedDSA
		base  bool
	}{
		{falcon1024v1.NewProvider(), true},
		{ed25519v1.NewProvider(), true},
		{slhv1.NewProvider(), false},
		{slhv2.NewProvider(), false},
		{leanv1.NewProvider(), false},
		{leanv2.NewProvider(), false},
	} {
		plain := v.plain
		t.Run(plain.KeyType(), func(t *testing.T) {
			publicKey := bytes.Repeat([]byte{0x22}, plain.Ops().PublicKeySize())
			want, err := plain.GenerateTEAL(publicKey, nil)
			if err != nil {
				t.Fatal(err)
			}

			host := logicsigdsa.Get(plain.KeyType())
			if host == nil {
				t.Fatal("no plain host is registered")
			}
			if host.RoutingFamily() != plain.RoutingFamily() || host.Version() != plain.Version() {
				t.Fatalf("plain host is %s version %d, want %s version %d",
					host.RoutingFamily(), host.Version(), plain.RoutingFamily(), plain.Version())
			}
			generator, ok := host.(logicsigdsa.TEALGenerator)
			if !ok {
				t.Fatal("the plain host generates no TEAL")
			}
			if got, err := generator.GenerateTEAL(publicKey, nil); err != nil || got != want {
				t.Fatalf("plain host's program differs from the plain program (err %v):\n%s\nwant:\n%s", err, got, want)
			}

			base, ok := composeddsa.LookupBase(plain.KeyType())
			if ok != v.base {
				t.Fatalf("registered as a template base = %v, want %v", ok, v.base)
			}
			if !ok {
				return
			}
			if base.FamilyName != plain.RoutingFamily() || base.Version != plain.Version() {
				t.Fatalf("template base is %s version %d, want %s version %d",
					base.FamilyName, base.Version, plain.RoutingFamily(), plain.Version())
			}
			if base.Ops.Construction().ID() != plain.Ops().Construction().ID() {
				t.Fatalf("template base renders %s, want %s", base.Ops.Construction().ID(), plain.Ops().Construction().ID())
			}
			baseVerify, err := base.Ops.BuildVerifyTEAL(publicKey)
			if err != nil {
				t.Fatal(err)
			}
			plainVerify, err := plain.Ops().BuildVerifyTEAL(publicKey)
			if err != nil {
				t.Fatal(err)
			}
			if baseVerify != plainVerify {
				t.Fatalf("template base verifies with:\n%s\nwant:\n%s", baseVerify, plainVerify)
			}
		})
	}
}
