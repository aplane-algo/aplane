// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package signerreg_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/witness"
	ed25519keygen "github.com/aplane-algo/aplane/lsig/ed25519lsig/keygen"
	falcon1024keygen "github.com/aplane-algo/aplane/lsig/falcon1024/keygen"
	falcon1024signerops "github.com/aplane-algo/aplane/lsig/falcon1024/signerops"
	"github.com/aplane-algo/aplane/lsig/signerreg"
)

// Signer startup registers both witness key types, each once, whether or not
// a plain host on the same signature scheme is available: a cosigner node's
// .cos files need the catalog entry, the generator and the pair validator.
// The generator registry panics on a second registration, so the repeated
// calls show each registers once.
func TestRegisterSignerRegistersBothWitnessKeyTypesOnce(t *testing.T) {
	signerreg.RegisterSigner()
	signerreg.RegisterSigner()

	if keytypecatalog.IsDefaultEnabled("aplane.ed25519.v1") {
		t.Fatal("the Ed25519 plain host is enabled by default; this test needs one that isn't")
	}

	falconPublic, falconPrivate, err := falcon1024signerops.New().GenerateKeypair(make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	edPrivate := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for keyType, pair := range map[string][2][]byte{
		witness.Falcon1024V1: {falconPublic, falconPrivate},
		witness.Ed25519V1:    {edPrivate.Public().(ed25519.PublicKey), edPrivate},
	} {
		entry, ok := keytypecatalog.Get(keyType)
		if !ok {
			t.Fatalf("%s has no catalog entry", keyType)
		}
		if entry.Availability != keytypecatalog.AvailabilityDefaultEnabled || entry.ValidRekeyTarget {
			t.Fatalf("%s catalog entry = %+v, want enabled by default and no rekey target", keyType, entry)
		}
		generator, err := keygen.GetGenerator(keyType)
		if err != nil {
			t.Fatalf("%s has no generator: %v", keyType, err)
		}
		if generator.RoutingFamily() != keyType {
			t.Fatalf("%s generator family = %q", keyType, generator.RoutingFamily())
		}
		if err := witness.ValidatePair(keyType, pair[0], pair[1]); err != nil {
			t.Fatalf("%s pair validation: %v", keyType, err)
		}
	}
	falcon1024keygen.RegisterWitnessKeygen()
	ed25519keygen.RegisterWitnessKeygen()
}
