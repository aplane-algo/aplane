// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package clientreg is the client-side registration entry point for the lsig
// tree: catalog rows, display metadata, sizes and address derivation, and
// nothing that needs a private key. Binaries call RegisterClient at startup;
// signer binaries reach it through lsig/signerreg.RegisterSigner, which
// registers the same metadata before the signer-only providers.
package clientreg

import (
	"sync"

	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/rotatingkey"
	"github.com/aplane-algo/aplane/lsig/ed25519lsig"
	"github.com/aplane-algo/aplane/lsig/falcon1024"
	"github.com/aplane-algo/aplane/lsig/falcon1024/family"
	"github.com/aplane-algo/aplane/lsig/leansphincsbeta"
	"github.com/aplane-algo/aplane/lsig/slhdsa128s"
)

var (
	registerClientOnce sync.Once
)

// Falcon1024PlainHostEntry is the Falcon-1024 plain host's catalog entry, and
// Ed25519PlainHostEntry the Ed25519 plain host's.
func Falcon1024PlainHostEntry() keytypecatalog.Entry {
	return keytypecatalog.Entry{
		KeyType: family.KeyTypeV1,
		Family:  family.Name,
		// Default-enabled: the Falcon-1024 plain host is the general LogicSig
		// account type, carrying the bounds and the overlays.
		Availability: keytypecatalog.AvailabilityDefaultEnabled,
		// An aplane key of the plain host may be the signing authority
		// another account is rekeyed to, subject to its own overlays and
		// bounds.
		ValidRekeyTarget: true,
	}
}

// Ed25519PlainHostEntry is the Ed25519 plain host's catalog entry; see
// Falcon1024PlainHostEntry.
func Ed25519PlainHostEntry() keytypecatalog.Entry {
	return keytypecatalog.Entry{
		KeyType:      ed25519lsig.KeyTypeV1,
		Family:       ed25519lsig.FamilyName,
		Availability: keytypecatalog.AvailabilityLibrary,
		// As the Falcon-1024 plain host: subject to its own overlays and bounds.
		ValidRekeyTarget: true,
	}
}

// SLHDSA128sPlainHostEntry is the SLH-DSA-SHA2-128s plain host's catalog
// entry; see Falcon1024PlainHostEntry. v2 does everything it does and signs once
// per group, so it is deprecated for new accounts; it still signs.
func SLHDSA128sPlainHostEntry() keytypecatalog.Entry {
	return keytypecatalog.Entry{
		KeyType:      slhdsa128s.KeyTypeV1,
		Family:       slhdsa128s.FamilyName,
		Availability: keytypecatalog.AvailabilityLibrary,
		// As the Falcon-1024 plain host: subject to its own overlays and bounds.
		ValidRekeyTarget: true,
		Deprecated:       true,
	}
}

// LeanSPHINCSBetaPlainHostEntry is the leanSPHINCS (beta) plain host's catalog
// entry; see Falcon1024PlainHostEntry. Its parameters are leanVM's at commit
// daa95928, which its authors call not definitive, so it stays opt-in. v2 does
// everything it does and signs once per group, so it is deprecated for new
// accounts; it still signs.
func LeanSPHINCSBetaPlainHostEntry() keytypecatalog.Entry {
	return keytypecatalog.Entry{
		KeyType:      leansphincsbeta.KeyTypeV1,
		Family:       leansphincsbeta.FamilyName,
		Availability: keytypecatalog.AvailabilityLibrary,
		// As the Falcon-1024 plain host: subject to its own overlays and bounds.
		ValidRekeyTarget: true,
		Deprecated:       true,
	}
}

// SLHDSA128sGroupEntry is the catalog entry of aplane.slhdsa128s.v2, the
// SLH-DSA-SHA2-128s plain host that signs once per group per account.
func SLHDSA128sGroupEntry() keytypecatalog.Entry {
	return keytypecatalog.Entry{
		KeyType:      slhdsa128s.KeyTypeV2,
		Family:       slhdsa128s.FamilyName,
		Availability: keytypecatalog.AvailabilityLibrary,
		// Its message binds the sender, so an account rekeyed to it needs
		// a signature of its own.
		ValidRekeyTarget: true,
	}
}

// LeanSPHINCSBetaGroupEntry is the catalog entry of
// aplane.leansphincs-beta.v2; see SLHDSA128sGroupEntry. It is opt-in, as v1 is.
func LeanSPHINCSBetaGroupEntry() keytypecatalog.Entry {
	return keytypecatalog.Entry{
		KeyType:          leansphincsbeta.KeyTypeV2,
		Family:           leansphincsbeta.FamilyName,
		Availability:     keytypecatalog.AvailabilityLibrary,
		ValidRekeyTarget: true,
	}
}

// RegisterClient registers client-safe LogicSig metadata, derivation, and catalog entries.
// This is idempotent and safe to call multiple times.
//
// Registration includes:
// - DSA-based LogicSig provider metadata and derivation
//
// YAML templates under library/templates/ are intentionally not registered here.
// They become active only after being imported into an identity keystore.
func RegisterClient() {
	registerClientOnce.Do(func() {
		keytypecatalog.Register(Falcon1024PlainHostEntry())
		falcon1024.RegisterClient()
		keytypecatalog.Register(Ed25519PlainHostEntry())
		ed25519lsig.RegisterClient()
		keytypecatalog.Register(SLHDSA128sPlainHostEntry())
		keytypecatalog.Register(SLHDSA128sGroupEntry())
		slhdsa128s.RegisterClient()
		keytypecatalog.Register(LeanSPHINCSBetaPlainHostEntry())
		keytypecatalog.Register(LeanSPHINCSBetaGroupEntry())
		leansphincsbeta.RegisterClient()
		// The rotating accounts have no client-side provider; each entry only
		// makes the key type opt-in. Signer binaries register its storage,
		// stage cryptography and generator through lsig/signerreg. None is a
		// valid rekey target: a rotating account's address is its one-time
		// stage 0 program, for another account and for its own.
		keytypecatalog.Register(keytypecatalog.Entry{
			KeyType:          rotatingkey.RotatingTripleXmssV1,
			Family:           rotatingkey.RotatingTripleXmssFamily,
			Availability:     keytypecatalog.AvailabilityLibrary,
			ValidRekeyTarget: false,
		})
		keytypecatalog.Register(keytypecatalog.Entry{
			KeyType:          rotatingkey.RotatingTripleSlhdsaV1,
			Family:           rotatingkey.RotatingTripleSlhdsaFamily,
			Availability:     keytypecatalog.AvailabilityLibrary,
			ValidRekeyTarget: false,
		})
		keytypecatalog.Register(keytypecatalog.Entry{
			KeyType:          rotatingkey.RotatingTripleWotscV1,
			Family:           rotatingkey.RotatingTripleWotscFamily,
			Availability:     keytypecatalog.AvailabilityLibrary,
			ValidRekeyTarget: false,
		})
	})
}
