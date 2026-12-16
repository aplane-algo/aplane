// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package dsafamily holds the client-safe registration descriptor a LogicSig
// DSA family needs: LogicSig derivation (which yields each account's
// address) and display metadata. A family declares one ClientRegistration (and, in
// lsig/dsafamily/signerreg, one SignerRegistration) instead of hand-writing
// per-registry calls, so partial registration is not representable. This
// package must not reference signer-side machinery (key generation, signing
// providers, mnemonics) so client binaries stay lean; the shared key
// generator and signer descriptor live in lsig/dsafamily/signerreg.
//
// Product-level visibility (keytypecatalog entries and availability gating)
// intentionally stays in the lsig root aggregator: which compiled key types
// are exposed is a product decision, not a family one.
package dsafamily

import (
	"fmt"
	"slices"

	"github.com/aplane-algo/aplane/internal/algorithm"
	"github.com/aplane-algo/aplane/internal/logicsigdsa"
)

// ClientRegistration is the client-safe half of a family's capabilities:
// LogicSig derivation and display metadata. It must not
// reference signer-side machinery so client binaries stay lean.
type ClientRegistration struct {
	// Metadata is the family's algorithm display/derivation metadata.
	Metadata algorithm.SignatureMetadata
	// DSAs is the LogicSig provider of every versioned key type the family
	// compiles in. Each answers for its own key type, family and version.
	DSAs []logicsigdsa.LogicSigDSA
	// Extra holds family-specific client-side registrations that have no
	// generic slot (e.g. registering as a composable template base).
	Extra []func()
}

// RegisterClient fans a family's client-safe capabilities out to the global
// registries. Metadata that disagrees with the family's providers panics
// before anything registers. Callers guard idempotency with their own
// sync.Once, matching the per-family RegisterClient convention.
func RegisterClient(r ClientRegistration) {
	if err := r.check(); err != nil {
		panic(err)
	}
	for _, dsa := range r.DSAs {
		// First-wins: compiled families register at process start (before any
		// runtime template registration), and a test binary may already have
		// registered the same key type.
		logicsigdsa.RegisterIfAbsent(dsa)
	}
	algorithm.RegisterMetadata(r.Metadata)
	for _, fn := range r.Extra {
		fn()
	}
}

// check refuses metadata that names a family other than its providers', or
// LogicSig versions other than theirs: the metadata repeats what each
// provider already answers for itself.
func (r ClientRegistration) check() error {
	family := r.Metadata.RoutingFamily()
	var versions []int
	for _, dsa := range r.DSAs {
		if dsa.RoutingFamily() != family {
			return fmt.Errorf("dsafamily: %s is in family %q, but its family's metadata names %q", dsa.KeyType(), dsa.RoutingFamily(), family)
		}
		versions = append(versions, dsa.Version())
	}
	slices.Sort(versions)
	versions = slices.Compact(versions)
	supported := slices.Sorted(slices.Values(r.Metadata.SupportedLsigVersions()))
	if !slices.Equal(supported, versions) {
		return fmt.Errorf("dsafamily: %s metadata supports LogicSig versions %v, but its key types are versions %v", family, supported, versions)
	}
	if current := r.Metadata.CurrentLsigVersion(); !slices.Contains(versions, current) {
		return fmt.Errorf("dsafamily: %s metadata's current LogicSig version %d is none of its key types'", family, current)
	}
	return nil
}
