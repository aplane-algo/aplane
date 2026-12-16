// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package composeddsa

import (
	"fmt"
	"strings"
	"sync"

	"github.com/aplane-algo/aplane/internal/keytypecatalog"
	"github.com/aplane-algo/aplane/internal/sigconstruction"
)

// BaseRegistration describes a DSA provider that may be used as a composed
// template base.
type BaseRegistration struct {
	BaseKeyType string
	FamilyName  string
	Version     int
	Ops         DSAOps
	// FollowerOpcodeCeiling is a group-signing base's ceiling for the
	// account's later transactions in a group, part of a host program's
	// opcode profile and so of its fingerprint. Zero for every template base.
	FollowerOpcodeCeiling uint64
}

var baseRegistry = struct {
	mu    sync.RWMutex
	bases map[string]BaseRegistration
}{
	bases: make(map[string]BaseRegistration),
}

// RegisterBase makes a plain program a base for composed templates, under its
// key type, with its family, version and operations.
func RegisterBase(plain *ComposedDSA) {
	normalized, err := normalizeBaseRegistration(BaseRegistration{
		BaseKeyType: plain.KeyType(),
		FamilyName:  plain.RoutingFamily(),
		Version:     plain.Version(),
		Ops:         plain.Ops(),
	})
	if err != nil {
		panic(err)
	}
	baseRegistry.mu.Lock()
	defer baseRegistry.mu.Unlock()
	baseRegistry.bases[normalized.BaseKeyType] = normalized
}

// LookupBase returns the registration for a composable DSA base key type.
func LookupBase(baseKeyType string) (BaseRegistration, bool) {
	key := keytypecatalog.Canonicalize(baseKeyType)
	baseRegistry.mu.RLock()
	defer baseRegistry.mu.RUnlock()
	reg, ok := baseRegistry.bases[key]
	return reg, ok
}

// IsBaseRegistered reports whether a base key type is registered as composable.
func IsBaseRegistered(baseKeyType string) bool {
	_, ok := LookupBase(baseKeyType)
	return ok
}

func normalizeBaseRegistration(reg BaseRegistration) (BaseRegistration, error) {
	reg.BaseKeyType = keytypecatalog.Canonicalize(reg.BaseKeyType)
	reg.FamilyName = strings.TrimSpace(reg.FamilyName)
	if reg.BaseKeyType == "" {
		return BaseRegistration{}, fmt.Errorf("composeddsa: base key type is required")
	}
	if reg.FamilyName == "" {
		return BaseRegistration{}, fmt.Errorf("composeddsa: family name is required for %s", reg.BaseKeyType)
	}
	if reg.Version < 1 {
		return BaseRegistration{}, fmt.Errorf("composeddsa: version must be >= 1 for %s", reg.BaseKeyType)
	}
	if err := baseConstructionAgrees(reg.BaseKeyType, reg.Ops); err != nil {
		return BaseRegistration{}, fmt.Errorf("composeddsa: %w", err)
	}
	return reg, nil
}

// baseConstructionAgrees checks that a base name the construction catalog knows is
// served by ops that render that same construction. Signing resolves an account's
// construction from its durable base_key_type, so ops that rendered anything else
// would create accounts the signer verifies against the wrong construction. A name
// outside the catalog has no production construction to disagree with.
func baseConstructionAgrees(baseKeyType string, ops DSAOps) error {
	named, ok := sigconstruction.ForBaseKeyType(baseKeyType)
	if !ok {
		return nil
	}
	if rendered := ops.Construction().ID(); rendered != named.ID() {
		return fmt.Errorf("base key type %q names construction %q, but its ops render %q", baseKeyType, named.ID(), rendered)
	}
	return nil
}
