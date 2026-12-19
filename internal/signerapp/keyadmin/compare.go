// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"fmt"
	"slices"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/noderole"
	"github.com/aplane-algo/aplane/internal/witness"
	"github.com/aplane-algo/aplane/lsig/composeddsa"
	"github.com/aplane-algo/aplane/pkg/signerapi"

	"github.com/algorand/go-algorand-sdk/v2/types"
)

// ComparisonResult is how a held key compares with the account a generation
// request would create.
type ComparisonResult string

const (
	ComparisonMatch        ComparisonResult = signerapi.ComparisonMatch
	ComparisonDiffers      ComparisonResult = signerapi.ComparisonDiffers
	ComparisonUnverifiable ComparisonResult = signerapi.ComparisonUnverifiable
)

// ComparisonFact is what a difference is about.
type ComparisonFact string

const (
	FactKeyType    ComparisonFact = signerapi.ComparisonFactKeyType
	FactDefinition ComparisonFact = signerapi.ComparisonFactDefinition
	FactParameter  ComparisonFact = signerapi.ComparisonFactParameter
)

// Difference is one fact behind a comparison's result.
type Difference struct {
	Fact ComparisonFact
	// Name is the parameter's, for FactParameter.
	Name string
}

// Comparison is how a held key compares with a generation request. It names
// facts, never the held key's values.
type Comparison struct {
	Result ComparisonResult
	// Differences are the facts behind Result: those that differ, or, when
	// none does, those the held key's record cannot establish. Empty on a
	// match.
	Differences []Difference
}

// CompareGenerateKey compares the key at address with the account a
// generation request would create, so an agent applying a deployment can
// tell whether a key it already holds is the one it would make. The request
// is prepared as PrepareGenerateKey prepares it, with every check generation
// makes before it builds the key, so a request generation would refuse is
// refused here too, unless only building the key (rendering and compiling
// its program, writing its file) finds the fault. The one difference is the
// label check: the compared key's own label passes it, and any other key
// holding the label still refuses it. Like preparation, it creates nothing
// and changes no store state.
//
// The key must be one the caller may act on as its own
// (auth.Identity.OwnsKey): an agent compares only keys it generated. It is
// read from the store under the mutation lock, which every key write takes,
// never from the published index, which a reload that failed after a key
// write leaves behind the store: a key deleted and made again under the same
// selector would otherwise answer with the record the store no longer holds.
func (s Service) CompareGenerateKey(ctx context.Context, keyType string, params map[string]string, label, address string) (*Comparison, *Error) {
	agent, err := checkGenerationRequest(ctx, label, params)
	if err != nil {
		return nil, err
	}
	identity := auth.IdentityFromContext(ctx)
	if identity == nil {
		return nil, &Error{Kind: ErrorInternal, Message: "request has no identity"}
	}
	if err := checkKeySelector(s.Runtime.NodeRole(), address); err != nil {
		return nil, err
	}
	unlockMutation, lockErr := s.lockUnlockedMutation()
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlockMutation()
	stored, err := storedKeys(s.Runtime)
	if err != nil {
		return nil, err
	}
	// As an agent's enrollment approval does: an entry that does not read
	// leaves the store defective, a reload sends it to recovery, and what it
	// records is not known, so no answer about the key at address is sound,
	// not found among them.
	if len(stored.Warnings) > 0 {
		return nil, &Error{Kind: ErrorInternal, Message: fmt.Sprintf("the keys directory has entries that do not read as aplane keys (%d), so the keys the node holds are not known: %s",
			len(stored.Warnings), stored.Warnings[0].Message())}
	}
	held, ok := stored.Keys[address]
	if !ok {
		return nil, &Error{Kind: ErrorNotFound, Message: "the node holds no such key"}
	}
	if !identity.OwnsKey(held.GeneratedBy) {
		return nil, &Error{Kind: ErrorForbidden, Message: "an agent compares only keys it generated"}
	}
	if err := labelFreeIn(stored.Keys, label, address); err != nil {
		return nil, err
	}
	prepared, err := s.prepareLocked(keyType, params, agent)
	if err != nil {
		return nil, err
	}
	return compareHeld(prepared, held), nil
}

// checkKeySelector refuses an address that is not in the canonical form the
// node names its keys by, the form /keys lists them in: an Algorand address
// on a signer, a Witness Key ID on a cosigner.
func checkKeySelector(role noderole.Role, address string) *Error {
	if role == noderole.RoleCosigner {
		if id, err := witness.NormalizeID(address); err != nil || id != address {
			return &Error{Kind: ErrorInvalidInput, Message: "address is not a Witness Key ID, which a cosigner names its keys by"}
		}
		return nil
	}
	if _, err := types.DecodeAddress(address); err != nil {
		return &Error{Kind: ErrorInvalidInput, Message: "address is not an Algorand address"}
	}
	return nil
}

// compareHeld compares a held key with a prepared generation: its key type,
// then the definition fingerprint it records as its provenance, then each
// normalized creation parameter. A fact that differs decides the result; one
// the held key's record cannot establish makes it unverifiable, never a
// match. A fact neither side has is not compared: a key type with no
// definition fingerprint (a native or rotating key, the plain host's plain
// program) records none, and its request would record none either.
//
// The boundary digest is not a fact of its own. A key does not record it,
// and it is a digest of the selected program's fingerprint, its profile and
// its behavior parameters, all fixed by the definition fingerprint and the
// parameters compared here, so recomputing it could never disagree with them.
func compareHeld(prepared *PreparedGeneration, held keys.KeyScanInfo) *Comparison {
	if held.KeyType != prepared.KeyType {
		return &Comparison{Result: ComparisonDiffers, Differences: []Difference{{Fact: FactKeyType}}}
	}
	var differs, unverifiable []Difference
	switch held.TemplateFingerprint {
	case prepared.Fingerprint:
	case "":
		unverifiable = append(unverifiable, Difference{Fact: FactDefinition})
	default:
		differs = append(differs, Difference{Fact: FactDefinition})
	}
	// Only LogicSig keys record their creation parameters; any other key
	// records none, so a request's parameters can't be compared with it. A
	// rotating key's network is the case that occurs: the key keeps its
	// genesis hash only in its encrypted payload, which a scan of the store
	// does not read out.
	recordsParameters := held.Category == keys.CategoryDSALsig || held.Category == keys.CategoryGenericLsig
	recorded := requestParameters(held)
	for _, name := range parameterNames(prepared.Parameters, recorded) {
		want, requested := prepared.Parameters[name]
		got, present := recorded[name]
		switch {
		case !recordsParameters:
			unverifiable = append(unverifiable, Difference{Fact: FactParameter, Name: name})
		case requested != present || want != got:
			differs = append(differs, Difference{Fact: FactParameter, Name: name})
		}
	}
	switch {
	case len(differs) > 0:
		return &Comparison{Result: ComparisonDiffers, Differences: differs}
	case len(unverifiable) > 0:
		return &Comparison{Result: ComparisonUnverifiable, Differences: unverifiable}
	default:
		return &Comparison{Result: ComparisonMatch}
	}
}

// requestParameters is what a held key records of the request that made it:
// its parameters, less those generation derives, as
// composeddsa.SplitGeneratedParams names them: the rekey-to list's root.
// Whether a held key has one is read from its record: generation adds the
// root only for a host with a rekey-to list, which the key records as
// Host.RekeyList beside it. A key without a list records any parameter of
// that name from its request, since a generic template may declare one; a
// composed template may not (composeddsa.GeneratedParameterError).
func requestParameters(held keys.KeyScanInfo) map[string]string {
	if held.Host == nil || held.Host.RekeyList == nil {
		return held.Parameters
	}
	request, _ := composeddsa.SplitGeneratedParams(held.Parameters)
	return request
}

// parameterNames lists the names either side gives, sorted.
func parameterNames(prepared, recorded map[string]string) []string {
	var names []string
	for _, side := range []map[string]string{prepared, recorded} {
		for name := range side {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}
