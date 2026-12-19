// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/aplane-algo/aplane/internal/genericlsig"
	"github.com/aplane-algo/aplane/internal/hostmeta"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/witness"
)

// PreparedGeneration describes the account a generation request would create.
// It has no address: that depends on a spending key that does not exist yet.
type PreparedGeneration struct {
	KeyType string
	// BaseKeyType is the signature base the spending key uses, when the key
	// type composes over one: the plain hosts are their own base, and a
	// composed template names one. Empty for any other key type.
	BaseKeyType string
	Parameters  map[string]string
	// Fingerprint is the provenance the account would record.
	Fingerprint string
	// ReviewFingerprint is what the operator approves here and generation checks.
	ReviewFingerprint string
	// BoundaryDigest is set only for general-provider accounts.
	BoundaryDigest string
	// Host is the host contract, or nil for any other key type.
	Host          *hostmeta.Metadata
	CosignerKeyID string
	// Warnings are the provider's and the signer's own notes for the reviewer.
	// They refuse nothing.
	Warnings []string
}

// PrepareGenerateKey runs generation's checks without generating anything, so
// an operator can review the resolved request. It creates no key, changes no
// store state, and returns nothing that can sign. Generation repeats every
// check, so this result grants nothing. label is the label the generation
// would record; it is checked here so the operator learns of a held label
// before the review rather than after it. An agent's request is judged under
// the agent rules, as its generation would be.
func (s Service) PrepareGenerateKey(ctx context.Context, keyType string, params map[string]string, label string) (*PreparedGeneration, *Error) {
	agent, err := checkGenerationRequest(ctx, label, params)
	if err != nil {
		return nil, err
	}
	unlockMutation, lockErr := s.lockUnlockedMutation()
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlockMutation()
	if err := checkLabelFree(s.Runtime, label); err != nil {
		return nil, err
	}
	return s.prepareLocked(keyType, params, agent)
}

// prepareLocked runs generation's checks after the label's, and describes
// the account the request would create. The caller holds the mutation lock.
func (s Service) prepareLocked(keyType string, params map[string]string, agent bool) (*PreparedGeneration, *Error) {
	creation, resolveErr := s.resolveCreation(keyType, params, agent)
	if resolveErr != nil {
		return nil, resolveErr
	}
	activeKeyPaths, activeErr := s.Runtime.ActiveKeyPaths()
	if activeErr != nil {
		return nil, mapGenerateError(activeErr)
	}
	if err := checkGenerationAllowed(activeKeyPaths, creation.keyType); err != nil {
		return nil, err
	}
	if err := s.checkGenerationRequirements(creation); err != nil {
		return nil, err
	}
	warnings, heldErr := s.checkAgainstHeldKeys(creation)
	if heldErr != nil {
		return nil, heldErr
	}

	if err := checkCreationParams(creation); err != nil {
		return nil, err
	}
	prepared := &PreparedGeneration{KeyType: creation.keyType, Parameters: creation.params, Warnings: warnings}
	if based, ok := creation.provider.(interface{ BaseKeyType() string }); ok {
		prepared.BaseKeyType = based.BaseKeyType()
	}
	if creation.instance != nil {
		prepared.Fingerprint = creation.instance.Fingerprint
		prepared.ReviewFingerprint = creation.instance.ReviewFingerprint
		prepared.BoundaryDigest = creation.instance.BoundaryDigest
		prepared.Host = hostmeta.Clone(creation.instance.Host)
	}
	if err := prepared.resolveAuthorityIDs(); err != nil {
		return nil, &Error{Kind: ErrorInvalidInput, Message: err.Error()}
	}
	return prepared, nil
}

// checkCreationParams refuses the creation parameters generation refuses,
// with the check generation runs, without generating. A generic LogicSig is
// generated from its template (GenerateGenericLSig), which checks them; every
// other key type by its generator (keygen.Generator.CheckParams), which
// refuses a key type with no generator here too. Prepare makes no other
// generator lookup to reuse: resolveCreation resolves only the provider.
func checkCreationParams(creation *resolvedCreation) *Error {
	var err error
	if genericlsig.IsGenericLSigType(creation.keyType) {
		err = creation.provider.ValidateCreationParams(creation.params)
	} else {
		err = checkGeneratorParams(creation.keyType, creation.params)
	}
	if err != nil {
		return &Error{Kind: ErrorInvalidInput, Message: err.Error()}
	}
	return nil
}

// checkGeneratorParams runs keyType's generator's own parameter check, and
// refuses a key type with no generator here.
func checkGeneratorParams(keyType string, params map[string]string) error {
	generator, err := keygen.GetGenerator(keyType)
	if err != nil {
		return err
	}
	return generator.CheckParams(keyType, params)
}

// resolveAuthorityIDs names the external keys the account would depend on, so a
// reviewer compares identities rather than 1,793-byte public keys.
func (p *PreparedGeneration) resolveAuthorityIDs() error {
	if p.Host == nil || p.Host.Cosigner == nil {
		return nil
	}
	component := p.Host.Cosigner.ComponentKeyType
	value := p.Parameters[hostmeta.CosignerPublicKeyParameter]
	if value == "" {
		return nil
	}
	publicKey, err := hex.DecodeString(value)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", hostmeta.CosignerPublicKeyParameter, err)
	}
	if p.CosignerKeyID, err = witness.ID(component, publicKey); err != nil {
		return fmt.Errorf("identify cosigner key: %w", err)
	}
	return nil
}
