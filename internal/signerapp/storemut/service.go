// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package storemut centralizes signer-owned persistent mutations that should
// execute behind a single authoritative writer in apsigner.
package storemut

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/keygen"
	"github.com/aplane-algo/aplane/internal/keymgmt"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/lsigprovider"
	"github.com/aplane-algo/aplane/internal/lsigresource"
	"github.com/aplane-algo/aplane/internal/policy"
	"github.com/aplane-algo/aplane/internal/sourcetokens"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// Service performs signer-owned persistent mutations.
type Service struct {
	keyPaths storepaths.Paths
}

// New creates a new signer mutation service for the product store.
func New(keyPaths storepaths.Paths) *Service {
	return &Service{keyPaths: keyPaths}
}

// DeleteKey moves a key file out of the active key set into the identity
// archive. Deleting a key also archives its own policy document, if it has
// one, so a re-imported key starts on the node default, and a cosigner key's
// source token file, if it has one, so the store keeps no tokens for a key
// it does not hold.
func (s *Service) DeleteKey(address, keyFile string) (*keymgmt.DeleteResult, error) {
	active, err := genstore.Resolve(s.keyPaths)
	if err != nil {
		return nil, err
	}
	// The key, its policy pair and its token file are archived by one
	// deletion, so the archive must have room for all of them before
	// anything moves.
	var policyPair []string
	if storepaths.ValidatePolicySelector(address) == nil {
		policyPath := active.PolicyPath(address)
		if _, err := os.Lstat(policyPath); err == nil {
			policyPair = []string{policyPath, policy.PolicyIntegritySidecarPath(policyPath)}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	tokenFile, hasTokens, err := sourcetokens.ArchivePath(active, address)
	if err != nil {
		return nil, err
	}
	archivedWith := policyPair
	if hasTokens {
		archivedWith = append(slices.Clone(policyPair), tokenFile)
	}
	result, err := keymgmt.DeleteKeyActive(active, address, keyFile, archivedWith...)
	if err != nil {
		return nil, err
	}
	// Each archive is tried whatever became of the other, so one failure
	// leaves as little behind as it can.
	var failures []error
	if policyPair != nil {
		if err := policy.ArchiveKeyPolicy(active, address); err != nil {
			failures = append(failures, fmt.Errorf("archiving its policy failed: %w", err))
		}
	}
	if hasTokens {
		if err := sourcetokens.Archive(active, address); err != nil {
			failures = append(failures, fmt.Errorf("archiving its source tokens failed: %w", err))
		}
	}
	if len(failures) > 0 {
		return nil, fmt.Errorf("key deleted, but %w", errors.Join(failures...))
	}
	return result, nil
}

// GenerateKeyWithActivatedContext creates and persists a key type using the
// product store's activated compiled key type set.
func (s *Service) GenerateKeyWithActivatedContext(ctx context.Context, keyType string, kr *crypto.Keyring, params map[string]string, activated []string, provenance keys.Provenance) (*keymgmt.GenerateResult, error) {
	return keymgmt.GenerateKeyWithActivatedContext(ctx, s.keyPaths, keyType, kr, params, activated, provenance)
}

// ImportKeyFromMnemonicWithActivatedContext imports and persists a standard key
// using the product store's activated compiled key type set.
func (s *Service) ImportKeyFromMnemonicWithActivatedContext(ctx context.Context, keyType, mnemonic string, kr *crypto.Keyring, params map[string]string, activated []string, provenance keys.Provenance) (*keymgmt.ImportResult, error) {
	return keymgmt.ImportKeyWithActivatedContext(ctx, s.keyPaths, keyType, mnemonic, kr, params, activated, provenance)
}

// SaveGenericLSig persists a generated generic LogicSig key file. A program
// the compiler did not auto-salt is unsalted, and records no lsig_derivation.
func (s *Service) SaveGenericLSig(keyType string, parameters map[string]string, bytecode []byte, compilerAutoSalted bool, tealSource string, signingArgs []keys.StoredSigningArg, opcodeProfile lsigresource.OpcodeProfile, provenance keys.Provenance, kr *crypto.Keyring) error {
	var payload *keys.Payload
	if compilerAutoSalted {
		payload = keys.NewAutoSaltedGenericLSigPayload(
			keyType, parameters, bytecode, tealSource, signingArgs,
			lsigprovider.TemplateFingerprintForKeyType(keyType),
		)
	} else {
		payload = keys.NewGenericLSigPayload(
			keyType, parameters, bytecode, tealSource, signingArgs,
			lsigprovider.TemplateFingerprintForKeyType(keyType),
		)
	}
	if err := payload.SetLogicSigOpcodeProfile(opcodeProfile, false); err != nil {
		return err
	}
	_, err := keygen.SaveNewKey(s.keyPaths, payload, provenance, kr)
	return err
}
