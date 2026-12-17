// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keys

import (
	"errors"
	"fmt"
	"os"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/genstore"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// SaveNewPayload validates and saves a new aplane key record under the
// selector derived from its authoritative key material. validRekeyTarget is
// its key type's valid_rekey_target declaration as resolved now
// (lsigprovider.ValidRekeyTarget), which the record keeps from then on, and
// provenance is its label and the principal that wrote it. Both are required
// arguments so that no creation path can record a value by omission. Every key
// creation path saves through here; a path that carries an existing record
// (backup, restore, copy) writes the record it holds.
func SaveNewPayload(paths storepaths.Paths, payload *Payload, validRekeyTarget bool, provenance Provenance, kr *crypto.Keyring) (*ImportKeyResult, error) {
	active, err := genstore.Resolve(paths)
	if err != nil {
		return nil, err
	}
	return SaveNewPayloadActive(active, payload, validRekeyTarget, provenance, kr)
}

// SaveNewPayloadActive is SaveNewPayload against an active generation the
// caller already resolved, once for the whole operation.
func SaveNewPayloadActive(active storepaths.GenPaths, payload *Payload, validRekeyTarget bool, provenance Provenance, kr *crypto.Keyring) (*ImportKeyResult, error) {
	if kr == nil {
		return nil, fmt.Errorf("an open keyring is required to save a key file")
	}
	if payload == nil {
		return nil, fmt.Errorf("key payload is required")
	}
	// MarshalPayload validates both values; a principal is what only a new
	// key must have.
	if provenance.GeneratedBy == "" {
		return nil, errNoProvenance
	}
	payload.ValidRekeyTarget = validRekeyTarget
	payload.Label, payload.GeneratedBy = provenance.Label, provenance.GeneratedBy
	selector, err := payload.Selector()
	if err != nil {
		return nil, fmt.Errorf("failed to derive canonical key selector: %w", err)
	}

	keyJSON, err := MarshalPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal key: %w", err)
	}
	defer crypto.ZeroBytes(keyJSON)

	ctx, err := CredentialContext(selector, payload.Category)
	if err != nil {
		return nil, err
	}
	dataToWrite, err := kr.Seal(keyJSON, ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt key: %w", err)
	}
	if err := fsutil.MkdirAllPrivate(active.KeysDir()); err != nil {
		return nil, fmt.Errorf("failed to create keys directory: %w", err)
	}

	privateFile, err := CanonicalManagedCredentialPathActive(active, selector, payload.Category)
	if err != nil {
		return nil, fmt.Errorf("failed to derive canonical managed credential path: %w", err)
	}
	// A key the generation holds keeps its record: writing it again would
	// replace who generated it and its label.
	if _, err := os.Lstat(privateFile); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrManagedCredentialExists, selector)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("check for an existing key file: %w", err)
	}
	if payload.Category == CategoryWitness {
		if err := requireCosignerCredentialCapacity(active); err != nil {
			return nil, err
		}
	}
	// Durable, never in-place: a credential write must survive a crash and
	// must not be able to reach an inode a sealed generation shares
	// (docs/ARCH_STORE.md, "Filesystem primitives").
	if err := fsutil.WriteFileDurable(privateFile, dataToWrite); err != nil {
		return nil, fmt.Errorf("failed to write key file: %w", err)
	}
	if err := WriteWitnessPublicMetadataActive(active, selector, payload); err != nil {
		return nil, err
	}

	return &ImportKeyResult{
		Address:     selector,
		PrivateFile: privateFile,
	}, nil
}

// requireCosignerCredentialCapacity refuses a new cosigner credential once
// the store holds MaxCosignerCredentials.
func requireCosignerCredentialCapacity(active storepaths.GenPaths) error {
	count, err := CountCosignerCredentials(active.KeysDir())
	if err != nil {
		return err
	}
	if count >= MaxCosignerCredentials {
		return fmt.Errorf("%w: the store holds %d", ErrCosignerCredentialLimit, count)
	}
	return nil
}
