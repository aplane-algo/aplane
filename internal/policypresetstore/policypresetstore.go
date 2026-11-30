// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package policypresetstore reads and writes a generation's policy presets:
// the policy_presets.json authority file and its .hmac sidecar,
// authenticated under the keyring's own policy-presets integrity domain, so
// a sidecar for any other authority file, a policy document's included,
// cannot authenticate it.
//
// A generation with neither file has the built-in presets only. Anything
// else short of a valid, authenticated file (a file without its sidecar, a
// sidecar without its file, a bad MAC, or bytes that do not parse) is an
// integrity failure, never an empty set.
package policypresetstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	apcrypto "github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/fsutil"
	"github.com/aplane-algo/aplane/internal/integritysidecar"
	"github.com/aplane-algo/aplane/internal/policypresets"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// IntegrityKeyID names the sidecar's key derivation.
const IntegrityKeyID = "keystore-master-hkdf-policy-presets-v1"

var (
	ErrIntegrity      = errors.New("policy presets integrity check failed")
	ErrMissingFile    = errors.New("policy presets file missing")
	ErrUnreadable     = errors.New("policy presets file unreadable")
	ErrInvalid        = errors.New("policy presets file invalid")
	ErrMissingSidecar = errors.New("policy presets integrity sidecar missing")
	ErrBadSidecar     = errors.New("policy presets integrity sidecar invalid")
	ErrUnsupported    = errors.New("policy presets integrity sidecar unsupported")
	ErrMismatch       = errors.New("policy presets integrity mismatch")
)

var sidecarSpec = integritysidecar.Spec{
	Domain: apcrypto.IntegrityDomainPolicyPresets,
	KeyID:  IntegrityKeyID,
	Name:   "policy presets",
	Errors: integritysidecar.Errors{
		Check:       ErrIntegrity,
		Bad:         ErrBadSidecar,
		Missing:     ErrMissingSidecar,
		Unsupported: ErrUnsupported,
		Mismatch:    ErrMismatch,
	},
}

// sidecar authenticates the presets file. Fields beyond the embedded
// security header are diagnostic.
type sidecar struct {
	integritysidecar.Header
	PresetsSHA256 string `json:"policy_presets_sha256,omitempty"`
	SignedAtUnix  int64  `json:"signed_at_unix,omitempty"`
}

// Load reads and authenticates the presets in one already-resolved
// generation. A generation with neither file has none.
func Load(active storepaths.GenPaths, kr *apcrypto.Keyring) (*policypresets.Set, error) {
	path, sidecarPath := active.PolicyPresetsPath(), active.PolicyPresetsIntegritySidecar()
	fileExists, err := exists(path)
	if err != nil {
		return nil, integrityWrap(ErrUnreadable, err, "cannot stat %s", path)
	}
	sidecarExists, err := exists(sidecarPath)
	if err != nil {
		return nil, integrityWrap(ErrBadSidecar, err, "cannot stat %s", sidecarPath)
	}
	switch {
	case !fileExists && !sidecarExists:
		return policypresets.Empty(), nil
	case !fileExists:
		return nil, integrityError(ErrMissingFile, "%s has no policy presets file", sidecarPath)
	}
	data, _, err := fsutil.ReadRegularFileLimited(path, policypresets.MaxFileBytes+1)
	if err != nil {
		return nil, integrityWrap(ErrUnreadable, err, "cannot read %s", path)
	}
	if len(data) > policypresets.MaxFileBytes {
		return nil, integrityError(ErrInvalid, "%s exceeds %d bytes", path, policypresets.MaxFileBytes)
	}
	var sc sidecar
	if err := sidecarSpec.Load(sidecarPath, &sc); err != nil {
		return nil, err
	}
	if err := sidecarSpec.Verify(data, &sc.Header, kr); err != nil {
		return nil, err
	}
	set, err := policypresets.Parse(data)
	if err != nil {
		return nil, integrityWrap(ErrInvalid, err, "%s", path)
	}
	return set, nil
}

// Write stores set and its sidecar in one generation being built, as one
// durable set of files. A set with no presets is written as such, which
// means what no file does: the built-in presets only.
func Write(staged storepaths.GenPaths, set *policypresets.Set, kr *apcrypto.Keyring, signedAt time.Time) error {
	data, err := set.Marshal()
	if err != nil {
		return err
	}
	sidecarBytes, err := signSidecar(data, kr, signedAt)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileSetDurable(
		fsutil.DurableFileWrite{Path: staged.PolicyPresetsPath(), Data: data, Profile: fsutil.PrivateStoreFileProfile},
		fsutil.DurableFileWrite{Path: staged.PolicyPresetsIntegritySidecar(), Data: sidecarBytes, Profile: fsutil.PrivateStoreFileProfile},
	); err != nil {
		return fmt.Errorf("write policy presets: %w", err)
	}
	return nil
}

// Resign authenticates the presets file's exact bytes with kr: what
// passphrase rotation needs, which re-keys every authority file without
// changing it. The bytes must already verify under oldKeyring.
func Resign(data, sidecarBytes []byte, oldKeyring, kr *apcrypto.Keyring, signedAt time.Time) ([]byte, error) {
	var sc sidecar
	if err := sidecarSpec.Parse(sidecarBytes, &sc); err != nil {
		return nil, err
	}
	if err := sidecarSpec.Verify(data, &sc.Header, oldKeyring); err != nil {
		return nil, err
	}
	if _, err := policypresets.Parse(data); err != nil {
		return nil, integrityWrap(ErrInvalid, err, "policy presets")
	}
	return signSidecar(data, kr, signedAt)
}

func signSidecar(data []byte, kr *apcrypto.Keyring, signedAt time.Time) ([]byte, error) {
	header, err := sidecarSpec.Sign(data, kr)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	return sidecarSpec.Marshal(&sidecar{Header: header, PresetsSHA256: hex.EncodeToString(sum[:]), SignedAtUnix: signedAt.UTC().Unix()})
}

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

func integrityError(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %w: %s", ErrIntegrity, kind, fmt.Sprintf(format, args...))
}

func integrityWrap(kind, cause error, format string, args ...any) error {
	return fmt.Errorf("%w: %w: %s: %w", ErrIntegrity, kind, fmt.Sprintf(format, args...), cause)
}
