// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/keylabel"
	"github.com/aplane-algo/aplane/internal/keys"
	"github.com/aplane-algo/aplane/internal/signerapp/productruntime"
)

// checkLabel refuses a label keylabel.Valid does not admit, before the
// writer takes the mutation lock or does any work. The codec refuses one too,
// as a malformed record; this layer is the request's typed refusal.
func checkLabel(label string) *Error {
	if label != "" && !keylabel.Valid(label) {
		return &Error{Kind: ErrorInvalidInput, Message: fmt.Sprintf("label %q: %v", label, keylabel.ErrInvalid)}
	}
	return nil
}

// checkLabelFree refuses a label another aplane key on the node holds. A
// writer runs it under the mutation lock it then writes under, against the
// keys the store holds (storedKeys), so the writers keep labels unique. A
// key file that does not read is passed over, its label unknown: store
// validation reports that damage.
func checkLabelFree(ir *productruntime.Runtime, label string) *Error {
	if label == "" {
		return nil
	}
	stored, err := storedKeys(ir)
	if err != nil {
		return err
	}
	return labelFreeIn(stored.Keys, label, "")
}

// labelFreeIn refuses a label a key in stored holds, the key at own aside,
// which may be "": a comparison passes the compared key's own label.
func labelFreeIn(stored map[string]keys.KeyScanInfo, label, own string) *Error {
	if label == "" {
		return nil
	}
	var holders []string
	for selector, info := range stored {
		if info.Label == label && selector != own {
			holders = append(holders, selector)
		}
	}
	if len(holders) > 0 {
		slices.Sort(holders)
		return &Error{Kind: ErrorLabelInUse, Message: fmt.Sprintf("label %q is held by %s", label, strings.Join(holders, ", "))}
	}
	return nil
}

// storedKeys scans the keys of the generation the store is bound to, the
// one every key write writes into. The caller holds the mutation lock, so no
// key write moves them while it reads. A key file that does not read is
// left out and reported among the warnings.
func storedKeys(ir *productruntime.Runtime) (*keys.KeyScanReport, *Error) {
	var stored *keys.KeyScanReport
	err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		active, err := ir.ActivePaths()
		if err != nil {
			return err
		}
		stored, err = keys.ScanKeysDirectory(active, kr, nil)
		return err
	})
	switch {
	case err == nil:
		return stored, nil
	case isLockedStateError(err):
		return nil, mapGenerateError(err)
	default:
		return nil, &Error{Kind: ErrorInternal, Message: "read the keys the node holds: " + err.Error()}
	}
}
