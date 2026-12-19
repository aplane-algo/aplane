// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keyadmin

import (
	"fmt"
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
// active generation (keys.LabelHolders), so the writers keep labels unique.
func checkLabelFree(ir *productruntime.Runtime, label string) *Error {
	if label == "" {
		return nil
	}
	active, err := ir.ActivePaths()
	if err != nil {
		return mapGenerateError(err)
	}
	var holders []string
	if err := ir.WithKeyring(func(kr *crypto.Keyring) error {
		held, scanErr := keys.LabelHolders(active, kr, nil)
		holders = held[label]
		return scanErr
	}); err != nil {
		if isLockedStateError(err) {
			return mapGenerateError(err)
		}
		return &Error{Kind: ErrorInternal, Message: "read the labels the node holds: " + err.Error()}
	}
	if len(holders) > 0 {
		return &Error{Kind: ErrorLabelInUse, Message: fmt.Sprintf("label %q is held by %s", label, strings.Join(holders, ", "))}
	}
	return nil
}
