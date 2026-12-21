// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package apshellapp

import (
	"fmt"
	"slices"

	"github.com/aplane-algo/aplane/internal/auth"
)

// ScriptHostKeys are the SSH host keys a script may trust the first time it
// meets them, by fingerprint. A script has nobody to ask, so it trusts a host
// key it has not seen only when the person who ran it named that key, having
// compared it with the node's operator.
type ScriptHostKeys []string

// Add names a host key, by its fingerprint as ssh-keygen -l prints it.
func (k *ScriptHostKeys) Add(fingerprint string) error {
	if !auth.ValidKeyFingerprint(fingerprint) {
		return fmt.Errorf("%q is not a host key fingerprint: give it as ssh-keygen -lf prints it, SHA256: and 43 characters", fingerprint)
	}
	*k = append(*k, fingerprint)
	return nil
}

// Trusts reports whether the host key of fingerprint was named.
func (k ScriptHostKeys) Trusts(fingerprint string) bool { return slices.Contains(k, fingerprint) }
