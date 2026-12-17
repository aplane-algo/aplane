// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package keys

import (
	"errors"
	"fmt"
	"slices"

	"github.com/aplane-algo/aplane/internal/auth"
	"github.com/aplane-algo/aplane/internal/crypto"
	"github.com/aplane-algo/aplane/internal/storepaths"
)

// MaxLabelBytes bounds an aplane key's label.
const MaxLabelBytes = 64

// ValidLabel reports whether label is one an aplane key may carry: a
// lowercase letter, then up to 63 lowercase letters, digits, '_' or '-'. The
// grammar keeps a label safe to show and to name a key by in a file or a
// command line, unquoted and unescaped.
func ValidLabel(label string) bool {
	if label == "" || len(label) > MaxLabelBytes || label[0] < 'a' || label[0] > 'z' {
		return false
	}
	for i := 1; i < len(label); i++ {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ErrInvalidLabel refuses a label ValidLabel does not admit.
var ErrInvalidLabel = fmt.Errorf("a label is a lowercase letter, then up to %d lowercase letters, digits, '_' or '-'", MaxLabelBytes-1)

// Provenance is what an aplane key records about how it came to be on this
// node: the label it was given, if any, and the principal that wrote it.
// Every creation path passes it to SaveNewPayload, which records it once: a
// save refuses a key the generation already holds. A path that carries an
// existing record (backup, restore, copy) keeps the record's.
type Provenance struct {
	Label string
	// GeneratedBy is the principal ID of whoever generated or imported the
	// key (auth.ValidPrincipalID): the admin session's principal, or the
	// enrolled key that asked for it.
	GeneratedBy string
}

// errNoProvenance refuses a save that does not say who wrote the key.
var errNoProvenance = errors.New("a new aplane key must record the principal that wrote it")

// LabelHolders maps each label the generation's aplane keys hold to their
// selectors, sorted, leaving out the selectors in excluded, which may be nil.
// A label held twice is listed as it is: only a direct write into the store
// makes one, and nothing that reads a store refuses it. A credential that does
// not read is left out, since its label cannot be known; validation reports
// that damage. The writers that keep labels unique read it under the store
// mutation lock: it reads the generation itself, which a reload that failed
// after a write may not have published.
func LabelHolders(active storepaths.GenPaths, kr *crypto.Keyring, excluded map[string]bool) (map[string][]string, error) {
	report, err := ScanKeysDirectory(active, kr, excluded)
	if err != nil {
		return nil, err
	}
	holders := make(map[string][]string)
	for selector, info := range report.Keys {
		if info.Label != "" {
			holders[info.Label] = append(holders[info.Label], selector)
		}
	}
	for _, selectors := range holders {
		slices.Sort(selectors)
	}
	return holders, nil
}

// validateProvenance checks a payload's label and generated_by. Both are
// optional on a stored record: a key written before provenance existed has
// neither, and its absent generated_by matches no principal.
func validateProvenance(label, generatedBy string) error {
	if label != "" && !ValidLabel(label) {
		return incompatibleKeyFormat("label %q: %v", label, ErrInvalidLabel)
	}
	if generatedBy != "" && !auth.ValidPrincipalID(generatedBy) {
		return incompatibleKeyFormat("generated_by %q is not a principal ID", generatedBy)
	}
	return nil
}
