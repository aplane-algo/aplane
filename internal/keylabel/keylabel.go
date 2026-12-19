// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

// Package keylabel holds the grammar of an aplane key's label. It imports
// nothing of the signer's store, so a client can check a label before it
// asks for one.
package keylabel

import "fmt"

// MaxBytes bounds an aplane key's label.
const MaxBytes = 64

// Valid reports whether label is one an aplane key may carry: a lowercase
// letter, then up to 63 lowercase letters, digits, '_' or '-'. The grammar
// keeps a label safe to show and to name a key by in a file or a command
// line, unquoted and unescaped.
func Valid(label string) bool {
	if label == "" || len(label) > MaxBytes || label[0] < 'a' || label[0] > 'z' {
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

// ErrInvalid refuses a label Valid does not admit.
var ErrInvalid = fmt.Errorf("a label is a lowercase letter, then up to %d lowercase letters, digits, '_' or '-'", MaxBytes-1)
