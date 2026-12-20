// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package boundary

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aplane-algo/aplane/internal/hostmeta"
)

// ReceiptSchemaV1 identifies a resolved account receipt.
const ReceiptSchemaV1 = "aplane.boundary-receipt.v1"

// Receipt documents an account after generation, with every reference resolved.
// It holds no key material, so it does not reconstruct the account, which
// recovers from its encrypted credential or a backup. Its parameters do include
// a rekey-to list's addresses, which the chain never reveals, so a receipt for an
// account with one is private.
type Receipt struct {
	Schema             string            `json:"schema"`
	Address            string            `json:"address"`
	KeyType            string            `json:"key_type"`
	Parameters         map[string]string `json:"parameters"`
	CosignerKeyID      string            `json:"cosigner_key_id,omitempty"`
	GrammarFingerprint string            `json:"grammar_fingerprint"`
	ShapeFingerprint   string            `json:"selected_shape_fingerprint"`
	BoundaryDigest     string            `json:"boundary_digest"`
}

// Encode returns the receipt as indented JSON. A receipt names the saved account,
// so one without an address is an error: a preparation is not a receipt.
func (r Receipt) Encode() ([]byte, error) {
	if r.Address == "" {
		return nil, fmt.Errorf("a receipt needs the generated address")
	}
	r.Schema = ReceiptSchemaV1
	encoded, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode receipt: %w", err)
	}
	return append(encoded, '\n'), nil
}

// RecipientList counts a canonical recipient list's addresses and digests it,
// so a reviewer can tell two long lists apart without reading them. No list
// counts 0 and has no digest.
func RecipientList(recipients string) (count int, digest string) {
	if recipients == "" {
		return 0, ""
	}
	sum := sha512.Sum512_256(hostmeta.AppendField([]byte("APLANE_BOUNDARY_RECIPIENTS_V1"), []byte(recipients)))
	return strings.Count(recipients, ",") + 1, hex.EncodeToString(sum[:])
}
