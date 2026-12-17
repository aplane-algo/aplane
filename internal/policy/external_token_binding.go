// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
)

// externalTokenBindingFormat names the canonical encoding a source token's
// binding digest is taken over.
const externalTokenBindingFormat = "aplane.source-token-binding.v1"

// ExternalTokenBinding is the SHA-256 digest of where a source's token goes:
// its base URL as the document writes it, path included; its TLS pins,
// sorted; its token header; and its token prefix, trailing spaces kept. A
// token is stored with the binding of the source it was set for, and sent
// only to a source with the same binding, so a document that moves a source
// cannot redirect the token: a change to any one of the four is a mismatch.
type ExternalTokenBinding [sha256.Size]byte

// ExternalTokenBindings is the binding of each token a node holds, by policy
// selector and then source name. A selector it does not list holds none.
type ExternalTokenBindings map[string]map[string]ExternalTokenBinding

// String is the binding's lowercase hex, as the wire and the token file
// carry it.
func (b ExternalTokenBinding) String() string { return hex.EncodeToString(b[:]) }

// ParseExternalTokenBinding reads a binding's lowercase hex.
func ParseExternalTokenBinding(s string) (ExternalTokenBinding, error) {
	var b ExternalTokenBinding
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != len(b) || hex.EncodeToString(raw) != s {
		return ExternalTokenBinding{}, fmt.Errorf("a token binding is %d lowercase hex characters", 2*len(b))
	}
	copy(b[:], raw)
	return b, nil
}

// TokenBinding returns the binding of a source that takes a token, and false
// for one that takes none: a token has nowhere to go there. It is the one
// derivation every user of a binding shares: setting a token, the lookup
// that sends it, and the advisories that say a document leaves one unsent.
func (s ExternalSourceV1) TokenBinding() (ExternalTokenBinding, bool) {
	if s.Token == nil {
		return ExternalTokenBinding{}, false
	}
	pins := slices.Clone(s.TLSPins)
	slices.SortFunc(pins, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })

	// Each variable-length field is length-prefixed, so no two different
	// destinations encode alike.
	var enc []byte
	field := func(v string) {
		enc = binary.BigEndian.AppendUint32(enc, uint32(len(v)))
		enc = append(enc, v...)
	}
	field(externalTokenBindingFormat)
	field(s.BaseURL)
	enc = binary.BigEndian.AppendUint32(enc, uint32(len(pins)))
	for _, pin := range pins {
		enc = append(enc, pin[:]...)
	}
	field(s.Token.Header)
	field(s.Token.Prefix)
	return sha256.Sum256(enc), true
}
