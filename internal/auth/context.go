// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// contextKey is an unexported type for context keys in this package.
type contextKey struct{}

// identityKey is the context key for the authenticated identity.
var identityKey = contextKey{}

// ContextWithIdentity returns a new context carrying the given identity.
func ContextWithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, identityKey, id)
}

// IdentityFromContext extracts the authenticated identity from the context.
// Returns nil if no identity is present.
func IdentityFromContext(ctx context.Context) *Identity {
	id, _ := ctx.Value(identityKey).(*Identity)
	return id
}

const SystemProductAdminPrincipalID = "system:product-admin"

// ValidPrincipalID reports whether id names a principal this signer issues:
// the product admin, or an enrolled key's role prefix and SHA256
// fingerprint. Stored attributions, such as the principal that wrote an
// aplane key, are checked with it.
func ValidPrincipalID(id string) bool {
	if id == SystemProductAdminPrincipalID {
		return true
	}
	_, fingerprint, ok := EnrolledKeyPrincipal(id)
	return ok && ValidKeyFingerprint(fingerprint)
}

// ValidKeyFingerprint reports whether fingerprint is an SSH SHA256 key
// fingerprint as ssh.FingerprintSHA256 writes it: "SHA256:" and the unpadded
// base64 of 32 bytes.
func ValidKeyFingerprint(fingerprint string) bool {
	digest, ok := strings.CutPrefix(fingerprint, "SHA256:")
	if !ok || len(digest) != base64.RawStdEncoding.EncodedLen(sha256.Size) {
		return false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(digest)
	return err == nil && len(decoded) == sha256.Size
}

// MethodSSHKey is the authentication method of a client identified by its
// enrolled SSH key on a tunneled connection.
const MethodSSHKey = "ssh-key"

// NewProductIdentity returns the reserved product-admin principal for the
// given authentication method.
func NewProductIdentity(method string) *Identity {
	return &Identity{
		ID:     SystemProductAdminPrincipalID,
		Type:   "system",
		Method: method,
	}
}

// NewEnrolledKeyIdentity returns the principal of a key enrolled in role.
// The fingerprint identifies the credential; label is display information.
// revocation is the flag of the connection the request arrived on.
func NewEnrolledKeyIdentity(role Role, fingerprint, label string, revocation *Revocation) *Identity {
	return &Identity{
		ID:             role.PrincipalID(fingerprint),
		Type:           string(role),
		Method:         MethodSSHKey,
		Role:           role,
		KeyFingerprint: fingerprint,
		Label:          label,
		Revocation:     revocation,
	}
}

// ConnIdentity is what the transport verified about a connection before any
// request was read: the enrolled key that authenticated it, the role whose
// registry held the key then, the connection's revocation flag, and the set
// its requests record the keys they generate in. It is attached to the
// connection's context by the HTTP server and is the only source of a
// caller's identity; nothing in a request can supply or override it.
type ConnIdentity struct {
	KeyFingerprint string
	Role           Role
	Revocation     *Revocation
	SessionKeys    *SessionKeys
}

type connIdentityKey struct{}

// ContextWithConnIdentity attaches a connection identity.
func ContextWithConnIdentity(ctx context.Context, id ConnIdentity) context.Context {
	return context.WithValue(ctx, connIdentityKey{}, id)
}

// ConnIdentityFromContext returns the connection identity, if the connection
// was authenticated by the transport.
func ConnIdentityFromContext(ctx context.Context) (ConnIdentity, bool) {
	id, ok := ctx.Value(connIdentityKey{}).(ConnIdentity)
	return id, ok && id.KeyFingerprint != ""
}
