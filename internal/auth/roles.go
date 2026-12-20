// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package auth

import (
	"strings"
	"sync/atomic"
)

// Role is what an enrolled SSH key may do. The trusted authentication path
// assigns it from the registry that holds the key; nothing in a request
// names it.
type Role string

const (
	// RoleClient is an enrolled client key: it may sign and read, and it
	// never administers.
	RoleClient Role = "client"
	// RoleAgent is an enrolled agent key: it may read public inventory and
	// generate keys, and it never signs or administers.
	RoleAgent Role = "agent"
)

// roles is the role table: each role an enrolled key can hold, with the
// prefix of its principal IDs. A new role is a row here and one in each
// table keyed by Role: the registries, the enroll verbs and the
// authorizer's allowlists. A role granted keys.generate also decides
// whether keyadmin's agent generation rules bind it (agentCaller).
var roles = []struct {
	role   Role
	prefix string
}{
	{RoleClient, "client:"},
	{RoleAgent, "agent:"},
}

// Roles returns every role, in the role table's order.
func Roles() []Role {
	out := make([]Role, len(roles))
	for i, row := range roles {
		out[i] = row.role
	}
	return out
}

// Known reports whether r is a row of the role table.
func (r Role) Known() bool {
	for _, row := range roles {
		if row.role == r {
			return true
		}
	}
	return false
}

// PrincipalID is the principal ID of the key with the given SHA256
// fingerprint enrolled in r: the role's prefix and the fingerprint. An
// unknown role has none.
func (r Role) PrincipalID(fingerprint string) string {
	for _, row := range roles {
		if row.role == r {
			return row.prefix + fingerprint
		}
	}
	return ""
}

// EnrolledKeyPrincipal splits an enrolled key's principal ID into its role
// and fingerprint. It does not check the fingerprint's form.
func EnrolledKeyPrincipal(id string) (Role, string, bool) {
	for _, row := range roles {
		if fingerprint, ok := strings.CutPrefix(id, row.prefix); ok {
			return row.role, fingerprint, true
		}
	}
	return "", "", false
}

// Revocation is a connection's process-local revocation flag. Revoking a key
// sets the flag of every connection the key opened, under the store mutation
// lock, before closing them, and nothing clears it. A request carries its
// connection's flag, and a mutation's admission checks it under the same
// lock, so a request from a revoked connection is refused even when its key
// has been enrolled again since: a re-enrolled key arrives on a new
// connection.
type Revocation struct {
	revoked atomic.Bool
}

// Revoke sets the flag.
func (r *Revocation) Revoke() { r.revoked.Store(true) }

// Revoked reports whether the flag is set. A nil flag never is.
func (r *Revocation) Revoked() bool { return r != nil && r.revoked.Load() }

// Revoked reports whether the identity's connection was revoked.
func (i *Identity) Revoked() bool { return i != nil && i.Revocation.Revoked() }

// SessionKeys is the set of keys the signer generated for a client over one
// SSH connection, by selector. The client may delete those keys on that
// connection and no others, and the set ends with the connection. A request
// carries its connection's set, as it carries the revocation flag.
//
// It has no lock of its own: it is read and written only under the store
// mutation lock. A nil set holds nothing and records nothing.
type SessionKeys struct {
	// written tells which write of a selector's key file this connection made,
	// for a key another connection can make again at the same address. It is
	// empty for a key with fresh random material, which no connection can
	// make twice.
	written map[string]string
}

// Add records a key the connection's client generated.
func (k *SessionKeys) Add(selector, written string) {
	if k == nil {
		return
	}
	if k.written == nil {
		k.written = make(map[string]string)
	}
	k.written[selector] = written
}

// Written reports whether the connection's client generated a key with the
// selector, and what Add recorded of its file.
func (k *SessionKeys) Written(selector string) (string, bool) {
	if k == nil {
		return "", false
	}
	written, ok := k.written[selector]
	return written, ok
}

// Remove forgets a key that was deleted.
func (k *SessionKeys) Remove(selector string) {
	if k != nil {
		delete(k.written, selector)
	}
}

// OwnsKey reports whether the identity may act as its own on an aplane key
// whose recorded generated_by is generatedBy: an agent only on a key it
// generated, any other caller on any key. /keys names every key's
// generator, so the answer reveals nothing.
func (i *Identity) OwnsKey(generatedBy string) bool {
	return i.Role != RoleAgent || generatedBy == i.ID
}
