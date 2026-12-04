// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package lsigprovider

// GroupAuthorizer is implemented by a provider that may take one signature
// per group per account (internal/groupauth): a plain host reports whether its
// base does. For such a key the signer signs the group message on the
// account's first transaction in the group, gives the account's later
// transactions the program without the signature, and refuses a group in
// which any transaction from the account isn't one it was asked to sign with
// the same key.
type GroupAuthorizer interface {
	AuthorizesGroups() bool
}

// AuthorizesGroups reports whether keyType's registered provider signs once
// per group. A key type with no provider doesn't.
func AuthorizesGroups(keyType string) bool {
	authorizer, ok := Get(keyType).(GroupAuthorizer)
	return ok && authorizer.AuthorizesGroups()
}
