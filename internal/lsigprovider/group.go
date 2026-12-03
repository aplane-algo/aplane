// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 APlane Project LLC

package lsigprovider

// GroupAuthorizer is implemented by a provider whose program takes one
// signature per group per account (internal/groupauth). The signer signs the
// group message on the account's first transaction in the group, gives the
// account's later transactions the bare program, and refuses a group in which
// any transaction from the account isn't one it was asked to sign with the
// same key.
type GroupAuthorizer interface {
	AuthorizesGroups()
}

// AuthorizesGroups reports whether keyType's registered provider signs once
// per group. A key type with no provider doesn't.
func AuthorizesGroups(keyType string) bool {
	_, ok := Get(keyType).(GroupAuthorizer)
	return ok
}
